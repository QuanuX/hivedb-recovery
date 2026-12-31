// Copyright (c) 2026 QuanuX
// SPDX-License-Identifier: AGPL-3.0-only
#include <algorithm>
#include <bit>
#include <cerrno>
#include <fcntl.h>
#include <hivedb/recovery.hpp>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <set>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace hivedb::recovery {
#ifdef HIVEDB_RECOVERY_FAULT_TEST
void boundary(const char *);
#else
static void boundary(const char *) {}
#endif

namespace {
using U = std::uint64_t;
using I = std::int64_t;
using Byte = std::uint8_t;
using Path = std::filesystem::path;
using Bytes = std::vector<Byte>;
using View = std::span<const Byte>;
using Clock = std::chrono::steady_clock;
constexpr U v1 = 0x015245564f434552; // "RECOVER" and version 1
constexpr std::size_t max_record = 1024 + max_batch_rows * 32;

void check(bool ok, Errc code, const char *message) {
  if (!ok)
    throw Error(code, message);
}
void valid(bool ok) { check(ok, Errc::corrupt, "invalid recovery record"); }
void sync(int fd) {
  while (::fsync(fd) != 0)
    check(errno == EINTR, Errc::outcome_unknown, "witness sync failed");
}
struct File {
  int fd;
  explicit File(int handle) : fd(handle) {
    check(fd >= 0, Errc::io, "cannot open recovery file");
  }
  ~File() {
    if (fd >= 0)
      ::close(fd);
  }
  File(const File &) = delete;
  File &operator=(const File &) = delete;
  void close() {
    const int d = fd;
    fd = -1;
    check(::close(d) == 0, Errc::outcome_unknown, "witness close failed");
  }
};
struct stat metadata(int fd) {
  struct stat st{};
  check(::fstat(fd, &st) == 0, Errc::io, "cannot inspect recovery file");
  return st;
}
void private_mode(int fd) {
  const auto st = metadata(fd);
  check(st.st_uid == ::geteuid() && !(st.st_mode & 0077), Errc::io,
        "private witness required");
}
void directory_matches(int fd, const Path &path) {
  const auto locked = metadata(fd);
  struct stat now{};
  check(::lstat(path.c_str(), &now) == 0 && S_ISDIR(now.st_mode) &&
            now.st_dev == locked.st_dev && now.st_ino == locked.st_ino,
        Errc::stale_head, "recovery directory changed");
  private_mode(fd);
}
Bytes read_all(int fd, std::size_t limit) {
  auto st = metadata(fd);
  valid(S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_size > 0 &&
        U(st.st_size) <= limit);
  Bytes bytes(static_cast<std::size_t>(st.st_size));
  for (std::size_t offset = 0; offset < bytes.size();) {
    auto n = ::read(fd, bytes.data() + offset, bytes.size() - offset);
    if (n < 0 && errno == EINTR)
      continue;
    check(n > 0, Errc::io, "short recovery read");
    offset += std::size_t(n);
  }
  valid(metadata(fd).st_size == st.st_size);
  return bytes;
}

Digest mac(const Digest &key, View bytes) {
  Digest result{};
  unsigned int n = 0;
  check(HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
             bytes.data(), bytes.size(), result.data(), &n) &&
            n == result.size(),
        Errc::io, "witness MAC failed");
  return result;
}

struct Record {
  Checkpoint checkpoint{};
  U grant{}, request{};
  std::vector<Row> rows;
};

struct Encoder {
  Bytes bytes;
  void number(U n) {
    for (unsigned i = 0; i < 8; i++)
      bytes.push_back(static_cast<Byte>(n >> (8 * i)));
  }
  void digest(const Digest &d) {
    bytes.insert(bytes.end(), d.begin(), d.end());
  }
  void head(const MirrorHead &h) {
    number(h.file_id);
    number(h.stream);
    number(h.epoch);
    number(h.generation);
    number(h.last_seq);
    digest(h.root);
  }
};
Bytes encode(const Record &r, const Digest &key) {
  Encoder e;
  e.bytes.reserve(384 + r.rows.size() * 32);
  const auto &cp = r.checkpoint;
  e.number(v1);
  e.number(cp.revision);
  e.head(cp.state.grants);
  e.head(cp.state.data);
  e.number(cp.state.owner);
  e.number(cp.standby);
  if (cp.latest) {
    e.number(cp.latest->request_id);
    e.number(cp.latest->first_seq);
  } else {
    e.number(0);
    e.number(0);
  }
  e.number(r.grant);
  e.number(r.request);
  e.number(r.rows.size());
  for (auto &row : r.rows) {
    e.number(row.arrival_seq);
    e.number(std::bit_cast<U>(row.ingress_ns));
    e.number(std::bit_cast<U>(row.exchange_ns));
    e.number(std::bit_cast<U>(row.value));
  }
  e.digest(mac(key, e.bytes));
  return std::move(e.bytes);
}
struct Decoder {
  View data;
  View take(std::size_t n) {
    valid(data.size() >= n);
    auto v = data.first(n);
    data = data.subspan(n);
    return v;
  }
  U number() {
    U n = 0;
    const auto b = take(8);
    for (unsigned i = 0; i < 8; ++i)
      n |= U(b[i]) << (8 * i);
    return n;
  }
  MirrorHead head() {
    MirrorHead h{number(), number(), number(), number(), number(), {}};
    const auto hash = take(h.root.size());
    std::copy(hash.begin(), hash.end(), h.root.begin());
    return h;
  }
};
Record decode_record(View bytes, const Digest &key) {
  valid(bytes.size() >= Digest{}.size());
  Decoder d{bytes.first(bytes.size() - Digest{}.size())};
  const auto tag = mac(key, d.data);
  valid(CRYPTO_memcmp(tag.data(), bytes.last(tag.size()).data(), tag.size()) ==
        0);
  Record r;
  auto &cp = r.checkpoint;
  valid(d.number() == v1);
  cp.revision = d.number();
  cp.state = {d.head(), d.head(), d.number()};
  cp.standby = d.number();
  const U request = d.number(), first = d.number();
  const auto &h = cp.state.data;
  valid(cp.revision && (bool(h.generation) == bool(request)) &&
        (bool(first) == bool(request)));
  if (request)
    cp.latest = Receipt{request, h.generation, first, h.last_seq, h.root};
  r.grant = d.number();
  r.request = d.number();
  const U n = d.number();
  valid(n <= max_batch_rows && d.data.size() == n * 32 &&
        bool(r.request) == bool(n) && (!r.grant || !r.request) &&
        (cp.state.owner || r.grant) &&
        (!cp.standby || cp.standby != cp.state.owner) &&
        (!r.grant || r.grant == cp.standby || !cp.state.owner));
  r.rows.reserve(n);
  for (U i = 1; i <= n; ++i) {
    Row row{d.number(), std::bit_cast<I>(d.number()),
            std::bit_cast<I>(d.number()), std::bit_cast<I>(d.number())};
    valid(row.arrival_seq == h.last_seq + i);
    r.rows.push_back(row);
  }
  return r;
}

constexpr auto dir_flags = O_CLOEXEC | O_RDONLY | O_DIRECTORY | O_NOFOLLOW;
constexpr auto read_flags = O_CLOEXEC | O_RDONLY | O_NONBLOCK | O_NOFOLLOW;

int directory(const Target &t, bool create) {
  const auto &w = t.witness;
  const auto &g = t.genesis.grants;
  const auto &d = t.genesis.data;
  check(!w.empty() && w.has_filename() && !t.authority.empty() &&
            w.native().find('\0') == std::string::npos &&
            t.authority.native().find('\0') == std::string::npos &&
            t.key != Digest{} && !t.genesis.owner && g.file_id && d.file_id &&
            g.file_id != d.file_id && g.stream && g.epoch &&
            g.stream == d.stream && g.epoch == d.epoch && !g.generation &&
            !d.generation && !g.last_seq && !d.last_seq && g.root == Digest{} &&
            d.root == Digest{} && (!create || !t.minimum_revision),
        Errc::invalid_input, "invalid target, genesis or witness key");
  if (create) {
    check(::mkdir(w.c_str(), 0700) == 0, Errc::io,
          "witness must be a new private directory");
    File parent(::open(w.parent_path().empty() ? "." : w.parent_path().c_str(),
                       dir_flags));
    sync(parent.fd);
  }
  return ::open(w.c_str(), dir_flags);
}

struct Witness {
  Path path;
  File dir;
  Digest key;
  Bytes current;
  Witness(const Target &t, bool create)
      : path(t.witness), dir(directory(t, create)), key(t.key) {
    private_mode(dir.fd);
    check(::flock(dir.fd, LOCK_EX | LOCK_NB) == 0, Errc::busy,
          "witness already in use");
    if (!create) {
      File f(::openat(dir.fd, "checkpoint", read_flags));
      private_mode(f.fd);
      current = read_all(f.fd, max_record);
      sync(dir.fd); // A previous dispatcher may have died after the rename.
    }
  }
  ~Witness() { OPENSSL_cleanse(key.data(), key.size()); }
  void unchanged() const {
    directory_matches(dir.fd, path);
    File f(::openat(dir.fd, "checkpoint", read_flags));
    private_mode(f.fd);
    check(read_all(f.fd, max_record) == current, Errc::stale_head,
          "witness changed outside dispatcher");
  }
  void save(Record &record) {
    if (!current.empty())
      unchanged();
    else
      directory_matches(dir.fd, path);
    check(record.checkpoint.revision != UINT64_MAX, Errc::capacity,
          "witness revision exhausted");
    ++record.checkpoint.revision;
    const auto bytes = encode(record, key);
    // A leftover next file was never published. Only its directory entry is
    // removed.
    check(::unlinkat(dir.fd, "next", 0) == 0 || errno == ENOENT, Errc::io,
          "cannot clear uncommitted stage");
    File out(::openat(dir.fd, "next",
                      O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL | O_WRONLY,
                      0600));
    for (std::size_t offset = 0; offset < bytes.size();) {
      auto n = ::write(out.fd, bytes.data() + offset, bytes.size() - offset);
      if (n < 0 && errno == EINTR)
        continue;
      check(n > 0, Errc::io, "witness write failed");
      offset += std::size_t(n);
    }
    sync(out.fd);
    out.close();
    boundary("staged");
    check(::renameat(dir.fd, "next", dir.fd, "checkpoint") == 0,
          Errc::outcome_unknown, "cannot publish witness");
    boundary("renamed");
    sync(dir.fd);
    current = bytes;
    unchanged();
  }
};

// Arming the standby changes no D02 head. Retain a write-once marker beside
// the surviving grant log so replaying an old, authentic unarmed witness for
// the same term cannot silently disarm an acknowledged takeover policy.
std::string arm_name(U term) {
  return "hivedb-recovery-armed-" + std::to_string(term);
}
void verify_arm(int dir, const Record &r) {
  if (!r.grant && r.checkpoint.standby)
    return;
  const auto term = r.checkpoint.state.grants.generation + U(r.grant != 0);
  struct stat st{};
  check(::fstatat(dir, arm_name(term).c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT,
        Errc::stale_head, "witness predates an authorized standby");
}
void mark_arm(int dir, U term) {
  File marker(::openat(dir, arm_name(term).c_str(),
                       O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL | O_WRONLY,
                       0600));
  sync(marker.fd);
  marker.close();
  sync(dir);
}

void identity(const Target &target, const Record &r) {
  const auto &cp = r.checkpoint;
  auto matches = [](const MirrorHead &a, const MirrorHead &b) {
    return a.file_id == b.file_id && a.stream == b.stream && a.epoch == b.epoch;
  };
  check(matches(cp.state.data, target.genesis.data) &&
            matches(cp.state.grants, target.genesis.grants) &&
            cp.revision >= target.minimum_revision,
        Errc::stale_head, "wrong authority or rolled-back checkpoint");
}
Snapshot image(const Path &path) {
  File f(::open(path.c_str(), read_flags));
  auto s = decode_exact(read_all(f.fd, Limits{}.max_bytes));
  valid(!s.degraded());
  return s;
}
void room(const Path &path, const MirrorHead &head, U count) {
  // The frozen D02 layout uses four 64-bit columns, 64 KiB minimum chunk,
  // 4 KiB alignment and one 4 KiB footer. Avoid journaling impossible input.
  constexpr U page = 4096;
  const auto bytes =
      std::max<U>(65536, ((count * 32 + page - 1) / page) * page) + page;
  const auto size = std::filesystem::file_size(path);
  check(head.generation < Limits{}.max_generations &&
            count <= Limits{}.max_rows - head.last_seq &&
            size <= Limits{}.max_bytes - bytes,
        Errc::capacity, "rotate before this command");
}
} // namespace

struct Supervisor::Impl {
  const pid_t process = ::getpid();
  const Path authority;
  Witness witness;
  File directory;
  Record record;
  std::unique_ptr<FencedStore> store;
  std::set<U> owners, requests;
  std::chrono::milliseconds timeout{};
  Clock::time_point deadline{};
  bool healthy = false;

  explicit Impl(const Target &target, std::optional<U> initial)
      : authority(target.authority), witness(target, initial.has_value()),
        directory(::open(authority.c_str(), dir_flags)) {
    directory_matches(directory.fd, authority);
    if (initial) {
      record.checkpoint.state = target.genesis;
      store = std::make_unique<FencedStore>(authority, target.genesis);
      transfer(*initial);
    } else {
      record = decode_record(witness.current, witness.key);
      identity(target, record);
      verify_arm(directory.fd, record);
      settle();
    }
    const auto &cp = record.checkpoint;
    const auto data = image(authority / "data.d02");
    for (const auto &r : data.receipts())
      requests.insert(r.request_id);
    valid(cp.latest ? data.generation() && *cp.latest == data.receipts().back()
                    : !data.generation());
    const auto grants = image(authority / "grants.d02");
    // Provision or settlement may already have inserted the final owner.
    // Reconstruct the complete unique set from the verified grant history.
    owners.clear();
    for (const auto &r : grants.receipts()) {
      const auto owner =
          std::bit_cast<U>(grants.rows()[r.first_seq - 1].ingress_ns);
      valid(owners.insert(owner).second);
    }
    healthy = true;
    // Deadlines belong to the previous process. An armed grant is a durable
    // instruction to take over after supervisor loss, even before the first
    // poll.
    if (cp.standby) {
      valid(!owners.contains(cp.standby));
      transfer(cp.standby);
    }
  }
  void ready() {
    check(healthy && process == ::getpid(), Errc::outcome_unknown,
          "reopen under the independent witness");
    healthy = false;
    directory_matches(directory.fd, authority);
    witness.unchanged();
    healthy = true;
  }
  void require(Session session) const {
    check(record.checkpoint.active() == session, Errc::stale_head,
          "writer session fenced");
  }
  void complete_grant() {
    auto &cp = record.checkpoint;
    cp.state = store->state();
    cp.standby = 0;
    owners.insert(record.grant);
    record.grant = 0;
    witness.save(record);
    boundary("grant-complete");
  }
  void complete_append(const Receipt &receipt) {
    auto &cp = record.checkpoint;
    cp.latest = receipt;
    cp.state = store->state();
    requests.insert(record.request);
    record.rows.clear();
    record.request = 0;
    witness.save(record);
    boundary("append-complete");
  }

  void settle() {
    const auto &s = record.checkpoint.state;
    if (record.grant) {
      store = std::make_unique<FencedStore>(authority, s, record.grant);
      boundary("grant-reconciled");
      complete_grant();
    } else if (record.request) {
      store = std::make_unique<FencedStore>(
          authority, s, AppendRequest{record.request, record.rows});
      // Obtain the original receipt, even if the origin never received a reply.
      auto receipt = store->append(s.owner, s.grants.generation, s.data,
                                   record.request, record.rows);
      boundary("append-reconciled");
      complete_append(receipt);
    } else {
      store = std::make_unique<FencedStore>(authority, s);
    }
  }
  void transfer(U owner) {
    healthy = false;
    record.grant = owner;
    try {
      witness.save(record);
      boundary("grant-intent");
      (void)store->grant(record.checkpoint.state, owner);
      boundary("grant-published");
      complete_grant();
    } catch (...) {
      throw Error(Errc::outcome_unknown,
                  "reconcile the grant before serving requests");
    }
    healthy = true;
  }
  bool poll() {
    ready();
    if (!record.checkpoint.standby || Clock::now() < deadline)
      return false;
    transfer(record.checkpoint.standby);
    return true;
  }
};

Supervisor::Supervisor(const Target &target, U first) {
  check(first != 0, Errc::invalid_input, "zero owner");
  impl_ = std::make_unique<Impl>(target, first);
}
Supervisor::Supervisor(const Target &target)
    : impl_(std::make_unique<Impl>(target, std::nullopt)) {}
Supervisor::~Supervisor() = default;
Checkpoint Supervisor::checkpoint() const {
  impl_->ready();
  return impl_->record.checkpoint;
}
void Supervisor::arm(Session active, U standby,
                     std::chrono::milliseconds timeout) {
  auto &x = *impl_;
  x.ready();
  x.require(active);
  check(!x.record.checkpoint.standby, Errc::conflict, "standby already armed");
  check(standby && !x.owners.contains(standby) && timeout.count() > 0 &&
            timeout <= std::chrono::hours(24),
        Errc::invalid_input, "invalid or reused standby identity or timeout");
  room(x.authority / "grants.d02", x.record.checkpoint.state.grants, 3);
  x.healthy = false;
  x.record.checkpoint.standby = standby;
  try {
    x.witness.save(x.record);
    boundary("arm-witnessed");
    mark_arm(x.directory.fd, active.term);
    boundary("arm-marked");
  } catch (...) {
    throw Error(Errc::outcome_unknown,
                "reconcile the standby instruction before serving requests");
  }
  x.timeout = timeout;
  x.deadline = Clock::now() + timeout;
  x.healthy = true;
}
bool Supervisor::poll() { return impl_->poll(); }
bool Supervisor::disconnected(Session lost) {
  auto &x = *impl_;
  x.ready();
  if (lost != x.record.checkpoint.active() || !x.record.checkpoint.standby)
    return false;
  x.transfer(x.record.checkpoint.standby);
  return true;
}
void Supervisor::heartbeat(Session active) {
  auto &x = *impl_;
  (void)x.poll();
  x.require(active);
  if (x.record.checkpoint.standby)
    x.deadline = Clock::now() + x.timeout;
}

Receipt Supervisor::append(Session active, const MirrorHead &parent, U request,
                           std::span<const Row> rows) {
  auto &x = *impl_;
  (void)x.poll();
  x.require(active);
  auto &r = x.record;
  const auto &cp = r.checkpoint;
  check(request && !rows.empty(), Errc::invalid_input,
        "empty or unidentified command");
  check(rows.size() <= max_batch_rows, Errc::capacity, "batch limit");
  if (cp.latest && cp.latest->request_id == request) {
    x.healthy = false;
    x.witness.unchanged();
    try {
      const auto receipt =
          x.store->append(active.owner, active.term, parent, request, rows);
      valid(receipt == *cp.latest);
      x.healthy = true;
      return receipt;
    } catch (const Error &e) {
      if (e.code() == Errc::invalid_input || e.code() == Errc::conflict ||
          e.code() == Errc::stale_head)
        x.healthy = true;
      throw;
    }
  }
  check(parent == cp.state.data, Errc::stale_head, "incorrect parent");
  check(!x.requests.contains(request), Errc::conflict, "historical request");
  U seq = parent.last_seq;
  for (const auto &row : rows)
    check(row.arrival_seq == ++seq, Errc::invalid_input, "noncontiguous batch");
  room(x.authority / "data.d02", parent, rows.size());
  x.healthy = false;
  r.request = request;
  r.rows.assign(rows.begin(), rows.end());
  try {
    x.witness.save(r);
    boundary("append-intent");
    const auto receipt =
        x.store->append(active.owner, active.term, parent, request, r.rows);
    boundary("append-published");
    x.complete_append(receipt);
    x.healthy = true;
    return receipt;
  } catch (...) {
    throw Error(Errc::outcome_unknown,
                "reconcile the command before serving requests");
  }
}
} // namespace hivedb::recovery
