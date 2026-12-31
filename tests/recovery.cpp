// Copyright (c) 2026 QuanuX
// SPDX-License-Identifier: AGPL-3.0-only
#include "support.hpp"
#include <thread>

namespace {
using namespace fixture;

void run() {
  Scratch base;
  auto &t = base.target;
  const auto empty = t.genesis.data;
  Checkpoint commit{};
  {
    refuse([&] { Supervisor bad(t, 0); }, Errc::invalid_input);
    Target incomplete;
    incomplete.authority = t.authority;
    incomplete.witness = t.witness;
    incomplete.genesis = t.genesis;
    refuse([&] { Supervisor bad(incomplete, first.owner); }, Errc::invalid_input);
    expect(!fs::exists(t.witness), "missing key must not provision a witness");
    Supervisor s(t, first.owner);
    expect(s.checkpoint().active() == first, "bootstrap");
    refuse([&] { Supervisor second(t); }, Errc::busy);
    refuse([&] { Supervisor replace(t, next.owner); });
    refuse([&] { s.arm(first, first.owner, 1s); }, Errc::invalid_input);
    refuse([&] { s.arm(first, next.owner, 0ms); }, Errc::invalid_input);
    refuse([&] { (void)s.append(first, empty, 0, rows); }, Errc::invalid_input);
    refuse([&] { (void)s.append(first, empty, 1, more); }, Errc::invalid_input);
    const auto child = ::fork();
    expect(child >= 0, "fork");
    if (!child) {
      try {
        (void)s.checkpoint();
      } catch (const Error &e) {
        ::_exit(e.code() == Errc::outcome_unknown ? 0 : 2);
      }
      ::_exit(1);
    }
    int status = 0;
    expect(::waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               !WEXITSTATUS(status),
           "inherited handle");
    auto first_receipt = s.append(first, empty, 70, rows);
    const auto revision = s.checkpoint().revision;
    expect(s.append(first, empty, 70, rows) == first_receipt &&
               s.checkpoint().revision == revision,
           "retry");
    auto changed = rows;
    changed[0].value++;
    refuse([&] { (void)s.append(first, empty, 70, changed); }, Errc::conflict);
    s.arm(first, next.owner, 1h);
    s.heartbeat(first);
    expect(!s.poll(), "premature expiry");
    refuse([&] { s.arm(first, 19, 1s); }, Errc::conflict);
    expect(!s.disconnected(next) && s.disconnected(first) &&
               !s.disconnected(first),
           "stale disconnect");
    const auto granted = s.checkpoint();
    expect(granted.active() == next && granted.latest == first_receipt &&
               !granted.standby,
           "handoff");
    refuse([&] { s.arm(next, first.owner, 1s); }, Errc::invalid_input);
    refuse([&] { s.heartbeat(first); }, Errc::stale_head);
    for (auto owner : {first, Session{first.owner, next.term},
                       Session{next.owner, first.term}})
      refuse([&] { (void)s.append(owner, empty, 70, rows); }, Errc::stale_head);
    expect(s.append(next, empty, 70, rows) == first_receipt, "lost reply");
    (void)s.append(next, granted.state.data, 71, more);
    commit = s.checkpoint();
    refuse([&] { (void)s.append(next, commit.state.data, 70, rows); },
           Errc::conflict);
  }
  base.verify();
  t.minimum_revision = commit.revision;
  {
    Supervisor restarted(t);
    expect(restarted.checkpoint().latest == commit.latest &&
               restarted.checkpoint().state == commit.state,
           "durable receipt");
    refuse([&] { restarted.arm(next, first.owner, 1s); }, Errc::invalid_input);
    restarted.arm(next, 145, 1ms);
    std::this_thread::sleep_for(4ms);
    refuse([&] { restarted.heartbeat(next); }, Errc::stale_head);
    expect(restarted.checkpoint().active() == Session{145, 3},
           "a late heartbeat revived expired session");
    restarted.arm({145, 3}, 52, 1ms);
    std::this_thread::sleep_for(4ms);
    expect(restarted.poll() && !restarted.poll() &&
               restarted.checkpoint().active() == Session{52, 4},
           "poll must grant exactly once");
  }
  base.verify();
  std::cout << "PASS exclusive lock, restart, receipt replay, stale owner and "
               "timeout\n";
}

void damaged() {
  Scratch base;
  auto &t = base.target;
  const auto state = t.witness / "checkpoint";
  const auto early = base.root / "before";
  Checkpoint armed{};
  {
    Supervisor s(t, first.owner);
    fs::copy_file(state, early);
    s.arm(first, next.owner, 1h);
    armed = s.checkpoint();
  }
  auto alternate = t;
  alternate.key[0]++;
  refuse([&] { Supervisor s(alternate); }, Errc::corrupt);
  alternate = t;
  alternate.genesis.data.file_id += 2;
  refuse([&] { Supervisor s(alternate); }, Errc::stale_head);
  alternate = t;
  alternate.minimum_revision = armed.revision + 1;
  refuse([&] { Supervisor s(alternate); }, Errc::stale_head);
  fs::copy_file(state, base.root / "armed");
  fs::copy_file(early, state, fs::copy_options::overwrite_existing);
  // Identical target heads. Even without an external revision floor the term
  // marker must reject the older authenticated unarmed checkpoint.
  refuse([&] { Supervisor s(t); }, Errc::stale_head);
  t.minimum_revision = armed.revision;
  refuse([&] { Supervisor s(t); }, Errc::stale_head);
  fs::copy_file(base.root / "armed", state,
                fs::copy_options::overwrite_existing);
  {
    Supervisor s(t);
    expect(s.checkpoint().active() == next, "armed restart");
    // A changed witness must halt progress before any native write.
    std::ofstream(state, std::ios::binary | std::ios::app).put('x');
    refuse([&] { (void)s.append(next, t.genesis.data, 70, rows); },
           Errc::stale_head);
    refuse([&] { (void)s.checkpoint(); }, Errc::outcome_unknown);
  }
  expect(open_snapshot(t.authority / "data.d02").generation() == 0,
         "changed witness admitted write");
  refuse([&] { Supervisor s(t); }, Errc::corrupt);
  fs::resize_file(state, 0);
  refuse([&] { Supervisor s(t); }, Errc::corrupt);
  fs::remove(state);
  refuse([&] { Supervisor s(t); }, Errc::io);
  fs::create_symlink(early, state);
  refuse([&] { Supervisor s(t); }, Errc::io);
  fs::remove(state);
  fs::copy_file(early, state);
  t.minimum_revision = 0;
  refuse([&] { Supervisor s(t); }, Errc::stale_head);
  std::cout << "PASS independent revision floor, altered, symlinked, missing "
               "and rolled-back witness\n";
}

void largest() {
  Scratch base;
  auto &t = base.target;
  std::vector<Row> batch;
  for (std::size_t i = 0; i < max_batch_rows + 1; ++i)
    batch.push_back({i + 1, INT64_MIN, -7, INT64_MAX});
  {
    Supervisor s(t, first.owner);
    refuse([&] { (void)s.append(first, t.genesis.data, 11, batch); },
           Errc::capacity);
    batch.pop_back();
    (void)s.append(first, t.genesis.data, 11, batch);
  }
  {
    Supervisor s(t);
    expect(s.append(first, t.genesis.data, 11, batch).last_seq ==
               max_batch_rows,
           "full batch retry");
  }
  std::cout << "PASS maximum native batch\n";
}

void replaced() {
  Scratch base;
  auto &t = base.target;
  Supervisor s(t, first.owner);
  s.arm(first, next.owner, 1h);
  const auto detached = base.root / "detached";
  fs::rename(t.witness, detached);
  fs::copy(detached, t.witness, fs::copy_options::recursive);
  refuse([&] { s.heartbeat(first); }, Errc::stale_head);
  refuse([&] { (void)s.disconnected(first); }, Errc::outcome_unknown);
  std::cout << "PASS replaced witness directory halts dispatch\n";
}
} // namespace

int main() try {
  run();
  damaged();
  largest();
  replaced();
  return 0;
} catch (const std::exception &e) {
  std::cerr << e.what() << '\n';
  return 1;
}
