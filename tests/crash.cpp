// Copyright (c) 2026 QuanuX
// SPDX-License-Identifier: AGPL-3.0-only
#include "support.hpp"
#include <csignal>
#include <string_view>

namespace {
using namespace fixture;
std::string_view stop;
} // namespace
namespace hivedb::recovery {
// Defined only in the fault-injection executable.
void boundary(const char *point) {
  if (stop == point) {
    ::kill(::getpid(), SIGKILL);
    ::_exit(98);
  }
}
} // namespace hivedb::recovery
namespace {
template <class F> void crash(std::string_view point, F fn) {
  const auto pid = ::fork();
  expect(pid >= 0, "fork");
  if (!pid) {
    stop = point;
    try {
      fn();
    } catch (const std::exception &e) {
      std::cerr << point << " " << e.what() << '\n';
      ::_exit(9);
    }
    ::_exit(10);
  }
  int status = 0;
  expect(::waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) &&
             WTERMSIG(status) == SIGKILL,
         "fault boundary not reached");
}

void trial(std::string_view point, bool twice) {
  Scratch tmp;
  const auto &t = tmp.target;
  const auto empty = t.genesis.data;
  const auto grant = point.starts_with("grant");
  crash(point, [&] {
    stop = {};
    Supervisor s(t, first.owner);
    if (point.starts_with("arm-"))
      stop = point;
    s.arm(first, next.owner, 1h);
    stop = point;
    (void)s.append(first, empty, 70, rows);
    if (grant)
      (void)s.disconnected(first);
  });
  if (twice)
    crash(grant ? "grant-reconciled" : "append-reconciled",
          [&] { Supervisor s(t); });
  Checkpoint final{};
  {
    Supervisor s(t);
    const auto cp = s.checkpoint();
    expect(cp.active() == next && !cp.standby,
           "standby did not acquire exactly one new term");
    refuse([&] { (void)s.append(first, empty, 70, rows); }, Errc::stale_head);
    if (point == "staged" || point.starts_with("arm-")) {
      expect(!cp.latest && !cp.state.data.generation,
             "unpublished intent executed");
      (void)s.append(next, empty, 70, rows);
    } else {
      expect(cp.latest && cp.latest->request_id == 70 &&
                 cp.latest->generation == 1,
             "receipt lost");
      expect(s.append(next, empty, 70, rows) == *cp.latest,
             "ambiguous outcome changed receipt");
    }
    (void)s.append(next, s.checkpoint().state.data, 71, more);
    final = s.checkpoint();
  }
  tmp.verify();
  {
    Supervisor s(t);
    expect(s.checkpoint().state == final.state &&
               s.checkpoint().revision == final.revision,
           "replayed completed command");
  }
  std::cout << "PASS " << point << (twice ? " plus recovery crash" : "")
            << '\n';
}

void divergence() {
  Scratch tmp;
  const auto &t = tmp.target;
  crash("append-intent", [&] {
    Supervisor s(t, first.owner);
    s.arm(first, next.owner, 1h);
    (void)s.append(first, t.genesis.data, 70, rows);
  });
  // Simulate an unauthorized publication at the same generation.
  auto wrong = rows;
  wrong[1].value = 23;
  const auto actual =
      hivedb::append(t.authority / "data.d02", 18, {}, 70, wrong);
  refuse([&] { Supervisor s(t); }, Errc::conflict);
  expect(open_snapshot(t.authority / "grants.d02").generation() == 1,
         "unsafe grant after conflict");
  expect(open_snapshot(t.authority / "data.d02").root() == actual.root,
         "conflict modified data");
  std::cout << "PASS divergent command denied before takeover\n";
}
} // namespace
int main() try {
  for (const auto point :
       {"arm-witnessed", "arm-marked", "staged", "renamed", "append-intent",
        "append-published", "append-complete", "grant-intent",
        "grant-published", "grant-complete"})
    trial(point, false);
  for (const auto point :
       {"append-intent", "append-published", "grant-intent", "grant-published"})
    trial(point, true);
  divergence();
  return 0;
} catch (const std::exception &e) {
  std::cerr << e.what() << '\n';
  return 1;
}
