// Copyright (c) 2026 QuanuX
// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <hivedb/recovery.hpp>
#include <iostream>
#include <sys/wait.h>
#include <unistd.h>

namespace fixture {
using namespace hivedb;
using namespace hivedb::recovery;
using namespace std::chrono_literals;
namespace fs = std::filesystem;
constexpr Session first{91, 1}, next{27, 2};
constexpr std::array<Row, 2> rows{{{1, 0, 10, -1}, {2, -3, 8, INT64_MIN}}};
constexpr std::array<Row, 1> more{{{3, 0, 11, INT64_MAX}}};
inline void expect(bool ok, const char *message) {
  if (!ok)
    throw std::runtime_error(message);
}
template <class F> void refuse(F f, std::optional<Errc> code = {}) {
  try {
    f();
  } catch (const Error &e) {
    if (code && *code != e.code())
      throw;
    return;
  }
  throw std::runtime_error("unexpected success");
}
struct Scratch {
  fs::path root;
  Target target;
  Scratch() {
    auto name = (fs::temp_directory_path() / "hivedb-recovery-XXXXXX").string();
    expect(::mkdtemp(name.data()), "mkdtemp");
    root = name;
    target = {root / "authority",
              root / "witness",
              FencedStore::create(root / "authority", 71, 3, 18, 19),
              {},
              0};
    // Deterministic test-only key.
    target.key.fill(56);
  }
  ~Scratch() {
    std::error_code ec;
    fs::remove_all(root, ec);
  }
  Scratch(const Scratch &) = delete;
  Scratch &operator=(const Scratch &) = delete;
  void verify() const {
    const auto s = open_snapshot(target.authority / "data.d02");
    expect(!s.degraded() && s.rows().size() == 3 && s.receipts().size() == 2 &&
               std::ranges::equal(s.rows().first(2), rows) &&
               s.rows().back() == more[0] &&
               s.receipts().front().request_id == 70 &&
               s.receipts().back().request_id == 71,
           "incomplete or duplicate replay");
  }
};
} // namespace fixture
