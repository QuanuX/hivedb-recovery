// Copyright (c) 2026 QuanuX
// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <chrono>
#include <hivedb/fence.hpp>

namespace hivedb::recovery {

// Separate trusted local directories, a dedicated secret key, and the original
// empty state returned by FencedStore::create. Protect the witness from
// rollback.
struct Target {
  std::filesystem::path authority, witness;
  FenceState genesis{};
  std::array<std::uint8_t, 32> key{};
  std::uint64_t minimum_revision{};
};

struct Session {
  std::uint64_t owner, term;
  bool operator==(const Session &) const = default;
};

struct Checkpoint {
  FenceState state;
  std::uint64_t revision;
  std::uint64_t standby;
  std::optional<Receipt> latest;
  Session active() const noexcept {
    return {state.owner, state.grants.generation};
  }
};

// One trusted dispatcher, one thread. Never obtain an owner's identity or a
// grant instruction from a writer request. The dispatcher owns the timeout.
class Supervisor final {
public:
  // Provision once against a new, unowned authority and a new witness
  // directory.
  Supervisor(const Target &target, std::uint64_t initial_owner);
  // Complete a witnessed command. An armed standby takes over on restart.
  explicit Supervisor(const Target &target);
  ~Supervisor();
  Supervisor(const Supervisor &) = delete;
  Supervisor &operator=(const Supervisor &) = delete;

  [[nodiscard]] Checkpoint checkpoint() const;
  // Supervisor-only control. Validate a fresh authenticated standby before
  // arming.
  void arm(Session active, std::uint64_t standby,
           std::chrono::milliseconds timeout);
  [[nodiscard]] bool poll();
  [[nodiscard]] bool disconnected(Session lost);
  void heartbeat(Session active);
  [[nodiscard]] Receipt append(Session active, const MirrorHead &parent,
                               std::uint64_t request_id,
                               std::span<const Row> rows);

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
} // namespace hivedb::recovery
