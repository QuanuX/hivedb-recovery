# QuanuX HiveDB Recovery 0.2.0

An optional POSIX supervisor for a remote writer and an authenticated warm standby that share one surviving HiveDB storage authority. The authority owns both native D02 files. A separate durable witness records the exact pending input and the last confirmed checkpoint. Recovery can run after losing the writer, the dispatcher or both.

This component is for installations that value recoverability above latency. It leaves the embedded 0.1.0 writer untouched. Each new batch adds two synchronized witness publications. Size the independent witness volume for at least two simultaneous copies of the largest serialized command, plus normal filesystem headroom.

## Install

Use a full 0.1.0 core, HiveDBFence 0.2.0, OpenSSL 3 Crypto, CMake 3.31 or newer and a C++26 toolchain.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
    -DHiveDB_DIR="$core/lib/cmake/HiveDB" \
    -DHiveDBFence_DIR="$fence/lib/cmake/HiveDBFence" \
    -DCMAKE_INSTALL_PREFIX="$prefix"
cmake --build build --parallel
ctest --test-dir build --no-tests=error --output-on-failure
cmake --install build
```

Link an application against `HiveDB::recovery` after `find_package(HiveDBRecovery 0.2.0 EXACT CONFIG REQUIRED)`. Keep the fence, core and recovery CMake prefixes discoverable.

## Host contract

The authority uses one trusted, single-threaded dispatcher. The host authenticates each peer and maps each incarnation to a distinct, nonzero owner. Bind the original owner and term to the connection. A writer must never supply its own identity or request a grant. Give the standby access only after the authority has granted it the new term. Reject delayed traffic from old connections. Never share an open supervisor across a fork.

Use fresh private directories on trusted local POSIX storage with working file locks, atomic rename and directory sync. Keep the witness outside the data directory on an independently durable volume. The host must prevent directory replacement, mounting over active paths, raw writes, credential reuse and other processes bypassing the fence. A filesystem path alone cannot establish independent hardware. Test fixtures use separate directories on one disk.

Provision a 32-byte random secret dedicated to this witness. Supply it separately at startup. Keep the key and original genesis state outside both directories. Protect the witness against rollback. A MAC checks integrity but cannot distinguish an authentic old copy from the current one. Persist the latest confirmed revision independently and set `minimum_revision` on reopen to enforce that floor. Never fall back to an older checkpoint or try to reinitialize a damaged store.

Arming changes neither native D02 file. To distinguish an older unarmed witness with identical D02 heads, the supervisor also creates and syncs one empty `hivedb-recovery-armed-<term>` file in the authority directory before acknowledging each arm. Preserve these files with the authority. Recovery refuses an unarmed checkpoint for an already marked term. An interrupted arm may already be effective if its witness was published before the marker. A coordinated rollback of both directories, destruction of markers, or erasure of an unacknowledged intent before it reaches storage are outside the protection provided by this marker. Independent rollback protection is still required.

```cpp
#include <hivedb/recovery.hpp>
using namespace hivedb;
using namespace hivedb::recovery;
using namespace std::chrono_literals;

// One-time provisioning. These directories must not already exist.
auto genesis = FencedStore::create(data_dir, stream, epoch, data_id, grants_id);
Target target{data_dir, witness_dir, genesis, witness_key};
Supervisor service(target, primary_owner);
auto primary = service.checkpoint().active();
service.arm(primary, standby_owner, 500ms);

// These calls are dispatched serially by the host.
service.heartbeat(primary);
auto receipt = service.append(primary, genesis.data, request_id, ticks);
if (service.disconnected(primary)) {
    auto promoted = service.checkpoint();
    // Bind promoted.active() to the authenticated standby session.
}
```

- `arm` durably authorizes one fresh standby. Set a positive heartbeat timeout of at most 24 hours. Only arm a peer that is ready to resume. An armed restart **always transfers ownership**, including after a deliberate stop. Without an armed standby a clean restart preserves the current grant.
- Call `poll()` from the host timer. It promotes the standby after a missed heartbeat. `heartbeat` and `append` check expiration first. An expired owner cannot extend its own session. An authenticated disconnect notification may trigger immediate takeover. Repeated or stale disconnects cannot grant again.
- Serialize the dispatcher in the host event loop. An in-progress operation finishes before a timeout check. Only an explicit heartbeat renews the timeout. There is no hidden thread and no real-time deadline guarantee.
- For any ambiguous result close the supervisor and reopen with `Supervisor service(target)` using the original target identity and trusted revision floor. Read `service.checkpoint()` for the active owner, term, current heads, latest receipt and revision. Use the retained request ID, exact original parent and exact rows for a retry of the latest publication. A duplicate with different bytes or a retired owner's session fails.
- Each dispatch checks the locked directories against their paths and checks the witness bytes against the in-memory checkpoint. Detected changes disable that dispatcher. These checks catch accidental replacement and stale evidence between calls. They do not protect against a privileged concurrent actor or an independent clone of the whole authority.
- Re-arm after takeover with a new owner ID. Rotate before the D02 data or grant file reaches its limits. The witness retains the latest committed receipt and at most one exact in-flight command.

## Commit and recovery order

1. Validate the current owner, term, parent, request, capacity and contiguous arrivals. Copy the batch into an authenticated intent. Publish it using a new private file, file sync, atomic rename and witness-directory sync.
2. Invoke the native fenced operation. HiveDB verifies both native files and preserves its original receipt and synchronization rules.
3. Replace the intent with a checkpoint containing both heads, active owner, standby and latest receipt. Return success only after the second witness sync. A failure after intent publication can still result in a committed request. Treat an interrupted operation as unresolved.
4. On restart authenticate the bounded, versioned little-endian witness with HMAC-SHA-256. Check external identity and revision, then require either its exact native predecessor or the allowed single successor. Finish or retry the witnessed command. A rejected or torn history halts recovery. Only after reconciliation may the standby receive the next grant. A crash during that transfer replays the same grant.

The checkpoint MAC protects the recovery envelope. Native D02 roots and receipts retain their original BLAKE3 meaning. The private staging name `next` carries no authority. If initial provisioning fails before a first checkpoint exists, preserve the directories for operator inspection.

## Qualification and limits

The production-library test exercises session exclusion, expiration, stale and forged traffic, duplicate handling, wrong keys, rollback floors, missing or altered witness files, and maximum-size batches. The separate fault executable kills a child process at distinct publication boundaries and again during recovery. It verifies replay and compares the original receipt after each restart. It also injects a conflicting native publication and requires recovery to stop. No fault hooks are compiled into the installed library.

A surviving target and trustworthy witness are required. A loss of either, a torn D02 image, or an irreconcilable history stops writes. The package provides automated **writer** failover. It has no independent storage-node election, quorum or replica promotion. Process-kill tests establish no physical power-cut guarantee.

Copyright (c) 2026 QuanuX. AGPL-3.0-only. QuanuX does not accept outside contributions.
