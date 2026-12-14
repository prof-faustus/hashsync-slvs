# Recommendation 2: authoritative one-use signing

## Current status and scope

**Recommendation 2 is not complete.** The project has local one-use persistence, application key-role guards, and a reference authority-owned signer with a public-data client interface. It does not yet have an identified, deployed signing authority whose state and execution are protected against wallet rollback or cloning.

The software implementation and its verification are described in [AUTHORITY_REFERENCE.md](AUTHORITY_REFERENCE.md). It fixes owner/oracle roles, binds native funding after allocation, validates signing requests inside the authority, reserves before computation and persists before result release. Its trusted-principal core and in-process transport are explicitly reference interfaces, not deployed authentication or process isolation. The authority still needs a selected deployment with the protection boundary specified below.

`Wallet` in [`hashsync_wallet.py`](../hashsync_wallet.py) and `Store` in [`hashsync_ots_state.py`](../hashsync_ots_state.py) remain **local-only** controls. Their SQLite reservations protect the normal API against repeated signing and concurrent connections sharing that database. They do not make restored database copies, copied hierarchy secrets, or cloned process state safe.

Cross-output owner/oracle role guards address a different requirement: preventing an operational signing key from being assigned conflicting roles or output contexts. Those guards do not prevent a copied signing secret from being used again and do not replace authoritative consumption state.

This document specifies the deployment boundary and API needed to finish recommendation 2. No external target satisfying that boundary is currently available in the inspected environment. The intended target must be identified before its deployment and protection can be validated. Recommendations 3–7 remain outside this work.

## Required boundary

The authoritative signer must own all three of the following together:

1. The signing material, including any deterministic hierarchy root capable of regenerating one-time keys.
2. The single authoritative history of key allocation, role assignment and consumption.
3. The execution that computes a signature and publishes its persisted result.

Wallet clients hold opaque key handles, public keys and public results. They do not receive the secret hierarchy, one-time signing seeds or a reusable signing permit. Restoring or duplicating a wallet client must not restore or duplicate the authoritative signer.

The required authority boundary is outside the wallet backup and clone domain. Its consumption history must be linearizable: concurrent requests have one agreed order, and a successful reservation cannot disappear after acknowledgement. Its active signing execution must not be duplicated from a snapshot into two independently running authorities. Failover must preserve these properties.

A second SQLite database on the same restorable machine does not establish this boundary. An authenticated reservation response or claim token does not establish it either: a seed-bearing local signer and its post-grant execution can still be copied. The design therefore does not rely on handing a software permit to a local client and treating that permit as physically single-use.

This requirement concerns the stated threat model: rollback or cloning of wallet clients and their local backups. It is not a promise that software can prevent an administrator from copying an exportable master secret or restoring every component of the authoritative system. Such authority compromise must be excluded by the selected deployment controls, or the claimed protection must be reduced accordingly.

## Key provisioning and identity

Each authority-controlled key needs an immutable record containing at least:

- An opaque key handle and the corresponding public key.
- The HS1 profile and derivation-format version.
- Its private derivation scope/path or protected key-provider reference.
- Its assigned role and output/application context.
- Its current consumption state.

The public key must be unique within the authoritative registry. Creating a second handle, restoring a client, changing a path label, changing a role, or importing the same material must not provide a new consumption allowance for the same key.

Hierarchy allocation belongs to the authority as well. A restored client allocation counter must not cause an already-assigned public key to be allocated to a different output. Public-key reads may be repeated, but they do not reserve permission to sign.

New protected keys should originate inside the chosen authority boundary. Importing a previously exportable seed does not establish that every other copy has disappeared. Migration of existing keys therefore requires an explicit statement of what copies may still exist and which guarantees can be applied to them. This document does not claim retroactive protection for existing exported hierarchy secrets.

## Key-handle API and deployment contract

The following is the required interface. The reference software implements owner/oracle handling; no remote protected service is claimed:

| Operation | Required semantics |
|---|---|
| `allocate(scope, prefix, role, context)` | Atomically allocate an unused key handle/public key and fix its role/context. The authority owns the allocation counter and uniqueness checks. |
| `describe(key_handle)` | Return the public descriptor and immutable binding. Never export signing material. |
| `bind_native(key_handle, coin, observed_locking_script)` | Fix an owner's native funding context after its public key has been allocated and the funding outpoint is known. Exact repeats are idempotent; a different context is rejected. |
| `bind_oracle(key_handle, event, outcome)` | Fix the exact oracle statement before any signature computation. |
| `sign_once(key_handle, message, attempt_id)` | Validate the complete request, durably consume the key, compute at most one fresh signature, verify it, persist it, and only then return it. |
| `status(key_handle)` | Return authoritative state without granting permission to sign. Local cached state cannot override it. |
| `recover_signature(key_handle, message, attempt_id)` | Return only the exact already-persisted signature for the exact recorded request. Never call the signer or derive a new nonce. |

The reference core takes the already-authenticated principal explicitly; a deployed transport must supply that identity from its authenticated session. Allocation fixes the owner role and allocation context, while `bind_native` fixes the later-known outpoint, amount, network and policy. Matching supplied locking-script bytes does not independently establish live funding or an unspent output.

The service must authenticate and authorise the client for the selected handle. Handles must not be accepted as bearer permission merely because they are known. The selected transport and client-authentication mechanism are deployment details still requiring identification.

`message` means the complete, immutable message bytes. Recovery compares those bytes, the key handle, profile, context and attempt identifier with the stored record. A message digest can be indexed for efficiency but does not replace the exact request comparison.

An `attempt_id` identifies one request; it is not permission to recompute a signature. It must be unique within the relevant authority request namespace. Reusing an attempt identifier for different request fields is an error. Creating a new attempt identifier for an already-consumed key is also an error.

To retain the current local API's meaning, a repeated `sign_once` call reports consumption, including when the message and attempt identifier are unchanged. The explicit recovery operation provides safe retransmission. An implementation that returns a cached completed result directly on a repeated transport request must still return the previously persisted bytes and must never invoke signing again.

Inputs and response sizes must have explicit bounds. The existing policy message limit is one MiB; any authority-specific limit or narrower native-message API must be stated and consistently validated before reservation.

## Authoritative states

| State | Meaning | Permitted forward transitions |
|---|---|---|
| `allocated` | Key is registered and assigned, but no signing request has consumed it. | `reserved`, or administrative retirement without signing |
| `reserved` | The exact signing request is durably committed. No other request may compute a signature under this key. | `signed` by the original uninterrupted operation, or `burned` |
| `signed` | One verified signature and its exact request are durably stored. | None; exact result recovery only |
| `burned` | Consumption is permanent and no completed result is available for recovery. | None |

There is no transition back to `allocated`. Reservations do not expire. A timeout, client cancellation, missing response, abandoned job or restart must not release a key for signing again.

`reserved` is not a resumable work queue entry. A new worker or process must not resume signature computation from a reserved record, even if it presents the same message and attempt identifier. Only the original operation, which obtained the unique transition and has not been duplicated or restarted, may finish that computation.

A still-running original operation can move its record from `reserved` to `signed`. If an administrative decision has already moved that record to `burned`, its final persistence must fail and it must not release the computed signature. No new worker is entitled to recompute it.

## Required operation order

The authority must perform the signing operation in this order:

1. Snapshot and validate the complete request, descriptor, role and context. Complete any native-binding preflight before consuming the key.
2. In one linearizable durable operation, check that the key is `allocated`, enforce request-ID uniqueness, store the exact request, and transition the key to `reserved`.
3. Obtain confirmation of that durable transition before invoking the signature computation. An ambiguous reservation response does not authorise signing.
4. Compute the signature once, using the authority's signing material. A signing error leaves the key consumed.
5. Verify the computed signature against the recorded public key, profile and exact message.
6. Durably store the exact signature and transition that same reservation to `signed`. The write must require the expected key, request and previous state. It must not overwrite an existing signature.
7. Return only the persisted result. Do not stream a signature, return it speculatively, log it as a provisional result, or release it before persistence succeeds.

Signature verification failure or a failure after reservation must not trigger automatic signing retries. The authority may preserve diagnostic metadata, but its error path cannot allocate a new allowance to the consumed key.

The original `Store` commits before computing but does not persist the completed signature. It therefore has no exact-result recovery path to offer. That distinction must remain explicit if `Store` is retained for local workflows.

## Crash, retry and concurrency outcomes

| Interruption or competing request | Required outcome |
|---|---|
| Request rejected before reservation | No signing occurred; the key may remain allocated. |
| Crash before the reservation commits | No signing may have started. A later request can proceed only after authoritative state establishes that no reservation exists. |
| Reservation committed but acknowledgement lost | The key remains consumed. A retry cannot infer permission from the lost acknowledgement. |
| Crash after reservation but before computation | The key is burned for signing purposes. No replacement worker computes a signature. |
| Crash during computation | The key remains consumed; computation is not restarted. |
| Computation finished but persistence failed or its outcome is unknown | No signature is released. Consult authoritative state; recover stored bytes if present, otherwise keep the key consumed. |
| Signature persisted but response lost | Recovery returns the exact persisted bytes without signing again. |
| Two concurrent requests for one key | At most one obtains the transition to `reserved`; the other receives consumption/conflict status and cannot invoke signing. |
| Same message and attempt replayed after a wallet rollback | The authority returns consumption status or exact stored-result recovery. It never computes a fresh signature. |
| Different message or attempt sent after wallet rollback | The consumed key is rejected. |
| Authority unavailable | Signing is unavailable. There is no fallback to a restored local signer. |
| Standby/failover starts | It honours the same durable states. Reserved requests are not resumed, and the previous authority cannot continue as an independent signer. |

Burning a key after an uncertain interruption is a deliberate availability cost. It avoids assuming that signature computation or disclosure did not occur merely because the caller received no response.

## Clone and snapshot scope

Protection can be claimed against a client snapshot only when that snapshot contains no signing material or live authority execution. Restoring its local cache, request history or allocation hints then cannot undo an authoritative reservation.

The following cases are outside that protection unless the selected deployment supplies and validates additional controls:

- Copying a master seed or a derived one-time secret out of the authority.
- Restoring the authority's consumption database to an earlier state.
- Cloning an active authority process after reservation and running both copies.
- Operating independently writable replicas or allowing both sides of a failover to sign.
- Restoring a key-provider snapshot while rolling its anti-rollback state back as well.
- Using raw `derive_key`/`ots.sign` functions with a previously exported secret.

An append-only log, hash chain, signed backup or local counter can expose some inconsistencies when compared with a trusted newer record. None establishes freshness if every reference used for comparison is restored together. The deployment must identify where the non-rollback authority actually resides.

## Off-chain privacy

Key handles, authority request identifiers, private hierarchy paths, identity certificates and consumption records remain off-chain. The native transaction format does not need an authority identifier or a public identity certificate to enforce the HS1 signature.

However, an authoritative signing service can observe the keys and messages it processes. It may be able to link requests internally, particularly where messages contain identity-certificate information. This design does not claim unlinkability from the authority operator.

Access control, retention, storage encryption and operational logging must protect those records according to the chosen deployment. Avoid publishing shared hierarchy fingerprints or request identifiers merely to demonstrate consumption. Exact signature recovery does not require publishing the recovery record on-chain.

## Deployment information still required

Before the protected mode can be deployed and recommendation 2 completed, identify:

1. **Target:** the service host/runtime or existing signing device that will own the protected keys and perform signing.
2. **Backup boundary:** how wallet backup/restore access is separated from authority secrets, consumption state and active execution.
3. **State authority:** the actual durable, linearizable mechanism, its acknowledgement semantics, and how restoration to an earlier history is prevented or detected against an independently protected reference.
4. **Failover and cloning:** how independent duplicate signing authorities are prevented; what happens to reserved requests during restart and failover.
5. **Key custody:** whether new keys originate inside the authority, whether export is possible, and how any existing exported keys are treated during migration.
6. **Access and integration:** how the application is authorised to call the authority, which transport is available, and how the target can be tested without using funded keys.

The immediate user decision is where this authority will run and what provides that protection. Credentials should be supplied through the selected connection mechanism, not placed in repository files or chat messages.

## Validation and acceptance criteria

The implementation and deployment must satisfy all of the following before this item is marked complete:

- The client-facing protected wallet exposes handles and public results without retaining the master seed or one-time signing material.
- Key allocation and public-key uniqueness are enforced in the same authoritative scope as consumption; role/output guard integration is explicit.
- Tests demonstrate that signature computation begins only after durable reservation and that no result is returned before exact-result persistence.
- Bounded concurrency and fault-injection tests show at most one fresh signature computation per key. They include repeated identical requests, different requests, lost responses, signing failure, persistence failure and process restart.
- Recovery tests return byte-for-byte identical stored signatures and show that recovery does not invoke the signer.
- Restoring or cloning client state while the authority remains intact cannot restore a signing allowance.
- The selected target's real protection boundary is evidenced. Passing the same tests against an in-process fixture or a second local database is not sufficient to claim deployed rollback resistance.
- Failover, storage durability and rollback handling are tested under the stated target configuration; unavailable authority state fails closed.
- Documentation records what remains outside protection, including authority compromise and any historical copies of imported secrets.

A reference implementation and tests can establish application behaviour. They cannot substitute for the missing deployment boundary. Until that boundary is selected, implemented and validated, recommendation 2 remains incomplete.
