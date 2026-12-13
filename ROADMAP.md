# Development status

## Ordered security implementation

The requested sequence is recorded in [IMPLEMENTATION_SEQUENCE.md](docs/IMPLEMENTATION_SEQUENCE.md). Following explicit authorisation of simultaneous public-parameter ECDSA checks, recommendation 1 is implemented and validated in the pinned official interpreter: 160/160 expected outcomes and native digest matches. See [the native guide](docs/NATIVE_BINDING_GUIDE.md), [proof note](docs/NATIVE_BINDING_PROOF.md) and [historical constraint audit](docs/NATIVE_BINDING_ASSESSMENT.md). Work proceeds to recommendation 2 only after this gate.

Recommendation 2 now includes tested owner/oracle role guards and atomic validation/backfill of historical application records. Rollback/cloning-resistant signing still requires an identified authoritative signer that owns the keys, consumption history and signing execution outside the wallet's restore domain. The concrete integration contract and remaining target information are in [ONE_USE_AUTHORITY.md](docs/ONE_USE_AUTHORITY.md). Items 3–7 remain queued.

## Hierarchy and contract integration

Implemented after the kilobyte core:

1. Private, scoped deterministic key derivation with independent per-chain HMAC inputs; atomic path allocation, consume-before-sign and persist-before-return state; exact signature recovery.
2. Canonical AND/OR/nested/threshold policies with a required owner signature on every successful path; separate-output key isolation.
3. Ordinary-opcode compilation for owner signatures, hash fulfilment, event/outcome oracle attestations, payout-vector commitments and transaction-locktime refund conditions.
4. Actual supplied transaction parsing and envelope reconstruction; signed input/output/network/value checks; atomic application input consumption, successor registration and idempotent replay.
5. Hierarchical offline identity issuance using the existing private Certificate format; one oracle attestation copied across independent contracts.
6. Integrated example, normal and optimised-Python regressions, independent adversarial tests and exact size receipts.

Independent review found and fixed seed-input aliases from HMAC key normalisation by framing and hashing the master seed before root derivation. It also demonstrated raw transaction-ID malleability through redundant-witness removal, without changing authorised outputs. That boundary is retained as an explicit regression; a completed off-chain channel or safe pre-signed descendant protocol is not claimed.

The new native path completes transaction-output binding and pinned production-interpreter validation. A running-node deployment remains separate. Advanced adaptor-secret extraction, point-style route blinding, signature aggregation and scriptless concealment need separate constructions. The explicit policies and observed-transaction adapter do not establish those properties. The completed application features and limits are described in [the contract guide](docs/CONTRACTS.md).

## Kilobyte implementation

The megabyte SLVS construction did not meet the required size budget. Current development uses HS1 one-use hash chains with a checksum and native-opcode verification.

Implemented and locally tested: 2,176-byte signatures with a 7,782-byte complete example transaction; an alternative 1,024-byte signature with a 20,955-byte example transaction; persistent one-use state, Merkle successors, private identity certificates and exact byte-budget gates. See [the current guide](docs/HS1_GUIDE.md) and [security argument](docs/HS1_SECURITY.md).

The complete example includes the successor verifier and transaction framing. The new native path adds binding and production-interpreter validation; its updated successor transaction sizes are recorded above in the README. Quantum-security reduction and anti-rollback signer deployment remain open. The older SLVS work below is preserved as research history.

## Completed and tested locally

1. Preserve v1/C2 source and bytecode for exact comparison.
2. Add versioned v2/C3 prefix-counter hashing and cross-version rejection tests.
3. Close mutable-buffer state races and signing inside rollback-capable caller transactions.
4. Pin the guarded API to 512 rounds and a trusted verification key/root; make the CLI require explicit key modes and opt-in for insecure reduced profiles.
5. Add deterministic signed-message-derived application references and explicit policy validation.
6. Implement off-chain identity certificates against an independently trusted authority root, including validity and relationship checks.
7. Bound local interpreter allocations and stack resources; preserve the recorded baseline findings.
8. Publish the tested source to the public `prof-faustus/hashsync-slvs` repository and verify that the uploaded Git tree matches the tested local tree exactly.
9. Add architecture and developer guides, an executable identity-and-transition example, and preserved pre-publication Git history. The example exercises full 512-round signatures, compiled Script, persistent one-use reservations and replay handling.

Hosted regression results are recorded against each commit in [GitHub Actions](https://github.com/prof-faustus/hashsync-slvs/actions/workflows/ci.yml). Publication provenance and the original history are documented in [docs/PUBLICATION.md](docs/PUBLICATION.md).

## Remaining cryptographic and deployment work

1. Complete independent scrutiny of the full-profile quantum-security reduction and concrete hash construction. The suffix-counter fix is not a replacement for that proof.
2. Establish a separate computational-binding quantum reduction for compact C3.
3. Extend the completed native Script validation to full-node deployment and operational resource measurements.
4. Integrate native funding and observation into the deployed application; native binding itself is implemented in the versioned compiler.
5. Add secure key storage and anti-rollback controls for deployed signers.
6. Continue measured size optimisation only while preserving the selected security requirements.

See REDTEAM.md for each finding, its resolution and the evidence. No external cryptographic research or handoff task was started.
