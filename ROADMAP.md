# Development status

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
3. Validate actual BSV consensus execution and measure production resource requirements.
4. Implement and demonstrate native transaction-output binding before claiming native coin custody.
5. Add secure key storage and anti-rollback controls for deployed signers.
6. Continue measured size optimisation only while preserving the selected security requirements.

See REDTEAM.md for each finding, its resolution and the evidence. No external cryptographic research or handoff task was started.
