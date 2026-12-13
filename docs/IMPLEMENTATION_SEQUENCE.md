# Ordered security implementation

Work follows the requested order. A later recommendation does not start until its predecessor is complete, unless the user explicitly changes the sequence.

| Item | Required outcome | Current status |
|---|---|---|
| 1 | Native transaction binding and validation in the target interpreter | **Blocked:** pinned upstream context audit found no output-binding route satisfying the combined hash-only/no-ECDSA/existing-consensus constraints. See [assessment](NATIVE_BINDING_ASSESSMENT.md). |
| 2 | Rollback/cloning-resistant one-use state and cross-output key-role guards | Queued; not started in this sequence |
| 3 | Exact security target, operating limits and threat model | Queued; not started in this sequence |
| 4 | Addressed-chain and transaction-prehash composition analysis | Queued; not started in this sequence |
| 5 | Wider-hash compact-profile evaluation against the selected target | Queued; not started in this sequence |
| 6 | Transaction-ID strategy for channels and presigned descendants | Queued; not started in this sequence |
| 7 | Independent cryptographic review of the exact implementation and parameters | Queued; not started in this sequence |

The source audit for item 1 is completed. Native transaction binding itself is not. The audit does not turn application validation into native enforcement and does not authorise changing a standing requirement.
