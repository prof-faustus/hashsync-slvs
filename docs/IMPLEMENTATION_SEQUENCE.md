# Ordered security implementation

Work follows the requested order. A later recommendation does not start until its predecessor is complete, unless the user explicitly changes the sequence.

| Item | Required outcome | Current status |
|---|---|---|
| 1 | Native transaction binding and validation in the target interpreter | **Complete within the documented native Script scope:** simultaneous mandatory HS1 and two computed public-parameter checks; 160/160 native expected outcomes and digest matches, 13 local conformance tests. See [guide](NATIVE_BINDING_GUIDE.md) and [proof](NATIVE_BINDING_PROOF.md). |
| 2 | Rollback/cloning-resistant one-use state and cross-output key-role guards | **Partially complete:** owner/oracle guards and atomic historical migration implemented and tested in the application registry. Protected signing remains pending an identified authority outside wallet backup/clone control. See [authority design](ONE_USE_AUTHORITY.md). |
| 3 | Exact security target, operating limits and threat model | Queued; not started in this sequence |
| 4 | Addressed-chain and transaction-prehash composition analysis | Queued; not started in this sequence |
| 5 | Wider-hash compact-profile evaluation against the selected target | Queued; not started in this sequence |
| 6 | Transaction-ID strategy for channels and presigned descendants | Queued; not started in this sequence |
| 7 | Independent cryptographic review of the exact implementation and parameters | Queued; not started in this sequence |

Item 1 proceeded only after the user explicitly authorised an ECDSA operation as a simultaneous additional check with HS1. Its completion means the new native compiler and its stated transaction coverage were exercised in the pinned actual interpreter. It does not claim full-node deployment, unconditional cryptographic security or completion of later recommendations.

Item 2 started only after item 1's implementation, source review and native validation were complete. The registry changes do not confer rollback resistance on the local wallet. Recommendations 3–7 stay queued until the remaining authority integration is completed or the user changes the order.
