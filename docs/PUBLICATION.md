# Publication provenance

The public development repository is [prof-faustus/hashsync-slvs](https://github.com/prof-faustus/hashsync-slvs). The tested source was uploaded on 12 December 2026 through the connected GitHub integration, including both historical compiled Script files and the regression workflow.

## Exact source snapshot

| Record | Identifier |
|---|---|
| Original local tested commit | `d338a664508c97e0f2f0c27a8cdacb0a981026c5` |
| Public source publication commit | [`224b24d3ca909d5108d426089ca9068501331e8f`](https://github.com/prof-faustus/hashsync-slvs/commit/224b24d3ca909d5108d426089ca9068501331e8f) |
| Shared source tree | `82bbfc7305552c3c37475001a82c4132ce0ac663` |
| Files in that snapshot | 69 |

Each uploaded blob identifier was checked against the corresponding local Git blob identifier. The complete remote tree identifier also matched the original tested tree. This establishes byte-for-byte source publication, including the binary Script artefacts. It does not establish cryptographic security or production consensus behaviour.

The public commit has a different identifier because it was created on the newly initialised public branch. The complete original commit graph is retained in [the history bundle](../history/README.md). Subsequent public commits add documentation, examples and development changes.

## Validation records

- [Final local checks](../redteam/final-checks.json) record the fourteen-command regression run and the source hashes tested.
- [Control-flow checks](../redteam/control-flow-checks.json) record the focused rerun after the interpreter's conditional-processing change.
- [Integration-example receipt](../examples/identity_transition-check.json) records the full 512-round identity, two-transition, persistence, altered-message and replay checks.
- [First hosted CI receipt](../redteam/github-source-ci.json) records successful completion of the fourteen-command suite for the exact source publication commit. The [GitHub run](https://github.com/prof-faustus/hashsync-slvs/actions/runs/48921312835) is the hosted record.
- [GitHub Actions](https://github.com/prof-faustus/hashsync-slvs/actions/workflows/ci.yml) records hosted results against each public commit. A local pass and a hosted pass are separate evidence.

The example uses fresh temporary keys, a temporary SQLite registry and synthetic identity trust pins. It does not publish credentials or submit transactions to a network. Its output describes local verification and application-state acceptance only.

## Scope of publication

This is a functional research implementation with reproducible tests. The [security note](../SECURITY-V2.md), [review record](../REDTEAM.md) and [roadmap](../ROADMAP.md) state the remaining proof and deployment requirements: a concrete quantum-security reduction, a separate compact-profile binding argument, production BSV consensus validation, native transaction-output binding and deployed signer protections. The tests do not replace these requirements.

No external cryptographic research or prior-art search was used. Publication does not certify worldwide novelty. No licence has been selected or granted.
