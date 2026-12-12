# Original development history

`HashSync-SLVS-prepublication.bundle` preserves the complete original development history through the tested v2 and red-team revision. It includes the original v1/C2 development commits and the subsequent hardening commit.

| Record | Value |
|---|---|
| Original development branch | `redteam/2026-12-11` |
| Original tested commit | `d338a664508c97e0f2f0c27a8cdacb0a981026c5` |
| Original tested tree | `82bbfc7305552c3c37475001a82c4132ce0ac663` |
| Bundle bytes | 208,456 |
| Bundle SHA-256 | `97488681fb97936b656236063a844fa80748ae8bd5cbdbd2ee8e7c2b15faa18f` |

The public repository was populated through the connected GitHub Git Data API. Its publication commit has a different parent and commit identifier from the original local commit. The source tree was checked for exact equality; the bundle retains the original commit graph without rewriting the public branch.

From the repository root, verify and restore the original history with:

```sh
git bundle verify history/HashSync-SLVS-prepublication.bundle
git clone --branch redteam/2026-12-11 history/HashSync-SLVS-prepublication.bundle hashsync-original-history
git -C hashsync-original-history rev-parse HEAD
git -C hashsync-original-history rev-parse 'HEAD^{tree}'
```

The last two commands must print the original tested commit and tree shown above. Later documentation, examples and CI changes are recorded in the public repository's own commit history.

See [publication provenance](../docs/PUBLICATION.md) for the public source snapshot and validation records.
