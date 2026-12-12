# HashSync / HS1

Hash-only, one-use public signatures with kilobyte-sized witnesses and native-opcode Script verifiers. Python 3.12+ and its standard library are sufficient.

[Repository](https://github.com/prof-faustus/hashsync-slvs) · [Developer guide](docs/HS1_GUIDE.md) · [Security argument](docs/HS1_SECURITY.md) · [Executable example](examples/kilobyte_workflow.py) · [CI](https://github.com/prof-faustus/hashsync-slvs/actions/workflows/ci.yml)

## Current implementation: kilobyte profiles

The earlier SLVS transcript construction missed the required size budget. HS1 replaces that development path with a one-use hash-chain signature, a checksum that prevents forward-only changes to the signed digest, and a compact Script verifier. The old implementation remains available to reproduce its tests and history.

| Measured component | HS1-4: smaller complete transaction | HS1-9: 1 KiB signature |
|---|---:|---:|
| Signature | **2,176 B** | **1,024 B** |
| Public key | 32 B | 32 B |
| Fixed-key verifier | 4,999 B | 19,324 B |
| Rolling verifier, depth-one Merkle tree | 5,413 B | 19,738 B |
| Complete unlocking script in example | 2,305 B | 1,153 B |
| One input, one successor output, all framing included | **7,782 B** | **20,955 B** |

The final row is the actual binary serialization length of the example's synthetic transaction layout. It includes signature, operational key, policy, next root, action, Merkle proof, Script push prefixes, successor verification code and transaction framing. It excludes the off-chain identity certificate. It is not a mined transaction or a production-node validation claim. Different field sizes, Merkle depths, input counts and output counts change the total. [Measurement receipt](examples/kilobyte_workflow-check.json).

**HS1-4 is the default because it gives the smaller complete transaction.** HS1-9 trades a longer chain-verification program for a 1,024-byte signature. The nonce is already included in both signature sizes. Tests enforce the signature lengths and whole-example limits of 10,000 and 25,000 bytes respectively.

## Run the complete example

```sh
python examples/kilobyte_workflow.py
```

Both profiles issue and verify a private identity certificate, sign two successive events using fresh keys, verify the first event in compiled Script, reject an altered action, reopen the one-use registry and reject key reuse, and check that replay does not rewind state. The example measures the complete transaction layout. It uses temporary local data and does not print keys, certificates or signatures.

## Sign once and verify public data

```python
import hashsync_ots as ots
from hashsync_ots_state import Store

secret, public_key = ots.keygen(b=4)
message = b"Complete application message"
with Store("hs1-one-use.sqlite3", b=4) as signer:
    signature = signer.sign_once(secret, message)

assert len(signature) == 2176
assert ots.verify(public_key, message, signature, b=4)
```

A signature may be copied and verified publicly before or after application acceptance. Each signing key must sign exactly one message. The signer commits its use reservation before computing or releasing the signature. Its secret chain seeds are never intentionally returned in the signature: even a zero digit releases a value that has already been hashed once. Public signatures still contain secret-derived chain states; their safety is computational, not a claim of zero information disclosure.

An offline identity issuer signs a private certificate for an independently generated operational Merkle root. The certificate and common identity authority are absent from the public event format. The relying party supplies its expected authority, credential, operational root, policy, nonce and validity time. A certificate alone does not establish legal identity or prevent transaction-graph linkage.

## What is implemented and what remains open

Implemented: hash-chain signing and verification; fixed-key and Merkle-root Script verification; checksum verification inside Script; public-copy and altered-message tests; durable local one-use reservations; canonical signed successor roots; two-event state progression and replay checks; off-chain identity certificates; exact wire-size measurements.

Outstanding: an independently reviewed concrete quantum-security bound, production BSV interpreter validation, native transaction-output binding and deployed signer protection against database rollback or cloning. The current Script verifies supplied application messages. It does not inspect the spending transaction's actual outputs. Passing the tests does not establish unconditional quantum security.

The construction uses one-use hash chains and a checksum. No worldwide novelty claim is made. The implementation was developed locally without external cryptographic research or copied source. No licence has been selected or granted.

## Reproduce the new checks

```sh
python tests_ots.py
python -m unittest tests_ots_script -v
python -m unittest tests_ots_state -v
python -O -m unittest tests_ots_script tests_ots_state -v
python examples/kilobyte_workflow.py
```

The [HS1 local test receipt](redteam/hs1-checks.json) binds the checks to exact source hashes. The original SLVS regression commands are also retained in [CI](.github/workflows/ci.yml). Their success does not substitute for the HS1 checks.

## Source map

| File | Purpose |
|---|---|
| [hashsync_ots.py](hashsync_ots.py) | One-use hash-chain signature, strict encoding and both parameter profiles |
| [hashsync_ots_script.py](hashsync_ots_script.py) | Native-opcode fixed-key and diagnostic dynamic-key verifiers |
| [hashsync_ots_state.py](hashsync_ots_state.py) | Durable one-use reservations, Merkle events, rolling Script and private identity |
| [tests_ots.py](tests_ots.py) | Independent known vectors, checksum, encoding, mutation and key-disclosure checks |
| [tests_ots_script.py](tests_ots_script.py) | Python/Script agreement, adversarial inputs, opcode and byte-budget checks |
| [tests_ots_state.py](tests_ots_state.py) | Persistence, state progression, identity and rolling-Script checks |
| [docs/HS1_GUIDE.md](docs/HS1_GUIDE.md) | API, exact formats, on-chain placement and reproduction |
| [docs/HS1_SECURITY.md](docs/HS1_SECURITY.md) | Conditional argument and unresolved assumptions |

## Preserved SLVS research baseline

The older `seedlock*`, `compact*`, `api.py`, `state.py` and `identity.py` modules implement the megabyte SLVS profiles. They are not the HS1 API. Their [architecture](docs/ARCHITECTURE.md), [developer guide](docs/DEVELOPER_GUIDE.md), [red-team report](REDTEAM.md) and [security note](SECURITY-V2.md) remain available. Original pre-publication commits are preserved in [the history bundle](history/README.md); [publication provenance](docs/PUBLICATION.md) documents the first public snapshots.
