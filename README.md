# HashSync / HS1

Hash-based, one-use public signatures with kilobyte-sized witnesses and native-opcode Script verifiers. Python 3.12+ and its standard library run the core. The separately built native-validation harness uses the official BSV C++ interpreter.

[Repository](https://github.com/prof-faustus/hashsync-slvs) · [Developer guide](docs/HS1_GUIDE.md) · [Contracts and hierarchy](docs/CONTRACTS.md) · [Security argument](docs/HS1_SECURITY.md) · [CI](https://github.com/prof-faustus/hashsync-slvs/actions/workflows/ci.yml)

## Native transaction binding

The new `hashsync_native` path requires **HS1 authorisation AND two public-parameter native transaction checks**, simultaneously. Script constructs both checks from the same message authenticated by HS1. There is no secret ECDSA signing authority and no ECDSA-only spending branch.

The real upstream BSV interpreter accepted/rejected **160/160** integration cases as expected, with **160/160** independently constructed transaction digests matching its native calculation. The matrix covers Genesis/Chronicle and consensus/standard Script flags. It includes AND/OR/thresholds, oracle/hash conditions, timing and payout predicates, and changed transaction context. [Native guide](docs/NATIVE_BINDING_GUIDE.md) · [Algebra and assumptions](docs/NATIVE_BINDING_PROOF.md) · [Reproduction](native_validation/README.md).

| Native layout | HS1-4 | HS1-9 |
|---|---:|---:|
| HS1 signature, unchanged | 2,176 B | 1,024 B |
| Complete unlocking script, simple owner policy | 2,493 B | 1,341 B |
| Funding locking script | 6,939 B | 21,264 B |
| One input creating one new native HS1 successor, complete transaction | **9,496 B** | **22,669 B** |

The final row includes the new successor verifier and all transaction framing. A spend to a one-byte test output is smaller but does not represent a native HS1 successor. [Measured sizes](validation/native-binding-sizes.json). Native tests use supplied synthetic UTXO context and do not establish live funding, full-node transaction acceptance, miner deployment or unconditional quantum security.

## Hierarchical wallets and composable contracts

The application now includes a private deterministic key hierarchy, durable one-use signing and exact saved-signature recovery. Public signature sizes and the core formats remain unchanged. AND, OR, nested conditions and distinct-key thresholds compile into ordinary local Script bytecode. Hash fulfilment, oracle attestations, fixed payout vectors and delayed refunds are additional policy conditions; every successful branch still requires a spending-authorisation signature.

Separate outputs have independently allocated keys. Releasing A and B's signatures for one output does not authorise another. Alternative branches spending the same outpoint are different from independently funded outputs: the application accepts one spend atomically. One oracle attestation may be copied into multiple independently authorised contracts without producing a second signature under the oracle key.

The application registry now enforces key roles across its entire recorded output history. An owner key cannot become an oracle or own a second output. An oracle key can recur only for the exact same profile, event and outcome. Database migration validates historical records and fails atomically on conflicts. These guards cover trusted application registrations; they do not discover use elsewhere or protect a copied secret. [Role tests](tests_key_roles.py) · [Protected-signer design and remaining deployment requirement](docs/ONE_USE_AUTHORITY.md).

```sh
python examples/contracts_workflow.py
```

This workflow runs both profiles through independent joint outputs, OR, nested AND/OR, two-of-three approval, fulfilment/refund alternatives, oracle-conditioned payouts and an offline identity issuer using hierarchical keys. It parses the actual supplied transaction bytes, reconstructs the signed authorisation, and checks the recipient, values, scripts, inputs, network context, locktime and sequence. It uses synthetic funding and an explicit trusted chain context. [Workflow and exact measurements](examples/contracts_workflow-check.json).

**The existing application path retains its original semantics.** Its Script verifies a supplied envelope; use the new native compiler and fund its resulting script to obtain native transaction binding. Redundant valid OR/threshold witnesses can still be trimmed without changing signed effects, changing the raw transaction ID; the local first-seen guard does not establish transaction-ID non-malleability or a completed channel protocol. [Existing regression coverage](redteam/test_contract_attacks.py).

Identity certificates remain off-chain, and the wallet emits no common master-key identifier. The explicit policy program does disclose its keys and conditions, including unused OR branches. Hierarchical derivation is private; extended-public-key derivation, adaptor extraction, signature aggregation and scriptless-contract concealment are not claimed. See the [contract guide](docs/CONTRACTS.md) and [development evidence](redteam/contracts-checks.json).

## Current implementation: kilobyte profiles

### Authority-owned signing checkpoint

The reference authority now owns key allocation, immutable owner/oracle roles,
native funding binding, one-use consumption and exact saved-signature recovery.
The client works with public descriptors and opaque handles. Native owner
preflight is enforced inside the authority, and oracle keys are restricted to
their fixed event/outcome statement. A native owner is allocated before funding
and bound to its final outpoint afterwards; this binding never grants another
signing allowance.

The client verifies returned signatures and has no local signing fallback.
The in-process transport is a test fixture, not an authenticated remote service
or protected hardware. Deployment protection against authority rollback,
cloning and secret export remains incomplete. The HS1 wire format and native
successor transaction sizes are unchanged. [Reference implementation and checks](docs/AUTHORITY_REFERENCE.md).

The authority/client checkpoint passed 32 focused tests in both normal and
optimised Python, plus 40 new configurations in the real native interpreter.
The existing 160 native configurations also passed again, giving 200 expected
verdicts and 200 independent digest matches. [Recorded validation](validation/authority-reference-checks.json).

```sh
python -m unittest tests_authority tests_authority_client -v
python examples/authority_workflow.py
```

### Signature and verifier profiles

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

Implemented: hash-chain signing and verification; fixed-key and Merkle-root Script verification; checksum verification inside Script; public-copy and altered-message tests; durable local one-use reservations; canonical signed successor roots; two-event state progression and replay checks; off-chain identity certificates; private hierarchical derivation; AND/OR/threshold policy compilation; hash/oracle/timeout/payout conditions; observed-transaction application validation; atomic local input consumption and successor registration; exact wire-size measurements.

The versioned native path additionally implements transaction-output binding, with simultaneous public-parameter checks and execution in the pinned production BSV interpreter. Outstanding: an independently reviewed concrete quantum-security bound, deployed signer protection against database rollback or cloning and complete live-node integration. Passing the tests does not establish unconditional quantum security.

The construction uses one-use hash chains and a checksum. No worldwide novelty claim is made. The implementation was developed locally without external cryptographic research or copied source. No licence has been selected or granted.

## Reproduce the new checks

```sh
python tests_ots.py
python -m unittest tests_ots_script -v
python -m unittest tests_ots_state -v
python -O -m unittest tests_ots_script tests_ots_state -v
python examples/kilobyte_workflow.py
python -m unittest tests_wallet tests_policy tests_policy_script tests_contract_application tests_identity_wallet redteam.test_contract_attacks -v
python -O -m unittest tests_wallet tests_policy tests_policy_script tests_contract_application tests_identity_wallet redteam.test_contract_attacks -v
python examples/contracts_workflow.py
python -m unittest tests_native_binding -v
python -m unittest tests_key_roles -v
python -m unittest tests_authority tests_authority_client -v
python -O -m unittest tests_authority tests_authority_client -v
python examples/authority_workflow.py
```

The [HS1 local test receipt](redteam/hs1-checks.json) binds the checks to exact source hashes. The original SLVS regression commands are also retained in [CI](.github/workflows/ci.yml). Their success does not substitute for the HS1 checks.

## Source map

| File | Purpose |
|---|---|
| [hashsync_ots.py](hashsync_ots.py) | One-use hash-chain signature, strict encoding and both parameter profiles |
| [hashsync_ots_script.py](hashsync_ots_script.py) | Native-opcode fixed-key and diagnostic dynamic-key verifiers |
| [hashsync_ots_state.py](hashsync_ots_state.py) | Durable one-use reservations, Merkle events, rolling Script and private identity |
| [hashsync_wallet.py](hashsync_wallet.py) | Scoped private hierarchy, atomic key allocation and exact saved-signature recovery |
| [hashsync_authority.py](hashsync_authority.py) | Reference authority owning allocation, typed binding, signing and persisted recovery |
| [hashsync_authority_client.py](hashsync_authority_client.py) | Public-descriptor client adapter and explicitly in-process test transport |
| [hashsync_policy.py](hashsync_policy.py) | Canonical AND/OR/threshold policies and hash/oracle/refund/payout conditions |
| [hashsync_policy_script.py](hashsync_policy_script.py) | Ordinary-opcode policy compiler and local execution |
| [hashsync_application.py](hashsync_application.py) | Strict transaction parser, observed-effects authorisation and local output registry |
| [hashsync_native.py](hashsync_native.py) | Simultaneous HS1 policy and native transaction binding, preflight and witness construction |
| [native_validation](native_validation/README.md) | Pinned actual BSV interpreter, deterministic fixtures and validation workflow |
| [hashsync_identity_wallet.py](hashsync_identity_wallet.py) | Hierarchical offline issuer bridge preserving the private Certificate format |
| [tests_ots.py](tests_ots.py) | Independent known vectors, checksum, encoding, mutation and key-disclosure checks |
| [tests_ots_script.py](tests_ots_script.py) | Python/Script agreement, adversarial inputs, opcode and byte-budget checks |
| [tests_ots_state.py](tests_ots_state.py) | Persistence, state progression, identity and rolling-Script checks |
| [docs/HS1_GUIDE.md](docs/HS1_GUIDE.md) | API, exact formats, on-chain placement and reproduction |
| [docs/HS1_SECURITY.md](docs/HS1_SECURITY.md) | Conditional argument and unresolved assumptions |
| [docs/CONTRACTS.md](docs/CONTRACTS.md) | Hierarchy, policy, transaction and identity integration |

## Preserved SLVS research baseline

The older `seedlock*`, `compact*`, `api.py`, `state.py` and `identity.py` modules implement the megabyte SLVS profiles. They are not the HS1 API. Their [architecture](docs/ARCHITECTURE.md), [developer guide](docs/DEVELOPER_GUIDE.md), [red-team report](REDTEAM.md) and [security note](SECURITY-V2.md) remain available. Original pre-publication commits are preserved in [the history bundle](history/README.md); [publication provenance](docs/PUBLICATION.md) documents the first public snapshots.
