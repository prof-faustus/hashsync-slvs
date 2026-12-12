# SLVS research baseline architecture

This document describes the preserved megabyte SLVS profiles. The current kilobyte implementation is documented in [the HS1 guide](HS1_GUIDE.md).

HashSync / SLVS is a research implementation of hash-only, one-use public
signatures and authenticated application-state succession. Its current guarded
interface uses the full-transcript **SLVS v2 profile at 512 rounds**. It uses no
elliptic-curve operations, ECDSA, Schnorr, lattice operations or third-party
cryptographic package.

The implementation can sign application messages, verify them publicly, check
Merkle membership, accept local state transitions, issue off-chain identity
certificates, and compile application-message checks to Script bytecode. Native
transaction-output binding, production BSV consensus validation and the full
quantum-security reduction remain open. C3 has an additional compact-view
computational-binding obligation. These boundaries are part of the design's
current status, not deployment features. See [the security note](../SECURITY-V2.md)
and [the review record](../REDTEAM.md).

## 1. Components and defaults

| Component | Responsibility | Integration detail |
|---|---|---|
| [`api.py`](../api.py) | Guarded signing, verification, compiler wrappers and application-event acceptance | Full v2, 512 rounds; no caller-supplied rounds override |
| [`seedlock_v2.py`](../seedlock_v2.py) | Full signature format, prefix-counter hash expansion, Merkle helpers and canonical transition messages | Pure signing does not enforce one use; use a registry-backed wrapper |
| [`compact_v2.py`](../compact_v2.py) | Experimental C3 signature format | Separate challenge/view domains; not selected by the guarded API |
| [`state.py`](../state.py) | SQLite key-consumption registry and atomic first-seen application state | Its low-level default suite is legacy v1; pass `suite=seedlock_v2` explicitly |
| [`identity.py`](../identity.py) | Off-chain certificates under a trusted authority Merkle root | Defaults to v2; expected identity context comes from the relying party |
| [`bsv_script.py`](../bsv_script.py) | Script compilation and bounded local bytecode execution | Low-level compiler functions default to v1; the CLI and guarded wrappers select v2 |
| [`seedlock.py`](../seedlock.py), [`compact.py`](../compact.py) | Historical v1/C2 reference implementations | Retained for comparison and regression reproduction |

The main acceptance path separates signing, policy and persistence:

```mermaid
flowchart TD
    K["Fresh signing key"] --> R["Durable key reservation"]
    M["Canonical application message"] --> R
    R --> S["Public signature"]
    S --> A["Application acceptance"]
    T["Trusted root and prior state"] --> A
    P["Pure application policy"] --> A
    A --> D["Atomic local state update"]
    S --> V["Compiled Script checks"]
    T --> V
```

The two verification paths have different jobs. Application acceptance invokes
the caller's policy predicate and updates SQLite. Compiled Script checks supplied
message fields, membership and the signature. It does not execute the Python
policy predicate, update the registry or inspect a native spending transaction.
Identity verification is an optional preceding application step; neither path
automatically verifies a certificate. Sources: [the API](../api.py),
[state implementation](../state.py) and [compiler](../bsv_script.py).

## 2. Signature construction and versioning

### Keys and shared computation

A secret key is 40 bytes and a public key is 64 bytes. The public-key relation is
SHA3-512 with the reference implementation's eight-byte lane encoding:

`public_key(k) = rev8(SHA3-512(rev8(k)))`

Here `rev8` reverses the bytes within each eight-byte lane. Use `keygen()` or
`public_key()` to obtain this representation; an ordinary SHA3-512 digest of the
unconverted secret is not the same API operation.

Each repetition simulates three shares of the SHA3-512 computation. Seed-derived
masks form the input shares; seed-derived tapes support the shared nonlinear
operations. The XOR of the three output shares must equal the public key. A
message-bound challenge selects two adjacent views to open in each repetition.
The verifier reconstructs the selected computation and checks the seed tags,
output shares and final challenge. Full v2 retains the encrypted-view material
needed to reconstruct the challenge transcript. The implementation of the
shared computation is reused from [the reference module](../seedlock.py), while
the versioned domains and transcript checks are in [v2](../seedlock_v2.py).

| Value | Bytes |
|---|---:|
| Secret key, seed, signature nonce | 40 each |
| Public key, Merkle leaf and Merkle node | 64 each |
| Seed tag | 112 |
| Encoded challenge | 128 |
| One view log: 600 eight-byte lanes | 4,800 |
| Full v2 signature at 512 rounds | 5,214,376 |
| Compact C3 signature at 512 rounds | 2,789,544 |

These are wire-format dimensions, not security-bit estimates. The full signature
has a 40-byte nonce, 128-byte challenge, 512 headers of 584 bytes, and two
512-by-4,800-byte ciphertext column blocks. C3 adds a 64-byte hidden-view
commitment per header and retains one ciphertext block. See
[the full format](../seedlock_v2.py), [compact format](../compact_v2.py) and
[profile tests](../tests_profiles.py).

### Hash expansion

The v2 expansion is:

`H_v2(domain, input, n) = concat_i SHA256(LE32(i) || domain || input)[:n]`

Domains have exactly nine bytes. Full-v2 domains begin with `SLVS-v2\x00`;
C3's challenge and view domains begin with `SLVS-c3\x00`. Putting the component
counter first removes the specific identical-prefix chaining-state factorisation
identified in v1/C2, whose counter followed the input. It does not establish
independent random outputs or a quantum-security proof for the expanded digest.
[SECURITY-V2.md](../SECURITY-V2.md) explains that distinction.

V1 and v2 use the same public-key relation. Their domains and valid transcripts
differ, and cross-version rejection is tested. Therefore changing profile does
not create a new signing key or permit another signature under an old key. The
one-use rule applies across profiles. The raw signature does not contain a
self-describing profile identifier; retain the profile alongside an archived
message, public key and signature. Sources: [profile tests](../tests_profiles.py),
[v2 implementation](../seedlock_v2.py) and [registry regression](../redteam/test_state_attacks.py).

## 3. One key, one signature

`api.OneUseSigner` delegates to a v2 `StateStore`. Before producing a signature,
`StateStore.sign_once` copies the secret and message to immutable bytes, derives
the public key and message digest, and inserts a key-consumption row. That insert
commits before signature generation. A later signing failure still leaves the
key consumed; retrying must use a fresh key. Requesting another signature on the
same message also raises `OneUseError`. Reusing the already produced signature
for verification requires no new signing operation.

The `consumed` table has the public key as its primary key and stores a SHA-256
message digest. It does not store the secret or the signature. All signing roles,
processes and profiles that may encounter the same key must use the same
authoritative registry. Separate database copies do not coordinate consumption.
Signing and acceptance require an idle autocommit connection; `sign_once` and `accept`
reject a caller-open transaction or implicit transaction mode through
`StateTransactionError`. The relevant implementation is [state.py](../state.py).

SQLite uses WAL mode and `synchronous=FULL` for local durability and atomicity.
This does not make the database tamper resistant. Restoring an earlier database,
copying it, retaining raw secrets or calling a pure signing function can defeat
local one-use enforcement. Secure key storage, erasure and anti-rollback controls
are separate deployment work. Signature verification itself does not establish
that a key has never signed another message elsewhere. See
[the state security analysis](../SECURITY-V2.md#3-stateful-signing-and-atomic-acceptance).

## 4. Application state and signed messages

### Merkle authorization

A leaf commits to a branch public key and an application policy byte string:

`leaf = H_v2(D_LEAF, fields(public_key, policy), 64)`

`fields` encodes every byte string as its unsigned 64-bit little-endian length
followed by its bytes. Internal nodes hash the ordered concatenation of their
two 64-byte children. `tree()` accepts a nonempty power-of-two number of leaves.
`proof()` returns a path from leaf to root. A direction of `0` means the current
node is the left child; `1` means it is the right child. A one-leaf tree has an
empty proof. The state and certificate interfaces accept at most 32 path entries
and validate their canonical types and widths. Sources:
[Merkle helpers](../seedlock_v2.py), [state snapshots](../state.py) and
[certificate paths](../identity.py).

A leaf's policy bytes are an authenticated label or serialized policy. Merkle
membership does not interpret what that policy permits. The application supplies
that interpretation explicitly.

### Transition encoding

The canonical transition message is `D_MSG || fields(...)`, with these fields
in this exact order:

| Position | Field | Meaning |
|---|---|---|
| 1 | `asset` | Application asset identifier |
| 2 | `prior` | Previously accepted application reference |
| 3 | `root` | Current authorization root, 64 bytes |
| 4 | `pk` | Selected branch public key, 64 bytes |
| 5 | `policy` | Policy bytes committed by the selected leaf |
| 6 | `next_root` | Successor authorization root, 64 bytes |
| 7 | `action` | Application-defined canonical action bytes |

Use `transition_message()` instead of reimplementing the serialization. The
signature authenticates all seven fields. The Merkle path is checked against the
signed root and branch key but is not a field in this message. Applications must
define their own canonical encoding for the contents of `action` and `policy`;
the library's length framing does not interpret their internal syntax.
Source: [seedlock_v2.py](../seedlock_v2.py).

### Deterministic event references

`api.accept_application_event` takes the signed fields, proof, signature and a
required `policy_check` callback. It copies the transition and derives:

`event_ref = H_v2(b'SLVS-v2\x00E', canonical_signed_message, 64)`

It accepts no external `next_ref` parameter. The same signed message produces
the same reference; the signature bytes and path are not inputs to this
derivation. The reference identifies an **application event**, not a native
transaction. The callback receives the copied `Transition`, including that
derived `next_ref`, and must return the actual Boolean `True`.

The callback runs before expensive cryptographic verification. It must be a pure
predicate: no payments, database changes, network requests or other effects.
Passing policy validation does not mean the event has been authenticated or
accepted. Source: [api.py](../api.py).

### Local acceptance

After policy validation, `StateStore.accept` checks Merkle membership and the
full signature against the same immutable fields that it will persist. It then
opens an immediate SQLite transaction. The accepted-event table is keyed by
`(asset, prior)`, and the asset table holds the current reference and root.

| Situation | Result |
|---|---|
| Valid transition from the registered current state | Commit new reference/root; return `True` |
| Previously accepted event with matching stored successor and message digest | Return `False`, including after a restart |
| Different transition already accepted from the same prior state | Raise `ConflictError` |
| Unknown or superseded current state, or reused successor reference | Raise `ConflictError` |
| Invalid signature, membership or required context | Raise an error without advancing state |

The high-level API returns `(changed, event_ref)`. Treat `changed=False` as an
idempotent replay, not permission to repeat an external effect. Coordinating a
successful local commit with an external effect is still application work.
First-seen acceptance is a local processing rule; separate nodes can observe
different conflicting branches. Sources: [state.py](../state.py) and
[application tests](../tests_application.py).

The low-level `StateStore.accept(Transition(...))` also exists for integrations
with externally observed event references. Its `next_ref` is caller metadata
and is not part of the signed message. Only a trusted event adapter may supply
it. Use the higher-level deterministic-reference API for relay-submitted
application events. See [the security note](../SECURITY-V2.md#4-application-event-references-and-policies).

## 5. Off-chain identity

The identity layer relates an independently generated operational root to a
separately trusted authority root. An authority Merkle leaf commits an issuer
public key under `identity.ISSUER_POLICY`. Issuing each certificate consumes a
different issuer leaf key through a registry-backed signing callback.

A certificate signs the profile, authority root, issuer public key, credential
reference, 40-byte relationship nonce, operational root, policy and unsigned
64-bit validity bounds. Its issuer path is verified under the authority root.
Validity is the half-open interval `[not_before, not_after)`.

The relying party supplies the expected authority root, credential reference,
operational root, policy and relationship nonce independently of the received
certificate. Copying these expectations from that certificate would only check
self-consistency. `identity.verify` checks the expected fields, interval, issuer
membership and full-profile signature. Verification establishes authorization
relative to the supplied trust root; legal identity evidence, revocation and
authority replacement require separate policy. Source: [identity.py](../identity.py).

The authority root, credential reference and relationship nonce are absent from
the normal transition-message format. Identity remains off-chain unless an
application chooses to disclose it elsewhere. This separation is not an
unconditional anonymity or unlinkability theorem, and does not exclude timing
or transaction-graph inference. Identity checks do not run automatically during
asset registration or transition acceptance. Sources:
[identity tests](../tests_identity.py) and [the security note](../SECURITY-V2.md#5-identity-certificates).

## 6. Script compilation and execution boundary

`api.compile_owned_verifier(public_key)` embeds a trusted 64-byte verification
key. Its initial stack, from bottom to top, is `[message, signature]`.
`api.compile_application_template(root, asset_id, prior_ref, depth)` fixes the
current root, asset and prior reference. Its initial stack is:

`[prior_ref, policy, next_root, action, path_bytes, signature, public_key]`

Each path entry is one direction byte followed by a 64-byte sibling. The branch
key remains a witness item, but membership under the embedded root constrains
which key/policy pairs are authorized. The template verifies membership and the
canonical signed transition. A successful local run produces the single true
stack item `[b'\x01']`. Sources: [API wrappers](../api.py) and
[compiler](../bsv_script.py).

The bytecode expresses the verification work using byte-string, bitwise,
arithmetic and SHA-256 operations. It contains no `CHECKSIG` or
`CHECKMULTISIG` operations. The checked-in historical `.bsvscript` files are
dynamic-key diagnostic verifiers: they accept a verification key from the
witness and do not pin an owner. Fixed-key compilation resolves that key-selection
issue, but still does not bind actual transaction outputs.

The interpreter executes the generated bytes locally. Its defaults are:

| Resource | Local limit |
|---|---:|
| Script bytes | 16 MiB |
| One stack element | 16 MiB |
| Aggregate logical stack bytes | 64 MiB |
| Stack items | 8,192 |
| Decoded numeric operand | 512 bytes |
| Conditional nesting | 128 |
| Execution steps | 20,000,000 |

The interpreter counts logical stack bytes, including duplicated items. Its
accounting does not measure process peak RSS, total temporary allocation or
production-node requirements. These are harness limits, not claims about BSV
consensus or relay policy. [The local interpreter](../bsv_script.py) and
[limit regressions](../tests_vm_hardened.py) define this behavior.

If actual transaction outputs change while the supplied stack remains identical,
this verifier has no transaction observation with which to distinguish the two
cases. Hashing more supplied fields, fixing a key or using the local event
registry does not add that observation. Native custody requires an independently
established transaction-binding mechanism and production consensus validation.
See [the native-transaction boundary](../SECURITY-V2.md#6-script-harness-and-native-transaction-boundary).

## 7. What the evidence supports

The tests support implementation-level claims: valid signatures verify; tested
message and field mutations are rejected; version domains separate profiles;
compiled and reference checks agree on tested inputs; key consumption and state
updates resist the documented local races; identity context is checked; and
the local harness enforces its configured resource limits. The
[developer guide](DEVELOPER_GUIDE.md) gives reproduction commands.

They do not establish worldwide novelty, unconditional future security, a
completed quantum reduction, compact-view binding, global consensus,
production-node compatibility or native coin custody. Keep those claims
separate from functional test success. The outstanding obligations are recorded
in [SECURITY-V2.md](../SECURITY-V2.md#7-release-requirements-still-open).
