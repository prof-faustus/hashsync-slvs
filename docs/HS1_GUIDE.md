# HS1 kilobyte signature developer guide

HS1 is the current compact development path in HashSync. It signs one message per key using SHA-256 chains, a canonical message digest and a checksum. The signature is publicly verifiable; its recipient does not need a secret, an online service or a transaction to be mined before verification. The code includes a local Script compiler, a durable one-use registry, Merkle-authorised application transitions and private identity certificates.

## 1. Profiles and byte budgets

| Property | HS1-4 | HS1-9 |
|---|---:|---:|
| API parameter `b` | 4 | 9 |
| Chain base `w = 2**b` | 16 | 512 |
| Message digits | 64 | 29 |
| Checksum digits | 3 | 2 |
| Chains | 67 | 31 |
| Independent secret bytes | 2,144 | 992 |
| Public key | 32 | 32 |
| Nonce, included in signature | 32 | 32 |
| Signature | **2,176** | **1,024** |
| Fixed-key Script verifier | 4,999 | 19,324 |
| Complete rolling example transaction | **7,782** | **20,955** |

The default is HS1-4 because it minimises the complete transaction among these two implemented profiles. HS1-9 gives a one-kibibyte signature by using fewer, longer chains; its unrolled verification program is larger. These measurements do not claim a global size optimum across all possible constructions.

The signature comprises a 32-byte nonce followed by one 32-byte value for every chain. It carries no identity certificate and no raw signing seed. The operational public key is separate. Profile selection is fixed by the verifier/application context and is included in the hash domains; it is not an attacker-selected option hidden in the signature.

The byte-budget checks fail if a profile's signature length changes, if the default example reaches 10,000 transaction bytes, or if the one-kibibyte-signature example reaches 25,000 transaction bytes. [Measured receipt](../examples/kilobyte_workflow-check.json).

## 2. Core construction

Key generation draws one independent 32-byte random seed for each chain. For base `w`, its endpoint is `SHA256` applied `w` times to the seed. The public key is the SHA-256 hash of a versioned, profile-specific domain and all ordered endpoints.

The signer fixes the message bytes and then draws a fresh 32-byte nonce. The message digest covers the versioned message domain, profile, trusted public key, nonce, an eight-byte little-endian message length and the message itself. This order and the fresh nonce are part of the construction, not optional compression fields.

Interpret the 256-bit digest as a little-endian integer, split it into base-`w` digits, and append the fixed-width base-`w` encoding of the checksum:

`checksum = sum(w - 1 - digit for digit in message_digits)`

For each digit `d`, the signature releases the chain value after `d + 1` hashes. The verifier hashes it another `w - 1 - d` times and reconstructs the endpoint commitment. A zero digit therefore does not deliberately publish a raw secret seed.

The checksum prevents a different digest from having only greater or equal digits across both message and checksum fields. That is what prevents a holder of a signature from simply advancing every necessary chain forward to sign a different message. This algebraic property is one part of the security argument. The full argument also needs the hash assumptions, nonce timing, commitment binding and one-use condition described in [HS1 security](HS1_SECURITY.md).

## 3. One-use signing

```python
import hashsync_ots as ots
from hashsync_ots_state import Store

secret, public_key = ots.keygen(b=4)
message = b"Complete application instruction"
with Store("hs1-signing.sqlite3", b=4) as store:
    signature = store.sign_once(secret, message)

assert ots.verify(public_key, message, signature, b=4)
assert ots.verify(public_key, message, bytes(bytearray(signature)), b=4)
assert not ots.verify(public_key, message + b" changed", signature, b=4)
```

`Store.sign_once` snapshots its inputs and computes the key identity before reserving it. Its SQLite connection must be idle and use autocommit. The reservation commits before signature computation begins. A later computation error or process interruption therefore consumes the key rather than making it available for another signature.

Reopening the same database preserves that reservation. The registry contains public-key identifiers and message digests, not raw signing keys. The caller remains responsible for protected secret storage. Restoring an old database or copying both a database and key storage can bypass local one-use history; deployment needs controls for that threat.

The pure `hashsync_ots.sign` function has no registry and must be used only where the caller enforces one-use. Its public API does not accept a caller-selected signature nonce. `_sign_test_only` exists solely to reproduce fixed test vectors and must not be used by applications.

Choose the profile before creating the key. Do not truncate a key from one profile, reuse a seed array for a second signature, or treat two parameter choices as permission to reuse the same secret material. `keygen` draws independent seeds for each newly generated key.

## 4. Compile a fixed-key verifier

```python
from hashsync_ots_script import compile_ots_verifier, run_ots_verify

script, statistics = compile_ots_verifier(public_key, b=4)
accepted, execution_detail = run_ots_verify(script, message, signature)
assert accepted
```

The fixed-key verifier consumes `[message, signature]` and leaves a single true stack item. Its trusted public key is embedded in the locking program. It derives the message digest and checksum inside Script; supplied digit vectors or chain lengths are not trusted.

The verifier continues each chain using binary-controlled blocks containing ordinary SHA-256 opcodes. For example, a remaining count of 11 activates blocks of one, two and eight hashes. The emitted program is ordinary bytecode using the existing interpreter's enabled operations. It does not introduce a new signature opcode or an elliptic-curve helper.

`compile_ots_verifier(None, b=...)` is an explicitly diagnostic dynamic-key form. It consumes `[message, signature, public_key]`. Alone it does not establish that the supplied key is an authorised owner's key. The rolling wrapper below first checks the key's membership under a trusted root, then uses this dynamic form.

## 5. Merkle roots and signed successors

`hashsync_ots_state.leaf` binds an operational public key, policy and profile. `tree` builds a binary tree from a nonempty power-of-two list of leaf hashes. `proof` returns ordered `(direction, sibling)` pairs. A sibling is 32 bytes and a direction is exactly integer zero or one; booleans and alternate encodings are rejected.

An `Event` fixes these public fields:

- Asset identifier and 32-byte prior application reference.
- Current 32-byte root and signing public key.
- Application policy, next 32-byte root and action bytes.
- Merkle membership path, signature and fixed profile.

The signed message includes every authorisation field. It uses explicit lengths for variable-sized asset, policy and action values and fixed widths for keys, roots and references. The path authenticates membership in the already signed current root. An event reference is a domain-separated SHA-256 hash of the canonical message. It is an application identifier; it is not asserted to be a native transaction ID.

`compile_transition(root, asset, prior, depth, b=4)` fixes the trusted current root, asset, prior reference and path depth. Its unlocking stack is:

```python
[policy, next_root, action, packed_path, signature, public_key]
```

The prior reference and current root are already in the program, so they are not duplicated in the unlocking stack. Each packed path entry is one direction byte and one 32-byte sibling. The program checks membership, reconstructs the canonical signed message and invokes the hash-only verifier.

`Store.register` establishes a trusted initial local head. `Store.accept(event, policy_check)` requires a pure policy predicate, validates membership and signature, and atomically records the successor. It returns `(True, event_reference)` for new acceptance and `(False, event_reference)` for an exact replay. A replay of an older accepted event does not move the head backwards. Competing successors fail after one successor is accepted locally.

Policy predicates must not send payments, write external data or cause other side effects: they execute before the final signature and state checks. Local first-seen acceptance is not a claim that the database establishes network-wide consensus.

## 6. Identity stays off-chain

An independently trusted offline authority can certify an independently generated operational Merkle root. Each certificate consumes a fresh one-use issuer key; a private issuer Merkle tree supports multiple certificates without reusing a signing key.

`issue_identity` binds the authority root, authorised issuer key, private credential reference, 32-byte relationship nonce, operational root, policy, validity interval and profile. Its output is a private `Certificate`. The signature, authority root, credential reference and relationship nonce are not inserted into public `Event` messages or witnesses.

`verify_identity` requires the relying party to supply all expected context independently: `trusted_authority_root`, `expected_credential_ref`, `expected_operational_root`, `expected_policy`, `expected_relationship_nonce`, `now` and the profile. Reading expected values from an untrusted certificate would defeat that trust check. Validity is inclusive at `not_before` and exclusive at `not_after`.

The certificate proves a relationship to the pinned authority root under the signature assumptions. Identity evidence, revocation and authority replacement are application responsibilities. Keeping a common identity marker out of the public format does not prove anonymity against transaction graphs, timing or later disclosure.

## 7. Exact on-chain accounting

The runnable example serializes one synthetic input and one successor output. Its application has a one-level Merkle proof and a ten-byte action. Both profiles use the same public fields.

| Serialized item | HS1-4 | HS1-9 |
|---|---:|---:|
| Signature | 2,176 B | 1,024 B |
| Other input fields and all Script push prefixes | 129 B | 129 B |
| Complete unlocking script | 2,305 B | 1,153 B |
| New successor locking script | 5,413 B | 19,738 B |
| Version, counts, outpoint, sequence, value, lengths and locktime | 64 B | 64 B |
| **Raw transaction layout** | **7,782 B** | **20,955 B** |

The signature uses a three-byte `OP_PUSHDATA2` prefix, which is counted above. Each script length uses a three-byte CompactSize prefix. The previous locking script is already present in the output being spent and is not repeated in the new transaction. The table counts the new successor's locking script. The signed message is reconstructed by the verifier rather than serialized a second time.

These are raw bytes, not hexadecimal character counts. The example's outpoint is synthetic. It makes no network calls, spends no coins and does not establish native transaction validity. Native output binding remains an open implementation requirement.

## 8. Reproduction and boundaries

Run the commands in the [README](../README.md#reproduce-the-new-checks). The tests include independent known vectors, reference/Script agreement, every chain position and nonce mutation, canonical digest/checksum encoding, changed messages, trusted-key substitution, malformed witness fields, durable reservations, policy checks, two-event progression, replay and private certificate contexts. Optimised Python mode is also tested for the Script and state suites.

The final example prints only public measurements and check outcomes. Its temporary database is removed when the run ends. [The receipt](../examples/kilobyte_workflow-check.json) records the measured layout; [the security argument](HS1_SECURITY.md) states the assumptions and open proof obligations.

This is a functioning compact application-signature implementation. Production BSV interpreter validation, native output binding, an independently checked concrete quantum-security reduction and rollback-resistant deployed key storage are unfinished. The older megabyte SLVS modules remain solely as a separately documented research baseline.
