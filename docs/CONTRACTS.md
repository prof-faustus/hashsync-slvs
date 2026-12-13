# Hierarchical keys and explicit HS1 contracts

This extension connects private hierarchical key allocation, one-use signing,
Boolean authorisation, explicit contract conditions, local Script verification
and an observed-transaction application adapter. The HS1 signature format is
unchanged: HS1-4 uses 2,176 bytes and HS1-9 uses 1,024 bytes per signature.

The application adapter reconstructs authorisation from the transaction it
actually parses. The emitted Script still verifies a supplied message; native
consensus binding of that message to the executing transaction remains open.
The distinction is explained under [Validation boundary](#validation-boundary).

## Components

| Module | Responsibility |
|---|---|
| [hashsync_wallet.py](../hashsync_wallet.py) | Private deterministic hierarchy, path allocation and durable one-use signing |
| [hashsync_policy.py](../hashsync_policy.py) | Canonical policies, conditions and reference verification |
| [hashsync_policy_script.py](../hashsync_policy_script.py) | Ordinary-opcode compilation and local execution |
| [hashsync_application.py](../hashsync_application.py) | Raw transaction parsing, effect-bound messages and atomic local output acceptance |

## Private hierarchy and exact signature recovery

`scope_for` independently frames network, contract, output-allocation and purpose
fields. Paths are nonempty tuples of unsigned 32-bit indexes. HMAC-SHA256 domains
separate profiles, hierarchy children and individual signature-chain seeds.
Different scopes or paths produce different operational keys under the stated
pseudorandomness assumption. No master fingerprint or derivation path is added
to the signature.

An output-allocation identifier can be chosen before funding. Deriving the key
from the final funding transaction ID would generally be circular because that
transaction already contains the locking script. The actual funding outpoint is
bound later by the spending message.

```python
import hashlib
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory
import hashsync_ots as ots
from hashsync_wallet import Wallet, scope_for

network = hashlib.sha256(b"HS1 local demonstration network").digest()
allocation = secrets.token_bytes(32)
scope = scope_for(network=network, contract=b"purchase-17",
                  output=allocation, purpose=b"owner-authorisation")
master_seed = secrets.token_bytes(32)
message = b"Complete canonical authorisation fixed before signing"

with TemporaryDirectory() as directory:
    database = Path(directory) / "signer.sqlite3"
    with Wallet(database, master_seed, scope, b=4) as wallet:
        path = wallet.allocate(prefix=(7,))
        public_key = wallet.public_key(path)
        signature = wallet.sign_once(path, message)
    with Wallet(database, master_seed, scope, b=4) as wallet:
        copied_signature = wallet.recover_signature(path, message)
    assert copied_signature == signature
    assert ots.verify(public_key, message, copied_signature, b=4)
```

`sign_once` commits consumption before computing the signature, then persists
the exact completed signature before returning it. Calling `sign_once` again
fails even for the same message. `recover_signature` retrieves and verifies
the saved bytes; it never generates a new nonce or signature. An interruption
before persistence can leave a consumed key without a recoverable signature.

Concurrent connections sharing the database serialize allocation and signing
reservations. The database is bound to its seed fingerprint, scope and profile.
It contains private context and signed messages, but no master or signing seeds.
Use high-entropy seeds and protect both seed and database. Seed restoration alone
does not restore consumption history. Database rollback, copying the hierarchy
or bypassing `Wallet` can defeat local one-use enforcement.

This is private hierarchical derivation, not public-child derivation from an
extended public key. It adds conditional HMAC pseudorandomness requirements to
the existing [HS1 security assumptions](HS1_SECURITY.md); it does not establish
a new concrete quantum-security bound.

## Independent output authority

An output requiring `A1 AND B1` uses those two operational public keys. A second
output has its own keys and conditions, such as `A2 AND B2`. Copying the first
output's signatures does not satisfy the second output's checks. The same people
may control both sets of keys; the keys and their authorisations are separate.

`ApplicationStore` refuses to register an owner public key already assigned to
another output in that local registry. An oracle key is treated differently:
the same already-generated event attestation can legitimately be verified by
several independently authorised contracts.

Separate outputs are independently spendable. For alternatives over the same
funds, use alternative policy branches for the same registered outpoint. Local
acceptance consumes that outpoint atomically. The registry is not a network
consensus mechanism.

Allocate fresh keys to competing off-chain authorisations and channel updates.
Only one eventual confirmed spend does not make multiple signatures under one
one-use key safe.

## Policies and witness encoding

| Node | Required condition |
|---|---|
| `Key(public_key, b=4)` | Valid HS1 signature over the complete spending message |
| `All((...))` | Every child succeeds |
| `Any((...))` | At least one child succeeds |
| `Threshold(k, (key_nodes...))` | At least `k` distinct authorised keys succeed |
| `HashLock(digest)` | Supplied preimage has the committed SHA-256 digest |
| `Oracle(public_key, event, outcome, b=4)` | Valid attestation for the exact event and outcome |
| `After(minimum_locktime)` | Signed locktime reaches the minimum, has the same height/time kind, and the current input sequence enables locktime |
| `Outputs(digest)` | Signed output-vector commitment equals the pinned value |

Every successful path must contain a `Key` signing the spending message.
Hash preimages, oracle attestations, time conditions and payout commitments are
additional requirements; none supplies bearer spending authority by itself.
Thresholds count distinct keys, not independently established human identities.
Duplicate keys across policy roles are rejected.

`encode` and `decode` provide bounded canonical encodings. AND, OR and threshold
children are sorted, so reordering them preserves the commitment. Witnesses are
an exact dictionary from `leaf_id(node)` to raw signature or preimage bytes.
`After` and `Outputs` consume no witness slot. In canonical leaf order, an absent
slot is empty and a present slot is `0x01 || payload`; an empty valid preimage
therefore remains distinguishable from absence. Unknown witnesses fail.

Every supplied witness is checked, including a malformed signature in an
otherwise unnecessary OR arm. Omit an unused witness rather than supplying
arbitrary bytes. The compiler derives Boolean results itself and pins the
authorised public keys.

For example, two independent signers can build an AND policy as follows. Each
`Wallet` has its own private seed, database and allocated path:

```python
from hashsync_policy import Key, All, leaf_id, verify
from hashsync_policy_script import compile_policy, policy_witness, run_policy

def jointly_authorise(wallet_a, path_a, wallet_b, path_b, message):
    a = Key(wallet_a.public_key(path_a), wallet_a.b)
    b = Key(wallet_b.public_key(path_b), wallet_b.b)
    policy = All((a, b))
    witnesses = {
        leaf_id(a): wallet_a.sign_once(path_a, message),
        leaf_id(b): wallet_b.sign_once(path_b, message),
    }
    program, statistics = compile_policy(policy)
    assert verify(policy, message, witnesses)
    assert run_policy(program, policy_witness(policy, message, witnesses))[0]
    return policy, witnesses, statistics
```

For transaction use, establish the policy and trusted funding output first and
obtain `message` from `spend_message`; do not sign an informal payment label.

## Conditional payments and oracle settlement

A payment/refund policy can combine `Any` with two `All` branches. The fulfilment
branch requires the recipient's fresh `Key`, a `HashLock` and the intended
`Outputs` commitment. The refund branch requires a different fresh `Key`,
`After` and its own `Outputs` commitment. Disclosing the fulfilment preimage
does not provide the recipient signature or authorise a different payout.

`After` checks the signed transaction's `nLockTime` and the current input's
`nSequence`. It does not read a clock. The application additionally checks
transaction finality against explicit trusted candidate height or median time.
Refund availability does not automatically disable a fulfilment branch; their
competition must be part of the specified contract.

For oracle settlement, sign `oracle_message(event, outcome)` once with a fresh
oracle key. Copy that exact attestation to contracts requiring the same fact.
Each contract still requires its own owner signature and can pin its payout
using `Outputs(outputs_commitment(expected_outputs))`. Event or outcome
substitution fails verification. The oracle's statement remains an external
claim; signature verification does not establish its truth.

These are explicit conditional contracts. They do not implement adaptor-secret
extraction, point tweaks across payment hops, signature aggregation or concealed
scriptless settlement. The compiled program contains its complete explicit
policy, including unused OR branches. It does not hide those branches merely
because the witness omits their signatures. Existing Merkle-authorised keys and
root rotation remain available through [the HS1 state layer](HS1_GUIDE.md).
Private identity certificates remain separate from public authorisation; public
transaction graphs and disclosed conditions remain observable.

## Observed transaction workflow

1. Define policies and construct `Coin(outpoint, value, policy)` from trusted
   funding evidence. Outpoint transaction IDs use wire-order bytes.
2. Import each funding output with
   `ApplicationStore.register(coin, observed_locking_script=...)`. This checks
   script equality; the caller establishes the output's existence/provenance.
3. Construct `Transaction`, `TxInput` and `TxOutput` objects. Pin any required
   payout vector with `outputs_commitment` before signing.
4. Call `spend_message(transaction, input_index, coin, network)`, then obtain
   each required one-use signature and conditional witness.
5. Call `attach_witness` for each input. It attaches existing signatures without
   signing again. The effect commitment excludes unlocking scripts to avoid
   self-reference while covering ordered inputs, sequences, outputs and locktime.
6. Call `ApplicationStore.accept(raw, context=ChainContext(...),
   successor_policies={...})`. It parses canonical bytes, validates every input
   and atomically consumes inputs/registers the selected successor outputs.

The 234-byte spending envelope commits to network, input position, outpoint,
registered value, parent script, policy, transaction effects, payout vector,
locktime and current sequence. The adapter rebuilds it from observed bytes and
rejects a different supplied envelope. Changed recipients, amounts, input order,
successor scripts or timing fields therefore change the authorised message.

Exact accepted replay is idempotent. A competing spend of the same registered
outpoint fails; an independently funded output remains available. Alternate
witness encodings for already-accepted effects are not silently accepted as a
new transaction. Local resource caps are application choices, not assertions
about BSV consensus limits.

Run [the integrated workflow](../examples/contracts_workflow.py) for the complete
synthetic-funding demonstration and consult its [measurement receipt](../examples/contracts_workflow-check.json)
for actual serialized sizes. Signature bytes, unlocking bytes, compiled-policy
bytes and complete transaction bytes are separate measurements. An OR policy
can omit an unused signature while its explicit verifier still contains both
branches. The smaller HS1-9 signature retains the longer-chain verifier tradeoff.

## Validation boundary

The application validates real serialized transaction fields against registered
funding data. That establishes binding **inside this application validator**.
The emitted Script alone cannot see whether its supplied envelope describes the
transaction currently executing it. Native output binding and production-node
validation remain necessary before claiming native-coin custody.

Tests exercise reference/bytecode agreement, independent-output isolation,
canonical parsing, output substitution, oracle contexts, locktime boundaries,
one-use persistence and atomic acceptance. They do not establish network
consensus, deployed anti-rollback hardware or cryptographic security proofs.

## Hierarchical identity issuance and transaction-ID boundary

`hashsync_identity_wallet.issue_identity(wallet, path, ...)` uses an offline
hierarchical issuer key while preserving the existing private `Certificate` and
`verify_identity` formats. It checks certificate framing and membership before
consuming the issuer path. The integrated workflow privately binds two independent
operational keys through a Merkle root; it does not publish the certificate,
authority root or relationship nonce. The wallet can recover its exact saved
certificate signature without generating another signature.

The independent attack suite also demonstrates that removing redundant valid
OR witnesses can change the raw transaction ID while leaving all signed effects
and payouts unchanged. A later variant is rejected after local acceptance, but
this is local history rather than network non-malleability. Do not infer that
pre-signed descendants referencing the original raw transaction ID are safe, or
that the current application constitutes a completed off-chain channel protocol.
