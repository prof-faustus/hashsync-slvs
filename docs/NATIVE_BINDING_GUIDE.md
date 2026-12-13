# Native HS1 transaction authorisation

The native path requires **HS1 policy authorisation and both native transaction-binding checks in the same Script execution**. No EC signature supplied by the spender can replace HS1. The program constructs its two public-parameter EC checks from the preimage authenticated by HS1.

The compiler is `hashsync_native.compile_native_policy`. Existing `compile_policy` and `ApplicationStore` retain their earlier application-enforced semantics; they are not silently upgraded. Funding must use the new native locking script to obtain the new enforcement.

## Workflow

1. Construct the owner policy with fresh HS1 keys. AND, OR, thresholds, hash conditions and oracle attestations retain their existing meanings.
2. Compile it with a fixed 32-byte network domain and place that script in the funding output.
3. Record the resulting funding outpoint and amount in a `NativeCoin` with the same policy and domain.
4. Construct the intended unsigned transaction.
5. Call `native_spend_message(transaction, input_index, coin)`. This builds the canonical native preimage and rejects either exceptional zero helper scalar **before** one-use signing.
6. Ask the existing wallet to `sign_once` that exact message for each required owner key. Oracle witnesses continue to attest their separately defined event/outcome message.
7. Call `attach_native_witness` with the already produced witnesses. Serialisation never re-signs a key.
8. Validate the complete input in the actual target interpreter. Normal node checks for available UTXOs, value conservation, fees, finality and transaction admission still apply.

Example using an existing hierarchical wallet and its allocated path:

```python
from hashsync_application import OutPoint, TxInput, TxOutput, Transaction
from hashsync_policy import Key, leaf_id
from hashsync_native import (
    NativeCoin, compile_native_policy, native_spend_message,
    attach_native_witness,
)

owner = Key(wallet.public_key(path), wallet.b)
funding_script, statistics = compile_native_policy(owner, network_domain)
# After funding_script is funded, use its actual wire-order transaction ID,
# output index and value. Those observations are supplied by the application.
coin = NativeCoin(OutPoint(funding_txid, output_index), value, owner, network_domain)
transaction = Transaction(
    version=2,
    inputs=(TxInput(coin.outpoint),),
    outputs=(TxOutput(recipient_value, recipient_script),),
)
message = native_spend_message(transaction, 0, coin)
signature = wallet.sign_once(path, message)
signed_transaction = attach_native_witness(
    transaction, 0, coin, {leaf_id(owner): signature},
)
raw_transaction = signed_transaction.serialize()
```

The native format is a 310-byte message: versioned domain, fixed network domain, fixed policy ID and a 227-byte native preimage. The preimage covers all ordered input outpoints and sequences, current input amount and outpoint, all output values and scripts, version and locktime. Its `scriptCode` is the fixed 70-byte suffix after one code separator. Both native checks use `SIGHASH_ALL | SIGHASH_FORKID` (`0x41`) and the same suffix.

## Contract predicates

`After` reads locktime and the current input sequence from the native preimage. It enforces the minimum, the height/time category and a non-final input sequence. The node's transaction finality rules establish when such a transaction may be included; this Script does not receive a claimed wall-clock time.

`Outputs` preserves the existing `outputs_commitment` semantics. Its witness carries concatenated output serialisations plus a four-byte count. Script checks SHA256d of the serialisations against native `hashOutputs`, encodes the count canonically as CompactSize and recomputes the existing application commitment. A satisfied fixed Outputs commitment constrains the count and serialisations; the native hash comparison connects those serialisations to actual payouts. The count is not separately exposed as an independently authenticated native field.

The explicit policy remains visible. This change provides neither signature aggregation nor hidden-branch privacy. Each allowed authorisation path continues to require an HS1 owner key; a hash preimage, oracle statement or public helper alone is insufficient.

## Cost and boundaries

The original HS1 signature lengths remain **2,176 bytes for b=4** and **1,024 bytes for b=9**. The two EC signatures are constructed during execution and do not add two DER signatures to the unlocking witness. The binding program and fixed public parameters reside in the funding locking script.

Exact complete-transaction size depends on the recipient and successor scripts, input count and contract witnesses. An illustrative one-input transaction paying a one-byte `OP_TRUE` output is only a measurement fixture, not a production recipient template. A transaction creating a new native HS1 successor must also pay for that successor's locking script. Published measurements must distinguish those cases.

Native checks establish equality of SHA256d digest scalars modulo the secp256k1 group order. The public-parameter algebra does not rely on discrete-log secrecy, but the full scheme still depends on HS1 and relevant hash assumptions. Its formal scope is in [the proof note](NATIVE_BINDING_PROOF.md).

Unlocking-script bytes are excluded from the native sighash. Consequently this change does not fix raw transaction identifiers for channels or presigned descendants. That remains recommendation six. Durable one-use state, cross-role key guards, broader concrete bounds and independent review remain separately tracked recommendations.

The native harness executes the unmodified upstream interpreter and transaction checker under explicit Genesis/Chronicle and consensus/policy configurations. It does not run a live node, establish funding provenance, broadcast transactions or certify which flags a particular deployed miner uses. See [native validation instructions](../native_validation/README.md) and its recorded results.
