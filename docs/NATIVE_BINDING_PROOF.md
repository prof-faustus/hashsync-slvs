# Two-check native transaction binding: construction and conditional proof

## Scope and status

This document specifies the public-parameter native transaction-binding mechanism evaluated for recommendation 1. The user authorised evaluating an ECDSA operation as an additional, simultaneous requirement while retaining mandatory hash-based authorisation.

The acceptance condition is an **AND**: HS1 authorisation and both native binding checks must pass for the same transaction description. There is no ECDSA-only alternative spend path. The two elliptic-curve helper scalar values are public constants, not additional secret signing keys.

The algebra below establishes a conditional construction. This document alone does not establish that its compiler is correct, that a production BSV node has accepted its bytecode, or that the complete system has a particular post-quantum security level. Native-interpreter results and implementation status must be reported separately against the tested revision.

Only recommendation 1 is addressed here.

## Constants and notation

Use the secp256k1 group, with generator `G`, prime group order `n`, and prime field modulus `p`:

```text
p = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
r = 79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798

Q1 = G
   = 0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798

Q2 = 2G
   = 02C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5
```

The public-key encodings are compressed. The scalar `r` is the field coordinate `x(G)`, which is already less than `n`.

The following facts are used explicitly:

- `G` has order `n`, and `n` is an odd prime.
- `0 < r < n`.
- `r + n > p`.
- `2r` is nonzero modulo `n`.

Consequently, a curve point whose x-coordinate reduces to `r` modulo `n` must have field coordinate exactly `r`. The points with this coordinate are precisely `G` and `-G`; a second field coordinate `r + n` is outside the field.

Let `P` be the supplied native transaction-signature preimage. `SHA256d` means SHA-256 applied twice. Digest bytes are interpreted as an unsigned **big-endian** integer for the ECDSA message scalar:

```text
z = BEInt(SHA256d(P)) mod n
```

This interpretation is independent of the little-endian Script-number representation used elsewhere in HS1. A compiler must implement that conversion explicitly and preserve all digest bits.

## Simultaneous authorisation

For the direct construction, HS1 signs the complete byte string `P`. Its existing message-domain separation and message-length framing remain part of HS1 verification. If an application instead signs an envelope `M`, the locking program must establish the exact, unambiguous relation between `M` and `P`; the existence of an application-side relation is insufficient.

Compute:

```text
t1 = (z + r) mod n
t2 = (z + 2r) mod n
```

Reject if either `t1` or `t2` is zero. Otherwise normalise:

```text
s1 = min(t1, n - t1)
s2 = min(t2, n - t2)
```

The native helper signatures are the strict canonical DER encodings of `(r, s1)` and `(r, s2)`, each followed by the fixed signature-hash byte `0x41` (`SIGHASH_ALL | SIGHASH_FORKID`).

The locking program must **construct these signatures from `z`, or enforce exact equality with those computed encodings**. Both public keys, `r`, and the hash type must be fixed by the program. Accepting two unconstrained ECDSA signatures supplied by the spender would not implement this construction: the helper scalar keys are public and confer no ownership authority.

The complete condition is:

```text
HS1Verify(owner_key, P, hs1_signature)
AND NativeCheckSig(Q1, DER(r, s1) || 0x41)
AND NativeCheckSig(Q2, DER(r, s2) || 0x41)
```

Any additional policy constraints are also conjunctive requirements. Every successful control-flow path must require HS1 and both native checks. A failed check must terminate the spend; an alternative branch cannot bypass it.

## Algebraic binding theorem

Assume the native checks use the same actual transaction-signature digest. Let `z'` be the native digest interpreted as an ECDSA scalar modulo `n`.

For helper `i`, where `i` is 1 or 2, the ECDSA verification point is:

```text
Ri = si^(-1) * (z'G + rQi)
   = si^(-1) * (z' + i*r)G
```

The inverse exists because a zero `ti`, and therefore a zero `si`, is rejected.

An accepted native verification has `x(Ri) mod n = r`. By the constant properties above, this forces `Ri` to be either `G` or `-G`. It follows that:

```text
z' + i*r = ±si = ±(z + i*r)  (mod n)
```

The final equality includes low-S normalisation: replacing `ti` by `n - ti` only exchanges the two signs already considered.

For check one, acceptance therefore implies:

```text
z' = z  OR  z' = -z - 2r  (mod n)
```

For check two, acceptance implies:

```text
z' = z  OR  z' = -z - 4r  (mod n)
```

Suppose both checks accept but `z' != z` modulo `n`. Both reflected alternatives must then hold, giving `2r = 0` modulo `n`, contrary to the fixed constant. Therefore:

```text
Both native checks accept  =>  z' = z  (mod n).
```

Conversely, if `z' = z` and both `ti` are nonzero, each verification point is `G` or `-G`, so both native equations pass. Correct DER encoding and the applicable interpreter flags remain separate execution requirements.

A single helper equation has a reflected-scalar alternative. The second equation removes that ambiguity. This theorem therefore applies to the conjunction, not to either check in isolation.

## What equality establishes

The theorem establishes equality of **reduced native digest scalars**:

```text
F(P) = BEInt(SHA256d(P)) mod n
```

It does not establish unconditional equality of arbitrary 256-bit digest byte strings. Since `n < 2^256`, distinct digest integers can share a residue. This is an explicit part of the binding function, not an omitted edge case.

Connecting the accepted description to the actual transaction additionally depends on the relevant collision or second-preimage resistance of `F`, the transaction subhashes, and the security of HS1. Which property is required depends on the attack model, including whether the adversary can arrange a signed description before its signature is issued.

The algebra does not assume elliptic-curve discrete-log hardness: the helper scalar values 1 and 2 are already public. Efficiently finding discrete logarithms supplies no new freedom in equations whose keys, `r`, and `s` are constrained by the program. The argument does assume correct execution of the curve arithmetic and correct parsing of the fixed keys and signatures.

This separation does not prove that HS1, the transaction hash composition, or the complete implementation is unconditionally quantum-proof. A claimed security level must account for their own assumptions and the applicable classical or quantum query model.

## Exact native coverage

This construction fixes hash type `0x41`, uses a FORKID-enabled interpreter configuration, and does not set the Chronicle hash-mode bit. For the pinned source, that selects `SignatureHashBIP143`.

Its canonical preimage fields, in order, are:

| Field | Encoding and coverage |
|---|---|
| Transaction version | Four bytes in native little-endian serialisation |
| `hashPrevouts` | SHA256d of every input outpoint in transaction order |
| `hashSequence` | SHA256d of every input sequence in transaction order |
| Current outpoint | The executing input's 32-byte transaction identifier and four-byte output index in native serialisation |
| `scriptCode` | Canonical CompactSize length followed by the exact script bytes used by both native checks |
| Current spent amount | Eight-byte native little-endian serialisation of the executing input's spent amount |
| Current input sequence | Four bytes in native little-endian serialisation |
| `hashOutputs` | SHA256d of all outputs in transaction order, including each value and length-framed locking script |
| Transaction locktime | Four bytes in native little-endian serialisation |
| Hash type | Four-byte little-endian `0x00000041`, although the signature carries the one-byte suffix `0x41` |

This covers every output and its order, all input outpoints and sequences, and the listed current-input context. It does **not** sign every byte of the raw transaction: unlocking scripts are excluded, and the other inputs' spent amounts are not individually included. A raw transaction identifier is therefore not interchangeable with this authorisation digest.

The helpers must not accept `SIGHASH_NONE`, `SIGHASH_SINGLE`, `SIGHASH_ANYONECANPAY`, or an unanalysed Chronicle hash-mode combination. Allowing a spender-selected hash type would change the theorem's transaction-coverage premise.

## Canonical framing and Script boundary

The native hash checks and HS1 must use the same exact preimage bytes. Implementations must preserve the following conditions:

1. Serialise fields in the native order, with the native widths and endianness. Parse variable-length fields with canonical CompactSize rules and exact bounds. Reject truncation, overflow, unexpected trailing bytes and ambiguous alternate representations when decoding the preimage or an enclosing format.
2. Use the exact `scriptCode` that the actual interpreter passes to both signature checks. A compiler may use a shared suffix after an executed `OP_CODESEPARATOR`; it must not execute another separator between the two checks. The stored output script and compiler-generated suffix must agree.
3. Execute the helper checks in the locking program. The inspected Chronicle handling of checks inside an unlocking script changes the `scriptCode` construction and is outside this construction.
4. Preserve the fixed FORKID hash type. Under that mode, the inspected interpreter does not apply the legacy signature-removal transformation to `scriptCode`.
5. Use strict DER positive-integer encoding and low-S values. Integer widths can vary. The DER representation of a positive scalar is not always a fixed 32-byte string, and unnecessary leading zeroes are invalid.
6. Check every ownership key, policy commitment and message-format discriminator at its intended boundary. An externally supplied key or envelope must not silently replace a value committed by the locking program.
7. If the program verifies a complete preimage without parsing it, its hash binding remains conditional on the hash assumptions above. A signing interface that displays parsed fields must still reject ambiguous encodings and ensure that what it displays is exactly what it authorises.

These conditions establish the intended composition; none is supplied merely by naming the components an AND policy.

## Exceptional zero handling

The two invalid scalar residues are:

```text
z = -r   (mod n)
z = -2r  (mod n)
```

They are distinct. At either residue, one helper signature would have `s = 0` and cannot verify. The construction must fail explicitly rather than emitting a malformed signature or bypassing a helper.

The transaction builder should detect this condition before consuming the one-time HS1 signing state. If a different authorised transaction is prepared, the user-approved transaction contents and its signature must remain consistent. The implementation must not silently change a recipient, amount or other authorised field, and it must not issue a second signature under an already-consumed one-time key to work around the condition.

## Required validation before recommendation 1 is complete

The proof and the implemented program are separate obligations. Completion requires a pinned implementation and actual target-interpreter evidence that:

- The intended authorisation satisfies HS1 and both native equations together.
- The compiler enforces the computed signatures, constants, fixed hash type and shared native context described above.
- Canonical byte conversion, DER encoding, low-S handling and zero-scalar handling agree with the mathematical construction.
- Required transaction fields receive the documented coverage, and inconsistent authorisation is rejected.
- The tested UTXO era, transaction version, execution flags, interpreter build and resource limits are recorded.
- Measured byte sizes and execution costs correspond to that tested revision.

No production-node result or security certification is asserted by this document.

## Primary source references

Source semantics were checked against official upstream commit `6504a3aff65ba97c0f6c80962b033e35ecbfed4b`. Pinning source does not establish its deployment or network activation state.

- [Interpreter implementation](https://github.com/bitcoin-sv/bitcoin-sv/blob/6504a3aff65ba97c0f6c80962b033e35ecbfed4b/src/script/interpreter.cpp): `SignatureHashBIP143`, `SignatureHash`, `TransactionSignatureChecker::CheckSig`, the `OP_CHECKSIG` family, `CleanupScriptCode`, and `CheckSignatureEncoding`.
- [Interpreter checker interface](https://github.com/bitcoin-sv/bitcoin-sv/blob/6504a3aff65ba97c0f6c80962b033e35ecbfed4b/src/script/interpreter.h).
- [Signature-hash flags and serialisation](https://github.com/bitcoin-sv/bitcoin-sv/blob/6504a3aff65ba97c0f6c80962b033e35ecbfed4b/src/script/sighashtype.h).
- [Script execution flags](https://github.com/bitcoin-sv/bitcoin-sv/blob/6504a3aff65ba97c0f6c80962b033e35ecbfed4b/src/script/script_flags.h).
- [Recorded source provenance](../validation/native-context-source.json).

This construction is analysed directly here. No claim of historical novelty, external review, or equivalence to a separately published signature scheme is made.
