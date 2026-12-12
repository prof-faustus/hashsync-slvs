# Cryptographic red-team review

Reviewed baseline: Git commit `195d9821732bd7d19faa453c0f7bda81409cba37`.

Scope: `seedlock.py`, `compact.py`, `SECURITY.md`, `SECURITY-C2.md` and relevant test coverage. No external research or searches were used. This review did not change the construction. It separates an exact implementation/model discrepancy from attacks not demonstrated.

## Result

I did not find or execute a practical forgery against the 512-round reference profile, or a method that recovers its 40-byte secret from an ordinary published signature. That is a limited negative result, not a security proof. I did establish a concrete structural mismatch between the long hash expansion used in the implementation and the independent, long-output random oracle used in the quantitative security discussion. The mismatch affects both profiles and matters to C2's view-commitment estimate in particular.

## C-01: suffix-counter expansion has a 256-bit shared intermediate state

**Classification:** confirmed structural/model defect; high importance for quantitative security claims. No practical full-profile forgery was executed.

`seedlock.py:50–52` implements

`H(d,x,n) = SHA256(d || x || LE32(0)) || SHA256(d || x || LE32(1)) || ...`, truncated to `n` bytes.

For a multi-block input, every component processes exactly the same complete SHA-256 blocks before it reaches the counter. Write `d || x = B || t`, where `B` contains complete 64-byte blocks. Let `s(B)` be the ordinary 256-bit SHA-256 chaining state after `B`. For fixed input length and fixed tail `t`, the entire expanded output is a deterministic function of **only that 256-bit state**:

`H(d,x,n) = G(s(B), t, length, n)`.

An intermediate-state collision between equal-length prefixes with an equal remaining suffix propagates to all counters simultaneously. Appending more 32-byte digests does not remove this bottleneck.

The executable check `crypto_hash_expansion.py` independently implements SHA-256 compression and continuation, checks it against `hashlib.sha256` at twelve boundary lengths, and checks the exact factorisation against the actual `H` function. It records:

| Use | Nominal output | Shared complete prefix | Remaining fixed tail |
|---|---:|---:|---:|
| C2 view commitment | 512 bits | 4,800 bytes | 9 bytes |
| Merkle internal node | 512 bits | 128 bytes | 9 bytes |
| Example long challenge input | 1,024 bits | 16,384 bytes | 9 bytes |

For C2, all views have the required 4,800-byte length. Restricting candidate views to the same final nine bytes gives a valid, large input subdomain for which the alleged 512-bit commitment factors through 256 bits. Consequently, the generic 170.7 exponent discussed for an ideal 512-bit random-function collision in `SECURITY-C2.md:21` is not an appropriate estimate for this concrete mapping. A 256-bit internal-state collision target is sufficient to collide the complete commitment. Under the corresponding generic quantum collision-search model, the exponent would be about 85.3, before costs and constraints; that is **not** a complete signature-forgery attack or proof of its cost.

For the challenge, this also gives a concrete route to a signature forgery **if** an appropriate second preimage is found. Choose a 135-byte message. The prefix `D_CHALLENGE || public_key || nonce || LE64(135) || message` has exactly 256 bytes. A distinct 135-byte message with the same intermediate SHA-256 state leaves the complete remaining transcript and every counter output unchanged. The existing signature then verifies on the changed message. The test checks the exact continuation identity, but does not find such a second preimage. The signer-generated nonce prevents treating an ordinary precomputed message collision as this attack. The generic second-preimage target is 256 bits, corresponding to a roughly `2^128` quantum search scale under the ordinary ideal-state model; this is not an inexpensive demonstrated break.

The mathematical proof explicitly assumes ideal independent oracle components. The conditional result is therefore a statement about that idealised construction. The problem is treating its numerical margin as evidence about the concrete long-input SHA-256 expansion: the latter has extra structure, visible to an adversary using the real compression algorithm, which the oracle abstraction removes. `SECURITY.md:80–99` cannot be used unchanged as a quantitative concrete-security result for this code.

The same argument does **not** automatically reduce the short seed tags to a 256-bit shared free-prefix state. Their inputs before the counter have length 49 bytes, so no full input block is absorbed before the counters diverge. The check explicitly distinguishes this case. The 320-bit seed search and the 896-bit ideal tag-injectivity lemma should not be conflated with the multi-block issue.

**Required resolution:** choose and justify a concrete wide-output construction compatible with the implementation target, then revise the wire definition, script compiler, test vectors and reduction together. Merely moving the counter to the front removes this particular identical-prefix factorisation but does not itself establish the claimed wide random-oracle security. Retain separate accounting for second-preimage work, collision work, and full signature forgery.

## C-02: C2 still lacks a quantum computational-binding proof

**Classification:** acknowledged, material proof gap.

`compact.py:18–23, 77–83` hashes the omitted encrypted view and binds that digest into the challenge. The v1 statistical argument fixes every full ciphertext before opening. C2 fixes only the smaller digest. The false-key argument cannot assume that every possible view opening is uniquely fixed by that digest. `SECURITY-C2.md:17–21` correctly recognises this distinction, but no replacement proof is present.

A collision of a view commitment is not by itself a working signature forgery: its colliding logs must satisfy the circuit and opening constraints. Conversely, functional mutation rejection does not prove computational binding or quantum unforgeability. Resolve C-01 before assigning parameters or attempting this reduction.

## C-03: reduced-round settings are genuinely forgeable test settings

**Classification:** expected security boundary, demonstrated adversarial control; not a 512-round vulnerability.

`seedlock.py:40–46` permits 1–512 repetitions. The README labels reduced values functional-test parameters. The control `crypto_reduced_round_control.py` constructs signatures without calling `sign` or knowing a private key for the target public key. In each repetition it modifies one party's final-round output log to make the XOR output equal that target key. Exactly two of the three openings remain valid. It then searches nonce values until all four test repetitions select acceptable openings.

The deterministic test obtained an accepted four-round signature after two nonce candidates. The same signature fails the default 512-round verifier's length gate. This confirms that the `2/3` per-round soundness factor is necessary and that mutation-only tests would miss this expected forgery mechanism. It does not extrapolate to a practical full-parameter attack.

A deployable API should not allow an externally supplied parameter value to select one of these test profiles. Pin a security profile at the verification boundary; do not infer it from an untrusted input.

## Checks that survived this review

- The XOR of the three implemented AND-share equations includes all nine cross-products and cancels all tape masks.
- The two opened seeds plus the public delta leave the input dependent on an unopened seed mask; I did not identify a simple exposed-key reconstruction.
- The verifier checks both opened output shares, reconstructs the checked view, restores absolute party order, and recomputes the entire challenge.
- Public-key, nonce and message-length fields have fixed widths in the challenge input. I found no parsing ambiguity that exchanges message bytes for transcript bytes while preserving the same input string.
- The ideal tag-injectivity and false-key counting arguments are coherent conditional statements. They do not prove the concrete SHA functions satisfy their assumptions.
- A signature uses fresh proof seeds; it is not simply a disclosed bearer preimage whose holder can sign arbitrary new messages.

## Reproduction

Run from the repository root:

```sh
python redteam/crypto_hash_expansion.py
python redteam/crypto_reduced_round_control.py
```

Outputs are saved as `crypto_hash_expansion.json` and `crypto_reduced_round_control.json`. These tests support the exact structural and reduced-profile statements above. Neither is labelled as a successful full-parameter quantum attack.
