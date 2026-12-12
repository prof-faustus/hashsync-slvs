> **Audit correction — 11 December 2026:** The long-input suffix-counter SHA-256 expansion has a shared 256-bit intermediate-state bottleneck. The numerical concrete-security interpretation in this historical argument has not been established. See `REDTEAM.md` and `SECURITY-V2.md`. The v2 prefix-counter change removes that specific structure; it does not automatically complete the quantum proof.

# SLVS-C2: compact transcript development note

## Exact change

Retain the v1 SHA3-512 public-key relation, seed sizes, tags, three-view masked computation and 512 ternary challenges. Change only the transcript commitment and wire format. The domains `SLVS-c2\x00V` and `SLVS-c2\x00C` are distinct from v1 and each other.

For encrypted view W_i of 4,800 bytes, define V_i = H_view(W_i, 64). The canonical transcript contains every original public round header and all three V_i values per round in absolute party order. The challenge hashes that transcript, the public key, random nonce and length-delimited message. The wire carries the two opened seeds, the adjacent party's encrypted log, and the hidden party's V_h. The verifier reconstructs the checked party's encrypted log, commits both opened logs, orders the three commitments and recomputes the complete challenge. It never accepts a supplied challenge without recomputing it.

The wire length is 168 + 512*(584 + 64 + 4800) = 2,789,544 bytes. The default v1 wire length is 5,214,376 bytes. Cross-format verification fails by canonical length and domain separation. A key must not be used in both formats.

## Correctness

For honestly generated views, v1's shared-circuit correctness proves that the verifier reconstructs the identical checked log and the identical opened output shares. The adjacent log is delivered unchanged; the hidden commitment is delivered unchanged. The reconstructed commitments therefore equal all three original commitments and the challenge matches. This is an exact correctness argument, independent of cryptographic hardness.

## Why C2 does not automatically inherit the v1 security proof

V1 fixes the entire encrypted log for each view in its challenge input. Its statistical seed-tag binding lemma is therefore sufficient to fix all three view transcripts for the false-key challenge-density argument.

C2 replaces each full encrypted log by a much shorter digest. Those digests cannot be statistically injective over the full log domain. A classical transcript extractor that obtains inconsistent log openings with the same digest could output a view-commitment collision. However, a classical extraction argument alone is insufficient to transfer the v1 direct quantum search proof. In particular, conditioning on an absence of collisions among all possible log inputs is invalid: the log domain is larger than the commitment range. The security argument needs to account for quantum oracle access, adaptive commitment generation, the computational binding property, the possibility of alternative openings, and the programmed signing point. No claim of 128-bit quantum unforgeability is made for C2.

The 64-byte output is a domain-separated SHA-256 expansion. Treating its two components as independent ideal random functions is an explicit modelling assumption, not a proof that concrete SHA-256 has 512-bit collision resistance. Under that model, generic quantum collision search for a 512-bit random-function output has a query exponent of roughly 170.7; that estimate is not a complete signature-forgery bound.

## Privacy and identity

No persistent private key or key fragment is disclosed by the change. The v1 privacy argument must still be extended to the commitment transcript and its quantum random-oracle queries; functional tests do not prove zero knowledge. Independent offline identity keys and independently generated operational public keys are unchanged. No persistent identity identifier is placed in the wire format by C2. Off-chain credentials may identify relationships to their holders; graph analysis remains outside the claimed cryptographic unlinkability.

## Release gate

C2 is experimental. Keep v1 as the research reference until an independent audit of its assumptions and a defensible C2 quantum-security reduction are complete. No live BSV validation or native-output binding has been established for either format. Do not use either to secure live funds.
