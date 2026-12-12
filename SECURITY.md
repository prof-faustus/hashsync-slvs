> **Audit correction — 11 December 2026:** The long-input suffix-counter SHA-256 expansion has a shared 256-bit intermediate-state bottleneck. The numerical concrete-security interpretation in this historical argument has not been established. See `REDTEAM.md` and `SECURITY-V2.md`. The v2 prefix-counter change removes that specific structure; it does not automatically complete the quantum proof.

# SLVS: Seed-Locked View Signature, version 1

## Specification and scope

A single-use public digital signature over an arbitrary byte string M. A signer has a uniform 40-byte private key k; the public verification key is F(k), a 64-byte SHA3-512 image with reversible lane-byte encoding. No private signing key, private key fragment, or persistent hash-chain secret is opened. Opened values are fresh random proof seeds, independently generated for this signature. One key is used for one signature. Recipients may keep the entire signature, message and verification key indefinitely. Exact copying of a valid signature on the same message is not forgery; signing a different message with that signature must fail.

The reference implementation and emitted native-opcode program use only hash, arithmetic, byte-string and stack operations. No elliptic-curve operation is used, including for introspection. The program verifies supplied application-message bytes and Merkle-authenticated successor-state messages. It does not read the actual consensus transaction outputs; native satoshi custody against an output-substitution transaction has not been established. An application verifier must independently reconstruct the signed message from actual observed transition fields before applying first-seen acceptance. First-seen alone is not a cryptographic binding mechanism.

The construction and proof were developed without external searches. The underlying three-view MPC proof technique is an established mathematical building block, not claimed as a new invention. The seed-locked encrypted-view commitment, transcript reconstruction, false-key reduction and parallel word-vector Script implementation are independently developed design elements. Worldwide novelty and patentability have not been verified.

## 1. Public parameters and encoding

Let n=320, t=896, r=512 and L=1024. Define H_d(x,l) as the first l bytes of the concatenation of SHA256(d || x || LE32(j)), j=0,..., with fixed disjoint domain identifiers d. All integers in the wire format are canonical; see seedlock.py. The public key function F is the full SHA3-512 of the 40-byte secret after a reversible 64-bit lane-byte conversion; its output has the corresponding reversible conversion. The SHA3-512 relation consists of one complete Keccak-f[1600] permutation with standard padding. There are 600 nonlinear word gates (38,400 bit AND gates).

Use independent 40-byte seeds s_i for three views in each repetition. For seed s define tag B(s)=H_tag(s,112), input mask a(s)=H_mask(s,40), tape R(s)=H_tape(s,4800), and encryption pad E(s)=H_pad(s,4800). Use distinct seed domains, including separate domains for the challenge, Merkle leaves and Merkle nodes. Sample all 3r seeds independently without replacement. Select a fresh uniform 40-byte challenge nonce rho.

For each repetition compute delta=k XOR a(s_0) XOR a(s_1) XOR a(s_2). The input share of party 0 is a(s_0) XOR delta; the others are a(s_1), a(s_2). Their XOR is k. The public constants of the circuit are XORed into all three shares. For an AND gate on shared inputs x,y, party i computes, with indices modulo three:

    z_i=(x_i AND y_i) XOR (x_i AND y_(i+1)) XOR
        (x_(i+1) AND y_i) XOR R_i XOR R_(i+1).

R_i is the next fresh tape word. XOR and permutation gates are applied locally. Let Z_i be the sequence of 600 nonlinear output-share words of party i, and O_i its final 64-byte output share. Define encrypted view W_i=Z_i XOR E(s_i). The public round header is delta || O_0 || O_1 || B(s_0) || B(s_1) || B(s_2). O_2 is determined by the public key XOR O_0 XOR O_1.

The canonical challenge transcript C consists of all round headers followed by the three encrypted-view arrays in absolute party order, transposed into gate-major order. Compute

    u = H_challenge(P || rho || LE64(len(M)) || M || C,128).

Interpret u as a little-endian nonnegative integer. Its first r base-three digits e_j select the checked party in each repetition; party e_j+1 is also opened. The wire signature contains rho, u, the headers, the two opened seeds per round, and the two encrypted-view arrays for parties e_j+1 and e_j+2. The checked party's encrypted view is omitted and reconstructed by the verifier. This is safe because the verifier hashes the *complete* reconstructed canonical transcript, not merely the transmitted portion.

The verifier checks opened seed tags, derives the corresponding input shares and tapes, decrypts the adjacent party's log, computes every checked nonlinear gate, and verifies both opened final output shares. It reconstructs the checked party's encrypted view, restores absolute party order, recomputes u, and requires exact equality. A change in M is therefore a change in the challenge input, not merely an externally asserted label.

Raw signature size = 168 + r*(584 + 9600) = 5,214,376 bytes. Public key = 64 bytes; secret key = 40 bytes. The 512 repetitions and long tags are deliberately conservative. This is an optimised tested construction, not a claim of global minimality.

## 2. Exact correctness

XORing the three AND equations includes each of the nine products x_i AND y_j exactly once. Each random tape word appears twice and cancels. Therefore XOR_i z_i = (XOR_i x_i) AND (XOR_i y_i). The same invariant holds for XOR, rotation, permutation and constant gates. Induction over the circuit proves XOR_i O_i=F(k)=P. The verifier recomputes the genuine checked party's log from its own state, the adjacent state and their tapes. Induction over gates proves that the reconstructed log and output equal those generated by the signer. Thus the full reconstructed challenge transcript is identical and honest signatures verify.

## 3. Explicit security model

The theorem below is conditional, as is ordinary public-key signature security. It is not a proof that concrete SHA functions resist every possible future quantum algorithm.

* The domain-separated SHA-256 expansion addresses used for seed tags, masks, tapes, pads and challenges are independent ideal random oracles, accessible in quantum superposition. Vector oracle queries may be used for the full challenge output; individual SHA-256 component queries can be simulated using at most two vector queries with computation and uncomputation. Domain separation is mandatory.
* Separately, the concrete public-key circuit F is a quantum-secure pseudorandom generator on uniform 320-bit inputs, with 512-bit output. Denote the relevant distinguishing advantage by Adv_PRG(F). This is an explicit computational assumption about full SHA3-512, not an ideal-oracle proof of its internal circuit or a consequence of preimage resistance alone. The circuit is never reprogrammed in the proof.
* The signer samples uniform independent randomness, uses the private key exactly once and performs the specified circuit. The adversary receives the public key and at most one adaptively chosen message signature. It can then use arbitrary quantum computation and quantum hash queries and output a classical candidate forgery.

No assumption is made about elliptic-curve hardness, factoring, lattices, or discrete logarithms. All computational cryptographic assumptions concern hashes.

## 4. Binding lemma for encrypted views

In the ideal tag model, B is a random function from 2^320 seeds to 2^896 tags. A union bound over unordered pairs gives

    Pr[any distinct seeds have the same tag] < 2^(640-896-1) = 2^-257.

Conditioned on no such collision, every tag determines at most one seed, even for an unbounded adversary. Given the full transcript, the seed determines the mask, tape and pad, and the fixed ciphertext determines exactly one plaintext gate log. Thus the full transcript fixes each view uniquely. The ciphertext need not itself be hashed into a statistically binding short commitment; it is part of the challenge input. This is the reason for the seed-locked commitment design.

## 5. Privacy simulation

Fix a round and its selected pair i,j=i+1. Replace the hidden party's seed-expansion outputs with independent uniform values. The hidden input mask makes delta uniform for every fixed k, even given the opened seeds. Conditional on the two opened states, each successive nonlinear output of the unchecked adjacent party j is uniform: its formula contains a fresh independent hidden tape word R_h which has not occurred in any earlier gate. Therefore its entire log can be simulated by independent random words, sequentially. The checked party's log is then computed deterministically from the two opened states and tapes. The two opened final outputs follow from those logs. The third output share is determined by XOR with P. The hidden ciphertext is uniform because its pad is uniform and independent of its plaintext. The hidden tag is uniform as well. This describes a simulator that needs P, the message, the two opened seeds and their expansions, but never needs k. It simulates all rounds using independent randomness.

To handle an adaptive chosen message and quantum oracle queries, use the following elementary hybrid. For a quantum query algorithm making q queries, changing an oracle on a random marked address set whose membership probability at any query address is at most p, independent of the reference oracle and query state, changes its expected final state norm by at most 2q sqrt(p). For one query the difference is at most twice the norm of the projection onto marked addresses; Jensen's inequality and a telescoping replacement of the queries yield the bound. The same bound upper-bounds distinguishing advantage. Measurements and classical adaptations can be deferred or incorporated into the state.

Apply this to the signing experiment as follows:

1. Sample all 3r seed positions secretly at the start, and sample independent oracle outputs for the addresses used by these seeds. Replacing the pre-signing oracle by an unpatched base oracle and installing these values only at signing costs at most 2q sqrt(3r/2^320). This is valid because the positions are independent of the base oracle and the prior query state. The same uniform distribution of seeds results as sampling at signing time.
2. Sample rho secretly at the start. The challenge subdomain with that nonce can be supplied by a fresh independent oracle. Replacing prior access to that subdomain by the base challenge oracle costs at most 2q 2^-160. At signing, the selected transcript input has not been used by the independent oracle. Its challenge can be sampled as uniform u and programmed at exactly that input. This is a proof-game programming step, not part of real signing.
3. Conditioned on u and its trits, use the exact round simulation described above. The hidden seed positions are uniformly distributed among the as-yet unexposed positions, and are independent of the simulated visible transcript. Remove the hidden-seed patches after signing. The query hybrid costs at most 2q sqrt(r/(2^320-2r)). Opened-seed oracle values remain consistent. The post-signing challenge oracle uses the fresh nonce subdomain and the single programmed input, with the actual sampled challenge value.

Combining these games proves computational simulation of the signature transcript with distinguishing loss at most

    eta(q)=2q [sqrt(3r/2^320)+2^-160+sqrt(r/(2^320-2r))].

This is a quantum random-oracle simulation statement; it is not unconditional zero knowledge of the concrete SHA implementation. It shows that a party holding the signature does not acquire an additional efficient key-recovery method beyond the public-key problem, except within the stated hybrid loss. The proof seeds are fresh masks and not retained pieces of the long-lived signing key. The signing key is never opened in the protocol.

## 6. One-time strong unforgeability

After the privacy simulation, replace P=F(k) by a uniform 512-bit string at cost Adv_PRG(F). For any deterministic F with a 320-bit domain, its image contains at most 2^320 values. Consequently, uniform P is outside the image except with probability at most 2^-192. This is a counting argument, not a hash heuristic.

Fix such a false P and a collision-free seed-tag oracle. Fix any canonical challenge input x (including P, message, nonce and full transcript). Suppose all three possible openings of some round are accepted. By the binding lemma each party has a unique seed, tape, input share and log. The three accepting pair checks prove all three local nonlinear equations at every gate; their XOR is the correct circuit calculation by the correctness lemma. All three output shares also verify and XOR to P. Therefore the reconstructed input k' satisfies F(k')=P, contradicting false P. At most two trits per round can be accepted. Across r rounds the set of accepting trit vectors has at most 2^r elements.

The first r base-three digits of a uniform 1024-bit integer have maximum point probability ceil(2^1024/3^r)/2^1024. Thus, for every fixed x, the accepting challenge density is at most

    p_r = 2^r ceil(2^1024/3^r)/2^1024
        <= (2/3)^r (1+3^r/2^1024).

Importantly this set depends on the fixed seed oracle, P and x, not on the independent challenge oracle. The signing simulator selects its u independently of that challenge oracle. The base and nonce-subdomain challenge functions remain independent, with the sole programmed exception at the signing input x_s.

### Direct quantum search bound (no classical rewinding)

For each challenge address x, couple a uniform challenge oracle with a 'safe' oracle that samples uniformly outside its accepting set. Mark each address independently with probability equal to its accepting density, at most p_r; at marked addresses use an independent uniform accepting value instead of the safe value. This constructs a uniform oracle. The marked-set distribution is independent of the safe oracle. Apply the query hybrid to any algorithm using Q underlying challenge-vector queries (including queries made through the simulator's nonce selector or programmed-point wrapper, plus final verification). The expected squared norm of the difference is at most 4 Q^2 p_r: this follows by Cauchy-Schwarz on the sum of query differences and the expected marked-query mass <=p_r. A forgery that has a challenge input different from x_s is impossible under the safe oracle. Projecting onto the success event therefore gives real success probability <=4 Q^2 p_r. The same argument holds for the disjoint base and nonce-subdomain oracles together. The simulator may depend adaptively on the adversary's message; it is part of the query algorithm. The accepting sets are fixed after conditioning on the seed-oracle randomness and the independently sampled u, not on the challenge functions.

If a candidate instead has x=x_s, all transcript fields and the message coincide with the signed values. The challenge is fixed. Unique seed openings, fixed ciphertexts, and canonical wire format force the signature to be byte-for-byte identical. Such a replay is not a strong forgery. Thus the programmed point does not create a forgery exception.

Combining the games yields the conditional strong one-time forgery bound

    Adv_SUF-1CMA <= Adv_PRG(F) + eta(q) + 2^-192 + 2^-257 + 4 Q^2 p_r.

Here q bounds adversarial oracle queries in the programming hybrids; Q counts the underlying challenge-vector queries in the final search algorithm, including simulation wrappers and the final check. Counting conversions conservatively, one can use Q<=4q+2. The bound is capped at one. Any additional oracle-dependent operations used by an implementation or reduction must be charged to its appropriate query count.

For r=512, log2(p_r) is approximately -299.5008. At q=2^128 and Q<=4q+2, eta is approximately 2.92525e-8 and the search term approximately 5.14203e-12. The combined explicit non-PRG terms are approximately 2.92577e-8, plus the much smaller counting and tag-collision terms. This is a bounded-query proof with a margin over the requested 128-bit work scale in the stated model; it is not a measured SHA3 attack cost or a proof of the PRG assumption. The parameters provide no unconditional guarantee against unknown algorithms, nor against compromised devices.

## 7. Rolling Merkle succession and identity

A leaf commits to a public verification key P and a policy descriptor using a domain-separated 64-byte hash expansion; internal nodes hash ordered pairs of 64-byte children under a separate domain. Canonical field encoding prevents ambiguous parsing. A Merkle membership substitution reduces to a collision in this commitment scheme. The signature message contains the application asset identifier, prior state reference, current root, selected verification key, policy descriptor, complete successor root, and application action. It authenticates the new root as data. An accepted transition must use a valid membership proof and a valid signature for the canonical message, with first-seen conflict handling at the application layer. An exact replay is idempotent. Any changed action or successor root changes the signed message and requires a forgery. The application independently supplies observed transaction fields; the script does not inspect native transaction fields.

An independent offline identity key signs a certificate over the credential reference, fresh relationship nonce, operational root, policy and validity conditions. The certificate and identity verification key are delivered to the intended verifier off-chain, not committed to the on-chain state. The identity root may be a private Merkle tree of independently generated one-use public keys. A recipient authenticates the actual identity using independent evidence and verifies the certificate. The operational keys are independently random and do not encode the identity key or a common public identifier. The construction avoids a cryptographic identity linkage in the on-chain values; it does not prevent graph, timing or counterparty-disclosure inference. Each new identity certificate consumes a different identity signing key.

## 8. Implementation checks and deployment boundary

The code includes a Python signer and verifier, full SHA3-512 shared computation, native-opcode bytecode generator, bytecode-level reference interpreter, Merkle transition template, and tests. The bytecode uses restored byte-string operators, including fixed-width big-endian shifts, and large Script numbers and stack elements. No production BSV node or consensus interpreter has been accessed. A local interpreter pass establishes functional agreement under those semantics, not production-node acceptance or policy compliance. No ECDSA is used anywhere. The native transaction-binding limitation above remains outside the established signature result. No external searches, handoff access or J: Drive writes were performed during this task.

## 9. Development status after v1

The original v1 wire and compiled verifier are unchanged. The local interpreter has been hardened against malformed push lengths, invalid indexing, invalid shifts and related errors. An optional experimental compact profile (`SLVS-C2`) has its own wire domain and security note in `SECURITY-C2.md`. Its compression invalidates the direct transfer of the v1 statistical transcript-binding argument; no claim of equivalent unforgeability is made. `state.py` implements local crash-atomic key consumption and first-seen application-state acceptance. Those controls do not establish tamper-resistant signing hardware or consensus transaction binding.
