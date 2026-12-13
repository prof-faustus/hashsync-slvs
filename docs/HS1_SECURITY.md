# HS1 conditional security argument

HS1 is an experimental one-time signature built from SHA-256 chains, a
Winternitz-style checksum, a compressed public key, and a public message nonce.
The intended property is that an observer of one valid signature cannot
efficiently produce a signature for a different message under the same fixed
public key. Copying that signature, including before its first use, does not
grant a new signing capability under the assumptions below.

This note explains the construction and its proof obligations. It is not a
complete security reduction, an independent cryptographic audit, a claim of
novelty, or a quantified post-quantum security claim. The code implements a
custom profile of familiar hash-chain signature ideas; it is not a standardized
WOTS+ implementation. Source references are the [signature core](../hashsync_ots.py),
[state and identity layer](../hashsync_ots_state.py), and
[local Script compiler](../hashsync_ots_script.py).

## 1. Exact construction and sizes

Let `H(x) = SHA256(x)`, with 32-byte chain inputs and outputs. For digit width
`b`, set `w = 2**b`, `k = ceil(256 / b)`, and choose the smallest integer `c`
such that `w**c > k * (w - 1)`. There are `L = k + c` independent chains.

| Profile | `b` | `w` | Data digits `k` | Checksum digits `c` | Chains `L` | Signature bytes | Public-key bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| HS1-4 | 4 | 16 | 64 | 3 | 67 | 2,176 | 32 |
| HS1-9 | 9 | 512 | 29 | 2 | 31 | 1,024 | 32 |

Each chain starts from an independently sampled 32-byte seed `s_i`. Write
`x[i,j] = H**j(s_i)` for `0 <= j <= w`. The endpoint is `E_i = x[i,w]`, and
the public key commits to the ordered endpoint vector:

```text
pk = SHA256(D_KEY || byte(b) || E_0 || ... || E_(L-1))
D_KEY = b"HashSync-OTS-v1/K\x00"
```

After the message bytes are fixed, the signer samples a fresh, unpredictable
32-byte nonce and computes:

```text
h = SHA256(D_MSG || byte(b) || pk || nonce || uint64le(len(M)) || M)
D_MSG = b"HashSync-OTS-v1/M\x00"
```

Interpret `h` as a nonnegative little-endian integer and extract exactly `k`
base-`w` digits `d_0, ..., d_(k-1)`, least significant first. Set
`C = sum(w - 1 - d_i)` and append exactly `c` base-`w` checksum digits in the
same order, including leading zero digits. Call the complete vector `a`.
The signature contains:

```text
nonce || x[0,a_0+1] || ... || x[L-1,a_(L-1)+1]
```

Verification advances each disclosed point by `w - 1 - a_i` hashes,
reconstructs the ordered endpoints, and checks their commitment against the
trusted public key. The signature length is exactly `32 + 32*L`; truncation,
additional bytes, and other profile values are rejected.

For HS1-9, the 29th data digit has only four significant bits and lies in
`0..15`. It is not an additional uniform nine-bit digit. Its unused upper bits
are zero. Consequently the checksum ranges from 496 to 14,819; an all-ones
256-bit digest has checksum 496, not zero. The same fixed-width checksum rule
still applies.

These sizes describe the signature alone. A transaction also carries its
serialization, verifier or locking script, and any application or Merkle
witness. HS1-9 uses longer chains to reduce signature size. Endpoint generation
requires `L*w` chain hashes: 1,072 for HS1-4 and 15,872 for HS1-9, before the
endpoint commitment hash. Script and complete transaction sizes should be
measured from the current compiler and workflow.

## 2. What the checksum proves

The complete digit vectors form an antichain under componentwise order: for
two different digests, neither complete vector can be obtained by increasing
only coordinates of the other.

To prove this, consider distinct data vectors `d` and `d'`. If some
`d'_i < d_i`, the corresponding coordinate already decreases. Otherwise all
data digits increase or remain equal, and at least one increases. Therefore
`sum(d'_i) > sum(d_i)` and `C' < C`. If every fixed-width checksum digit of
`C'` were at least its counterpart in `C`, their nonnegative positional
weights would imply `C' >= C`, a contradiction. At least one checksum digit
must decrease. Swapping the two vectors gives the other direction.

An observer can always advance a disclosed chain point by hashing it. The
antichain prevents this forward-only operation, performed independently in
each chain, from producing a signature for a different digest. It does not by
itself rule out hash collisions, alternate paths to an endpoint, cross-chain
intersections, or replacement of the committed endpoint vector.

## 3. Why the extra chain step matters

The release level is `a_i + 1`, not `a_i`. Even when a digit is zero, the
signer deliberately releases `H(s_i)`, rather than directly copying `s_i` into
the signature. The endpoint moves consistently to `H**w(s_i)`, so verification
still needs `w - 1 - a_i` steps.

This offset does not change the antichain argument or the signature size. It
does not make a signature information-free: the published values are
intentionally disclosed, secret-derived chain states. Accidental equalities
or cycles are not mathematically impossible. Recovering the original seeds
and forging a changed message are also distinct security questions; a
forgery need not recover the complete secret key.

The original random keygen API samples independent chain seeds and has no
master-key derivation. Deterministic generation needs a separately specified,
domain-separated derivation with suitable pseudorandomness assumptions.
Consecutive states of one shared chain must not be substituted for independent
chain seeds.

The optional application wallet now supplies such a separate derivation in
`hashsync_wallet.py`. It first hashes a domain, the master-seed length and the
master seed into a fixed-width HMAC key. Network/contract/allocation/purpose
scope, profile, private path and individual-chain index are separated by
framing and domains. Its security additionally depends on suitable HMAC
pseudorandomness; the original random `keygen` API and HS1 wire format are
unchanged. This integration does not complete the concrete quantum reduction.

## 4. The three forgery cases

Consider an honestly generated, fixed key and one classical signing query for
message `M`. The signer chooses its nonce after fixing `M`. An adversary sees
the signature and proposes an accepted signature for `M* != M`, with any nonce
of its choice. Let `h, a, E` describe the honest signature and `h*, a*, E*`
describe the candidate.

Every successful forgery falls into at least one of these cases.

### Case A: the message digests agree

If `h* = h`, the distinct framed message inputs have the same digest. The
attacker has matched the digest of the signed, salted message. The fresh nonce
is intended to make a collision pair prepared before choosing the signing
query unusable, so that this is a target-matching problem after the honest
nonce and digest are revealed. This claim depends on the nonce timing and
hash assumptions discussed below.

### Case B: the endpoint vectors differ

If `E* != E` but the root check accepts, two different ordered endpoint
encodings hash to the fixed public key. Once the honest signature is public,
the attacker can reconstruct `E`; this case is a second-preimage problem for
that fixed commitment. Finding an arbitrary pair of colliding commitments
for attacker-generated keys would not by itself forge under this honest key.

Binding requires the domain, profile, endpoint order, number of endpoints,
and fixed widths used by the implementation. A verifier must obtain the
trusted key from its authorization context. Accepting an arbitrary key
supplied by the same party as the signature establishes no ownership.

### Case C: different digests and the same endpoints

Suppose `h* != h` and `E* = E`. The antichain supplies a coordinate `i` with
`a*_i < a_i`. Let `t = a_i + 1` be its honest release level and
`r = a*_i + 1 < t` the forged release level. Advance the forged point along its
path, writing its value at level `j` as `y_j`.

If `y_t = x[i,t]`, the attacker has supplied a predecessor `y_(t-1)` of the
honestly disclosed state: `H(y_(t-1)) = x[i,t]`. If instead `y_t != x[i,t]`,
both paths nevertheless end at the same endpoint. At their first later
same-level merge `j`, the two different inputs `y_(j-1)` and `x[i,j-1]` hash
to the same value. Here `j-1 >= t`, so `x[i,j-1]` belongs to the publicly
computable honest suffix. The forgery supplies a second preimage of one of
those suffix inputs.

This is a deterministic classification of successful forgeries. Converting it
into a security theorem requires bounds for these target problems with the
correlated chain information available to the attacker. Merely naming
SHA-256 preimage or collision resistance does not complete that reduction.

## 5. Nonce timing and canonical messages

The public `sign()` API copies the key and message into immutable snapshots
before drawing the nonce. It has no caller-selected nonce parameter. This
timing matters: when an attacker controls or knows the nonce before choosing
the message, it can attempt to prepare two colliding framed messages, ask for
one signature, and attach that signature to the other message.

A fresh 256-bit nonce makes a particular preselected nonce an unlikely match
under the assumed random generation. It does not add 256 security bits to the
digest, prevent all precomputation, or stop an attacker from searching over
both forged messages and forged nonces after seeing the signature. The
private `_sign_test_only()` helper deliberately bypasses this protection for
repeatable test vectors and is not a production signing interface.

The profile, public key, nonce, unsigned 64-bit little-endian message length,
and message all belong to the digest input. The application must decide the
complete canonical message before signing. Any property omitted from that
message is outside the signature's protection. Network context, recipient,
amount, authorized successor state, and other relevant transaction effects
must therefore be bound at the application and native transaction layers.

## 6. Raw shared hashing, multiple targets, and quantum limits

All chains use the same raw `H`, without per-chain or per-step tweaks. The key
and message hashes have distinct framing domains, but individual chains are
not separated from one another. A security analysis must account for
cross-chain intersections, cycles, precomputation, and the many disclosed
suffix states. Independent seeds prevent deliberately overlapping initial
chains; they do not prove that future hash paths never intersect.

For orientation only, if `T` random independent target values were known,
classical target search would have success of roughly `T*q / 2**256` after
`q` trials while that probability is small. A quantum search over such a
target set has a square-root dependence on the search space. Honest chains
are correlated, and a useful endpoint or suffix hit still has to satisfy the
message and checksum conditions. These observations are not a tight bound
or a complete attack on HS1.

A proof must count the chain length and number of targets, and must specify
how many keys, signed messages, hash queries, and quantum queries are allowed.
The 31-chain compact profile is not automatically entitled to an exact
128-bit post-quantum claim simply because SHA-256 has 256-bit outputs. Nor
does an arbitrary SHA-256 collision automatically constitute a forgery
against a fixed honest key. Both shortcuts omit the targeted problems above.

The present defensible statement is conditional computational unforgeability
under suitable SHA-256 target-security assumptions, correct randomness,
honest key generation, and strict one-use operation. There is no established
tight classical or quantum security reduction for this exact implementation
in this repository. Long storage does not cause additional signature fields
to be revealed, but it gives an adversary more time and permits future changes
in cryptanalytic knowledge. No unconditional, timeless, or absolute quantum
security claim is made.

## 7. Copying, one-use state, identity, and native binding

Publishing or copying one valid signature is part of the threat model. A
copied signature remains valid for the same bytes, including while the
authorized action is still pending. Under the stated assumptions, possession
of that copy does not authorize a changed message. Preventing submission or
replay of the unchanged authorization is a separate state-transition concern.

One-use means at most one newly generated public signature per key. Signing
the same message again with a fresh nonce also exposes a new digit vector and
breaks this condition. Combining the earliest disclosed state from each
chain of two signatures can enable additional signatures; the fact that raw
seeds were not directly published does not repair reuse. An already generated
signature may instead be copied or retransmitted unchanged.

The raw core leaves one-use enforcement to its caller. `Store.sign_once()`
commits a local consumption reservation before computing or releasing the
signature. That is useful local persistence, not protection against copied
keys, restored databases, forks of signing state, or bypassing the store.
Each identity-issuer key is also one-use. A ledger allowing only one confirmed
spend does not prevent an attacker from exploiting multiple signatures
released before confirmation.

The public event format does not require a private identity certificate or a
shared identity authority. The separate certificate verifier checks an
explicitly trusted authority root, relationship context, operational root,
policy, and validity interval. Keeping certificates off chain reduces public
disclosure; it does not make application metadata automatically unlinkable or
prove the truth of an issuer's real-world identity assertions.

The current transition Script validates the application event under a trusted
root and prior reference. It does not inspect the spending transaction's
actual outputs. Consequently, valid event signatures and local replay checks
do not yet establish that native funds must move to the event's intended
recipient or successor script. That integration remains a separate security
obligation. The core, certificate, and local Script paths use no ECDSA
operation; that fact alone does not establish complete native transaction
authorization without additional binding.

## 8. Verification evidence and remaining review work

[Core tests](../tests_ots.py) cover independent known vectors, canonical digit
encoding, the HS1-9 partial digit, positive release offsets, nonce timing,
strict lengths, public copying, and mutations. [Script tests](../tests_ots_script.py)
compare local verification and reject altered inputs. The
[workflow example](../examples/kilobyte_workflow.py) exercises persistent
one-use state, private identity verification, and successive application
authorizations. These checks can detect implementation defects; they cannot
establish the computational hardness assumptions.

Useful additional focused checks include exhaustive antichain enumeration
for a small test-only digest space, checksum carry boundaries, a small-space
demonstration of the danger of two signatures per key, and fault/concurrency
tests of the consumption reservation. Deployment would additionally require
independent cryptographic analysis, validation against the actual target
interpreter and consensus rules, and an implemented and tested native output
binding mechanism.

## 9. Application hierarchy and policy boundaries

The new policy compiler supports AND, OR, nested conditions and distinct-key
thresholds. Every satisfying branch needs a spending-message signature; hash
preimages, oracle attestations, locktime and payout commitments cannot replace
that authorisation. Independent outputs use independent keys. Copying a valid
signature or fulfilment witness from one cannot satisfy another's distinct key
check under the signature assumptions. Thresholds count keys, not proven
independent human identities.

`hashsync_application.py` parses observed transaction bytes and reconstructs the
authorisation envelope from their actual fields. This closes output-substitution
at that application interface. The independently tested standalone Script still
accepts the old supplied envelope when its containing transaction is changed;
native consensus binding has not been supplied by the adapter. Trusted funding
imports and trusted candidate height/median time remain explicit inputs. Local
SQLite history does not establish the chain's accepted state.

One-use discipline applies when signatures are released off-chain, not merely
when transactions settle. The wallet can return a saved signature unchanged,
but cannot safely create another signature from a consumed path. Database
restore, cloning, or direct use of the low-level derivation/signing APIs can
bypass local state. The wallet keeps messages and exact signatures for recovery;
when those messages are identity certificates, its database is private data.

Explicit policy scripts contain their encoded keys and alternatives. They do not
provide unused-branch concealment, aggregated signatures or adaptor extraction.
Removing redundant valid OR/threshold witnesses can change the raw transaction
ID while preserving the signed effects. Local first-seen rejection of a later
variant is not network non-malleability and does not establish safe pre-signed
descendants. The contract attack suite retains a working demonstration of this
boundary alongside rejection tests for actual payout or authority changes.
