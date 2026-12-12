# SLVS v2 and C3: security status and precise changes

## Scope and result

This revision fixes identified implementation defects and introduces a versioned correction to the hash expansion. It does not claim a completed proof of concrete quantum unforgeability, does not claim a native BSV coin-locking solution, and does not inherit a production-node validation result from the local interpreter.

The public-key relation, 40-byte keys and seeds, 112-byte seed tags, three-party shared SHA3-512 computation, 512 ternary repetitions and canonical full-transcript format are retained. All verification domains change from `SLVS-v1\x00` to `SLVS-v2\x00`. The compact challenge and view domains are `SLVS-c3\x00C` and `SLVS-c3\x00V`. V1/C2 and v2/C3 reject each other's signatures even where wire lengths match.

## 1. The concrete hash-expansion defect and its correction

The old expansion was

`H_old(d,x,n) = concat_i SHA256(d || x || LE32(i))[:n]`.

For long inputs, all components first process the same complete SHA-256 blocks. On a fixed-length subdomain with a fixed final tail, the complete longer digest factors through one 256-bit intermediate state. A collision in that state propagates to every suffix counter. Consequently, the nominal 512-bit view output cannot be assigned the generic 512-bit collision estimate solely from its byte length. A signer-generated nonce means that a precomputed message collision is not automatically a changed-message forgery; that separate attack needs an appropriate second preimage or another complete construction.

The new expansion is

`H_v2(d,x,n) = concat_i SHA256(LE32(i) || d || x)[:n]`.

Each domain is exactly nine bytes. The component counter changes the first compression block. There is no longer an identical variable-input prefix absorbed before the counter appears. `tests_profiles.py` checks the exact construction against independent calls to `hashlib.sha256`, and checks that four test components already have different first-block chaining states.

This closes the **specific shared-prefix factorisation**. It is not a proof that the real outputs are independent random functions, or that all attacks on concatenated hashes disappear. A new reduction must analyse the actual component construction and its limits. Prefix separation alone must not be presented as 512-bit collision resistance or a completed post-quantum signature proof.

## 2. What the original mathematical argument still says

The correctness invariant of the shared computation is unchanged: XOR of the three nonlinear shares equals the unshared nonlinear operation. The ideal-model seed-tag injectivity argument, false-key counting argument and per-round two-out-of-three soundness mechanism remain useful parts of a research argument.

The concrete instantiation and quantitative quantum bounds must still be justified. In particular, the long-output expansion cannot simply be declared an ideal random oracle because it returns more bytes. The oracle-programming, privacy simulation, public-key pseudorandomness assumption and query-accounting steps require independent review. No new claim of a completed quantum reduction is made in this revision.

For C3, replacing a full encrypted view by a short commitment still introduces the computational-binding obligation described for C2. Correctness and mutation rejection do not discharge it. C3 remains explicitly experimental even after removing the suffix-counter defect.

## 3. Stateful signing and atomic acceptance

`StateStore.sign_once` now snapshots the secret and message before deriving the key identifier, digest or signature. It refuses a connection already inside a transaction or configured for implicit transactions. This prevents a caller from releasing a signature and then rolling back its consumption record. Failure after the autocommitted insert still burns the key.

`StateStore.accept` snapshots every byte field and every Merkle path item before verification. The exact same snapshot is used for signature checking, conflict checks, insertion and state updates. This closes the demonstrated race in which a mutable successor-root buffer could change after message construction and be persisted despite a valid signature on the earlier value.

SQLite durability is not tamper resistance. Copying or restoring a database, retaining raw keys or using another signing path can still defeat local one-use enforcement. Those deployment properties remain outside this implementation.

## 4. Application event references and policies

The low-level state API accepts a native/externally observed reference as caller metadata. That reference is not part of its signature message. An untrusted relay must not supply it as if it were authenticated.

The new higher-level `api.accept_application_event` instead derives a 64-byte application event reference as

`H_v2("SLVS-v2\\x00E", canonical_signed_message, 64)`.

It takes no externally supplied successor reference. Replaying the same message yields the same application reference. Any changed signed field changes the input to that derivation and still requires signature validation. The application policy callback is explicit and must return `True`; the wrapper does not silently interpret an opaque policy label as authorisation. The callback must be a pure predicate because it runs before expensive signature verification. Effects such as payments must wait for successful acceptance.

This does not authenticate native transaction outputs. It establishes an application-level event identifier and local state-processing rule. Mapping it to a ledger and validating actual observed transactions are separate integration work.

## 5. Identity certificates

The certificate layer signs the profile, trusted-authority root, issuer public key, credential reference, fresh 40-byte relationship nonce, operational root, policy, and unsigned 64-bit validity bounds. A certificate's issuer must be a member of the privately maintained identity-authority Merkle tree under a dedicated issuer policy. Every certificate uses a different one-use issuer leaf key.

The relying party supplies its trusted authority root and all expected relationship fields independently. Verification rejects a different issuer root, credential reference, operational root, policy, nonce, expired interval, future interval, substituted field or invalid Merkle path. Certificate buffers and paths are copied to immutable values.

These checks prove authorisation relative to the supplied authority root, assuming signature and Merkle security. Legal identity evidence, revocation, authority replacement and counterparty disclosure remain application matters. The certificate and common authority root are absent from the on-chain transition-message format. This is not an unconditional unlinkability theorem against transaction-graph or timing analysis.

## 6. Script harness and native transaction boundary

The compiler now supports v1 and v2 explicitly. The guarded `api` compiles only a fixed trusted key or root with 512 rounds. The old dynamic-key binary artefacts remain diagnostic verifiers: presenting an unrelated key with a valid signature is expected to succeed there because no owner key is fixed.

The local interpreter now has pre-allocation and execution limits. Its defaults are 16 MiB per element, 64 MiB total logical stack bytes, 8,192 stack items, 512 bytes per decoded number, 16 MiB of script bytes and 128 conditional nesting levels. Active-branch state is tracked in constant time rather than rescanning all open conditionals for each instruction. These are local harness limits, not a statement of current BSV consensus or relay policy. Measured complete 512-round examples fit the limits. Actual process memory and production-node validation remain outstanding.

Without an operation or independently established mechanism that binds supplied bytes to the actual spending transaction, this program cannot detect an output change that leaves its input stack unchanged. Pinning a key, hashing a supplied transaction, first-seen processing or increasing repetition counts does not supply that missing observation. The current code must not be represented as having solved native transaction binding.

## 7. Release requirements still open

- A rigorous review of the full-profile quantum security argument and the concrete hash construction.
- A computational-binding and quantum-unforgeability proof for the compact profile.
- Validation against an actual applicable BSV consensus implementation and its resource rules.
- Native transaction binding if the intended deployment is satoshi custody.
- Secure key lifecycle and anti-rollback support for deployed signers.

Correctness tests and fixed defects are concrete progress. They are not substitutes for these unresolved results.
