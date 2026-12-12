# Red-team review and remediation

Review date: **11 December 2026**. Baseline: `195d9821732bd7d19faa453c0f7bda81409cba37`.

## Result

This revision contains implemented fixes, versioned cryptographic changes, executable regression checks and the preserved baseline evidence. It closes two state-handling defects, removes a specific shared-prefix defect in the hash expansion, adds checked off-chain identity certificates, introduces deterministic application-event references, and makes the local execution and command-line boundaries stricter.

**It does not establish the complete requested security result.** No practical forgery of the 512-round profile or recovery of its signing secret was demonstrated in this review. That negative result is not a security proof. The concrete quantum-security reduction, compact-profile binding proof, native transaction-output binding and production consensus validation remain open.

The review used the supplied source, mathematical analysis and local execution. No external cryptographic research or prior-art search was performed. The findings below distinguish demonstrated defects, missing integration properties, expected test-parameter behaviour and unproved security claims.

## Findings and status

| ID | Finding | Importance | Current status |
|---|---|---|---|
| C-01 | Long suffix-counter hashes share a 256-bit intermediate state | High for the claimed concrete security margins | Exact structure removed in v2/C3; replacement concrete-security proof remains open |
| S-01 | Mutable successor-root data can differ between signature verification and persistence | High: unauthorised local state can be stored | Fixed by a single immutable snapshot used throughout acceptance |
| S-02 | A caller-open SQL transaction can roll back key consumption after a signature is released | High: one-use enforcement can be defeated | Fixed by enforcing idle autocommit before signing or accepting state |
| A-01 | Low-level successor references are caller metadata, not signed fields | High if a relay field is treated as authoritative | New application API derives its own reference; low-level external-reference boundary documented |
| I-01 | Prior identity support tested a generic signature but did not validate a certificate relationship | Missing mandatory application property | Certificate issuance and relying-party validation implemented |
| V-01 | Tiny programs can request excessive interpreter allocations | Availability risk in the local harness | Per-element, aggregate, item-count, numeric and script-size limits implemented |
| P-01 | Research parameter APIs and the command line allow insecure small profiles | High if exposed as a real signing configuration | Guarded API pins 512 rounds; CLI defaults to 512 and requires explicit reduced-profile opt-in |
| N-01 | Supplied application bytes are not bound to actual spending-transaction outputs | Critical deployment gap for native coin custody | Open; no native custody claim is made |
| C-02 | Compact hidden-view commitments lack the required quantum binding reduction | Material proof gap | Open for C3 as well as historical C2 |
| V-02 | A local interpreter is not independent production BSV consensus validation | Material deployment gap | Open |

## C-01: hash expansion

The old concrete expansion appended the component counter:

```text
concat_i SHA256(domain || input || LE32(i))
```

When the domain and input contain complete SHA-256 blocks, each output component absorbs those same blocks before the counter is encountered. For equal input length and a fixed remaining tail, every component therefore factors through the same 256-bit intermediate state. A longer concatenated output cannot be assigned the generic collision strength of an independent random function merely because it contains more bytes.

The independent compression/continuation check in `redteam/crypto_hash_expansion.py` reproduces this factorisation and cross-checks SHA-256 at twelve boundary lengths. It covers the compact view commitment, internal Merkle nodes and a long challenge input. Short seed tags do not have the same free multi-block prefix, and the finding must not be generalised to them without a separate argument.

The v2 expansion moves the counter before the domain and input:

```text
concat_i SHA256(LE32(i) || domain || input)
```

Each component now differs in its first compression block. All domains are versioned, the reference implementations and Script compiler agree, and cross-version signatures are rejected. The original v1/C2 bytecode is unchanged.

This eliminates the demonstrated identical-prefix factorisation. It does **not** prove independence of the concrete components or a completed quantum reduction. A collision target, a second-preimage target and a complete signature forgery are different claims. In particular, the signer's fresh nonce prevents an arbitrary precomputed message collision from automatically becoming a changed-message forgery. No such full-profile forgery was produced.

Historical numerical security claims are explicitly corrected at the start of `SECURITY.md` and `SECURITY-C2.md`. The original reasoning is preserved so the change is reviewable. Further analysis is in `redteam/crypto-audit.md` and `SECURITY-V2.md`.

## S-01 and S-02: state handling

The baseline accepted mutable buffers inside a shallowly frozen transition dataclass. Its message could be formed using one successor root, verified successfully, and then a different root could be persisted if another thread modified that buffer during verification. The regression reproduces that boundary using a genuine full-profile signature and verifies that the fixed code persists the original signed bytes.

The new state implementation copies all message fields, reference metadata, signatures and Merkle path entries before use. Directions must be integer zero or one, not a boolean or alternate numeric representation. Verification, conflict detection and database updates all use the same snapshot.

The baseline signer also allowed its consumption insert to join a transaction already opened by its caller. That caller could receive a signature and then roll the transaction back. The fixed signer refuses both an active transaction and a connection configured for implicit transactions. With ordinary autocommit, consumption is committed before signature computation; an interrupted or failed signing attempt still burns the key.

The registry keys consumption by the public key, so opening the same registry under v1 and v2 does not create a second signing allowance for the same secret. SQLite still does not prevent restoration of an old database, cloning a registry or use of a retained raw key outside the guarded signer. Those require deployment controls and are not disguised as properties of this patch.

## A-01: successor references and policy

`StateStore.accept` supports references reconstructed from an independently observed event. That low-level reference is not itself a signed field. Calling it with an untrusted relay's proposed reference would assign authority that the signature never provided.

`api.accept_application_event` removes that input from its higher-level interface. It derives a 64-byte application event reference from the canonical signed message, requires an explicit application policy validator, and then applies atomic local state acceptance. The same event produces the same reference; an exact replay is idempotent; competing successors of an already accepted state are rejected.

The derived value is an **application event ID**, not a native transaction ID. This change fixes the relay-reference ambiguity for that API. It does not create native transaction introspection or network-wide first-seen consensus. The policy callback is trusted application code and must be side-effect-free; returning `True` means the application accepts the event's semantics, subject to successful cryptographic verification and state acceptance.

## I-01: off-chain identity

`identity.py` now implements certificate issuance and verification. A certificate binds the version, authority root, issuer key, credential reference, relationship nonce, operational root, policy and validity interval. Issuer membership is checked under a dedicated certificate policy. Issuance uses a caller-provided durable one-use signing operation and verifies its returned signature before producing a certificate.

Verification requires the relying party to supply the trusted authority root and expected relationship fields. It rejects substituted roots, altered policies, changed credential references, different nonces, future or expired validity intervals, malformed paths and modified signatures. Certificate values are copied into immutable byte strings.

The common authority root and certificate are absent from the application transition message. Independently generated operational roots can be privately certified without inserting a shared identity marker into that format. This is a concrete separation of identity data from public transition data; it is not a theorem against transaction-graph, timing or voluntary disclosure linkage. A certificate authenticates a relationship to a trusted root; independent evidence is still needed to associate that root with a legal identity.

## V-01 and P-01: execution and entry points

The local interpreter checks allocation budgets before large `NUM2BIN` allocations and active data-push slices. It limits element bytes, total logical stack bytes, stack items, numeric input width, script bytes, execution steps and conditional nesting. A final review also identified repeated scans of the conditional stack; these are replaced by constant-time active-branch tracking. Nested `ELSE` tests check that inactive parents remain inactive. Disabled conditional opcodes are rejected even in inactive branches. Peak stack accounting now includes the transient numeric index used by `ROLL`; historical bytecode remains identical.

These limits describe this harness. They do not assert current BSV consensus or relay policy, and logical stack-byte totals are not process RSS measurements. The full 512-round v2 and C3 tests fit the selected defaults.

A separate adversarial control constructs a signature at four rounds without the target secret, by searching the small challenge space. This is expected for an intentionally insecure test profile. The default 512-round verifier rejects its length. The control demonstrates why mere signature-mutation tests are insufficient.

The guarded API has no rounds override. The CLI now defaults to 512 rounds and v2, requires an explicit trusted-key, self-test or diagnostic dynamic-key mode, and rejects reduced-round settings unless `--allow-insecure-test-profile` is supplied. An unrelated signer's valid signature fails a verifier compiled with the trusted public key. The older dynamic-key artefacts remain diagnostic and do not by themselves designate an owner.

## N-01: native transaction binding

The generated verifier receives application bytes and a witness. It does not obtain the actual spending transaction's output vector. Therefore, changing native transaction outputs while leaving those supplied bytes unchanged is outside the program's observable inputs. Pinning the owner's key, pinning a prior application reference or hashing a supplied transaction description does not close that observation gap.

No claim is made that all possible BSV mechanisms have been ruled out. The finding is about this implementation and its current instruction path. A native-custody completion must demonstrate an enabled, hash-only mechanism that compares the authorised action to the actual transaction being validated, followed by validation against the applicable production implementation. Substituting ECDSA would not satisfy the requested design.

## Evidence and reproduction

`redteam/final-checks.json` records the commands, return codes, elapsed times, source hashes and corresponding log paths for the complete local regression run. `redteam/control-flow-checks.json` records the focused checks after the final conditional-depth and active-branch change, including complete v2/C3 profiles. The CI workflow invokes the same regression programs. Hosted CI execution must be confirmed separately; a workflow file is not a hosted run receipt.

The checks cover:

- Full 512-round signing and verification in both reference code and compiled Script, including rolling Merkle transitions.
- Public signature copying, changed messages, substituted roots and keys, malformed encodings and cross-version rejection.
- Identity context, validity intervals, nonce substitution and issuer membership.
- Persistent one-use state, failed-signing key consumption, competing signers, rollback boundaries and concurrent mutable-buffer changes.
- Application event references, policy rejection, idempotent replay and conflicting successors.
- Resource budgets, malformed bytecode, signed arithmetic and interpreter behaviour under Python optimisation.
- Independent reduced-profile reference/Script comparisons: 48 positive checks, 288 signature mutations and 1,024 Merkle direction encodings.
- Exact SHA expansion factorisation and the intentionally insecure four-round forgery control.

These counts are reported by their respective programs, rather than added into a misleading single security score. The complete suite, including generated evidence, can be reproduced with the commands in the README.

## Size and remaining work

At 512 rounds, v2 has a 5,214,376-byte signature and a 3,721,143-byte fixed-key verifier. C3 has a 2,789,544-byte signature and a 3,840,370-byte fixed-key verifier. C3's witness is 46.5% smaller, while total witness plus verifier decreases from 8,935,519 to 6,629,914 bytes, excluding transaction framing and application fields. These are measured implementation sizes, not a globally minimal construction.

The next security gates are the concrete full-profile reduction, a separate compact binding reduction, native transaction binding and independent production-node execution. Further size reductions must preserve those requirements. Passing these regressions is evidence for the specific behaviour tested; it is not a substitute for the outstanding proofs.
