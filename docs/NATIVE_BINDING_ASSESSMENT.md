# Recommendation 1: native transaction binding

## Status

**Historical assessment of the original no-ECDSA-operation constraint.**

The user subsequently authorised ECDSA operations as a simultaneous additional
check, with HS1 remaining mandatory. Work under that revised instruction is
described in [the native binding guide](NATIVE_BINDING_GUIDE.md) and
[its proof note](NATIVE_BINDING_PROOF.md). The analysis below records why the
original combined restrictions blocked native binding; it is not a claim that
the subsequently authorised construction is blocked for the same reason.

The requested sequence is to complete native transaction binding and target-interpreter validation before starting recommendations 2–7. Only recommendation 1 has been investigated in this change.

The HS1 authorisation message must be connected to the transaction actually executing its Script. Application validation already reconstructs that message from observed transaction bytes. A Script check of the same witness-supplied message does not supply the native connection.

The current requirements retain hash-based signing, exclude ECDSA and an ECDSA binding helper, use existing BSV instructions, and make no consensus modification. The inspected upstream interpreter exposes no output-dependent route that meets all of those constraints.

This is a limitation of available authenticated inputs, not a claim that hash-based signatures, other post-quantum algorithms, or arbitrary arithmetic cannot be programmed in Script.

## Pinned source and scope

Project baseline: [`85b8fab4b070beb93718b61d329c01a310d253e5`](https://github.com/prof-faustus/hashsync-slvs/tree/85b8fab4b070beb93718b61d329c01a310d253e5).

Official upstream inspected: [`bitcoin-sv/bitcoin-sv`, commit `6504a3aff65ba97c0f6c80962b033e35ecbfed4b`](https://github.com/bitcoin-sv/bitcoin-sv/tree/6504a3aff65ba97c0f6c80962b033e35ecbfed4b). The connected GitHub API identified this as the master head during this assessment. This pins source semantics; it does not assert a particular network activation state or identify a running deployment.

Primary source files:

- [Interpreter implementation](https://github.com/bitcoin-sv/bitcoin-sv/blob/6504a3aff65ba97c0f6c80962b033e35ecbfed4b/src/script/interpreter.cpp).
- [Interpreter/checker interface](https://github.com/bitcoin-sv/bitcoin-sv/blob/6504a3aff65ba97c0f6c80962b033e35ecbfed4b/src/script/interpreter.h).
- [Opcode enumeration](https://github.com/bitcoin-sv/bitcoin-sv/blob/6504a3aff65ba97c0f6c80962b033e35ecbfed4b/src/script/opcodes.h).
- [Execution flags](https://github.com/bitcoin-sv/bitcoin-sv/blob/6504a3aff65ba97c0f6c80962b033e35ecbfed4b/src/script/script_flags.h).
- [Signature-hash types](https://github.com/bitcoin-sv/bitcoin-sv/blob/6504a3aff65ba97c0f6c80962b033e35ecbfed4b/src/script/sighashtype.h).

These files were read directly to check runtime compatibility. No external signature-design search was performed. Source identities are recorded in [the provenance manifest](../validation/native-context-source.json).

## Authenticated context exposed to Script

The `BaseSignatureChecker` interface provides four methods: `CheckSig`, `CheckLockTime`, `CheckSequence`, and `Version`. The interpreter's uses of that interface were traced through `EvalScript`, `VerifyScript`, and `TransactionSignatureChecker`.

| Route | Context supplied or checked | Native output binding under the current constraints |
|---|---|---|
| `OP_VER` | Actual transaction version in the applicable Chronicle UTXO era | No output information |
| `OP_VERIF`, `OP_VERNOTIF` | Comparison with the actual transaction version in the applicable era | No output information |
| Version-dependent encoding and policy checks | Actual transaction version | No output information |
| `OP_CHECKLOCKTIMEVERIFY` | Locktime and final-sequence condition when enabled for the old UTXO era | No output information; treated as NOP2 for post-Genesis UTXOs |
| `OP_CHECKSEQUENCEVERIFY` | Version/current sequence when enabled for the old UTXO era | No output information; treated as NOP3 for post-Genesis UTXOs |
| `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` | Actual transaction signature hash through `CheckSig` | Output coverage depends on hash type; invokes elliptic-curve signature verification |
| `OP_CHECKMULTISIG`, `OP_CHECKMULTISIGVERIFY` | Repeated use of the same `CheckSig` route | Same restriction |
| SHA-256 and the other hash instructions | Hash of a stack element | The bytes are supplied by the program/witness, not read from native outputs |
| `OP_CODESEPARATOR` | Changes the script portion used by signature checking | Does not expose native transaction bytes or a native digest to the stack |

The native C++ implementation contains output-hash functions. `TransactionSignatureChecker::CheckSig` reaches them through `SignatureHash`, then calls `VerifySignature`, which calls `CPubKey::Verify`. Those C++ functions are not independently callable Script instructions.

Chronicle's real version context is included in this assessment. It would be incorrect to describe every non-signature instruction as completely transaction-independent.

## Why a larger program cannot supply the missing input

Fix the executing input, its spent output, the locking and unlocking programs, execution flags and limits, and the transaction's version, locktime and input sequences. Consider execution without invoking the signature-checking family.

The starting program and stack are fixed. The version, locktime and sequence checks, where available, return the same results. Every other permitted operation reads only program constants, stack values, control state, or the fixed execution parameters. Induction over execution therefore gives the same intermediate state and result for any otherwise-valid transactions that differ only in their output vector.

The required property is precisely that authorisation depends on the native output vector. It cannot be established by a program whose permitted runtime inputs omit that vector.

A hash, Merkle proof, transaction identifier, or second hash-based signature over a supplied transaction description can authenticate that description. It does not establish that the description belongs to the transaction executing the Script. First-seen handling and single-spend state do not add that comparison.

Rejecting every spend would avoid authorising an incorrect output, but would not implement the required usable payment system.

## Consequence for implementation

There is no conforming implementation of recommendation 1 against this pinned interpreter while every stated constraint remains in force. The existing HS1 compiler and application adapter have therefore not been relabelled as a completed native binding implementation.

In particular, this assessment has not:

- Added an ECDSA helper.
- Invented or activated a context opcode.
- Treated a caller-supplied field as authenticated runtime context.
- Changed consensus rules.
- Started recommendations 2–7.

## Decision needed to continue recommendation 1

One of the following would provide a new basis for work, but none is assumed to be authorised:

1. A target interpreter with an existing, consensus-enforced non-ECDSA context mechanism that supplies the required actual transaction data. Its build, source, activation conditions and semantics would need inspection.
2. Explicit permission to evaluate use of the native signature-checking operation solely as a public transaction-context binding mechanism, while HS1 remains the secret signing authority. This still uses elliptic-curve verification and therefore changes the current restriction. It is not implemented or represented as proven post-quantum binding here.
3. An explicit scope change to application-enforced authorisation or to a changed runtime/consensus. Neither would satisfy the original native-binding requirement unchanged.

## Completion requirements after resolving the constraint

Recommendation 1 is complete only when all of the following are supported by implementation and evidence:

1. A permitted native mechanism is identified and its transaction coverage is specified.
2. The compiler binds the exact HS1-authorised content to that native context.
3. The implementation accepts intended authorised transactions and rejects inconsistencies in authorised recipients, values, inputs, scripts and timing fields within the selected coverage.
4. The actual pinned target interpreter validates the implementation under explicit execution flags and UTXO-era conditions.
5. Exact sizes, resource costs and remaining assumptions are documented against the implemented revision.

## Checks completed

This assessment checked the published project head, inspected its compiler/application boundary, inventoried the accessible local execution environment, read the pinned upstream files, and independently reviewed their context data flow. No native node binary was available in the inspected environment; the current project CI contains Python tests and no native interpreter build.

No production-node execution, new transaction-binding implementation, vulnerability reproduction, or new cryptographic security proof is claimed. Runtime implementation files are unchanged by this assessment.
