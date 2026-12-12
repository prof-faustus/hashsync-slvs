# SLVS research baseline developer guide

This document describes the preserved megabyte SLVS APIs. Use [the HS1 guide](HS1_GUIDE.md) for the kilobyte signature implementation.

This guide uses the guarded SLVS v2 API at 512 rounds and real generated
signatures. Python 3.12+ and the standard library are sufficient. The examples
exercise research code: native transaction-output binding, production BSV
consensus validation and the quantum-security reduction remain open. Read
[the architecture](ARCHITECTURE.md) for the trust boundaries and
[SECURITY-V2.md](../SECURITY-V2.md) for the security status.

## 1. Prepare a checkout

Run commands from the repository root unless a section says otherwise:

```sh
git clone https://github.com/prof-faustus/hashsync-slvs.git
cd hashsync-slvs
python3 --version
python3 -m venv .venv
. .venv/bin/activate
python --version
git rev-parse HEAD
```

The virtual environment is optional; there is no package installation step.
For repeatable results, record the source commit, Python version, commands and
exit codes. The code imports modules directly from the checkout rather than
from an installed distribution. Signature generation uses fresh randomness;
signatures and timing measurements are not byte-for-byte reproducible. Compiler
output is deterministic for the same profile, round count, key and context, as
checked by [the profile suite](../tests_profiles.py).

The complete local workflow is available as:

```sh
python examples/identity_transition.py
```

That [example](../examples/identity_transition.py) issues a full-profile
off-chain identity certificate, performs two application transitions using
distinct signing keys, checks alteration and replay behavior, and executes one
compiled transition in the local Script harness. It uses a temporary on-disk
SQLite database and prints a public JSON summary. Its database is discarded
after the demonstration. It does not create a native BSV transaction.

## 2. Choose the right entry point

| Task | Interface | Result |
|---|---|---|
| Generate a fresh v2 key pair | `seedlock_v2.keygen()` | `(secret, public_key)` |
| Sign with local one-use enforcement | `api.OneUseSigner(database).sign(secret, message)` | Full v2 signature |
| Verify public bytes under a trusted key | `api.verify(public_key, message, signature)` | Boolean |
| Compile a verifier under a trusted key | `api.compile_owned_verifier(public_key)` | `(script_bytes, statistics)` |
| Build a canonical application message | `seedlock_v2.transition_message(...)` | Signed message bytes |
| Keep local state | `StateStore(database, suite=seedlock_v2)` | Explicit v2 store; close it when done |
| Accept a policy-checked application event | `api.accept_application_event(store, ..., policy_check=predicate)` | `(changed, event_ref)` |
| Compile a current application context | `api.compile_application_template(root, asset, prior, depth)` | `(script_bytes, statistics)` |
| Issue an off-chain identity certificate | `identity.issue(..., sign_once=signer)` | `Certificate` |
| Check a certificate against trusted expectations | `identity.verify(certificate, ...)` | Boolean |

The guarded API fixes 512 rounds. The low-level `StateStore` defaults to v1,
and `bsv_script.compile_verifier` / `compile_transition` also default to v1.
Always select v2 explicitly when using those interfaces. Raw
`seedlock_v2.sign` and `compact_v2.sign` do not enforce one-use state.
C3 remains experimental and has no guarded signing wrapper in `api.py`.
Sources: [api.py](../api.py), [state.py](../state.py),
[identity.py](../identity.py) and [compiler interfaces](../bsv_script.py).

The following snippets are standalone, except for the explicitly marked
Script continuation. Each creates fresh demo keys and a temporary database.
Temporary storage is appropriate here because those keys are never used again
after cleanup. An application retaining a signing key must retain its original
authoritative consumption registry as well.

## 3. Sign once and verify public data

```python
from pathlib import Path
from tempfile import TemporaryDirectory

import api
import seedlock_v2 as slvs
from state import OneUseError

secret, trusted_public_key = slvs.keygen()
message = b"demo:v1:approve document revision 7"

with TemporaryDirectory() as directory:
    database = Path(directory) / "one-use.db"
    with api.OneUseSigner(database) as signer:
        signature = signer.sign(secret, message)

    # The consumption record survives closing and reopening the same database.
    with api.OneUseSigner(database) as signer:
        try:
            signer.sign(secret, message)
        except OneUseError:
            pass
        else:
            raise RuntimeError("consumed key was reused")

    assert api.verify(trusted_public_key, message, signature)
    assert not api.verify(trusted_public_key, message + b" changed", signature)
    assert len(signature) == 5_214_376
    print({"verified": True, "signature_bytes": len(signature)})
```

Keep the exact message bytes, signature, public key and profile identifier for
later verification. Copying or verifying the existing signature is permitted;
calling `sign` again is a second signing attempt even when the message is
unchanged. The verifier needs no secret key or signing database.

Choose the verification key from trusted application context. A signature under
an arbitrary key supplied by an untrusted sender only establishes consistency
with that key. The interface does not establish ownership or legal identity.
Sources: [the API](../api.py) and [state implementation](../state.py).

### Registry lifecycle

Use one authoritative registry for every operation that could use the same
secret, including operational and certificate signing and profile migration.
The consumption key is the public key, which is common to v1 and v2. Different
files, copied databases or restored snapshots do not share consumption state.
Open a separate connection for each worker and have those connections use the
same database path. Do not wrap `sign_once` or `accept` in a caller-managed
transaction or change the store's autocommit configuration.

The registry commits consumption before it computes the signature. If signing
later fails, the key stays consumed. The database is not a signature archive and
does not return a previous signature on retry. Applications need their own
durable handling of public signature output and recovery decisions; producing
a second signature with the consumed key is not a recovery mechanism. Secure
secret storage and protection against registry rollback remain deployment work.
See [state.py](../state.py) and
[the state security analysis](../SECURITY-V2.md#3-stateful-signing-and-atomic-acceptance).

## 4. Sign and accept an application event

This example models a counter update. Its deliberately small policy accepts
one exact action and successor root selected in advance. It does not implement
a general payment, asset or policy language.

```python
from pathlib import Path
from tempfile import TemporaryDirectory

import api
import seedlock_v2 as slvs
from state import StateStore

asset = b"demo:counter:001"
prior = b"demo:trusted-initial-reference"
policy = b"demo:counter-policy:v1"
action = b"set-counter:42"

current_keys = [slvs.keygen(), slvs.keygen()]
current_tree = slvs.tree([slvs.leaf(pk, policy) for _, pk in current_keys])
root = current_tree[-1][0]
secret, public_key = current_keys[0]
path = tuple(slvs.proof(current_tree, 0))

# Retain the successor secret if continuing this demonstration with another
# event. It has not signed anything and is distinct from the current key.
next_secret, next_public_key = slvs.keygen()
next_root = slvs.leaf(next_public_key, policy)

message = slvs.transition_message(
    asset, prior, root, public_key, policy, next_root, action
)

def policy_check(transition):
    # A pure predicate: no state changes or external actions here.
    return (
        transition.policy == policy
        and transition.action == action
        and transition.next_root == next_root
    )

with TemporaryDirectory() as directory:
    store = StateStore(Path(directory) / "application.db", suite=slvs)
    try:
        # Initial state comes from trusted application setup.
        store.register_asset(asset, prior, root)
        signature = store.sign_once(secret, message)
        event = dict(
            asset=asset,
            prior=prior,
            root=root,
            public_key=public_key,
            policy=policy,
            next_root=next_root,
            action=action,
            path=path,
            signature=signature,
        )
        changed, event_ref = api.accept_application_event(
            store, **event, policy_check=policy_check
        )
        assert changed is True and len(event_ref) == 64

        changed_again, same_ref = api.accept_application_event(
            store, **event, policy_check=policy_check
        )
        assert changed_again is False and same_ref == event_ref
        print({"accepted": changed, "replay_changed_state": changed_again})
    finally:
        store.close()
```

The callback sees a `state.Transition`: its branch-key attribute is `pk`, while
the high-level function argument is named `public_key`. The wrapper copies byte
buffers and path entries before calling the predicate. It supplies the derived
application reference as `transition.next_ref`. Return the actual Boolean
`True` to authorize the policy; a merely truthy value is rejected.

Policy runs before signature verification and may also run on replays. Perform
effects only after successful acceptance and only when `changed` is `True`.
Coordinating external effects with the local commit still requires an
application-level recovery design; this store has no external transaction or
outbox mechanism. A competing valid transition from the same prior state raises
`ConflictError`. Sources: [api.py](../api.py), [state.py](../state.py) and
[application regressions](../tests_application.py).

For a subsequent event, use the returned `event_ref` as `prior`, the previous
`next_root` as the current root, and the corresponding fresh successor key.
This example's successor tree has one leaf, so its proof is empty. Select another
fresh successor root and sign that next canonical message exactly once. The
[complete example](../examples/identity_transition.py) demonstrates two events.

`event_ref` is a 64-byte application event identifier derived from the signed
message. It is not a native transaction ID. Do not replace it with an untrusted
relay's proposed reference. The lower-level `StateStore.accept` supports
externally observed references, but requires a trusted adapter because its
`next_ref` is not signed. See
[the reference boundary](../SECURITY-V2.md#4-application-event-references-and-policies).

## 5. Compile and run the same event locally

The following continues the previous snippet using its public `event` values;
it needs neither the secret nor an open database:

```python
import api
from bsv_script import execute

script, statistics = api.compile_application_template(
    event["root"], event["asset"], event["prior"], len(event["path"])
)
path_bytes = b"".join(
    bytes([direction]) + sibling for direction, sibling in event["path"]
)
initial_stack = [
    event["prior"],
    event["policy"],
    event["next_root"],
    event["action"],
    path_bytes,
    event["signature"],
    event["public_key"],
]
final_stack, steps = execute(script, initial_stack)
assert final_stack == [b"\x01"]
print({"local_script_accepted": True, "script_bytes": len(script), "steps": steps})
```

Stack lists are ordered from bottom to top. Every element must be immutable
`bytes`. A path is exactly `depth * 65` bytes: one canonical `0` or `1` byte and
one 64-byte sibling for each step from leaf to root. A depth-zero path is `b""`.
Invalid execution may raise rather than return a false stack; callers handling
arbitrary inputs must treat execution errors as rejection.

For a plain message under one trusted key, use
`api.compile_owned_verifier(public_key)` and execute its script with
`[message, signature]`. `bsv_script.runverify(script, public_key, message,
signature, fixed=True)` provides a Boolean-result convenience wrapper for that
fixed-key case. The `fixed=True` flag selects the correct two-item initial stack.
Source: [bsv_script.py](../bsv_script.py).

Compilation fixes cryptographic context. It does not incorporate the Python
policy callback, consume a signing key, update application state, verify identity
or authenticate native transaction outputs. The local interpreter's success is
not evidence of production BSV consensus acceptance. See
[the execution boundary](ARCHITECTURE.md#6-script-compilation-and-execution-boundary).

## 6. Issue and verify an off-chain identity certificate

This is a self-contained test authority and relying party. In an actual
integration, the relying party obtains its trust root through independent
identity evidence before receiving the certificate. All expected relationship
fields below are selected before issuance, rather than copied from the result.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
import secrets

import identity
import seedlock_v2 as slvs
from state import StateStore

issuer_keys = [slvs.keygen(), slvs.keygen()]
issuer_tree = slvs.tree([identity.issuer_leaf(pk) for _, pk in issuer_keys])
trusted_authority_root = issuer_tree[-1][0]
issuer_secret, issuer_public_key = issuer_keys[0]

operational_secret, operational_public_key = slvs.keygen()
expected_policy = b"demo:counter-policy:v1"
expected_operational_root = slvs.leaf(operational_public_key, expected_policy)
expected_credential_ref = b"demo:credential:subject-001"
expected_nonce = secrets.token_bytes(40)

with TemporaryDirectory() as directory:
    store = StateStore(Path(directory) / "identity.db", suite=slvs)
    try:
        certificate = identity.issue(
            issuer_secret,
            authority_root=trusted_authority_root,
            issuer_path=slvs.proof(issuer_tree, 0),
            credential_ref=expected_credential_ref,
            operational_root=expected_operational_root,
            policy=expected_policy,
            relationship_nonce=expected_nonce,
            not_before=1_000,
            not_after=2_000,
            sign_once=store.sign_once,
        )
        expected = dict(
            trusted_authority_root=trusted_authority_root,
            expected_credential_ref=expected_credential_ref,
            expected_operational_root=expected_operational_root,
            expected_policy=expected_policy,
            expected_relationship_nonce=expected_nonce,
        )
        assert identity.verify(certificate, **expected, now=1_500)
        assert not identity.verify(certificate, **expected, now=2_000)
        print({"certificate_verified": True, "expired_certificate_accepted": False})
    finally:
        store.close()
```

Validity uses `[not_before, not_after)` and requires unsigned 64-bit integer
values. The test values above are deliberately fixed; real applications must
choose a common time convention and provide a trusted current time. Each new
certificate needs a different issuer key, even for the same recipient or an
updated interval. The issuer tree allows multiple certificates under one
authority root without key reuse. The operational key is independent of the
issuer key and has not been consumed by issuing the certificate.

`identity.issue` validates issuer membership and validates the signature returned
by `sign_once`. Use a durable callback such as `StateStore.sign_once` or an
`api.OneUseSigner` instance's `sign` method. A callback that calls pure `sign`
without consumption tracking does not meet the intended one-use contract.
Identity fields stay in the off-chain certificate. Certificate verification does
not establish legal identity on its own, and the module does not implement
revocation or authority replacement. Sources: [identity.py](../identity.py) and
[identity tests](../tests_identity.py).

## 7. Reproduce bytecode builds

### Full v2 self-test

The CLI requires an explicit key mode and defaults to v2 at 512 rounds:

```sh
python bsv_script.py --test --output /tmp/slvs-v2-demo.bsvscript
```

This generates a fresh test key, compiles a verifier fixed to it, signs a test
message, checks local acceptance and checks rejection of a changed message. The
file is fixed to that fresh test key; the command is a demonstration, not a
reusable application locking-script deployment. See [the CLI](../bsv_script.py).

To compile a repeatable verifier for an independently trusted key, put that
key's 128 hexadecimal characters in `SLVS_PUBLIC_KEY_HEX` and run:

```sh
python bsv_script.py --profile v2 --public-key "$SLVS_PUBLIC_KEY_HEX" --output /tmp/slvs-owned.bsvscript
```

The key is public, but its trusted origin still matters. The same public key,
profile and round count produce the same verifier bytes. The CLI's
`--diagnostic-dynamic-key` mode deliberately lets the witness choose a key and
does not establish an owner.

### Preserve the historical artifacts

The following checks the checked-in v1 and C2 binaries without overwriting them:

```python
from pathlib import Path
import hashlib
from bsv_script import compile_verifier

for filename, compact in (
    ("slvs512.bsvscript", False),
    ("slvs-c2-512.bsvscript", True),
):
    script, _ = compile_verifier(512, compact_format=compact, profile="v1")
    assert script == Path(filename).read_bytes()
    print(filename, len(script), hashlib.sha256(script).hexdigest())
```

Those historical files are dynamic-key verifiers. Their exact reproduction is
a regression check, not an endorsement of their withdrawn concrete-security
estimate. Current full-v2 and C3 measurements are generated by
[`tests_profiles.py`](../tests_profiles.py). C3 can be explored with
`--compact`, but its binding and quantum-security arguments remain incomplete.

Reduced-round runs require both `--rounds` and
`--allow-insecure-test-profile`. They are functional test settings and must not
be used for application authorization. The guarded API has no such override.
[CLI regressions](../tests_cli.py) check these boundaries.

## 8. Run the regression suites

Run the following sequentially from the repository root. Stop and inspect any
nonzero exit code; success of a later command does not excuse an earlier failure.

```sh
set -e
python tests_vm.py
python -O tests_vm.py
python tests_vm_hardened.py
python -O tests_vm_hardened.py
python tests.py
python tests_dev.py
python tests_profiles.py
python tests_identity.py
python tests_application.py
python tests_cli.py
python -m unittest redteam.test_state_attacks -v
python redteam/test_vm_attacks.py
python redteam/crypto_hash_expansion.py
python redteam/crypto_reduced_round_control.py
```

| Checks | What they exercise |
|---|---|
| `tests_vm.py`, `tests_vm_hardened.py`, including `-O` runs | Local opcode semantics, malformed inputs and resource limits, including behavior without Python assertions |
| `tests.py`, `tests_dev.py` | Historical v1/C2 signatures, Script agreement, transcript mutations and local state behavior |
| `tests_profiles.py` | Exact v2 prefix encoding, version rejection, historical bytecode equality, full v2/C3 signatures and current Script templates |
| `tests_identity.py` | Full-profile certificates, independent expected context, validity boundaries, immutable snapshots and issuer-key separation |
| `tests_application.py` | Guarded parameters, policy rejection, deterministic event references, idempotent replay and conflicts |
| `tests_cli.py` | Explicit key modes, full-v2 defaults and reduced-profile opt-in |
| `redteam.test_state_attacks` | Transaction, mutable-buffer, reference-trust and cross-profile registry regressions |
| `redteam/test_vm_attacks.py` | Reference/Script comparisons and local parser/parameter boundaries |
| `redteam/crypto_hash_expansion.py` | Reproduction of the historical suffix-counter structural factorisation |
| `redteam/crypto_reduced_round_control.py` | Expected forgery at a deliberately insecure four-round setting; default 512-round rejection |

The last control is an intended negative control, not a demonstrated break of
the full profile. The hash-expansion reproduction verifies structure; it does
not find a full-profile changed-message forgery. These scripts themselves
describe the limits of their results.

The suite is also configured in [the CI workflow](../.github/workflows/ci.yml).
A checked-in workflow is not a hosted execution receipt; report hosted success
only when there is an observed run for the relevant revision.

### Generated files and evidence

`tests_dev.py` rebuilds `slvs-c2-512.bsvscript`; for unchanged compiler inputs
its bytes should match the historical artifact. `tests_profiles.py` rewrites
`redteam/v2-profile-results.json`, including timing values that vary by run.
Review `git status --short` and the resulting diff after testing. Do not treat
every regenerated timing change as a source change.

For optional full local resource measurements, run:

```sh
python redteam/test_vm_attacks.py --full
```

That option measures historical v1/C2 local executions; current v2/C3 resource
measurements come from `tests_profiles.py`. Logical stack-byte counts are not
process peak RSS or production BSV node measurements. Full-profile tests create
multi-megabyte witnesses and may take substantially longer than the small VM
regressions. The checked-in [local check record](../redteam/final-checks.json)
records one environment's results; it is not a runtime guarantee.

## 9. Diagnose integration errors

| Symptom | Likely next check |
|---|---|
| `OneUseError` | The original registry has already reserved this key, including a failed signing attempt; retrieve an existing public signature or move to a fresh authorized key |
| `StateTransactionError` | Close or resolve the caller's transaction and restore normal connection usage; state methods require idle autocommit |
| `v2 application state store required` | Construct `StateStore(..., suite=seedlock_v2)` |
| `application policy rejected event` | Check the application predicate and its independently supplied expectations; it must return `True` exactly |
| `ConflictError` | Inspect the registered asset/prior/root and previously accepted event; replay of the same accepted event returns `False` instead |
| `api.verify` returns `False` | Check trusted key, exact message bytes, profile, full signature length and whether the witness was altered |
| Certificate verification returns `False` | Check every expected relationship field, trusted authority root, interval, issuer proof and profile |
| Local Script rejection or exception | Check profile, fixed/dynamic stack shape, path encoding, signed fields and configured harness limits |

Source definitions are in [state.py](../state.py), [api.py](../api.py),
[identity.py](../identity.py) and [bsv_script.py](../bsv_script.py).
Changing a registry record, weakening a predicate or switching to reduced rounds
does not repair an authorization mismatch. Diagnose the mismatched assumption
at the relevant interface and retain the original public evidence.
