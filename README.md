# HashSync / SLVS

Hash-only, one-use public signatures and BSV application-state authorisation research. No ECDSA, Schnorr, elliptic-curve operations, lattice operations or third-party cryptographic libraries. Python 3.12+ and its standard library are sufficient.

[Public repository](https://github.com/prof-faustus/hashsync-slvs) · [Architecture](docs/ARCHITECTURE.md) · [Developer guide](docs/DEVELOPER_GUIDE.md) · [GitHub Actions](https://github.com/prof-faustus/hashsync-slvs/actions/workflows/ci.yml)

## Current development version

The December 2026 review found defects in state handling and a mismatch between the concrete hash expansion and its security model. This revision adds **SLVS v2**, fixes the state defects, adds an off-chain identity-certificate verifier, and bounds the local Script interpreter's resource use. The original v1 and C2 bytecode are preserved for exact comparison.

**The complete requested security result is not established.** The generated Script checks supplied application messages. It does not bind native transaction outputs. Neither profile has been validated on a production BSV consensus interpreter. The quantum-security argument remains a research obligation, including for the compact profile. These are functional research implementations, not a completed native coin-custody implementation.

Read [the review and remediation record](REDTEAM.md) and [the version 2 security note](SECURITY-V2.md) for evidence and remaining work.

## What changed

- The v2 hash expansion places each component counter before its domain and input. This removes the exact identical-prefix intermediate-state defect found in the v1 expansion. It does not by itself prove a wide-output random-oracle model.
- The one-use registry snapshots signing inputs and refuses caller-open or implicit database transactions before releasing a signature. Its public-key registry is shared across wire versions.
- State acceptance verifies and persists the same immutable transition bytes, closing a concurrent-buffer-mutation defect.
- The higher-level application API derives successor references from the signed message and requires an explicit policy validator. A relay cannot supply its own successor reference through this API.
- Identity certificates are checked against a separately trusted authority root, expected operational root, credential reference, policy, relationship nonce and validity interval. Identity data stays in the off-chain certificate.
- The local interpreter limits element bytes, aggregate stack bytes, item count, numeric operand width, script size and conditional nesting. It checks allocation budgets before large `NUM2BIN` results and push slices, and tracks active branches in constant time.
- `api.py` fixes the full security parameter at 512 rounds and compiles verifiers with a supplied trusted key or root. Small profiles remain accessible only in the lower-level research interfaces.
- The command-line compiler defaults to v2 at 512 rounds, requires an explicit key mode, and refuses reduced-round profiles without a dedicated test flag.

## Profiles and measured sizes

| Profile | Hash expansion | Signature, 512 rounds | Fixed-key verifier | Status |
|---|---|---:|---:|---|
| v1 | Counter after input | 5,214,376 B | Historical artefact | Preserved baseline; concrete-security estimate withdrawn |
| C2 | Counter after input, compact views | 2,789,544 B | Historical artefact | Preserved experiment; binding proof incomplete |
| v2 | Counter before domain/input | 5,214,376 B | 3,721,143 B | Current full-transcript research profile |
| C3 | v2 expansion, compact views | 2,789,544 B | 3,840,370 B | Current compact experiment; binding proof incomplete |

The fixed-key sizes above were measured by `tests_profiles.py`. C3 retains the 46.5% witness-size reduction. Including its verifier, it uses 6,629,914 bytes versus v2's 8,935,519 bytes, excluding transaction framing and application fields. No globally minimal-size claim is made. Resource measurements count logical stack bytes, not process peak RSS or node resource requirements.

## Use the guarded development API

For a complete runnable example, start with:

```sh
python examples/identity_transition.py
```

The example creates an off-chain identity certificate, signs two application transitions with distinct one-use keys, verifies Merkle membership and compiled Script, and checks altered-message rejection, registry persistence and replay handling. It uses temporary local data and prints only check results and measured sizes. See the [developer guide](docs/DEVELOPER_GUIDE.md) for the individual integration steps and their trust inputs.

```python
import api
import seedlock_v2 as slvs

secret, trusted_public_key = slvs.keygen()
with api.OneUseSigner('one-use.db') as signer:
    signature = signer.sign(secret, b'complete application message')

assert api.verify(trusted_public_key, b'complete application message', signature)
verifier, statistics = api.compile_owned_verifier(trusted_public_key)
```

The public message, key and signature may be retained and verified without the secret. Exact signature copying is allowed; acceptance of changed messages is tested. This example does not prove unconditional future security. The secret is supplied by the caller; secure storage and anti-rollback protection are not implemented by Python or SQLite.

`api.compile_application_template(root, asset_id, prior_ref, depth)` fixes the current application context. `api.accept_application_event(...)` computes a signed-message-derived event reference, requires a policy callback and applies local first-seen state acceptance. These references are **application event IDs**, not native transaction IDs. The lower-level `StateStore.accept` remains available for externally observed references, whose source must be trusted.

`identity.issue` and `identity.verify` implement off-chain credentials. A verifier must obtain its trusted authority root using independent identity evidence. Signing a certificate does not establish that its issuer has a particular legal identity. Use a distinct issuer leaf key for each certificate; the identity Merkle tree allows multiple certificates without reusing a signing key.

The command-line compiler requires `--public-key <128 hex characters>`, `--test` for a fresh fixed-key self-test, or `--diagnostic-dynamic-key` for an explicitly ownerless diagnostic. It defaults to v2 and 512 rounds. Small research runs additionally require `--allow-insecure-test-profile`; they are not secure signing profiles.

## Reproduce the checks

```sh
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
python examples/identity_transition.py
```

The last control demonstrates an expected forgery only at a deliberately insecure four-round test setting, and confirms rejection by the default 512-round verifier. It is not a reported break of the full profile.

`.github/workflows/ci.yml` runs the checked-in regression suites and the integration example. Local test evidence is under `redteam/` and in [the example receipt](examples/identity_transition-check.json). [GitHub Actions](https://github.com/prof-faustus/hashsync-slvs/actions/workflows/ci.yml) records hosted results against each published commit. [Publication provenance](docs/PUBLICATION.md) identifies the original tested source and its preserved Git history.

## Layout

| File | Purpose |
|---|---|
| `seedlock.py`, `compact.py` | Preserved v1/C2 reference implementations |
| `seedlock_v2.py`, `compact_v2.py` | Versioned full/compact prefix-counter implementations |
| `api.py` | Pinned 512-round API and deterministic application references |
| `bsv_script.py` | Both-version Script compiler and bounded local interpreter |
| `state.py` | One-use registry and atomic application-state acceptance |
| `identity.py` | Off-chain identity-certificate issuance and validation |
| `REDTEAM.md`, `SECURITY-V2.md` | Findings, fixes, evidence and unresolved proof/deployment work |
| `docs/ARCHITECTURE.md`, `docs/DEVELOPER_GUIDE.md` | Construction, trust boundaries and tested integration instructions |
| `examples/identity_transition.py` | Executable identity and two-transition workflow at 512 rounds |
| `history/` | Complete pre-publication Git history and restoration instructions |

The compiled dynamic-key `.bsvscript` files are diagnostic verifiers. A witness supplies their verification key; those files alone do not identify an authorised owner. The guarded compiler takes the trusted key or root explicitly. That fixes key selection, not native transaction-output binding.

No external cryptographic research or prior-art search was used. Worldwide novelty has not been certified. No licence has been selected or granted by this repository.
