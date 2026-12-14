# Native BSV interpreter validation

This harness compiles the original `VerifyScript`, `TransactionSignatureChecker`, transaction parser, hashes and vendored secp256k1 implementation from official `bitcoin-sv/bitcoin-sv` commit **6504a3aff65ba97c0f6c80962b033e35ecbfed4b**. It does not substitute a Python interpreter or accept a caller-supplied transaction checker.

It is a Script-validation harness, not a running full node. It does not establish network activation, mempool admission, UTXO existence, transaction-level value conservation or confirmation. The supplied previous locking script and input amount are the fixture's UTXO context, as they are for native input validation. The actual transaction, including all outputs, is deserialised and passed to the production checker.

## Build

Linux prerequisites: C++20 compiler, CMake 3.19 or newer, OpenSSL development headers and Boost 1.74 or newer with the chrono development library. On Ubuntu 24.04:

```sh
sudo apt-get update
sudo apt-get install --yes build-essential cmake libssl-dev libboost-chrono-dev
git clone --filter=blob:none --no-checkout https://github.com/bitcoin-sv/bitcoin-sv.git /tmp/hashsync-bsv
git -C /tmp/hashsync-bsv checkout 6504a3aff65ba97c0f6c80962b033e35ecbfed4b
bash native_validation/build.sh /tmp/hashsync-bsv /tmp/hashsync-native-build
```

The CMake configure step rejects a different source commit or changes to tracked upstream `src` files. Upstream implementation files are not copied into this repository. Its original build configuration and cryptographic library targets are used; only the dependency selection is reduced to avoid building the full node/server.

## Input and output

The executable reads JSON Lines on standard input, one fixture per line:

```json
{"id":"example","tx_hex":"...","locking_script_hex":"...","input_index":0,"amount":100000,"era":"genesis","policy":false,"expect_valid":true}
```

`tx_hex` is the full spending transaction, including its unlocking scripts. `amount` is the value of the spent output in satoshis. `era` selects `genesis` or `chronicle`, with the spent UTXO assumed to belong to that era. `policy: false` uses the upstream mandatory Script flags plus the relevant Genesis/Chronicle input flags and upstream consensus resource limits. `policy: true` uses upstream standard Script flags and policy resource limits; this still does not run full mempool policy.

An optional `script_code_hex` requests the native `SignatureHashBIP143` digest under hash type `0x41` as a diagnostic. It is not used for authorisation. `VerifyScript` selects its own scriptCode through actual opcode execution. Supplying `expected_sighash_hex` additionally compares that native digest with the independent expected digest and makes a mismatch fail the run.

Output reports the validity, native Script error, upstream commit, flags, era, policy mode, resource limits, transaction/locking/unlocking byte lengths and elapsed verification microseconds. `matches_expectation` is present when `expect_valid` is provided; `digest_matches_expectation` is present for a requested digest comparison. The executable exits nonzero for an unexpected verdict/digest, malformed fixture, runtime harness error or an empty fixture stream. An invalid Script expected to be invalid is a passing regression case.

```sh
/tmp/hashsync-native-build/hashsync_native_check < vectors.jsonl > results.jsonl
```

The generator and integration tests provide the project-specific fixtures. A successful native Script result proves only the tested behaviour under the recorded flags, source version and supplied UTXO context. It is not a cryptographic proof or a full-node acceptance result.

## Recorded local validation

[Build provenance](local_build_provenance.json) records the source revision/tree, unchanged-source check, compiler and dependencies, effective compiler flags, harness source hashes and compiled binary hash. [Validation summary](local_validation_summary.json) records 40 fixture cases across two eras and two flag modes: **160 expected validity results and 160 independent native-digest comparisons passed**. Each flag mode includes 34 accepted transactions and 46 correctly rejected transactions across the two eras.

The summary stores hashes of the complete generated fixture/result streams instead of duplicating signature witnesses in the repository. The generated fixtures are deterministic public test data. Timing fields in result streams vary between executions.

The single-owner sample sizes use one input and one 1-byte `OP_TRUE` output. Recreating an HS1-protected output also adds its new locking script to the spending transaction. The previous locking script is charged in the earlier funding transaction and is not part of the spending transaction bytes.

## Authority/client integration

The reference authority workflow adds ten valid transaction scenarios: owner,
AND, OR and two independently authorised outputs sharing one saved oracle
attestation, in both HS1 profiles. The example restores public client state and
checks exact saved-result recovery before serialising the transaction.

```sh
python examples/authority_workflow.py --vectors > authority-vectors.jsonl
python examples/authority_workflow.py --vectors --policy-flags >> authority-vectors.jsonl
/tmp/hashsync-native-build/hashsync_native_check < authority-vectors.jsonl > authority-results.jsonl
```

The two eras and two flag modes give forty authority integration configurations.
These fixtures use fresh disposable random signing material, so their raw bytes
vary between runs while scenario semantics and script sizes remain fixed.
The [authority validation receipt](../validation/authority-reference-checks.json)
records the exact streams, implementation hashes and measured outcomes for the
local run. The CI workflow validates the original 160 configurations and these
40 additional configurations together.

This verifies the reference authority/client's integration with native Script;
it does not demonstrate a protected service deployment, remote authentication,
live funding or full-node transaction acceptance.
