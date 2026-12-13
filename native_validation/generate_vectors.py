"""Public, synthetic conformance fixtures for the pinned native interpreter.

No fixture is a real UTXO or a funding instruction. Keys and test nonces are
deterministic and public; never use them for coins. A temporary Store reserves
each key before its sole signature. Repeated fixture generation reproduces
test data, not a production signing workflow.

The output is JSONL accepted by the native harness. This module does not model
CHECKSIG: the C++ interpreter is responsible for final native validation.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import bsv_script
import hashsync_application as app
import hashsync_native as native
import hashsync_ots as ots
from hashsync_ots_state import Store
import hashsync_policy as policy


PUBLIC_FIXTURE_DOMAIN = b'PUBLIC-HS1-NATIVE-TEST-ONLY-v1\x00'
NETWORK = hashlib.sha256(PUBLIC_FIXTURE_DOMAIN + b'network').digest()
Q1 = bytes.fromhex('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
Q2 = bytes.fromhex('02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5')
EXPECTED_SUFFIX = b'\x21' + Q2 + b'\xad\x21' + Q1 + b'\xac'


def sha256(value):
    return hashlib.sha256(value).digest()


def double_sha256(value):
    return sha256(sha256(value))


def encode_compact_size(number):
    """Independent wire encoder used to check application serialization."""
    if number < 253:
        return bytes([number])
    if number < 65536:
        return b'\xfd' + number.to_bytes(2, 'little')
    if number < 1 << 32:
        return b'\xfe' + number.to_bytes(4, 'little')
    return b'\xff' + number.to_bytes(8, 'little')


def independent_preimage(transaction, input_index, amount):
    """Construct the 0x41 preimage without native/application serializers."""
    current = transaction.inputs[input_index]
    outpoint = lambda item: item.outpoint.txid + item.outpoint.index.to_bytes(4, 'little')
    outputs = b''.join(
        item.value.to_bytes(8, 'little')
        + encode_compact_size(len(item.locking_script)) + item.locking_script
        for item in transaction.outputs
    )
    return b''.join((
        transaction.version.to_bytes(4, 'little'),
        double_sha256(b''.join(outpoint(item) for item in transaction.inputs)),
        double_sha256(b''.join(item.sequence.to_bytes(4, 'little') for item in transaction.inputs)),
        outpoint(current), b'\x46', EXPECTED_SUFFIX,
        amount.to_bytes(8, 'little'), current.sequence.to_bytes(4, 'little'),
        double_sha256(outputs), transaction.locktime.to_bytes(4, 'little'), b'\x41\x00\x00\x00',
    ))


@dataclass(frozen=True)
class Case:
    identifier: str
    transaction: app.Transaction
    coin: native.NativeCoin
    input_index: int = 0
    expect_valid: bool = True
    expected_prefix: bool = True
    amount_override: int | None = None

    def amount(self):
        return self.coin.value if self.amount_override is None else self.amount_override

    def vector(self, *, era='genesis', policy_flags=False):
        return {
            'id': self.identifier + '-' + era + ('-policy' if policy_flags else '-consensus'),
            'fixture_notice': 'PUBLIC SYNTHETIC TEST DATA; NEVER FUND THESE KEYS',
            'tx_hex': self.transaction.serialize().hex(),
            'locking_script_hex': self.coin.locking_script().hex(),
            'input_index': self.input_index,
            'amount': self.amount(),
            'era': era,
            'policy': policy_flags,
            'expect_valid': self.expect_valid,
            'script_code_hex': EXPECTED_SUFFIX.hex(),
            # This field is for independent result comparison. VerifyScript
            # must compute its own digest from the actual supplied transaction.
            'expected_sighash_hex': double_sha256(independent_preimage(
                self.transaction, self.input_index, self.amount())).hex(),
        }


class FixtureFactory:
    """Unique public test keys with durable one-signature reservations."""
    def __init__(self, scope='native-conformance-v1'):
        self.scope = scope.encode()
        self.directory = TemporaryDirectory()
        self.stores = {}
        self.secrets = {}
        self.used_labels = set()

    def close(self):
        for store in self.stores.values():
            store.close()
        self.directory.cleanup()

    def key(self, label, b=4):
        label = label.encode()
        if label in self.used_labels:
            raise ValueError('fixture key label already allocated')
        self.used_labels.add(label)
        seed = sha256(PUBLIC_FIXTURE_DOMAIN + self.scope + b'\x00' + label)
        secret = b''.join(sha256(seed + index.to_bytes(4, 'little'))
                          for index in range(ots.params(b).L))
        key = policy.Key(ots.public_key(secret, b), b)
        self.secrets[key.public_key] = secret
        return key

    def sign(self, key, message):
        if key.b not in self.stores:
            self.stores[key.b] = Store(Path(self.directory.name) / ('profile-' + str(key.b)), key.b)
        nonce = sha256(PUBLIC_FIXTURE_DOMAIN + b'nonce\x00' + key.public_key + message)

        def test_only_nonce(length):
            if length != 32:
                raise ValueError('unexpected random request in fixture generation')
            return nonce

        # Production sign() deliberately exposes no nonce override. Only this
        # public fixture generator substitutes its RNG within the test scope.
        with patch('hashsync_ots.secrets.token_bytes', side_effect=test_only_nonce):
            return self.stores[key.b].sign_once(self.secrets[key.public_key], message)

    def unsigned(self, label, descriptor, *, outputs=None, locktime=0, sequence=0xffffffff):
        point = app.OutPoint(sha256(PUBLIC_FIXTURE_DOMAIN + self.scope + label.encode()), 0)
        coin = native.NativeCoin(point, 1000, descriptor, NETWORK)
        transaction = app.Transaction(
            2, (app.TxInput(point, sequence=sequence),),
            outputs or (app.TxOutput(990, b'\x51'),), locktime)
        return coin, transaction

    def authorise(self, label, descriptor, signing_keys, *, outputs=None, locktime=0,
                  sequence=0xffffffff, extra=None, expect_valid=True):
        coin, transaction = self.unsigned(label, descriptor, outputs=outputs,
                                          locktime=locktime, sequence=sequence)
        return self.authorise_existing(label, transaction, coin, signing_keys,
                                       extra=extra, expect_valid=expect_valid)

    def authorise_existing(self, label, transaction, coin, signing_keys, *, input_index=0,
                           extra=None, expect_valid=True):
        message = native.native_spend_message(transaction, input_index, coin)
        witnesses = dict(extra or {})
        for key in signing_keys:
            witnesses[policy.leaf_id(key)] = self.sign(key, message)
        signed = native.attach_native_witness(transaction, input_index, coin, witnesses)
        return Case(label, signed, coin, input_index, expect_valid, expect_valid)


def with_stack(case, identifier, stack, *, expected_prefix=False):
    inputs = list(case.transaction.inputs)
    encoded = b''.join(bsv_script.pushdata(item) for item in stack)
    inputs[case.input_index] = replace(inputs[case.input_index], unlocking_script=encoded)
    return replace(case, identifier=identifier, transaction=replace(case.transaction, inputs=tuple(inputs)),
                   expect_valid=False, expected_prefix=expected_prefix)


def build_cases():
    """Positive policies and bounded ordinary invalid-input conformance cases."""
    factory = FixtureFactory()
    try:
        cases = []
        for b in (4, 9):
            key = factory.key('profile-' + str(b), b)
            cases.append(factory.authorise('profile-' + str(b), key, (key,)))
        baseline = cases[0]

        keys = tuple(factory.key('and-' + str(index)) for index in range(2))
        cases.append(factory.authorise('and-both', policy.All(keys), keys))
        keys = tuple(factory.key('and-partial-' + str(index)) for index in range(2))
        cases.append(factory.authorise('and-partial', policy.All(keys), keys[:1], expect_valid=False))
        for selected in range(2):
            keys = tuple(factory.key('or-' + str(selected) + '-' + str(index)) for index in range(2))
            cases.append(factory.authorise('or-arm-' + str(selected), policy.Any(keys), (keys[selected],)))
        keys = tuple(factory.key('threshold-' + str(index)) for index in range(3))
        cases.append(factory.authorise('threshold-two-of-three', policy.Threshold(2, keys), keys[:2]))
        keys = tuple(factory.key('threshold-insufficient-' + str(index)) for index in range(3))
        cases.append(factory.authorise('threshold-insufficient', policy.Threshold(2, keys), keys[:1],
                                        expect_valid=False))

        for label, minimum in (('after-height', 200), ('after-time', 500000100)):
            key = factory.key(label)
            cases.append(factory.authorise(label, policy.All((key, policy.After(minimum))),
                                            (key,), locktime=minimum, sequence=0))
        key = factory.key('after-too-early')
        cases.append(factory.authorise('after-too-early', policy.All((key, policy.After(200))),
                                        (key,), locktime=199, sequence=0, expect_valid=False))
        key = factory.key('after-final-sequence')
        cases.append(factory.authorise('after-final-sequence', policy.All((key, policy.After(200))),
                                        (key,), locktime=200, expect_valid=False))

        for count in (1, 2, 128, 252, 253):
            label = 'outputs-count-' + str(count)
            key = factory.key(label)
            outputs = tuple(app.TxOutput(3, b'\x51') for _ in range(count))
            descriptor = policy.All((key, policy.Outputs(app.outputs_commitment(outputs))))
            cases.append(factory.authorise(label, descriptor, (key,), outputs=outputs))
        key = factory.key('outputs-wrong-payout')
        target = (app.TxOutput(990, b'\x51'),)
        descriptor = policy.All((key, policy.Outputs(app.outputs_commitment(target))))
        cases.append(factory.authorise('outputs-wrong-payout', descriptor, (key,),
                                        outputs=(app.TxOutput(989, b'\x51'),), expect_valid=False))

        key = factory.key('hashlock')
        preimage = b'public-test-fulfilment'
        lock = policy.HashLock(sha256(preimage))
        cases.append(factory.authorise('owner-and-hashlock', policy.All((key, lock)), (key,),
                                        extra={policy.leaf_id(lock): preimage}))

        owner = factory.key('oracle-owner')
        oracle_key = factory.key('oracle-signer')
        oracle = policy.Oracle(oracle_key.public_key, b'public-event', b'yes')
        attestation = factory.sign(oracle_key, policy.oracle_message(oracle.event, oracle.outcome))
        cases.append(factory.authorise('owner-and-oracle', policy.All((owner, oracle)), (owner,),
                                        extra={policy.leaf_id(oracle): attestation}))

        key_a, key_b = factory.key('multi-input-a'), factory.key('multi-input-b')
        coin_a, _ = factory.unsigned('multi-input-a', key_a)
        coin_b, _ = factory.unsigned('multi-input-b', key_b)
        multiple = app.Transaction(2, (app.TxInput(coin_a.outpoint), app.TxInput(coin_b.outpoint)),
                                   (app.TxOutput(1990, b'\x51'),))
        first = factory.authorise_existing('multi-input-0', multiple, coin_a, (key_a,))
        second = factory.authorise_existing('multi-input-1', first.transaction, coin_b, (key_b,), input_index=1)
        cases.extend((replace(first, transaction=second.transaction), second))
        first = replace(first, transaction=second.transaction)

        # These witnesses remain signatures of their original complete message.
        # Native validation must check the actual input context as well.
        other_point = app.OutPoint(sha256(PUBLIC_FIXTURE_DOMAIN + b'other-point'), 1)
        changed_other = replace(first.transaction, inputs=(first.transaction.inputs[0],
                               replace(first.transaction.inputs[1], outpoint=other_point)))
        cases.append(replace(first, identifier='changed-other-input-outpoint', transaction=changed_other,
                             expect_valid=False, expected_prefix=True))
        changed_other = replace(first.transaction, inputs=(first.transaction.inputs[0],
                               replace(first.transaction.inputs[1], sequence=7)))
        cases.append(replace(first, identifier='changed-other-input-sequence', transaction=changed_other,
                             expect_valid=False, expected_prefix=True))
        cases.append(replace(first, identifier='changed-input-order', input_index=1,
                             transaction=replace(first.transaction, inputs=tuple(reversed(first.transaction.inputs))),
                             expect_valid=False, expected_prefix=True))

        # Fresh keys deliberately sign malformed envelopes, so rejection tests
        # the native envelope checks in addition to HS1 signature correctness.
        for label, offset, replacement in (
            ('signed-wrong-network', len(native.D_NATIVE), 0xff),
            ('signed-wrong-policy-id', len(native.D_NATIVE) + 32, 0xff),
            ('signed-wrong-script-code', native.MESSAGE_PREFIX_BYTES + 105, 0x00),
            ('signed-wrong-hash-type', native.MESSAGE_PREFIX_BYTES + 223, 0x42),
        ):
            key = factory.key(label)
            coin, transaction = factory.unsigned(label, key)
            message = bytearray(native.native_spend_message(transaction, 0, coin))
            message[offset] = replacement if message[offset] != replacement else replacement ^ 1
            message = bytes(message)
            signature = factory.sign(key, message)
            cases.append(with_stack(Case(label, transaction, coin), label,
                                    (message, b'\x01' + signature)))

        stack = list(app.decode_unlocking(baseline.transaction.inputs[0].unlocking_script))
        cases.append(with_stack(baseline, 'missing-owner-signature', [stack[0], b'']))
        altered = stack.copy()
        altered[1] = altered[1][:-1] + bytes([altered[1][-1] ^ 1])
        cases.append(with_stack(baseline, 'invalid-owner-signature', altered))
        altered = stack.copy()
        altered[0] = bytes([altered[0][0] ^ 1]) + altered[0][1:]
        cases.append(with_stack(baseline, 'invalid-message-domain', altered))

        changed_transactions = {
            'changed-version': replace(baseline.transaction, version=3),
            'changed-locktime': replace(baseline.transaction, locktime=1),
            'changed-sequence': replace(baseline.transaction, inputs=(
                replace(baseline.transaction.inputs[0], sequence=1),)),
            'changed-output-value': replace(baseline.transaction, outputs=(app.TxOutput(989, b'\x51'),)),
            'changed-output-script': replace(baseline.transaction, outputs=(app.TxOutput(990, b'\x00'),)),
            'changed-output-count': replace(baseline.transaction, outputs=(app.TxOutput(500, b'\x51'),
                                                                         app.TxOutput(490, b'\x51'))),
        }
        for label, transaction in changed_transactions.items():
            cases.append(replace(baseline, identifier=label, transaction=transaction,
                                 expect_valid=False, expected_prefix=True))
        cases.append(replace(baseline, identifier='changed-current-input-value', amount_override=1001,
                             expect_valid=False, expected_prefix=True))
        current_point = app.OutPoint(sha256(PUBLIC_FIXTURE_DOMAIN + b'current-point'), 2)
        changed_current = replace(baseline.transaction, inputs=(
            replace(baseline.transaction.inputs[0], outpoint=current_point),))
        cases.append(replace(baseline, identifier='changed-current-input-outpoint',
                             transaction=changed_current, coin=replace(baseline.coin, outpoint=current_point),
                             expect_valid=False, expected_prefix=True))
        return tuple(cases)
    finally:
        factory.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--era', choices=('genesis', 'chronicle', 'both'), default='both')
    parser.add_argument('--policy-flags', action='store_true')
    arguments = parser.parse_args()
    eras = ('genesis', 'chronicle') if arguments.era == 'both' else (arguments.era,)
    rows = [case.vector(era=era, policy_flags=arguments.policy_flags)
            for case in build_cases() for era in eras]
    data = ''.join(json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n' for row in rows)
    if arguments.output:
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text(data, encoding='utf-8')
    else:
        sys.stdout.write(data)


if __name__ == '__main__':
    main()
