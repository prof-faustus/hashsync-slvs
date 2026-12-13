"""Native binding framing/compiler tests; real CHECKSIG runs in the C++ harness.

The local interpreter deliberately executes only the prefix before the fixed
CODESEPARATOR/tail. A successful prefix is not reported as native acceptance.
"""
from dataclasses import replace
import unittest
from unittest.mock import patch

import bsv_script
import hashsync_application as app
import hashsync_native as native
import hashsync_ots as ots
import hashsync_policy as policy
from hashsync_ots_state import OneUseError
from native_validation.generate_vectors import (
    EXPECTED_SUFFIX, FixtureFactory, build_cases, double_sha256, independent_preimage,
)


ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
R = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798


def reference_der_scalar(value):
    encoded = value.to_bytes((value.bit_length() + 7) // 8, 'big')
    if encoded[0] >= 128:
        encoded = b'\x00' + encoded
    return b'\x02' + bytes([len(encoded)]) + encoded


def reference_helpers(preimage):
    scalar = int.from_bytes(double_sha256(preimage), 'big') % ORDER
    signatures = []
    for multiplier in (1, 2):
        value = (scalar + multiplier * R) % ORDER
        if value == 0:
            raise ValueError('zero scalar')
        value = min(value, ORDER - value)
        body = reference_der_scalar(R) + reference_der_scalar(value)
        signatures.append(b'\x30' + bytes([len(body)]) + body + b'\x41')
    return tuple(signatures)


class NativeBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = build_cases()

    def setUp(self):
        self.factory = FixtureFactory(self.id())
        self.addCleanup(self.factory.close)

    def simple(self, label='simple', b=4):
        key = self.factory.key(label, b)
        return key, self.factory.authorise(label, key, (key,))

    def prefix_result(self, case, stack=None):
        script = case.coin.locking_script()
        self.assertEqual(script[-71:], b'\xab' + EXPECTED_SUFFIX)
        if stack is None:
            stack = app.decode_unlocking(case.transaction.inputs[case.input_index].unlocking_script)
        return bsv_script.execute(script[:-71], list(stack))[0]

    def test_independent_preimage_serialization_for_all_cases(self):
        for case in self.cases:
            with self.subTest(case=case.identifier):
                expected = independent_preimage(case.transaction, case.input_index, case.coin.value)
                actual = native.native_preimage(case.transaction, case.input_index, case.coin)
                self.assertEqual(actual, expected)
                self.assertEqual(len(actual), 227)
                self.assertEqual(actual[104:175], b'\x46' + EXPECTED_SUFFIX)
                self.assertEqual(actual[-4:], b'\x41\x00\x00\x00')

    def test_fixed_golden_preimage(self):
        key = self.factory.key('golden')
        point_a, point_b = app.OutPoint(bytes(range(32)), 3), app.OutPoint(bytes(range(32, 64)), 7)
        transaction = app.Transaction(
            2, (app.TxInput(point_a, sequence=0xfffffffe), app.TxInput(point_b, sequence=9)),
            (app.TxOutput(1500, b'\x51'), app.TxOutput(400, b'\x00\x6a\x03HS1')), 12345)
        coin = native.NativeCoin(point_b, 1000, key, bytes(32))
        golden = bytes.fromhex(
            '020000007ec679fc0a06d98ea3b6ee9a2b1405e7b54f1e7f3d1a71ac5e270a7d5268a45e'
            'dfe24d350d6df5c10728ecebde644281c0023dea8f33026eaf66251056ead5cd'
            '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f07000000'
            '462102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ad'
            '210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac'
            'e80300000000000009000000372c3ce931a2382f929ae29c5dca9a343e3b55a7c97b0c0d58be0eb284fe14bf'
            '3930000041000000')
        self.assertEqual(native.native_preimage(transaction, 1, coin), golden)
        self.assertEqual(independent_preimage(transaction, 1, 1000), golden)
        self.assertEqual(double_sha256(golden).hex(),
                         '96a0a766399a848255253b1242bcd000269b8814a4e6810da5594bce7c23f108')

    def test_supported_policies_prefix_and_independent_helper_encoding(self):
        for case in self.cases:
            with self.subTest(case=case.identifier):
                stack = app.decode_unlocking(case.transaction.inputs[case.input_index].unlocking_script)
                if not case.expected_prefix:
                    with self.assertRaises((ValueError, AssertionError, IndexError, OverflowError)):
                        self.prefix_result(case, stack)
                    continue
                supplied_preimage = stack[0][-227:]
                expected = reference_helpers(supplied_preimage)
                self.assertEqual(native.helper_signatures(supplied_preimage), expected)
                self.assertEqual(tuple(self.prefix_result(case, stack)), expected)

    def test_hs1_remains_required_and_binds_complete_native_message(self):
        key, case = self.simple()
        fields = app.decode_unlocking(case.transaction.inputs[0].unlocking_script)
        message, framed_signature = fields
        self.assertEqual(framed_signature[:1], b'\x01')
        self.assertTrue(ots.verify(key.public_key, message, framed_signature[1:], key.b))
        self.assertEqual(message, native.native_spend_message(case.transaction, 0, case.coin))
        self.assertEqual(len(message), native.MESSAGE_BYTES)
        with self.assertRaises(ValueError):
            self.prefix_result(case, (message, b''))
        changed = message[:-1] + bytes([message[-1] ^ 1])
        self.assertFalse(ots.verify(key.public_key, changed, framed_signature[1:], key.b))

    def test_native_context_checks_reject_even_correct_hs1_on_wrong_format(self):
        malformed = [case for case in self.cases if case.identifier.startswith('signed-wrong-')]
        self.assertEqual(len(malformed), 4)
        for case in malformed:
            with self.subTest(case=case.identifier):
                message, framed = app.decode_unlocking(case.transaction.inputs[0].unlocking_script)
                key = case.coin.policy
                self.assertTrue(ots.verify(key.public_key, message, framed[1:], key.b))
                with self.assertRaises(ValueError):
                    self.prefix_result(case)

    def test_field_changes_require_native_validation_not_prefix_only(self):
        changed = [case for case in self.cases if not case.expect_valid and case.expected_prefix]
        self.assertGreaterEqual(len(changed), 7)
        for case in changed:
            with self.subTest(case=case.identifier):
                fields = app.decode_unlocking(case.transaction.inputs[case.input_index].unlocking_script)
                supplied = fields[0][-227:]
                actual = independent_preimage(case.transaction, case.input_index, case.amount())
                self.assertNotEqual(supplied, actual)
                self.assertNotEqual(double_sha256(supplied), double_sha256(actual))
                # This is intentionally not a claim of full Script acceptance.
                self.assertEqual(tuple(self.prefix_result(case)), reference_helpers(supplied))

    def test_exceptional_scalars_fail_before_one_use_signing(self):
        key = self.factory.key('exceptional')
        coin, unsigned = self.factory.unsigned('exceptional', key)
        preimage = native.native_preimage(unsigned, 0, coin)
        for multiplier in (1, 2):
            digest = ((-multiplier * R) % ORDER).to_bytes(32, 'big')
            with self.subTest(multiplier=multiplier), patch.object(native, 'hash256', return_value=digest):
                with self.assertRaises(native.NativeBindingError):
                    native.helper_signatures(preimage)
                with self.assertRaises(native.NativeBindingError):
                    native.native_spend_message(unsigned, 0, coin)
        # No signer was invoked by failed preflight; the key remains usable once.
        self.assertFalse(self.factory.stores)
        message = native.native_spend_message(unsigned, 0, coin)
        self.factory.sign(key, message)
        with self.assertRaises(OneUseError):
            self.factory.sign(key, message)

    def test_helper_preimage_layout_and_hash_type_are_pinned(self):
        _, case = self.simple()
        preimage = native.native_preimage(case.transaction, 0, case.coin)
        invalid = (preimage[:-1], preimage + b'\x00',
                   preimage[:104] + b'\x45' + preimage[105:],
                   preimage[:105] + b'\x00' + preimage[106:],
                   preimage[:-4] + b'\x42\x00\x00\x00',
                   preimage[:-4] + b'\xc1\x00\x00\x00')
        for value in invalid:
            with self.subTest(length=len(value), suffix=value[-4:].hex()), self.assertRaises(ValueError):
                native.helper_signatures(value)

    def test_helper_arithmetic_der_and_low_s_boundaries(self):
        # Isolated arithmetic conformance, with no transaction or CHECKSIG
        # simulation. Native transaction checks remain in the C++ harness.
        for multiplier in (1, 2):
            builder = bsv_script.P(['z'])
            result = native._helper_script(builder, 'z', multiplier)
            builder.keep_only([result])
            script = bytes(builder.b)
            for scalar in (1, 127, 128, 255, 256, ORDER // 2, ORDER // 2 + 1, ORDER - 1):
                with self.subTest(multiplier=multiplier, scalar=scalar):
                    digest_scalar = (scalar - multiplier * R) % ORDER
                    actual, _ = bsv_script.execute(script, [bsv_script.snum(digest_scalar)])
                    low_s = min(scalar, ORDER - scalar)
                    body = reference_der_scalar(R) + reference_der_scalar(low_s)
                    expected = b'\x30' + bytes([len(body)]) + body + b'\x41'
                    self.assertEqual(actual, [expected])
            with self.assertRaises(ValueError):
                bsv_script.execute(script, [bsv_script.snum((-multiplier * R) % ORDER)])

    def test_native_witness_rejects_wrong_context(self):
        key, case = self.simple()
        fields = app.decode_unlocking(case.transaction.inputs[0].unlocking_script)
        witnesses = {policy.leaf_id(key): fields[1][1:]}
        wrong_network = replace(case.coin, network=bytes(32))
        wrong_value = replace(case.coin, value=1001)
        for coin in (wrong_network, wrong_value):
            with self.subTest(coin=coin), self.assertRaises(native.NativeBindingError):
                native.native_witness(coin, fields[0], witnesses, case.transaction.outputs)
        with self.assertRaises(native.NativeBindingError):
            native.native_witness(case.coin, fields[0], witnesses, (app.TxOutput(989, b'\x51'),))
        with self.assertRaises(ValueError):
            native.native_preimage(case.transaction, 1, case.coin)

    def test_native_outputs_witness_and_count_boundary(self):
        for count in (1, 2, 128, 252, 253):
            case = next(case for case in self.cases if case.identifier == 'outputs-count-' + str(count))
            fields = app.decode_unlocking(case.transaction.inputs[0].unlocking_script)
            self.assertEqual(fields[-2], count.to_bytes(4, 'little'))
            self.assertEqual(fields[-1], b''.join(item.encode() for item in case.transaction.outputs))
            self.assertEqual(len(self.prefix_result(case)), 2)
            for wrong_count in (b'', bytes(4), (count + 1).to_bytes(4, 'little')):
                with self.subTest(count=count, supplied=wrong_count.hex()), self.assertRaises(ValueError):
                    self.prefix_result(case, (*fields[:-2], wrong_count, fields[-1]))

    def test_unlocking_bytes_are_excluded_from_native_preimage(self):
        _, case = self.simple()
        changed = replace(case.transaction, inputs=(replace(case.transaction.inputs[0],
                                                            unlocking_script=b'\x00'),))
        self.assertEqual(native.native_preimage(changed, 0, case.coin),
                         native.native_preimage(case.transaction, 0, case.coin))
        self.assertNotEqual(changed.txid(), case.transaction.txid())

    def test_fixture_schema_and_independent_digest(self):
        identifiers = set()
        for case in self.cases:
            vector = case.vector()
            self.assertNotIn(vector['id'], identifiers)
            identifiers.add(vector['id'])
            self.assertEqual(vector['script_code_hex'], EXPECTED_SUFFIX.hex())
            self.assertEqual(vector['expected_sighash_hex'], double_sha256(independent_preimage(
                case.transaction, case.input_index, case.amount())).hex())
            self.assertEqual(vector['expect_valid'], case.expect_valid)
            self.assertIn('PUBLIC SYNTHETIC', vector['fixture_notice'])


if __name__ == '__main__':
    unittest.main()
