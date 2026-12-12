"""Local native-opcode agreement and malformed-witness OTS regressions."""
from __future__ import annotations

import hashlib
import unittest

import bsv_script as vm
import hashsync_ots as ots
from hashsync_ots_script import compile_ots_verifier, run_ots_verify


def fixture(b, label=b'primary', message=None, nonce=None):
    profile = ots.params(b)
    secret = hashlib.shake_256(b'HashSync Script test key/' + bytes([b]) + label).digest(
        profile.secret_bytes)
    public = ots.public_key(secret, b)
    if message is None:
        message = b'HashSync application transition\x00\xff' + bytes([b])
    if nonce is None:
        nonce = hashlib.sha256(b'HashSync Script test nonce/' + bytes([b]) + label).digest()
    signature = ots._sign_test_only(secret, message, nonce, b)
    return secret, public, message, signature


def decoded_opcodes(script):
    """Parse opcode boundaries so bytes within key pushes are not opcodes."""
    cursor = 0
    result = []
    while cursor < len(script):
        opcode = script[cursor]
        cursor += 1
        result.append(opcode)
        if opcode <= 75:
            cursor += opcode
        elif opcode in (0x4c, 0x4d, 0x4e):
            width = {0x4c: 1, 0x4d: 2, 0x4e: 4}[opcode]
            length = int.from_bytes(script[cursor:cursor + width], 'little')
            cursor += width + length
    if cursor != len(script):
        raise AssertionError('truncated compiler output')
    return result


class OtsScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = {b: fixture(b) for b in (4, 9)}
        cls.compiled = {
            b: compile_ots_verifier(cls.fixtures[b][1], b) for b in (4, 9)
        }

    def assert_agrees(self, b, public, message, signature, expected, script=None):
        if script is None:
            script = compile_ots_verifier(public, b)[0]
        self.assertEqual(ots.verify(public, message, signature, b), expected)
        accepted, detail = run_ots_verify(script, message, signature)
        self.assertEqual(accepted, expected, detail)

    def test_public_signature_copy_verifies_without_secret(self):
        for b in (4, 9):
            with self.subTest(b=b):
                _, public, message, signature = self.fixtures[b]
                script, stats = self.compiled[b]
                # Copy the complete public witness as an independent verifier
                # would receive it; no secret enters the interpreter stack.
                copied_signature = bytes(bytearray(signature))
                result, steps = vm.execute(script, [message, copied_signature])
                self.assertEqual(result, [b'\x01'])
                self.assertGreater(steps, 0)
                self.assertEqual(stats['initial_stack_items'], 2)
                self.assertLessEqual(result.peak_items, stats['max_stack_items'])
                self.assert_agrees(b, public, message, copied_signature, True, script)

    def test_message_changes_fail(self):
        for b in (4, 9):
            _, public, message, signature = self.fixtures[b]
            script = self.compiled[b][0]
            for changed in (b'', message[:-1], message + b'\x00',
                            bytes([message[0] ^ 1]) + message[1:]):
                with self.subTest(b=b, changed=changed):
                    self.assert_agrees(b, public, changed, signature, False, script)

    def test_wrong_fixed_key_fails(self):
        for b in (4, 9):
            _, public, message, signature = self.fixtures[b]
            wrong = bytes([public[0] ^ 1]) + public[1:]
            self.assert_agrees(b, wrong, message, signature, False)

    def test_nonce_and_chain_values_are_bound(self):
        for b in (4, 9):
            _, public, message, signature = self.fixtures[b]
            script = self.compiled[b][0]
            # Nonce, first data chain, final data chain, and checksum chains.
            positions = (0, 31, 32, 32 + 32 * (ots.params(b).k - 1),
                         32 + 32 * ots.params(b).k, len(signature) - 1)
            for position in positions:
                changed = bytearray(signature)
                changed[position] ^= 1
                with self.subTest(b=b, position=position):
                    self.assert_agrees(b, public, message, bytes(changed), False, script)

    def test_exact_signature_lengths(self):
        for b in (4, 9):
            _, public, message, signature = self.fixtures[b]
            script = self.compiled[b][0]
            for changed in (b'', signature[:31], signature[:-32], signature[:-1],
                            signature + b'\x00', signature + bytes(32)):
                with self.subTest(b=b, length=len(changed)):
                    self.assert_agrees(b, public, message, changed, False, script)
                    accepted, reason = run_ots_verify(script, message, changed)
                    self.assertFalse(accepted)
                    self.assertIn('NUMEQUALVERIFY', reason)

    def test_dynamic_key_form_and_key_length(self):
        for b in (4, 9):
            _, public, message, signature = self.fixtures[b]
            script, stats = compile_ots_verifier(None, b)
            self.assertFalse(stats['fixed_public_key'])
            self.assertEqual(stats['initial_stack_items'], 3)
            self.assertTrue(run_ots_verify(script, message, signature,
                                          public_key=public)[0])
            for wrong in (b'', public[:-1], public + b'\x00',
                          bytes([public[0] ^ 1]) + public[1:]):
                with self.subTest(b=b, key_length=len(wrong)):
                    self.assertFalse(run_ots_verify(script, message, signature,
                                                   public_key=wrong)[0])

    def test_message_length_encoding_and_empty_message(self):
        for b in (4, 9):
            for length in (0, 127, 128, 255, 256):
                with self.subTest(b=b, length=length):
                    message = bytes((index * 79) % 256 for index in range(length))
                    _, public, message, signature = fixture(
                        b, b'length/' + length.to_bytes(2, 'little'), message=message)
                    self.assert_agrees(b, public, message, signature, True)

    def test_digest_high_bit_is_positive(self):
        for b in (4, 9):
            secret, public, message, _ = self.fixtures[b]
            for counter in range(256):
                nonce = hashlib.sha256(b'high digest bit' + bytes([b, counter])).digest()
                digest = ots.message_digest(public, message, nonce, b)
                if digest[-1] & 0x80:
                    break
            else:
                self.fail('no high-bit fixture found')
            signature = ots._sign_test_only(secret, message, nonce, b)
            self.assert_agrees(b, public, message, signature, True, self.compiled[b][0])

    def test_profile_and_key_validation(self):
        public = self.fixtures[4][1]
        for b in (True, False, 0, 1, 3, 5, 8, 10, 4.0, '4'):
            with self.subTest(b=b), self.assertRaises((ValueError, TypeError)):
                compile_ots_verifier(public, b)
        for invalid in (b'', public[:-1], public + b'\x00', bytearray(public), 'x' * 32):
            with self.subTest(key_type=type(invalid)), self.assertRaises(ValueError):
                compile_ots_verifier(invalid, 4)

    def test_stack_shape_requires_complete_witness(self):
        for b in (4, 9):
            _, _, message, signature = self.fixtures[b]
            script = self.compiled[b][0]
            for stack in ([], [signature], [message], [signature, message]):
                with self.subTest(b=b, count=len(stack)):
                    try:
                        result, _ = vm.execute(script, stack)
                        self.assertFalse(len(result) == 1 and vm.truth(result[0]))
                    except (ValueError, IndexError):
                        pass
            # Extra unrelated witness items survive and violate the harness's
            # one-item final-stack requirement.
            result, _ = vm.execute(script, [b'unexpected', message, signature])
            self.assertEqual(result, [b'unexpected', b'\x01'])

    def test_only_existing_native_opcodes_and_size_budget(self):
        allowed = set(vm.OP.values()) | set(range(0x00, 0x4f)) | {0x4f} | set(range(0x51, 0x61))
        # Compiler-output fixtures deliberately change when bytecode is
        # optimized; the OTS public keys and wire signatures remain fixed.
        expected = {
            4: (4_999, '4993f54b71ed23fce2f63c2cec4ae1a1640f44b9fc77efa1193fbe0eb19912c1'),
            9: (19_324, '3d3805d5aa55662936c9c7c541df4b01b9aa8c32433e38c5ad74aa9e7699a322'),
        }
        for b in (4, 9):
            script, stats = self.compiled[b]
            opcodes = decoded_opcodes(script)
            profile = ots.params(b)
            self.assertTrue(set(opcodes) <= allowed)
            self.assertNotIn(0xac, opcodes)  # OP_CHECKSIG
            self.assertNotIn(0xae, opcodes)  # OP_CHECKMULTISIG
            self.assertEqual(opcodes.count(vm.OP['IF']), profile.L * b)
            self.assertEqual(opcodes.count(vm.OP['ENDIF']), profile.L * b)
            self.assertEqual(stats['static_sha256_opcodes'], profile.L * (profile.w - 1) + 2)
            self.assertEqual(stats['script_bytes'], len(script))
            self.assertEqual((len(script), hashlib.sha256(script).hexdigest()), expected[b])
            self.assertLess(len(script), 25_000)
            self.assertLess(len(script) + profile.signature_bytes + 1000, 30_000)


if __name__ == '__main__':
    unittest.main(verbosity=2)
