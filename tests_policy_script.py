"""Reference/native-bytecode agreement for explicit HS1 contract policies.

These tests execute generated opcode bytes in the local independent interpreter.
They do not represent production BSV consensus execution or transaction-output
introspection. Test keys are labelled deterministic fixtures, never live keys.
"""

from __future__ import annotations

import hashlib
import itertools
import unittest

import bsv_script as vm
import hashsync_ots as ots
import hashsync_policy as policy
from hashsync_policy_script import compile_policy, policy_witness, run_policy
from tests_ots_script import decoded_opcodes


MESSAGE = b'complete authorisation: network/output/amount/recipient/state'


def fixture(label, message=MESSAGE, b=4):
    # Message is part of the fixture label, so signing different messages
    # deliberately produces different one-use keys in the tests.
    seed = hashlib.shake_256(b'HS1 policy Script test/' + bytes([b]) + label
                            + hashlib.sha256(message).digest()).digest(ots.secret_bytes(b))
    public = ots.public_key(seed, b)
    nonce = hashlib.sha256(b'HS1 policy Script nonce/' + label + public).digest()
    signature = ots._sign_test_only(seed, message, nonce, b)
    return policy.Key(public, b), signature


def witnesses(*pairs):
    return {policy.leaf_id(node): payload for node, payload in pairs}


def envelope(locktime, sequence=0xfffffffe, outputs_hash=bytes(32)):
    return (policy.SPEND_DOMAIN + bytes(176) + outputs_hash + locktime.to_bytes(4, 'little')
            + sequence.to_bytes(4, 'little'))


class PolicyScriptTests(unittest.TestCase):
    def assert_agreement(self, node, message, supplied, expected, script=None):
        if script is None:
            script = compile_policy(node)[0]
        self.assertEqual(policy.verify(node, message, supplied), expected)
        accepted, detail = run_policy(script, policy_witness(node, message, supplied))
        self.assertEqual(accepted, expected, detail)

    def test_and_or_nested_and_threshold_truth_tables(self):
        for b in (4, 9):
            pairs = [fixture(bytes([i]), b=b) for i in range(3)]
            a, bb, c = [pair[0] for pair in pairs]
            cases = (
                (policy.All((a, bb, c)), lambda v: all(v)),
                (policy.Any((a, bb, c)), lambda v: any(v)),
                (policy.All((a, policy.Any((bb, c)))), lambda v: v[0] and (v[1] or v[2])),
                (policy.Threshold(2, (a, bb, c)), lambda v: sum(v) >= 2),
            )
            for node, evaluate in cases:
                script = compile_policy(node)[0]
                for flags in itertools.product((False, True), repeat=3):
                    supplied = witnesses(*(pair for pair, include in zip(pairs, flags) if include))
                    with self.subTest(b=b, node=type(node).__name__, flags=flags):
                        self.assert_agreement(node, MESSAGE, supplied, evaluate(flags), script)

    def test_singleton_boolean_and_threshold_nodes(self):
        a, sig = fixture(b'singleton')
        for node in (a, policy.All((a,)), policy.Any((a,)), policy.Threshold(1, (a,))):
            for supplied, expected in (({}, False), (witnesses((a, sig)), True)):
                self.assert_agreement(node, MESSAGE, supplied, expected)

    def test_valid_public_copy_is_not_authority_for_another_output(self):
        for b in (4, 9):
            a1, sa1 = fixture(b'output-one-A', b=b)
            b1, sb1 = fixture(b'output-one-B', b=b)
            a2, sa2 = fixture(b'output-two-A', b=b)
            b2, sb2 = fixture(b'output-two-B', b=b)
            first, second = policy.All((a1, b1)), policy.All((a2, b2))
            first_witness = witnesses((a1, bytes(bytearray(sa1))), (b1, sb1))
            self.assert_agreement(first, MESSAGE, first_witness, True)
            # Even relabelling copied signature bytes as the other output's
            # expected keys does not turn them into those keys' signatures.
            copied_under_new_ids = witnesses((a2, sa1), (b2, sb1))
            self.assert_agreement(second, MESSAGE, copied_under_new_ids, False)
            self.assert_agreement(second, MESSAGE, witnesses((a2, sa2), (b2, sb2)), True)
            self.assertFalse(policy.verify(second, MESSAGE, first_witness))
            with self.assertRaises((ValueError, TypeError)):
                policy_witness(second, MESSAGE, first_witness)

    def test_changed_message_and_owner_key_substitution_rejected(self):
        for b in (4, 9):
            a, sa = fixture(b'authorisation', b=b)
            other, so = fixture(b'other-owner', b=b)
            script = compile_policy(a)[0]
            self.assert_agreement(a, MESSAGE + b' redirect', witnesses((a, sa)), False, script)
            self.assert_agreement(a, MESSAGE, witnesses((a, so)), False, script)
            self.assertFalse(policy.verify(a, MESSAGE, witnesses((other, so))))

    def test_invalid_present_or_witness_cannot_be_ignored(self):
        for b in (4, 9):
            a, sa = fixture(b'OR-A', b=b)
            bb, sb = fixture(b'OR-B', b=b)
            node = policy.Any((a, bb))
            script = compile_policy(node)[0]
            corrupted = bytes([sb[0] ^ 1]) + sb[1:]
            self.assert_agreement(node, MESSAGE, witnesses((a, sa), (bb, corrupted)), False, script)
            self.assert_agreement(node, MESSAGE, witnesses((a, sa)), True, script)

    def test_hashlock_needs_both_owner_and_exact_preimage(self):
        for b in (4, 9):
            a, sa = fixture(b'hash-owner', b=b)
            secret = b'fulfilment value'
            condition = policy.HashLock(hashlib.sha256(secret).digest())
            node = policy.All((a, condition))
            script = compile_policy(node)[0]
            for supplied, expected in (
                ({}, False), (witnesses((a, sa)), False),
                (witnesses((condition, secret)), False),
                (witnesses((a, sa), (condition, secret)), True),
                (witnesses((a, sa), (condition, b'wrong')), False),
            ):
                self.assert_agreement(node, MESSAGE, supplied, expected, script)

    def test_empty_preimage_is_distinct_from_absent(self):
        a, sa = fixture(b'empty-preimage')
        empty = policy.HashLock(hashlib.sha256(b'').digest())
        node = policy.All((a, empty))
        self.assert_agreement(node, MESSAGE, witnesses((a, sa)), False)
        supplied = witnesses((a, sa), (empty, b''))
        self.assert_agreement(node, MESSAGE, supplied, True)
        slots = policy.pack_witness(node, supplied)
        index = policy.ordered_leaves(node).index(empty)
        self.assertEqual(slots[index], b'\x01')

    def test_preimage_size_limit_is_enforced_in_bytecode(self):
        a, sa = fixture(b'preimage-cap')
        for size, expected in ((policy.MAX_PREIMAGE_BYTES, True),
                               (policy.MAX_PREIMAGE_BYTES + 1, False)):
            payload = b'x' * size
            lock = policy.HashLock(hashlib.sha256(payload).digest())
            node = policy.All((a, lock))
            script = compile_policy(node)[0]
            supplied = witnesses((a, sa), (lock, payload))
            self.assertEqual(policy.verify(node, MESSAGE, supplied), expected)
            slots = [b'\x01' + supplied[policy.leaf_id(leaf)]
                     for leaf in policy.ordered_leaves(node)]
            self.assertEqual(run_policy(script, [MESSAGE, *slots])[0], expected)

    def test_oracle_attestation_reusable_copy_not_owner_authority(self):
        event, outcome = b'price/event-2030-01', b'100'
        for b in (4, 9):
            oracle_key, oracle_sig = fixture(b'oracle', policy.oracle_message(event, outcome), b)
            oracle = policy.Oracle(oracle_key.public_key, event, outcome, b)
            # One exact attestation is reused unchanged across two contracts;
            # each owner still supplies an independent one-use authorisation.
            for index in range(2):
                owner, owner_sig = fixture(b'oracle-contract-' + bytes([index]), b=b)
                node = policy.All((owner, oracle))
                self.assert_agreement(node, MESSAGE,
                                      witnesses((owner, owner_sig), (oracle, oracle_sig)), True)
                self.assert_agreement(node, MESSAGE, witnesses((oracle, oracle_sig)), False)
            owner, owner_sig = fixture(b'wrong-oracle-context-owner', b=b)
            for wrong in (policy.Oracle(oracle.public_key, event + b'x', outcome, b),
                          policy.Oracle(oracle.public_key, event, outcome + b'x', b)):
                node = policy.All((owner, wrong))
                self.assert_agreement(node, MESSAGE,
                                      witnesses((owner, owner_sig), (wrong, oracle_sig)), False)

    def test_presence_marker_is_exact_and_signatures_have_exact_lengths(self):
        for b in (4, 9):
            a, sa = fixture(b'framing', b=b)
            script = compile_policy(a)[0]
            for malformed in (sa, b'\x00' + sa, b'\x02' + sa, b'\x80' + sa,
                              b'\x01', b'\x01' + sa[:-1], b'\x01' + sa + b'\x00'):
                with self.subTest(b=b, size=len(malformed), prefix=malformed[:1]):
                    self.assertFalse(run_policy(script, [MESSAGE, malformed])[0])
            self.assertTrue(run_policy(script, [MESSAGE, b'\x01' + sa])[0])

    def test_message_size_bound_is_inside_the_script(self):
        a, _ = fixture(b'message-bound')
        # Empty slot avoids doing expensive signing for a size-limit control.
        script = compile_policy(a)[0]
        _, reason = run_policy(script, [b'x' * (policy.MAX_MESSAGE_BYTES + 1), b''])
        self.assertIn('NUMEQUALVERIFY', reason)
        with self.assertRaises(ValueError):
            policy_witness(a, b'x' * (policy.MAX_MESSAGE_BYTES + 1), {})

    def test_stack_shape_and_unknown_witnesses_rejected(self):
        a, sa = fixture(b'stack')
        script = compile_policy(a)[0]
        good = policy_witness(a, MESSAGE, witnesses((a, sa)))
        self.assertTrue(run_policy(script, good)[0])
        for bad in ([], [MESSAGE], good[::-1], [b'extra', *good], [*good, b'extra']):
            self.assertFalse(run_policy(script, bad)[0])
        with self.assertRaises((ValueError, TypeError)):
            policy_witness(a, MESSAGE, {bytes(32): sa})
        with self.assertRaises((ValueError, TypeError)):
            policy_witness(a, 12, {})

    def test_unprotected_paths_and_duplicate_signers_are_rejected(self):
        a, _ = fixture(b'policy-rejection')
        lock = policy.HashLock(bytes(32))
        unsafe = (lock, policy.Any((a, lock)), policy.Threshold(2, (a, a)),
                  policy.All((a, a)))
        for node in unsafe:
            with self.assertRaises((TypeError, ValueError)):
                compile_policy(node)

    def test_canonical_policy_permutations_compile_identically(self):
        pairs = [fixture(b'canonical-' + bytes([i])) for i in range(3)]
        keys = tuple(x[0] for x in pairs)
        for constructor in (lambda xs: policy.All(xs), lambda xs: policy.Any(xs),
                            lambda xs: policy.Threshold(2, xs)):
            scripts = {compile_policy(constructor(order))[0] for order in itertools.permutations(keys)}
            self.assertEqual(len(scripts), 1)

    def test_locktime_fields_and_unsigned_boundaries(self):
        for minimum in (1, 127, 128, 1000, 499999999, 500000000,
                        1700000000, 0x80000000, 0xfffffffe, 0xffffffff):
            for current in sorted({max(0, minimum - 1), minimum, min(0xffffffff, minimum + 1)}):
                for sequence in (0xfffffffe, 0xffffffff):
                    message = envelope(current, sequence)
                    a, sa = fixture(b'locktime-owner', message)
                    condition = policy.After(minimum)
                    node = policy.All((a, condition))
                    expected = (current >= minimum and sequence != 0xffffffff
                                and (current >= policy.LOCKTIME_THRESHOLD)
                                == (minimum >= policy.LOCKTIME_THRESHOLD))
                    with self.subTest(minimum=minimum, current=current, sequence=sequence):
                        self.assert_agreement(node, message, witnesses((a, sa)), expected)

    def test_locktime_is_unsigned_and_kind_must_match(self):
        for minimum, current in ((100, 1700000000), (500000000, 100),
                                 (0x80000000, 0xffffffff)):
            message = envelope(current)
            a, sa = fixture(b'kind-owner', message)
            node = policy.All((a, policy.After(minimum)))
            expected = (current >= minimum
                        and (current >= policy.LOCKTIME_THRESHOLD)
                        == (minimum >= policy.LOCKTIME_THRESHOLD))
            self.assert_agreement(node, message, witnesses((a, sa)), expected)

    def test_after_requires_exact_envelope_even_in_unused_or_arm(self):
        for malformed in (MESSAGE, envelope(1000)[:-1], envelope(1000) + b'\x00',
                          b'X' + envelope(1000)[1:]):
            a, sa = fixture(b'live-path', malformed)
            b, _ = fixture(b'refund-path', malformed)
            node = policy.Any((a, policy.All((b, policy.After(1000)))))
            self.assert_agreement(node, malformed, witnesses((a, sa)), False)

    def test_output_commitment_is_an_additional_exact_payout_condition(self):
        expected = hashlib.sha256(b'canonical payout vector').digest()
        wrong = hashlib.sha256(b'redirected payout vector').digest()
        for b in (4, 9):
            for digest, accepted in ((expected, True), (wrong, False)):
                message = envelope(0, outputs_hash=digest)
                owner, signature = fixture(b'outputs-owner', message, b)
                node = policy.All((owner, policy.Outputs(expected)))
                self.assert_agreement(node, message, witnesses((owner, signature)), accepted)
        # A pinned output digest is not spend authority without an owner key.
        with self.assertRaises((ValueError, TypeError)):
            compile_policy(policy.Outputs(expected))

    def test_outputs_requires_envelope_even_when_another_arm_is_satisfied(self):
        message = b'not a spend envelope'
        first, signature = fixture(b'outputs-plain-arm', message)
        second, _ = fixture(b'outputs-fixed-arm', message)
        node = policy.Any((first, policy.All((second, policy.Outputs(bytes(32))))))
        self.assert_agreement(node, message, witnesses((first, signature)), False)

    def test_refund_authority_is_separate_from_fulfilment_authority(self):
        secret = b'public fulfilment witness'
        lock = policy.HashLock(hashlib.sha256(secret).digest())
        for current in (999, 1000):
            message = envelope(current)
            payee, payee_sig = fixture(b'payee', message)
            refund, refund_sig = fixture(b'refund', message)
            node = policy.Any((policy.All((payee, lock)),
                               policy.All((refund, policy.After(1000)))))
            script = compile_policy(node)[0]
            self.assert_agreement(node, message,
                                  witnesses((payee, payee_sig), (lock, secret)), True, script)
            self.assert_agreement(node, message, witnesses((refund, refund_sig)),
                                  current >= 1000, script)
            self.assert_agreement(node, message, witnesses((lock, secret)), False, script)
            # A payment's signature is not a refund signature after relabelling.
            self.assert_agreement(node, message, witnesses((refund, payee_sig)), False, script)

    def test_only_existing_opcodes_and_exact_measurement(self):
        a, sa = fixture(b'measure-A')
        b, sb = fixture(b'measure-B')
        lock = policy.HashLock(hashlib.sha256(b'fulfil').digest())
        node = policy.All((policy.Threshold(2, (a, b)), lock))
        script, stats = compile_policy(node)
        stack = policy_witness(node, MESSAGE, witnesses((a, sa), (b, sb), (lock, b'fulfil')))
        result, _ = vm.execute(script, stack)
        self.assertEqual(result, [b'\x01'])
        self.assertLessEqual(result.peak_items, stats['max_stack_items'])
        opcodes = decoded_opcodes(script)
        allowed = set(vm.OP.values()) | set(range(0x00, 0x4f)) | {0x4f} | set(range(0x51, 0x61))
        self.assertTrue(set(opcodes) <= allowed)
        self.assertFalse(set(opcodes).intersection({0xac, 0xad, 0xae, 0xaf}))
        self.assertEqual(stats['script_bytes'], len(script))
        self.assertEqual(stats['initial_stack_items'], len(stack))
        self.assertEqual(stats['signature_leaf_count'], 2)
        self.assertEqual(stats['hashlock_leaf_count'], 1)
        self.assertFalse(stats['native_transaction_output_binding'])
        self.assertFalse(stats['production_node_validated'])
        self.assertLess(len(script), 12000)
        self.assertLess(sum(len(vm.pushdata(item)) for item in stack), 5000)


if __name__ == '__main__':
    unittest.main(verbosity=2)
