"""Adversarial checks for composable, hash-only application authorisation."""

from dataclasses import FrozenInstanceError
import hashlib
import itertools
import unittest

import hashsync_ots as ots
import hashsync_policy as p


def digest(value):
    return hashlib.sha256(value).digest()


def signing_nodes(count, b=4, message=b"complete intended transaction"):
    pairs = [ots.keygen(b) for _ in range(count)]
    nodes = tuple(p.Key(public, b) for _, public in pairs)
    witnesses = {p.leaf_id(node): ots.sign(secret, message, b)
                 for node, (secret, _) in zip(nodes, pairs)}
    return nodes, witnesses


def subset(witnesses, nodes):
    return {p.leaf_id(node): witnesses[p.leaf_id(node)] for node in nodes}


def envelope(locktime=0, sequence=0xfffffffe, outputs=None):
    prefix = p.SPEND_DOMAIN + bytes(p.SPEND_MESSAGE_BYTES - len(p.SPEND_DOMAIN) - 40)
    return prefix + (outputs if outputs is not None else bytes(32)) + locktime.to_bytes(4, "little") + sequence.to_bytes(4, "little")


class PolicyTests(unittest.TestCase):
    def test_all_requires_both_and_exact_message(self):
        message = b"complete intended transaction"
        for b in (4, 9):
            nodes, witnesses = signing_nodes(2, b, message)
            policy = p.All(nodes)
            self.assertTrue(p.verify(policy, message, witnesses))
            for selection in ((), nodes[:1], nodes[1:]):
                self.assertFalse(p.verify(policy, message, subset(witnesses, selection)))
            self.assertFalse(p.verify(policy, message + b"redirect", witnesses))

    def test_any_accepts_either_but_rejects_invalid_extra_witness(self):
        message = b"complete intended transaction"
        for b in (4, 9):
            nodes, witnesses = signing_nodes(2, b, message)
            policy = p.Any(nodes)
            self.assertTrue(p.verify(policy, message, subset(witnesses, nodes[:1])))
            self.assertTrue(p.verify(policy, message, subset(witnesses, nodes[1:])))
            self.assertTrue(p.verify(policy, message, witnesses))
            self.assertFalse(p.verify(policy, message, {}))
            poisoned = dict(witnesses)
            poisoned[p.leaf_id(nodes[1])] = bytes(ots.signature_bytes(b))
            self.assertFalse(p.verify(policy, message, poisoned))

    def test_nested_a_and_b_or_c(self):
        for b in (4, 9):
            nodes, witnesses = signing_nodes(3, b)
            policy = p.All((nodes[0], p.Any(nodes[1:])))
            for present in itertools.product((False, True), repeat=3):
                selected = tuple(node for node, flag in zip(nodes, present) if flag)
                expected = present[0] and (present[1] or present[2])
                self.assertEqual(p.verify(policy, b"complete intended transaction", subset(witnesses, selected)), expected)

    def test_threshold_counts_distinct_authorised_keys(self):
        for b in (4, 9):
            nodes, witnesses = signing_nodes(3, b)
            policy = p.Threshold(2, nodes)
            for size in range(4):
                for selected in itertools.combinations(nodes, size):
                    self.assertEqual(p.verify(policy, b"complete intended transaction", subset(witnesses, selected)), size >= 2)
            with self.assertRaises(ValueError):
                p.validate_policy(p.Threshold(2, (nodes[0], nodes[0])))

    def test_released_witness_does_not_authorise_independent_output(self):
        for b in (4, 9):
            first_message, second_message = b"outpoint-one, complete outputs", b"outpoint-two, complete outputs"
            first, first_witness = signing_nodes(2, b, first_message)
            second, second_witness = signing_nodes(2, b, second_message)
            first_policy, second_policy = p.All(first), p.All(second)
            self.assertTrue(p.verify(first_policy, first_message, first_witness))
            self.assertTrue(p.verify(second_policy, second_message, second_witness))
            self.assertFalse(p.verify(second_policy, second_message, first_witness))
            # Relabelling disclosed signatures under the second output's leaf IDs
            # must also fail; merely rejecting unknown identifiers is insufficient.
            relabelled = {p.leaf_id(fresh): first_witness[p.leaf_id(old)]
                          for old, fresh in zip(first, second)}
            self.assertFalse(p.verify(second_policy, second_message, relabelled))
            self.assertFalse(p.verify(first_policy, second_message, first_witness))

    def test_hash_condition_keeps_owner_signature_mandatory(self):
        for b in (4, 9):
            nodes, witnesses = signing_nodes(1, b)
            condition = p.HashLock(digest(b"fulfilment value"))
            policy = p.All((nodes[0], condition))
            both = dict(witnesses, **{})
            both[p.leaf_id(condition)] = b"fulfilment value"
            self.assertTrue(p.verify(policy, b"complete intended transaction", both))
            self.assertFalse(p.verify(policy, b"complete intended transaction", witnesses))
            self.assertFalse(p.verify(policy, b"complete intended transaction", {p.leaf_id(condition): b"fulfilment value"}))
            both[p.leaf_id(condition)] = b"wrong fulfilment value"
            self.assertFalse(p.verify(policy, b"complete intended transaction", both))

    def test_empty_preimage_has_present_marker_and_is_not_absence(self):
        nodes, witnesses = signing_nodes(1)
        condition = p.HashLock(digest(b""))
        policy = p.All((nodes[0], condition))
        complete = {**witnesses, p.leaf_id(condition): b""}
        slots = p.pack_witness(policy, complete)
        self.assertIn(b"\x01", slots)
        self.assertEqual(p.unpack_witness(policy, slots), complete)
        self.assertTrue(p.verify(policy, b"complete intended transaction", complete))
        self.assertFalse(p.verify(policy, b"complete intended transaction", witnesses))

    def test_one_oracle_attestation_copies_across_independent_contracts(self):
        for b in (4, 9):
            oracle_secret, oracle_public = ots.keygen(b)
            oracle = p.Oracle(oracle_public, b"event-17", b"outcome-yes", b)
            attestation = ots.sign(oracle_secret, p.oracle_message(oracle.event, oracle.outcome), b)
            for message in (b"contract-one payout", b"contract-two payout"):
                owner, witnesses = signing_nodes(1, b, message)
                policy = p.All((owner[0], oracle))
                copied = bytes(bytearray(attestation))
                self.assertTrue(p.verify(policy, message, {**witnesses, p.leaf_id(oracle): copied}))
                self.assertFalse(p.verify(policy, message, {p.leaf_id(oracle): copied}))

    def test_oracle_event_outcome_key_and_message_substitution(self):
        for b in (4, 9):
            nodes, owner_witness = signing_nodes(1, b)
            oracle_secret, oracle_public = ots.keygen(b)
            honest = p.Oracle(oracle_public, b"event", b"yes", b)
            attestation = ots.sign(oracle_secret, p.oracle_message(b"event", b"yes"), b)
            alternatives = (p.Oracle(oracle_public, b"another-event", b"yes", b),
                            p.Oracle(oracle_public, b"event", b"no", b),
                            p.Oracle(ots.keygen(b)[1], b"event", b"yes", b))
            for wrong in alternatives:
                self.assertFalse(p.verify(p.All((nodes[0], wrong)), b"complete intended transaction",
                                          {**owner_witness, p.leaf_id(wrong): attestation}))
            # A copied owner signature is not an oracle attestation.
            self.assertFalse(p.verify(p.All((nodes[0], honest)), b"complete intended transaction",
                                      {**owner_witness, p.leaf_id(honest): owner_witness[p.leaf_id(nodes[0])]}))
            self.assertNotEqual(p.oracle_message(b"ab", b"c"), p.oracle_message(b"a", b"bc"))

    def test_every_satisfying_path_requires_spending_authority(self):
        key = p.Key(digest(b"key"))
        hashlock = p.HashLock(digest(b"preimage"))
        oracle = p.Oracle(digest(b"oracle"), b"event", b"yes")
        for unsafe in (hashlock, oracle, p.After(1), p.Outputs(bytes(32)),
                       p.Any((key, hashlock)), p.Any((key, oracle)),
                       p.Any((p.All((key, hashlock)), oracle)),
                       p.All((hashlock, oracle))):
            with self.subTest(unsafe=unsafe), self.assertRaises(ValueError):
                p.validate_policy(unsafe)
        safe = p.All((key, p.Any((hashlock, oracle))))
        self.assertIs(p.validate_policy(safe), safe)

    def test_duplicate_key_roles_and_profiles_are_rejected(self):
        public = digest(b"same-authority")
        key = p.Key(public)
        for ambiguous in (p.All((key, key)), p.Any((key, key)),
                          p.All((key, p.Oracle(public, b"event", b"yes"))),
                          p.All((key, p.Key(public, 9))),
                          p.All((key, p.HashLock(bytes(32)), p.HashLock(bytes(32))))):
            with self.assertRaises(ValueError):
                p.validate_policy(ambiguous)

    def test_commutative_canonical_encoding_and_independent_vector(self):
        a, b = p.Key(b"a" * 32), p.Key(b"b" * 32, 9)
        body_a, body_b = b"K\x04" + b"a" * 32, b"K\x09" + b"b" * 32
        expected = p.D_ENCODING + b"&\x02\x00" + b"".join(
            len(value).to_bytes(4, "little") + value for value in (body_a, body_b))
        policy = p.All((b, a))
        self.assertEqual(p.encode(policy), expected)
        self.assertEqual(p.policy_id(policy), digest(p.D_POLICY + expected))
        self.assertEqual(p.leaf_id(a), digest(p.D_LEAF + p.D_ENCODING + body_a))
        self.assertEqual(p.encode(p.All((a, b))), expected)
        self.assertEqual(p.children(policy), (a, b))
        self.assertEqual(p.ordered_leaves(policy), (a, b))
        self.assertEqual(p.policy_id(p.Any((a, b))), p.policy_id(p.Any((b, a))))
        self.assertEqual(p.policy_id(p.Threshold(1, (a, b))), p.policy_id(p.Threshold(1, (b, a))))
        self.assertNotEqual(p.policy_id(p.Any((a, b))), p.policy_id(p.All((a, b))))

    def test_decode_roundtrips_all_node_types(self):
        a, b, c = (p.Key(digest(bytes([i])), 4 if i % 2 else 9) for i in (1, 2, 3))
        oracle = p.Oracle(digest(b"oracle"), b"event", b"yes", 9)
        policies = (a, p.All((a, b)), p.Any((a, b)), p.Threshold(2, (a, b, c)),
                    p.All((a, p.HashLock(bytes(32)))), p.All((a, oracle)),
                    p.All((a, p.After(100), p.Outputs(digest(b"outputs")))),
                    p.All((a, p.Any((b, c)))))
        for policy in policies:
            wire = p.encode(policy)
            decoded = p.decode(wire)
            self.assertEqual(p.encode(decoded), wire)
            self.assertEqual(p.policy_id(decoded), p.policy_id(policy))
            self.assertEqual(p.ordered_leaves(decoded), p.ordered_leaves(policy))

    def test_decode_rejects_noncanonical_order_lengths_trailing_and_unknown(self):
        a, b = p.Key(b"a" * 32), p.Key(b"b" * 32)
        wire = p.encode(p.All((a, b)))
        body_a, body_b = p.encode(a)[len(p.D_ENCODING):], p.encode(b)[len(p.D_ENCODING):]
        reverse = p.D_ENCODING + b"&\x02\x00" + b"".join(
            len(part).to_bytes(4, "little") + part for part in (body_b, body_a))
        for bad in (b"", wire[:-1], wire + b"\x00", reverse,
                    p.D_ENCODING + b"?", p.D_ENCODING + b"&\x00\x00",
                    p.D_ENCODING + b"&\x21\x00", p.D_ENCODING + b"K\x05" + bytes(32),
                    p.D_ENCODING + b"&\x01\x00" + b"\xff" * 4,
                    p.encode(p.HashLock(bytes(32)))):
            with self.subTest(length=len(bad)), self.assertRaises((TypeError, ValueError)):
                p.decode(bad)
        for cut in range(len(wire)):
            with self.assertRaises((TypeError, ValueError)):
                p.decode(wire[:cut])

    def test_witness_unknown_wrong_types_and_wire_malleability(self):
        nodes, witnesses = signing_nodes(2)
        policy = p.Any(nodes)
        for invalid in (None, [], tuple(witnesses.items()), {bytes(32): b""},
                        {p.leaf_id(nodes[0]): b""}, {p.leaf_id(nodes[0]): 2176}):
            self.assertFalse(p.verify(policy, b"complete intended transaction", invalid))
        slots = p.pack_witness(policy, subset(witnesses, nodes[:1]))
        self.assertEqual(p.unpack_witness(policy, slots), subset(witnesses, nodes[:1]))
        for invalid in (slots[:-1], slots + (b"",), None):
            with self.assertRaises((TypeError, ValueError)):
                p.unpack_witness(policy, invalid)
        index = next(i for i, value in enumerate(slots) if value)
        for marker in (b"\x00", b"\x02", b"\x81"):
            bad = list(slots)
            bad[index] = marker + slots[index][1:]
            with self.assertRaises(ValueError):
                p.unpack_witness(policy, bad)

    def test_mutable_input_snapshots_and_frozen_nodes(self):
        public, event, outcome = bytearray(b"p" * 32), bytearray(b"event"), bytearray(b"yes")
        node = p.Oracle(public, event, outcome)
        original = p.encode(node)
        public[0] ^= 1
        event[0] ^= 1
        outcome[0] ^= 1
        self.assertEqual(p.encode(node), original)
        with self.assertRaises(FrozenInstanceError):
            node.outcome = b"changed"
        for invalid in ([p.Key(bytes(32))], iter((p.Key(bytes(32)),)), (), (None,)):
            with self.assertRaises((TypeError, ValueError)):
                p.All(invalid)

    def test_size_depth_node_and_strict_integer_limits(self):
        key = p.Key(bytes(32))
        for invalid in (True, False, 0, -1, 0x100000000, 1.0, "1"):
            with self.assertRaises(ValueError):
                p.After(invalid)
        for invalid in (True, 0, -1, 2, 1.0):
            with self.assertRaises(ValueError):
                p.Threshold(invalid, (key,))
        for invalid in (b"", bytes(31), bytes(33), 32, None):
            with self.assertRaises((TypeError, ValueError)):
                p.Key(invalid)
        for bad in (True, 4.0, 8, "4"):
            with self.assertRaises(ValueError):
                p.Key(bytes(32), bad)
        deep = key
        for _ in range(p.MAX_DEPTH):
            deep = p.All((deep,))
        p.validate_policy(deep)
        with self.assertRaises(ValueError):
            p.validate_policy(p.All((deep,)))
        too_many = p.All(tuple(p.All(tuple(p.Key(digest(bytes([i, j]))) for j in range(32))) for i in range(8)))
        with self.assertRaises(ValueError):
            p.validate_policy(too_many)
        with self.assertRaises(ValueError):
            p.oracle_message(b"x" * (p.MAX_EVENT_BYTES + 1), b"yes")
        self.assertFalse(p.verify(key, b"x" * (p.MAX_MESSAGE_BYTES + 1), {}))
        condition = p.HashLock(digest(b"x" * p.MAX_PREIMAGE_BYTES))
        policy = p.All((key, condition))
        with self.assertRaises(ValueError):
            p.pack_witness(policy, {p.leaf_id(condition): b"x" * (p.MAX_PREIMAGE_BYTES + 1)})

    def test_after_locktime_height_time_and_final_sequence(self):
        cases = ((100, 100, 0xfffffffe, True), (100, 99, 0xfffffffe, False),
                 (100, 101, 0xffffffff, False), (100, 500000000, 0xfffffffe, False),
                 (500000000, 500000000, 0xfffffffe, True),
                 (500000001, 500000000, 0xfffffffe, False),
                 (500000000, 499999999, 0xfffffffe, False),
                 (0xffffffff, 0xffffffff, 0, True))
        for minimum, locktime, sequence, expected in cases:
            message = envelope(locktime, sequence)
            nodes, witnesses = signing_nodes(1, 4, message)
            policy = p.All((nodes[0], p.After(minimum)))
            self.assertEqual(p.verify(policy, message, witnesses), expected)
            self.assertEqual(p.after_satisfied(p.After(minimum), message), expected)
            self.assertEqual(len(p.ordered_leaves(policy)), 1)

    def test_after_framing_is_required_even_when_other_or_arm_succeeds(self):
        for bad in (b"ordinary message", envelope()[:-1], b"X" + envelope()[1:], envelope() + b"\x00"):
            nodes, witnesses = signing_nodes(2, 4, bad)
            policy = p.Any((nodes[0], p.All((nodes[1], p.After(100)))))
            self.assertFalse(p.verify(policy, bad, subset(witnesses, nodes[:1])))
            self.assertFalse(p.after_satisfied(p.After(100), bad))

    def test_outputs_commitment_is_enforced_and_has_no_witness_slot(self):
        committed = digest(b"actual serialised output vector")
        message = envelope(outputs=committed)
        nodes, witnesses = signing_nodes(1, 9, message)
        policy = p.All((nodes[0], p.Outputs(committed)))
        self.assertTrue(p.verify(policy, message, witnesses))
        self.assertEqual(len(p.ordered_leaves(policy)), 1)
        wrong_policy = p.All((nodes[0], p.Outputs(digest(b"different outputs"))))
        self.assertFalse(p.verify(wrong_policy, message, witnesses))
        changed = envelope(outputs=digest(b"redirected outputs"))
        self.assertFalse(p.verify(policy, changed, witnesses))
        self.assertTrue(p.needs_spend_message(policy))
        self.assertFalse(p.has_after(policy))
        self.assertFalse(p.outputs_satisfied(p.Outputs(committed), b""))


if __name__ == "__main__":
    unittest.main()
