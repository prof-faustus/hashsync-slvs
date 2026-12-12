"""Functional HS1 persistence, state, identity and local Script regressions.

These tests use both full profiles and fresh keys for actual signing operations.
They check specified behavior; they are not a cryptographic security score,
rollback-proof storage claim, or validation by a production blockchain node.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
import hashlib
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import time
import unittest
from unittest import mock

import bsv_script as vm
import hashsync_ots as ots
import hashsync_ots_state as hs


def tag(value: bytes) -> bytes:
    return hashlib.sha256(value).digest()


def changed(value: bytes) -> bytes:
    return bytes([value[0] ^ 1]) + value[1:]


def sign_event(secret, event, store=None):
    signature = (store.sign_once(secret, event.message()) if store is not None
                 else ots.sign(secret, event.message(), event.b))
    return replace(event, signature=signature)


def event_fixture(b, store=None):
    keys = (ots.keygen(b), ots.keygen(b))
    policy = b"payment"
    levels = hs.tree([hs.leaf(pk, policy, b) for _, pk in keys])
    event = hs.Event(
        b"asset-1", tag(b"initial state"), levels[-1][0], keys[0][1],
        policy, tag(b"successor authorization root"), b"pay Alice 123",
        hs.proof(levels, 0), b=b,
    )
    return sign_event(keys[0][0], event, store), keys, levels


def identity_context(cert, now=150):
    return dict(
        trusted_authority_root=cert.authority_root,
        expected_credential_ref=cert.credential_ref,
        expected_operational_root=cert.operational_root,
        expected_policy=cert.policy,
        expected_relationship_nonce=cert.relationship_nonce,
        now=now,
        b=cert.b,
    )


def identity_fixture(store):
    b = store.b
    issuers = (ots.keygen(b), ots.keygen(b))
    levels = hs.tree([hs.leaf(pk, hs.ISSUER_POLICY, b) for _, pk in issuers])
    operational = hs.leaf(ots.keygen(b)[1], b"payment", b)
    cert = hs.issue_identity(
        store, issuers[0][0], authority_root=levels[-1][0],
        issuer_path=hs.proof(levels, 0), credential_ref=b"private credential 17",
        operational_root=operational, policy=b"payment", not_before=100,
        not_after=200,
    )
    return cert, issuers, levels


class HS1StateTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def database(self, b, label="state"):
        return Path(self.temp.name) / (label + "-" + str(b) + ".db")

    def test_one_use_is_committed_visible_and_survives_reopen(self):
        for b in (4, 9):
            with self.subTest(b=b):
                database = self.database(b)
                secret, public = ots.keygen(b)
                message = b"exactly one authorized message"
                with hs.Store(database, b) as store:
                    signature = store.sign_once(secret, message)
                    self.assertTrue(ots.verify(public, message, signature, b))
                    self.assertFalse(store.db.in_transaction)
                    row = store.db.execute("SELECT pk,profile,digest FROM hs1_consumed").fetchone()
                    self.assertEqual(row, (public, b, tag(message)))
                    for candidate in (message, message + b" changed"):
                        with self.assertRaises(hs.OneUseError):
                            store.sign_once(secret, candidate)
                    with hs.Store(database, b) as second:
                        with self.assertRaises(hs.OneUseError):
                            second.sign_once(secret, message)
                with hs.Store(database, b) as reopened:
                    with self.assertRaises(hs.OneUseError):
                        reopened.sign_once(secret, message)
                    fresh, fresh_public = ots.keygen(b)
                    fresh_signature = reopened.sign_once(fresh, message)
                    self.assertTrue(ots.verify(fresh_public, message, fresh_signature, b))

    def test_signing_failures_and_interrupts_burn_the_key(self):
        for b in (4, 9):
            for error_type in (RuntimeError, KeyboardInterrupt):
                with self.subTest(b=b, error=error_type.__name__):
                    database = self.database(b, error_type.__name__)
                    secret, public = ots.keygen(b)
                    with hs.Store(database, b) as store:
                        with mock.patch.object(ots, "sign", side_effect=error_type("after reservation")):
                            with self.assertRaises(error_type):
                                store.sign_once(secret, b"reserved before signature computation")
                        self.assertFalse(store.db.in_transaction)
                        self.assertEqual(store.db.execute(
                            "SELECT pk FROM hs1_consumed").fetchall(), [(public,)])
                    with hs.Store(database, b) as reopened:
                        with self.assertRaises(hs.OneUseError):
                            reopened.sign_once(secret, b"failure must not release the key")

    def test_signing_rejects_active_and_implicit_transactions_without_consuming(self):
        for b in (4, 9):
            for mode in ("active", "implicit-idle", "implicit-active"):
                with self.subTest(b=b, mode=mode), hs.Store(self.database(b, mode), b) as store:
                    secret, public = ots.keygen(b)
                    event, _, _ = event_fixture(b)
                    if mode == "active":
                        store.db.execute("BEGIN")
                    else:
                        store.db.isolation_level = "DEFERRED"
                        if mode == "implicit-active":
                            store.db.execute("UPDATE hs1_consumed SET digest=digest")
                    self.assertEqual(store.db.in_transaction, mode != "implicit-idle")
                    with self.assertRaisesRegex(ValueError, "idle autocommit"):
                        store.sign_once(secret, b"must not be released inside a transaction")
                    with self.assertRaisesRegex(ValueError, "idle autocommit"):
                        store.register(event.asset, event.prior, event.root)
                    with self.assertRaisesRegex(ValueError, "idle autocommit"):
                        store.accept(event, lambda _: True)
                    self.assertEqual(store.db.execute("SELECT COUNT(*) FROM hs1_consumed").fetchone(), (0,))
                    if store.db.in_transaction:
                        store.db.rollback()
                    store.db.isolation_level = None
                    sig = store.sign_once(secret, b"now the reservation is durable")
                    self.assertTrue(ots.verify(public, b"now the reservation is durable", sig, b))

    def test_invalid_signing_inputs_do_not_reserve_a_key(self):
        for b in (4, 9):
            with hs.Store(self.database(b), b) as store:
                secret, public = ots.keygen(b)
                for invalid in (secret[:-1], secret + b"\x00", b""):
                    with self.assertRaises(ValueError):
                        store.sign_once(invalid, b"message")
                for invalid in (None, 32, "message", [1, 2, 3]):
                    with self.assertRaises(TypeError):
                        store.sign_once(secret, invalid)
                self.assertEqual(store.db.execute("SELECT COUNT(*) FROM hs1_consumed").fetchone(), (0,))
                sig = store.sign_once(secret, b"valid request")
                self.assertTrue(ots.verify(public, b"valid request", sig, b))

    def test_event_snapshots_and_frozen_fields(self):
        for b in (4, 9):
            event, _, _ = event_fixture(b)
            buffers = {name: bytearray(getattr(event, name)) for name in (
                "asset", "prior", "root", "public_key", "policy", "next_root", "action", "signature")}
            sibling = bytearray(event.path[0][1])
            path = [[event.path[0][0], sibling]]
            snapshot = replace(event, **buffers, path=path)
            original_message = snapshot.message()
            original_witness = snapshot.witness()
            for buffer in buffers.values():
                buffer[0] ^= 1
            sibling[0] ^= 1
            path[0][0] ^= 1
            path.clear()
            self.assertEqual(snapshot, event)
            self.assertEqual(snapshot.message(), original_message)
            self.assertEqual(snapshot.witness(), original_witness)
            self.assertIs(type(snapshot.path), tuple)
            self.assertTrue(all(type(value) is bytes for value in snapshot.witness()))
            with self.assertRaises(FrozenInstanceError):
                snapshot.action = b"changed"
            self.assertTrue(ots.verify(snapshot.public_key, snapshot.message(), snapshot.signature, b))

    def test_event_widths_types_and_canonical_path_directions(self):
        for b in (4, 9):
            event, _, _ = event_fixture(b)
            for field in ("prior", "root", "public_key", "next_root"):
                for size in (0, 31, 33):
                    with self.subTest(b=b, field=field, size=size), self.assertRaises(ValueError):
                        replace(event, **{field: bytes(size)})
            for direction in (True, False, -1, 2, 1.0, "0", None):
                with self.assertRaises(ValueError):
                    replace(event, path=((direction, bytes(32)),))
            for path in (None, b"", iter(()), ((0,),), ((0, bytes(32), b"extra"),),
                         ((0, bytes(31)),), ((0, bytes(33)),), ((0, bytes(32)),) * 33):
                with self.assertRaises((TypeError, ValueError)):
                    replace(event, path=path)
            with self.assertRaises(ValueError):
                replace(event, asset=b"")
            for field in ("asset", "action", "policy", "signature"):
                with self.assertRaises(TypeError):
                    replace(event, **{field: "not bytes"})
            for profile in (True, 4.0, 8, "9"):
                with self.assertRaises(ValueError):
                    replace(event, b=profile)

    def test_merkle_membership_direction_profile_and_tree_boundaries(self):
        for b in (4, 9):
            keys = [ots.keygen(b)[1] for _ in range(4)]
            policy = b"payment\x00policy"
            levels = hs.tree([hs.leaf(public, policy, b) for public in keys])
            root = levels[-1][0]
            self.assertEqual(tuple(len(level) for level in levels), (4, 2, 1))
            for index, public in enumerate(keys):
                path = hs.proof(levels, index)
                self.assertEqual(tuple(direction for direction, _ in path), (index & 1, (index >> 1) & 1))
                self.assertTrue(hs.membership(root, public, policy, path, b))
                self.assertFalse(hs.membership(root, public, policy + b"!", path, b))
                self.assertFalse(hs.membership(root, public, policy, path, 9 if b == 4 else 4))
                direction, sibling = path[0]
                self.assertFalse(hs.membership(root, public, policy,
                                              ((direction ^ 1, sibling),) + path[1:], b))
                self.assertFalse(hs.membership(root, public, policy,
                                              ((direction, changed(sibling)),) + path[1:], b))
                self.assertFalse(hs.membership(root, public, policy, path[:-1], b))
            single = hs.tree([hs.leaf(keys[0], policy, b)])
            self.assertEqual(hs.proof(single, 0), ())
            self.assertTrue(hs.membership(single[0][0], keys[0], policy, (), b))
            for invalid in (True, -1, 4, 1.0):
                with self.assertRaises(ValueError):
                    hs.proof(levels, invalid)
            for invalid in ([], [bytes(32)] * 3, [bytes(31)], [bytes(33)]):
                with self.assertRaises(ValueError):
                    hs.tree(invalid)
            for invalid_root in (None, bytes(31), bytes(33), "root"):
                self.assertFalse(hs.membership(invalid_root, keys[0], policy, (), b))
            # Depth 32 is supported without materializing a 2**32-leaf tree.
            path = tuple((i & 1, tag(bytes([i]))) for i in range(32))
            value = hs.leaf(keys[0], policy, b)
            for direction, sibling in path:
                value = hs.node(sibling, value) if direction else hs.node(value, sibling)
            self.assertTrue(hs.membership(value, keys[0], policy, path, b))
            self.assertFalse(hs.membership(value, keys[0], policy, path + ((0, bytes(32)),), b))

    def test_registration_and_profile_specific_heads(self):
        for b in (4, 9):
            database = self.database(b)
            with hs.Store(database, b) as store:
                self.assertIsNone(store.head(b"missing"))
                for prior, root in ((bytes(31), bytes(32)), (bytes(32), bytes(33))):
                    with self.assertRaises(ValueError):
                        store.register(b"asset", prior, root)
                with self.assertRaises(ValueError):
                    store.register(b"", bytes(32), bytes(32))
                store.register(b"asset", tag(b"prior"), tag(b"root"))
                with self.assertRaises(sqlite3.IntegrityError):
                    store.register(b"asset", tag(b"different prior"), tag(b"different root"))
                self.assertEqual(store.head(b"asset"), (tag(b"prior"), tag(b"root")))
                with hs.Store(database, 9 if b == 4 else 4) as different_profile:
                    self.assertIsNone(different_profile.head(b"asset"))
            with hs.Store(database, b) as reopened:
                self.assertEqual(reopened.head(b"asset"), (tag(b"prior"), tag(b"root")))

    def test_sequential_successors_replay_and_competing_successor(self):
        for b in (4, 9):
            with self.subTest(b=b), hs.Store(self.database(b), b) as store:
                next_secret, next_public = ots.keygen(b)
                initial_keys = (ots.keygen(b), ots.keygen(b))
                initial_levels = hs.tree([hs.leaf(pk, b"payment", b) for _, pk in initial_keys])
                first = hs.Event(b"rolling asset", tag(b"genesis"), initial_levels[-1][0],
                                 initial_keys[0][1], b"payment", hs.leaf(next_public, b"payment", b),
                                 b"pay Alice 1", hs.proof(initial_levels, 0), b=b)
                competitor = replace(first, public_key=initial_keys[1][1],
                                     path=hs.proof(initial_levels, 1), next_root=tag(b"competitor root"),
                                     action=b"pay Bob 1")
                first = sign_event(initial_keys[0][0], first, store)
                competitor = sign_event(initial_keys[1][0], competitor, store)
                store.register(first.asset, first.prior, first.root)
                added, reference = store.accept(first, lambda e: e.policy == b"payment")
                self.assertTrue(added)
                self.assertEqual(reference, hashlib.sha256(b"HashSync-OTS-v1/R\x00" + first.message()).digest())
                self.assertEqual(store.head(first.asset), (reference, first.next_root))
                self.assertEqual(store.accept(first, lambda _: True), (False, reference))
                with self.assertRaisesRegex(ValueError, "conflicting successor"):
                    store.accept(competitor, lambda _: True)
                self.assertEqual(store.head(first.asset), (reference, first.next_root))
                second = hs.Event(first.asset, reference, first.next_root, next_public, b"payment",
                                  hs.leaf(ots.keygen(b)[1], b"payment", b), b"pay Carol 1", (), b=b)
                second = sign_event(next_secret, second, store)
                self.assertEqual(store.accept(second, lambda _: True), (True, second.reference()))
                self.assertEqual(store.head(first.asset), (second.reference(), second.next_root))
                # Replaying an archived event is idempotent and cannot move the
                # current head back to that event's old successor.
                self.assertEqual(store.accept(first, lambda _: True), (False, first.reference()))
                self.assertEqual(store.head(first.asset), (second.reference(), second.next_root))
                self.assertEqual(store.db.execute("SELECT COUNT(*) FROM hs1_events").fetchone(), (2,))
                self.assertFalse(store.db.in_transaction)

    def test_policy_and_mutated_messages_leave_state_unchanged(self):
        for b in (4, 9):
            with hs.Store(self.database(b), b) as store:
                event, keys, _ = event_fixture(b, store)
                store.register(event.asset, event.prior, event.root)
                for policy in (None, True, lambda _: False, lambda _: 1, lambda _: None):
                    with self.assertRaisesRegex(ValueError, "policy rejected"):
                        store.accept(event, policy)
                mutations = dict(asset=b"other asset", prior=changed(event.prior), root=changed(event.root),
                                 public_key=keys[1][1], policy=event.policy + b"!", next_root=changed(event.next_root),
                                 action=event.action + b"!", signature=changed(event.signature),
                                 path=((1, event.path[0][1]),))
                for field, value in mutations.items():
                    with self.subTest(b=b, field=field), self.assertRaises(ValueError):
                        store.accept(replace(event, **{field: value}), lambda _: True)
                    self.assertEqual(store.head(event.asset), (event.prior, event.root))
                    self.assertFalse(store.db.in_transaction)
                with self.assertRaisesRegex(ValueError, "event/profile"):
                    store.accept(replace(event, b=9 if b == 4 else 4), lambda _: True)
                with self.assertRaisesRegex(ValueError, "event/profile"):
                    store.accept(object(), lambda _: True)
                self.assertEqual(store.db.execute("SELECT COUNT(*) FROM hs1_events").fetchone(), (0,))
                self.assertTrue(store.accept(event, lambda _: True)[0])

    def test_valid_signature_still_requires_the_registered_head(self):
        for b in (4, 9):
            event, _, _ = event_fixture(b)
            with hs.Store(self.database(b), b) as store:
                with self.assertRaisesRegex(ValueError, "unknown or superseded"):
                    store.accept(event, lambda _: True)
                store.register(event.asset, tag(b"different prior"), event.root)
                with self.assertRaisesRegex(ValueError, "unknown or superseded"):
                    store.accept(event, lambda _: True)
                self.assertEqual(store.head(event.asset), (tag(b"different prior"), event.root))
                self.assertEqual(store.db.execute("SELECT COUNT(*) FROM hs1_events").fetchone(), (0,))
                self.assertFalse(store.db.in_transaction)

    def test_independent_authorized_identity_issuers_and_one_use(self):
        for b in (4, 9):
            with hs.Store(self.database(b), b) as store:
                cert, issuers, levels = identity_fixture(store)
                self.assertTrue(hs.verify_identity(cert, **identity_context(cert)))
                second = hs.issue_identity(
                    store, issuers[1][0], authority_root=levels[-1][0],
                    issuer_path=hs.proof(levels, 1), credential_ref=b"private credential 18",
                    operational_root=tag(b"another operational root"), policy=b"payment",
                    not_before=100, not_after=200,
                )
                self.assertTrue(hs.verify_identity(second, **identity_context(second)))
                self.assertNotEqual(cert.issuer_public_key, second.issuer_public_key)
                for secret, _ in issuers:
                    with self.assertRaises(hs.OneUseError):
                        store.sign_once(secret, b"issuer key must not be reused")

    def test_identity_expectations_and_validity_boundaries(self):
        for b in (4, 9):
            with hs.Store(self.database(b), b) as store:
                cert, _, _ = identity_fixture(store)
                for field, value in (
                    ("trusted_authority_root", changed(cert.authority_root)),
                    ("expected_credential_ref", b"another credential"),
                    ("expected_operational_root", changed(cert.operational_root)),
                    ("expected_policy", b"administrator"),
                    ("expected_relationship_nonce", changed(cert.relationship_nonce)),
                    ("expected_relationship_nonce", bytes(31)),
                    ("expected_operational_root", bytes(33)),
                    ("trusted_authority_root", None),
                    ("b", 9 if b == 4 else 4),
                    ("b", True),
                ):
                    context = identity_context(cert)
                    context[field] = value
                    self.assertFalse(hs.verify_identity(cert, **context), field)
                for now, expected in ((99, False), (100, True), (199, True), (200, False),
                                      (True, False), (False, False), (-1, False), (150.0, False),
                                      ("150", False), (1 << 64, False)):
                    self.assertEqual(hs.verify_identity(cert, **identity_context(cert, now)), expected)
                self.assertFalse(hs.verify_identity(object(), **identity_context(cert)))

    def test_identity_signed_fields_and_issuer_membership(self):
        for b in (4, 9):
            with hs.Store(self.database(b), b) as store:
                cert, issuers, levels = identity_fixture(store)
                for field, value in (
                    ("credential_ref", b"changed private credential"),
                    ("relationship_nonce", changed(cert.relationship_nonce)),
                    ("operational_root", changed(cert.operational_root)),
                    ("policy", b"administrator"), ("not_before", 90), ("not_after", 250),
                    ("signature", changed(cert.signature)),
                    ("issuer_path", ((1, cert.issuer_path[0][1]),)),
                ):
                    mutated = replace(cert, **{field: value})
                    # Match verifier expectations to the changed fields so the
                    # test reaches signature/membership validation itself.
                    self.assertFalse(hs.verify_identity(mutated, **identity_context(mutated)), field)
                other_issuer = replace(cert, issuer_public_key=issuers[1][1],
                                       issuer_path=hs.proof(levels, 1))
                self.assertTrue(hs.membership(other_issuer.authority_root, other_issuer.issuer_public_key,
                                              hs.ISSUER_POLICY, other_issuer.issuer_path, b))
                self.assertFalse(hs.verify_identity(other_issuer, **identity_context(other_issuer)))
                outsider, outsider_public = ots.keygen(b)
                with self.assertRaisesRegex(ValueError, "issuer is not"):
                    hs.issue_identity(store, outsider, authority_root=cert.authority_root, issuer_path=(),
                                      credential_ref=b"outsider", operational_root=cert.operational_root,
                                      policy=b"payment", not_before=100, not_after=200)
                self.assertIsNone(store.db.execute("SELECT 1 FROM hs1_consumed WHERE pk=?", (outsider_public,)).fetchone())
                outsider_root = hs.leaf(outsider_public, hs.ISSUER_POLICY, b)
                self_issued = hs.issue_identity(store, outsider, authority_root=outsider_root, issuer_path=(),
                                                credential_ref=b"outsider", operational_root=cert.operational_root,
                                                policy=b"payment", not_before=100, not_after=200)
                context = identity_context(self_issued)
                context["trusted_authority_root"] = cert.authority_root
                self.assertFalse(hs.verify_identity(self_issued, **context))

    def test_certificate_snapshots_widths_and_private_context(self):
        for b in (4, 9):
            with hs.Store(self.database(b), b) as store:
                cert, _, _ = identity_fixture(store)
                fields = ("authority_root", "issuer_public_key", "credential_ref", "relationship_nonce",
                          "operational_root", "policy", "signature")
                buffers = {field: bytearray(getattr(cert, field)) for field in fields}
                sibling = bytearray(cert.issuer_path[0][1])
                path = [[0, sibling]]
                snapshot = replace(cert, **buffers, issuer_path=path)
                for buffer in buffers.values():
                    buffer[0] ^= 1
                sibling[0] ^= 1
                path[0][0] = 1
                self.assertEqual(snapshot, cert)
                self.assertTrue(hs.verify_identity(snapshot, **identity_context(cert)))
                with self.assertRaises(FrozenInstanceError):
                    snapshot.policy = b"changed"
                for field in ("authority_root", "issuer_public_key", "relationship_nonce", "operational_root"):
                    for size in (31, 33):
                        with self.assertRaises(ValueError):
                            replace(cert, **{field: bytes(size)})
                for field in ("not_before", "not_after"):
                    for invalid in (True, -1, 1.0, "100", 1 << 64):
                        with self.assertRaises(ValueError):
                            replace(cert, **{field: invalid})
                for before, after in ((100, 100), (200, 100)):
                    with self.assertRaises(ValueError):
                        replace(cert, not_before=before, not_after=after)
                with self.assertRaises(ValueError):
                    replace(cert, credential_ref=b"")
                event, _, _ = event_fixture(b)
                for private_field in (cert.credential_ref, cert.relationship_nonce, cert.authority_root):
                    self.assertNotIn(private_field, event.message())

    def test_local_transition_script_acceptance_and_mutations(self):
        for b in (4, 9):
            event, keys, levels = event_fixture(b)
            script, stats = hs.compile_transition(event.root, event.asset, event.prior, len(event.path), b)
            result, steps = vm.execute(script, event.witness())
            self.assertEqual(result, [b"\x01"])
            self.assertGreater(steps, 0)
            self.assertEqual(stats["script_bytes"], len(script))
            # The other branch of the same trusted tree is independently valid.
            right = replace(event, public_key=keys[1][1], path=hs.proof(levels, 1), signature=b"")
            right = sign_event(keys[1][0], right)
            self.assertEqual(vm.execute(script, right.witness())[0], [b"\x01"])
            for index in range(6):
                witness = event.witness()
                witness[index] = changed(witness[index])
                self.assert_script_rejects(script, witness)
            for direction in (b"\x02", b"\x80", b"\x81", b"\xff"):
                witness = event.witness()
                witness[3] = direction + witness[3][1:]
                self.assert_script_rejects(script, witness)
            for index in (1, 3, 4, 5):
                for suffix in (b"", b"\x00"):
                    witness = event.witness()
                    witness[index] = witness[index][:-1] if not suffix else witness[index] + suffix
                    self.assert_script_rejects(script, witness)
            for root, asset, prior in ((changed(event.root), event.asset, event.prior),
                                       (event.root, b"different asset", event.prior),
                                       (event.root, event.asset, changed(event.prior))):
                different_script = hs.compile_transition(root, asset, prior, 1, b)[0]
                self.assert_script_rejects(different_script, event.witness())
            for depth in (True, -1, 33, 1.0):
                with self.assertRaises(ValueError):
                    hs.compile_transition(event.root, event.asset, event.prior, depth, b)

    def assert_script_rejects(self, script, witness):
        try:
            result, _ = vm.execute(script, witness)
        except (ValueError, AssertionError, IndexError, OverflowError, ZeroDivisionError):
            return
        self.assertNotEqual(result, [b"\x01"])


if __name__ == "__main__":
    start = time.perf_counter()
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(HS1StateTests)
    )
    print("HS1 state tests: %.3f seconds" % (time.perf_counter() - start), flush=True)
    raise SystemExit(0 if result.wasSuccessful() else 1)
