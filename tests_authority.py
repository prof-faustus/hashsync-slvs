"""Reference authority invariants using synthetic keys and local SQLite state.

These checks establish software behaviour, not protected hardware deployment or
resistance to restoring the authority's own secrets, database or execution.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields, FrozenInstanceError, replace
import hashlib
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier, Lock
import unittest
from unittest.mock import patch

import hashsync_application as app
import hashsync_authority as auth
import hashsync_native as native
import hashsync_ots as ots
import hashsync_policy as policy


SEED = bytes(range(32))
ALICE = b"alice"
BOB = b"bob"
NETWORK = hashlib.sha256(b"authority synthetic network").digest()


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "authority.sqlite3"
        self.authority = auth.ReferenceAuthority(self.path, SEED)
        self.addCleanup(self.authority.close)

    def allocate(self, label, *, role="owner", principal=ALICE, authority=None):
        authority = authority or self.authority
        return authority.allocate(principal, scope=b"fixture", role=role, context=label)

    def owner(self, label=b"owner", *, principal=ALICE, authority=None):
        authority = authority or self.authority
        descriptor = self.allocate(label, principal=principal, authority=authority)
        coin = native.NativeCoin(app.OutPoint(hashlib.sha256(label).digest(), 0), 1000,
                                policy.Key(descriptor.public_key, descriptor.b), NETWORK)
        authority.bind_native(principal, descriptor.handle, coin,
                              observed_locking_script=coin.locking_script())
        transaction = app.Transaction(2, (app.TxInput(coin.outpoint),),
                                      (app.TxOutput(990, b"\x51"),))
        return descriptor, coin, transaction, native.native_spend_message(transaction, 0, coin)

    def oracle(self, label=b"oracle", *, principal=ALICE):
        descriptor = self.allocate(label, role="oracle", principal=principal)
        self.authority.bind_oracle(principal, descriptor.handle, b"event", b"yes")
        return descriptor, policy.oracle_message(b"event", b"yes")

    def test_public_descriptor_has_no_secret_or_derivation_path(self):
        context = bytearray(b"private allocation context")
        descriptor = self.allocate(context)
        context[:] = b"changed"
        self.assertEqual({field.name for field in fields(descriptor)},
                         {"handle", "public_key", "b", "role", "context"})
        self.assertEqual(descriptor.context, b"private allocation context")
        self.assertEqual(len(descriptor.handle), 32)
        self.assertEqual(len(descriptor.public_key), 32)
        with self.assertRaises(FrozenInstanceError):
            descriptor.role = "oracle"
        self.assertEqual(self.authority.describe(ALICE, descriptor.handle), descriptor)

    def test_authority_requires_a_persistent_database_filename(self):
        for database in ("", ":memory:", "file:authority?mode=memory&cache=shared",
                         Path(":memory:")):
            with self.subTest(database=str(database)), self.assertRaises(ValueError):
                auth.ReferenceAuthority(database, SEED)

    def test_native_owner_signs_once_for_both_profiles_and_recovers_exactly(self):
        for b in (4, 9):
            with self.subTest(profile=b), auth.ReferenceAuthority(
                    Path(self.temp.name) / f"profile-{b}.sqlite3", SEED, b) as authority:
                descriptor, coin, transaction, message = self.owner(authority=authority)
                signature = authority.sign_native(ALICE, descriptor.handle, transaction, 0,
                                                   coin, b"attempt")
                self.assertEqual(len(signature), ots.params(b).signature_bytes)
                self.assertTrue(ots.verify(descriptor.public_key, message, signature, b))
                self.assertEqual(authority.status(ALICE, descriptor.handle), "signed")
                with patch.object(ots, "sign", side_effect=AssertionError("must not compute again")):
                    for attempt in (b"attempt", b"new attempt"):
                        with self.assertRaises(auth.ConsumedKey):
                            authority.sign_once(ALICE, descriptor.handle, message, attempt)
                    self.assertEqual(authority.recover_signature(
                        ALICE, descriptor.handle, message, b"attempt"), signature)
                    with self.assertRaises(auth.ConsumedKey):
                        authority.recover_signature(ALICE, descriptor.handle, message, b"other")
                self.assertEqual(authority.bind_native(ALICE, descriptor.handle, coin,
                                 observed_locking_script=coin.locking_script()), descriptor)

    def test_principal_access_is_checked_for_every_handle_operation(self):
        descriptor, coin, transaction, message = self.owner()
        methods = (
            lambda: self.authority.describe(BOB, descriptor.handle),
            lambda: self.authority.status(BOB, descriptor.handle),
            lambda: self.authority.bind_native(BOB, descriptor.handle, coin,
                                              observed_locking_script=coin.locking_script()),
            lambda: self.authority.sign_once(BOB, descriptor.handle, message, b"attempt"),
            lambda: self.authority.sign_native(BOB, descriptor.handle, transaction, 0,
                                              coin, b"attempt"),
            lambda: self.authority.recover_signature(BOB, descriptor.handle, message, b"attempt"),
            lambda: self.authority.burn(BOB, descriptor.handle),
        )
        with patch.object(ots, "sign", side_effect=AssertionError("unauthorised signing")):
            for method in methods:
                with self.assertRaises(auth.AccessDenied):
                    method()
        self.assertEqual(self.authority.status(ALICE, descriptor.handle), "allocated")

    def test_unbound_keys_roles_and_wrong_observed_script_fail_before_consumption(self):
        owner = self.allocate(b"unbound owner")
        oracle = self.allocate(b"unbound oracle", role="oracle")
        for descriptor in (owner, oracle):
            with self.assertRaises(auth.BindingError):
                self.authority.sign_once(ALICE, descriptor.handle, b"message", b"attempt")
        coin = native.NativeCoin(app.OutPoint(bytes(32), 0), 1000,
                                policy.Key(owner.public_key), NETWORK)
        with self.assertRaises(auth.BindingError):
            self.authority.bind_native(ALICE, owner.handle, coin, observed_locking_script=b"\x51")
        with self.assertRaises(auth.BindingError):
            self.authority.bind_native(ALICE, oracle.handle, coin,
                                       observed_locking_script=coin.locking_script())
        with self.assertRaises(auth.BindingError):
            self.authority.bind_oracle(ALICE, owner.handle, b"event", b"yes")
        for descriptor in (owner, oracle):
            self.assertEqual(self.authority.status(ALICE, descriptor.handle), "allocated")
        with self.assertRaises(ValueError):
            self.allocate(b"unsupported", role="issuer")

    def test_native_binding_is_immutable_and_exact_envelope_checked_inside_authority(self):
        descriptor, coin, transaction, message = self.owner()
        for changed in (replace(coin, value=coin.value + 1),
                        replace(coin, network=bytes(32)),
                        replace(coin, outpoint=app.OutPoint(bytes(32), 1))):
            with self.subTest(coin=changed), self.assertRaises(auth.BindingError):
                self.authority.bind_native(ALICE, descriptor.handle, changed,
                                            observed_locking_script=changed.locking_script())
        prefix = native.MESSAGE_PREFIX_BYTES
        malformed = [message[:-1], message + b"\x00"]
        for index in (0, len(native.D_NATIVE), len(native.D_NATIVE) + 32,
                      prefix + 68, prefix + 175, prefix + 104, prefix + 223):
            altered = bytearray(message)
            altered[index] ^= 1
            malformed.append(bytes(altered))
        with patch.object(ots, "sign", side_effect=AssertionError("preflight did not reject")):
            for candidate in malformed:
                with self.assertRaises(ValueError):
                    self.authority.sign_once(ALICE, descriptor.handle, candidate, b"attempt")
        self.assertEqual(self.authority.status(ALICE, descriptor.handle), "allocated")
        self.authority.sign_native(ALICE, descriptor.handle, transaction, 0, coin, b"valid")

    def test_oracle_attestation_fixed_and_saved_result_reusable(self):
        descriptor, message = self.oracle()
        self.authority.bind_oracle(ALICE, descriptor.handle, b"event", b"yes")
        for event, outcome in ((b"event", b"no"), (b"another", b"yes")):
            with self.assertRaises(auth.BindingError):
                self.authority.bind_oracle(ALICE, descriptor.handle, event, outcome)
            with self.assertRaises(auth.BindingError):
                self.authority.sign_once(ALICE, descriptor.handle,
                                          policy.oracle_message(event, outcome), b"attempt")
        signature = self.authority.sign_once(ALICE, descriptor.handle, message, b"attempt")
        for _ in range(3):
            self.assertEqual(self.authority.recover_signature(
                ALICE, descriptor.handle, message, b"attempt"), signature)
        with self.assertRaises(auth.ConsumedKey):
            self.authority.sign_once(ALICE, descriptor.handle, message, b"attempt again")

    def test_multisig_participants_bind_independently_without_foreign_claims(self):
        alice = self.allocate(b"alice output", principal=ALICE)
        bob = self.allocate(b"bob output", principal=BOB)
        combined = policy.All((policy.Key(alice.public_key), policy.Key(bob.public_key)))
        coin = native.NativeCoin(app.OutPoint(bytes(32), 7), 1000, combined, NETWORK)
        self.authority.bind_native(ALICE, alice.handle, coin,
                                   observed_locking_script=coin.locking_script())
        self.assertIsNone(self.authority.db.execute(
            "SELECT binding FROM hs1_authority_keys WHERE handle=?", (bob.handle,)).fetchone()[0])
        self.assertIsNone(self.authority.db.execute(
            "SELECT 1 FROM hs1_authority_roles WHERE pk=?", (bob.public_key,)).fetchone())
        self.assertEqual(self.authority.describe(BOB, bob.handle), bob)
        self.authority.bind_native(BOB, bob.handle, coin,
                                   observed_locking_script=coin.locking_script())
        transaction = app.Transaction(2, (app.TxInput(coin.outpoint),),
                                      (app.TxOutput(990, b"\x51"),))
        message = native.native_spend_message(transaction, 0, coin)
        for principal, descriptor in ((ALICE, alice), (BOB, bob)):
            signature = self.authority.sign_native(principal, descriptor.handle, transaction,
                                                   0, coin, b"same per-principal identifier")
            self.assertTrue(ots.verify(descriptor.public_key, message, signature))

    def test_attempt_identifier_is_unique_per_principal_without_consuming_second_key(self):
        first, first_message = self.oracle(b"first")
        second, second_message = self.oracle(b"second")
        self.authority.sign_once(ALICE, first.handle, first_message, b"request")
        with self.assertRaises(auth.AuthorityError):
            self.authority.sign_once(ALICE, second.handle, second_message, b"request")
        self.assertEqual(self.authority.status(ALICE, second.handle), "allocated")
        self.authority.sign_once(ALICE, second.handle, second_message, b"new request")

    def test_concurrent_connections_compute_at_most_one_signature(self):
        descriptor, message = self.oracle()
        barrier = Barrier(2)
        lock = Lock()
        calls = []
        original = ots.sign

        def counted(*args):
            with lock:
                calls.append(1)
            return original(*args)

        def worker(attempt):
            with auth.ReferenceAuthority(self.path, SEED) as authority:
                barrier.wait(timeout=10)
                try:
                    return authority.sign_once(ALICE, descriptor.handle, message, attempt)
                except auth.ConsumedKey:
                    return None

        with patch.object(ots, "sign", side_effect=counted), ThreadPoolExecutor(2) as pool:
            results = list(pool.map(worker, (b"attempt one", b"attempt two")))
        self.assertEqual(len(calls), 1)
        self.assertEqual(sum(result is not None for result in results), 1)
        self.assertEqual(self.authority.status(ALICE, descriptor.handle), "signed")

    def test_allocation_concurrency_and_public_key_uniqueness(self):
        barrier = Barrier(3)

        def worker(index):
            with auth.ReferenceAuthority(self.path, SEED) as authority:
                barrier.wait(timeout=10)
                return authority.allocate(ALICE, scope=b"shared", context=bytes([index + 1]))

        with ThreadPoolExecutor(3) as pool:
            descriptors = list(pool.map(worker, range(3)))
        self.assertEqual(len({d.public_key for d in descriptors}), 3)
        self.assertEqual(len({d.handle for d in descriptors}), 3)
        existing = descriptors[0]
        with patch.object(self.authority, "_derive", return_value=(b"unused", existing.public_key)):
            with self.assertRaises(sqlite3.IntegrityError):
                self.allocate(b"duplicate public key")
        self.assertEqual(self.authority.describe(ALICE, existing.handle), existing)

    def test_restart_recovers_saved_result_and_rejects_different_provisioning(self):
        descriptor, message = self.oracle()
        signature = self.authority.sign_once(ALICE, descriptor.handle, message, b"attempt")
        with auth.ReferenceAuthority(self.path, SEED) as reopened:
            with patch.object(ots, "sign", side_effect=AssertionError("restart must not re-sign")):
                self.assertEqual(reopened.recover_signature(
                    ALICE, descriptor.handle, message, b"attempt"), signature)
                with self.assertRaises(auth.ConsumedKey):
                    reopened.sign_once(ALICE, descriptor.handle, message, b"attempt")
        for seed, b in ((bytes(reversed(SEED)), 4), (SEED, 9)):
            with self.assertRaises(auth.AuthorityError):
                auth.ReferenceAuthority(self.path, seed, b)

    def test_reservation_failure_never_invokes_signer_and_committed_unknown_stays_consumed(self):
        descriptor, message = self.oracle()
        with patch.object(self.authority, "_reserve", side_effect=OSError("before commit")), \
                patch.object(ots, "sign") as signer:
            with self.assertRaises(OSError):
                self.authority.sign_once(ALICE, descriptor.handle, message, b"attempt")
            signer.assert_not_called()
        self.assertEqual(self.authority.status(ALICE, descriptor.handle), "allocated")
        original = self.authority._reserve

        def lost_ack(*args):
            original(*args)
            raise OSError("reservation acknowledgement lost")

        with patch.object(self.authority, "_reserve", side_effect=lost_ack), \
                patch.object(ots, "sign") as signer:
            with self.assertRaises(OSError):
                self.authority.sign_once(ALICE, descriptor.handle, message, b"attempt")
            signer.assert_not_called()
        with auth.ReferenceAuthority(self.path, SEED) as reopened:
            self.assertEqual(reopened.status(ALICE, descriptor.handle), "reserved")
            with patch.object(ots, "sign", side_effect=AssertionError("reserved work resumed")):
                with self.assertRaises(auth.ConsumedKey):
                    reopened.sign_once(ALICE, descriptor.handle, message, b"attempt")
                with self.assertRaises(auth.NoStoredSignature):
                    reopened.recover_signature(ALICE, descriptor.handle, message, b"attempt")

    def test_signer_observes_durable_reservation_and_failure_burns_key(self):
        descriptor, message = self.oracle()

        def failure(*args):
            with auth.ReferenceAuthority(self.path, SEED) as observer:
                self.assertEqual(observer.status(ALICE, descriptor.handle), "reserved")
            raise RuntimeError("synthetic computation interruption")

        with patch.object(ots, "sign", side_effect=failure):
            with self.assertRaises(RuntimeError):
                self.authority.sign_once(ALICE, descriptor.handle, message, b"attempt")
        self.assertEqual(self.authority.status(ALICE, descriptor.handle), "burned")
        with self.assertRaises(auth.ConsumedKey):
            self.authority.sign_once(ALICE, descriptor.handle, message, b"retry")

    def test_invalid_signature_is_never_persisted_or_released(self):
        descriptor, message = self.oracle()
        with patch.object(ots, "sign", return_value=b"invalid"), \
                patch.object(self.authority, "_persist_signature") as persist:
            with self.assertRaises(auth.AuthorityError):
                self.authority.sign_once(ALICE, descriptor.handle, message, b"attempt")
            persist.assert_not_called()
        self.assertEqual(self.authority.status(ALICE, descriptor.handle), "burned")
        with self.assertRaises(auth.NoStoredSignature):
            self.authority.recover_signature(ALICE, descriptor.handle, message, b"attempt")

    def test_persistence_failure_releases_nothing_and_committed_result_can_be_recovered(self):
        for committed in (False, True):
            descriptor, message = self.oracle(b"persistence" + bytes([committed]))
            original = self.authority._persist_signature

            def failure(*args):
                if committed:
                    original(*args)
                raise OSError("persistence response lost")

            attempt = b"attempt" + bytes([committed])
            with patch.object(self.authority, "_persist_signature", side_effect=failure), \
                    patch.object(self.authority, "_release_signature") as release:
                with self.assertRaises(OSError):
                    self.authority.sign_once(ALICE, descriptor.handle, message, attempt)
                release.assert_not_called()
            self.assertEqual(self.authority.status(ALICE, descriptor.handle),
                             "signed" if committed else "burned")
            with patch.object(ots, "sign", side_effect=AssertionError("must not compute again")):
                if committed:
                    recovered = self.authority.recover_signature(ALICE, descriptor.handle,
                                                                  message, attempt)
                    self.assertTrue(ots.verify(descriptor.public_key, message, recovered))
                else:
                    with self.assertRaises(auth.NoStoredSignature):
                        self.authority.recover_signature(ALICE, descriptor.handle, message, attempt)

    def test_lost_response_recovers_exact_saved_bytes(self):
        descriptor, message = self.oracle()
        with patch.object(self.authority, "_release_signature", side_effect=OSError("lost response")):
            with self.assertRaises(OSError):
                self.authority.sign_once(ALICE, descriptor.handle, message, b"attempt")
        stored = self.authority.db.execute("SELECT signature FROM hs1_authority_keys WHERE handle=?",
                                           (descriptor.handle,)).fetchone()[0]
        with patch.object(ots, "sign", side_effect=AssertionError("response retry re-signed")):
            self.assertEqual(self.authority.recover_signature(
                ALICE, descriptor.handle, message, b"attempt"), stored)

    def test_administrative_burn_blocks_original_operation_release(self):
        descriptor, message = self.oracle()
        original = ots.sign

        def computation(*args):
            with auth.ReferenceAuthority(self.path, SEED) as other:
                other.burn(ALICE, descriptor.handle)
                other.burn(ALICE, descriptor.handle)
            return original(*args)

        with patch.object(ots, "sign", side_effect=computation), \
                patch.object(self.authority, "_release_signature") as release:
            with self.assertRaises(auth.AuthorityError):
                self.authority.sign_once(ALICE, descriptor.handle, message, b"attempt")
            release.assert_not_called()
        self.assertEqual(self.authority.status(ALICE, descriptor.handle), "burned")

    def test_request_snapshots_bounds_and_autocommit_gate(self):
        descriptor, message = self.oracle()
        principal, handle, mutable_message, attempt = map(bytearray,
            (ALICE, descriptor.handle, message, b"attempt"))
        original = self.authority._reserve

        def mutate_after_reservation(*args):
            result = original(*args)
            for value in (principal, handle, mutable_message, attempt):
                value[:] = b"changed"
            return result

        with patch.object(self.authority, "_reserve", side_effect=mutate_after_reservation):
            signature = self.authority.sign_once(principal, handle, mutable_message, attempt)
        self.assertTrue(ots.verify(descriptor.public_key, message, signature))
        fresh, fresh_message = self.oracle(b"bounds")
        for bad in (b"", bytes(auth.MAX_ATTEMPT_BYTES + 1), "attempt", 123):
            with self.assertRaises((ValueError, TypeError)):
                self.authority.sign_once(ALICE, fresh.handle, fresh_message, bad)
        for bad in (b"", bytes(auth.MAX_PRINCIPAL_BYTES + 1), "alice", 123):
            with self.assertRaises((ValueError, TypeError)):
                self.authority.describe(bad, fresh.handle)
        with self.assertRaises(ValueError):
            self.authority.sign_once(ALICE, fresh.handle, bytes(auth.MAX_MESSAGE_BYTES + 1), b"a")
        self.authority.db.execute("BEGIN")
        try:
            with self.assertRaises(auth.AuthorityError):
                self.authority.sign_once(ALICE, fresh.handle, fresh_message, b"a")
        finally:
            self.authority.db.rollback()
        self.assertEqual(self.authority.status(ALICE, fresh.handle), "allocated")


if __name__ == "__main__":
    unittest.main()
