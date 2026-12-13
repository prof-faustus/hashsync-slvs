"""Deterministic hierarchy and crash/concurrency checks for HS1 wallet state.

All seeds and messages in these tests are synthetic fixtures. Tests establish
the specified operational behaviour, not a concrete quantum-security bound.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest import mock

import hashsync_ots as ots
from hashsync_ots_state import OneUseError
from hashsync_wallet import (NoStoredSignature, Wallet, WalletStateError,
                            derive_key, scope_for)


SEED = bytes(range(32))
SCOPE = b"HS1-test-scope"


class DerivationTests(unittest.TestCase):
    def test_fixed_vectors_and_original_signature_wire_sizes(self):
        # Values independently calculated using literal domain encodings,
        # hashlib/hmac and endpoint iteration, without calling wallet helpers.
        vectors = {
            4: (
                "dcf7436ef606d4f6de520324e7961c36022ca7201457e3e7e1bd1ca5d1db3eab",
                "01c3847fd54ceb3bfea9e10ccfb7fd210193723d5da6ee67224efcd227e39232",
                "e6771af3b3a557e37df60d3875589f066760e078471dd00645682d6881adb028",
                "63574646b08232df3eaf58855f0d418c9fa3ea27e703f4fe986c98fe29a17d9f",
                2176,
            ),
            9: (
                "a2d8ad2e6033f6aba57ef0062f4ef0be8c12f0012a733c97c20a0f71f78fd63d",
                "8d0d65a28eb15b551e8d3db03fa0ab9aa2cb152bb09eee9cde073125a3af2128",
                "8a9b08c2a1fc020fa27274eda2072a67650fe22e6f38a840c745966adb98a6af",
                "5307a7c591ac6b3804017276714bb0057b22c5bef4e1bc4bd844c76958d247d4",
                1024,
            ),
        }
        for b, (first, last, secret_digest, public_hex, wire_size) in vectors.items():
            with self.subTest(b=b):
                secret, public = derive_key(SEED, (7, 9), scope=SCOPE, b=b)
                self.assertEqual(secret[:32].hex(), first)
                self.assertEqual(secret[-32:].hex(), last)
                self.assertEqual(hashlib.sha256(secret).hexdigest(), secret_digest)
                self.assertEqual(public.hex(), public_hex)
                signature = ots.sign(secret, b"one synthetic vector signature", b)
                self.assertTrue(ots.verify(public, b"one synthetic vector signature", signature, b))
                self.assertEqual(len(signature), wire_size)
                self.assertEqual(len(public), 32)

    def test_variable_length_master_seeds_do_not_have_hmac_normalisation_aliases(self):
        # Unframed variable-length HMAC keys alias at these pairs. Seed framing
        # must separate them before HMAC normalises its fixed-width root key.
        long_seed = bytes(range(100))
        for b in (4, 9):
            for left, right in ((SEED, SEED + b"\x00"),
                                (long_seed, hashlib.sha256(long_seed).digest())):
                with self.subTest(b=b, lengths=(len(left), len(right))):
                    left_secret, left_public = derive_key(left, (0,), scope=SCOPE, b=b)
                    right_secret, right_public = derive_key(right, (0,), scope=SCOPE, b=b)
                    self.assertNotEqual(left_secret, right_secret)
                    self.assertNotEqual(left_public, right_public)
        with TemporaryDirectory() as directory:
            database = Path(directory) / "alias.sqlite3"
            with Wallet(database, SEED, SCOPE):
                pass
            with self.assertRaises(WalletStateError):
                Wallet(database, SEED + b"\x00", SCOPE)

    def test_scope_framing_and_every_context_component_is_separated(self):
        fields = dict(network=b"bsv-mainnet", contract=b"contract-a", output=b"outpoint-a",
                      purpose=b"payment")
        original = scope_for(**fields)
        scopes = [original]
        for field in fields:
            changed = dict(fields)
            changed[field] += b"/different"
            scopes.append(scope_for(**changed))
        scopes.extend([
            scope_for(network=b"ab", contract=b"c", output=b"d"),
            scope_for(network=b"a", contract=b"bc", output=b"d"),
        ])
        self.assertEqual(len(set(scopes)), len(scopes))
        publics = [derive_key(SEED, (1, 2), scope=scope)[1] for scope in scopes]
        self.assertEqual(len(set(publics)), len(publics))
        self.assertEqual(original, b"HashSync-HD-v1/scope\x00" + b"".join(
            len(fields[name]).to_bytes(4, "big") + fields[name]
            for name in ("network", "contract", "output", "purpose")))

    def test_profiles_paths_master_seeds_and_individual_chains_are_separated(self):
        cases = [derive_key(SEED, path, scope=SCOPE, b=b)
                 for b in (4, 9) for path in ((1,), (1, 0), (1, 23), (12, 3), (0xFFFFFFFF,))]
        cases.append(derive_key(bytes(reversed(SEED)), (1,), scope=SCOPE))
        self.assertEqual(len(set(public for _, public in cases)), len(cases))
        for secret, _ in cases:
            blocks = [secret[i:i + 32] for i in range(0, len(secret), 32)]
            self.assertEqual(len(set(blocks)), len(blocks))
            self.assertTrue(all(hashlib.sha256(left).digest() != right
                                for left, right in zip(blocks, blocks[1:])))
        self.assertEqual(derive_key(SEED, (1, 23), scope=SCOPE), cases[2])

    def test_input_boundaries_and_no_implicit_conversions(self):
        for seed in (None, "seed", 32, [1] * 32):
            with self.assertRaises(TypeError):
                derive_key(seed, (0,), scope=SCOPE)
        for seed in (b"", bytes(31), bytes(1025)):
            with self.assertRaises(ValueError):
                derive_key(seed, (0,), scope=SCOPE)
        for path in ([], [0], iter((0,)), 0, b"\x00"):
            with self.assertRaises(TypeError):
                derive_key(SEED, path, scope=SCOPE)
        for path in ((), (0,) * 33, (True,), (False,), (-1,), (1 << 32,), (0.0,), ("0",)):
            with self.assertRaises(ValueError):
                derive_key(SEED, path, scope=SCOPE)
        for scope in (None, "scope", 32, [1]):
            with self.assertRaises(TypeError):
                derive_key(SEED, (0,), scope=scope)
        for scope in (b"", bytes(4097)):
            with self.assertRaises(ValueError):
                derive_key(SEED, (0,), scope=scope)
        for b in (True, 4.0, "4", 0, 8):
            with self.assertRaises(ValueError):
                derive_key(SEED, (0,), scope=SCOPE, b=b)
        self.assertEqual(len(derive_key(bytes(1024), (0,) * 32, scope=bytes(4096))[1]), 32)
        for field in ("network", "contract", "output", "purpose"):
            arguments = dict(network=b"n", contract=b"c", output=b"o", purpose=b"p")
            for value in (b"", bytes(1001)):
                arguments[field] = value
                with self.assertRaises(ValueError):
                    scope_for(**arguments)
            arguments[field] = 32
            with self.assertRaises(TypeError):
                scope_for(**arguments)


class WalletTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def database(self, label="wallet"):
        return Path(self.temp.name) / (label + ".sqlite3")

    def test_allocation_one_use_and_exact_retransmission_survive_reopen(self):
        for b in (4, 9):
            database = self.database(str(b))
            with Wallet(database, SEED, SCOPE, b) as wallet:
                path = wallet.allocate((10,))
                self.assertEqual(path, (10, 0))
                self.assertEqual(wallet.status(path), "allocated")
                self.assertIsNone(wallet.status((99,)))
                public = wallet.public_key(path)
                signature = wallet.sign_once(path, b"payment")
                self.assertEqual(wallet.status(path), "signed")
                self.assertTrue(ots.verify(public, b"payment", signature, b))
                with mock.patch.object(ots, "sign", side_effect=AssertionError("must not re-sign")):
                    for message in (b"payment", b"different payment"):
                        with self.assertRaises(OneUseError):
                            wallet.sign_once(path, message)
                    self.assertEqual(wallet.recover_signature(path, b"payment"), signature)
                    with self.assertRaises(OneUseError):
                        wallet.recover_signature(path, b"different payment")
            with Wallet(database, SEED, SCOPE, b) as reopened:
                self.assertEqual(reopened.recover_signature(path, b"payment"), signature)
                self.assertEqual(reopened.allocate((10,)), (10, 1))
                with self.assertRaises(OneUseError):
                    reopened.sign_once(path, b"payment")
                self.assertEqual(reopened.b, b)
                self.assertEqual(reopened.scope, SCOPE)

    def test_independent_output_paths_do_not_share_signing_authority(self):
        for b in (4, 9):
            with Wallet(self.database(str(b)), SEED, SCOPE, b) as wallet:
                first, second = wallet.allocate((1,)), wallet.allocate((2,))
                first_public, second_public = wallet.public_key(first), wallet.public_key(second)
                first_signature = wallet.sign_once(first, b"output-one agreed effect")
                self.assertFalse(ots.verify(second_public, b"output-one agreed effect", first_signature, b))
                self.assertFalse(ots.verify(first_public, b"output-two agreed effect", first_signature, b))
                self.assertEqual(wallet.status(second), "allocated")
                second_signature = wallet.sign_once(second, b"output-two agreed effect")
                self.assertTrue(ots.verify(second_public, b"output-two agreed effect", second_signature, b))

    def test_database_is_bound_to_seed_scope_profile_and_version(self):
        database = self.database()
        with Wallet(database, SEED, SCOPE):
            pass
        for seed, scope, b in ((bytes(reversed(SEED)), SCOPE, 4), (SEED, SCOPE + b"!", 4),
                               (SEED, SCOPE, 9)):
            with self.assertRaisesRegex(WalletStateError, "different"):
                Wallet(database, seed, scope, b)
        with Wallet(database, SEED, SCOPE) as original:
            original.db.execute("UPDATE hs1_wallet_meta SET version=2")
        with self.assertRaisesRegex(WalletStateError, "different"):
            Wallet(database, SEED, SCOPE)

    def test_failed_signing_and_interruptions_burn_reserved_path(self):
        for b in (4, 9):
            for error in (RuntimeError, KeyboardInterrupt):
                database = self.database(str(b) + error.__name__)
                with Wallet(database, SEED, SCOPE, b) as wallet:
                    with mock.patch.object(ots, "sign", side_effect=error("interrupted")):
                        with self.assertRaises(error):
                            wallet.sign_once((0,), b"reserved")
                    self.assertEqual(wallet.status((0,)), "reserved")
                    self.assertFalse(wallet.db.in_transaction)
                    with self.assertRaises(NoStoredSignature):
                        wallet.recover_signature((0,), b"reserved")
                with Wallet(database, SEED, SCOPE, b) as reopened:
                    with self.assertRaises(OneUseError):
                        reopened.sign_once((0,), b"reserved")

    def test_consumption_is_visible_before_signing_and_signature_before_return(self):
        database = self.database()
        original_sign = ots.sign
        with Wallet(database, SEED, SCOPE) as wallet:
            def inspecting_sign(secret, message, b):
                with Wallet(database, SEED, SCOPE, b) as observer:
                    self.assertEqual(observer.status((0,)), "reserved")
                    with self.assertRaises(OneUseError):
                        observer.sign_once((0,), b"competing")
                return original_sign(secret, message, b)
            with mock.patch.object(ots, "sign", side_effect=inspecting_sign):
                signature = wallet.sign_once((0,), b"message")
            with Wallet(database, SEED, SCOPE) as observer:
                self.assertEqual(observer.recover_signature((0,), b"message"), signature)

    def test_failure_before_signature_persistence_never_releases_or_retries(self):
        with Wallet(self.database(), SEED, SCOPE) as wallet:
            with mock.patch.object(wallet, "_persist_signature", side_effect=OSError("disk failure")):
                with self.assertRaises(OSError):
                    wallet.sign_once((0,), b"message")
            self.assertEqual(wallet.status((0,)), "reserved")
            with self.assertRaises(OneUseError):
                wallet.sign_once((0,), b"message")
            with self.assertRaises(NoStoredSignature):
                wallet.recover_signature((0,), b"message")

    def test_interruption_after_persistence_allows_exact_recovery_only(self):
        with Wallet(self.database(), SEED, SCOPE) as wallet:
            persist = wallet._persist_signature
            saved = []
            def persist_then_interrupt(path, public, message, signature):
                persist(path, public, message, signature)
                saved.append(signature)
                raise KeyboardInterrupt("saved, response lost")
            with mock.patch.object(wallet, "_persist_signature", side_effect=persist_then_interrupt):
                with self.assertRaises(KeyboardInterrupt):
                    wallet.sign_once((0,), b"message")
            with mock.patch.object(ots, "sign", side_effect=AssertionError("must not sign")):
                self.assertEqual(wallet.recover_signature((0,), b"message"), saved[0])
                with self.assertRaises(OneUseError):
                    wallet.sign_once((0,), b"message")

    def test_invalid_inputs_and_active_transactions_do_not_consume_paths(self):
        with Wallet(self.database(), SEED, SCOPE) as wallet:
            for message in (None, "message", 32, [1, 2]):
                with self.assertRaises(TypeError):
                    wallet.sign_once((0,), message)
            self.assertIsNone(wallet.status((0,)))
            for prefix in ((True,), (0,) * 32, (-1,), (1 << 32,)):
                with self.assertRaises(ValueError):
                    wallet.allocate(prefix)
            wallet.db.execute("BEGIN")
            for operation in (lambda: wallet.allocate(), lambda: wallet.sign_once((0,), b"m"),
                              lambda: wallet.recover_signature((0,), b"m"),
                              lambda: wallet.status((0,))):
                with self.assertRaisesRegex(WalletStateError, "idle autocommit"):
                    operation()
            wallet.db.rollback()
            wallet.db.isolation_level = "DEFERRED"
            with self.assertRaisesRegex(WalletStateError, "idle autocommit"):
                wallet.sign_once((0,), b"m")
            wallet.db.isolation_level = None
            self.assertIsNone(wallet.status((0,)))

    def test_mutable_inputs_are_snapshotted_and_master_seed_is_not_stored(self):
        seed, scope, message = bytearray(SEED), bytearray(SCOPE), bytearray(b"message")
        with Wallet(self.database(), seed, scope) as wallet:
            public = wallet.public_key((0,))
            seed[0] ^= 1
            scope[0] ^= 1
            self.assertEqual(wallet.public_key((0,)), public)
            original_sign = ots.sign
            def mutate_original(secret, snapshot, b):
                message[0] ^= 1
                self.assertIs(type(snapshot), bytes)
                return original_sign(secret, snapshot, b)
            with mock.patch.object(ots, "sign", side_effect=mutate_original):
                signature = wallet.sign_once((0,), message)
            self.assertEqual(wallet.recover_signature((0,), b"message"), signature)
            dump = "\n".join(wallet.db.iterdump()).lower()
            self.assertNotIn(SEED.hex(), dump)
            self.assertNotIn(derive_key(SEED, (0,), scope=SCOPE)[0].hex(), dump)

    def test_direct_reservation_is_skipped_by_later_allocation(self):
        with Wallet(self.database(), SEED, SCOPE) as wallet:
            wallet.sign_once((12, 0), b"direct")
            self.assertEqual(wallet.allocate((12,)), (12, 1))
            self.assertEqual(wallet.allocate((12,)), (12, 2))
            self.assertEqual(wallet.allocate((13,)), (13, 0))

    def test_concurrent_connections_release_only_one_signature_for_one_path(self):
        database = self.database()
        with Wallet(database, SEED, SCOPE):
            pass
        barrier = Barrier(2)
        def attempt(message):
            with Wallet(database, SEED, SCOPE) as wallet:
                barrier.wait(timeout=10)
                try:
                    return message, wallet.sign_once((42,), message)
                except OneUseError:
                    return message, None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, (b"first", b"second")))
        successful = [(message, signature) for message, signature in results if signature is not None]
        self.assertEqual(len(successful), 1)
        message, signature = successful[0]
        with Wallet(database, SEED, SCOPE) as wallet:
            self.assertEqual(wallet.recover_signature((42,), message), signature)
            self.assertTrue(ots.verify(wallet.public_key((42,)), message, signature))

    def test_concurrent_allocations_are_disjoint(self):
        database = self.database()
        with Wallet(database, SEED, SCOPE):
            pass
        barrier = Barrier(2)
        def allocate_many(_):
            with Wallet(database, SEED, SCOPE) as wallet:
                barrier.wait(timeout=10)
                return [wallet.allocate((5,)) for _ in range(8)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            groups = list(pool.map(allocate_many, range(2)))
        combined = groups[0] + groups[1]
        self.assertEqual(len(set(combined)), 16)
        self.assertEqual(sorted(combined), [(5, index) for index in range(16)])

    def test_recovery_rejects_tampered_public_key_or_signature(self):
        with Wallet(self.database(), SEED, SCOPE) as wallet:
            wallet.sign_once((0,), b"message")
            wallet.db.execute("UPDATE hs1_wallet_paths SET signature=?", (bytes(2176),))
            with self.assertRaises(WalletStateError):
                wallet.recover_signature((0,), b"message")
            with self.assertRaises(OneUseError):
                wallet.sign_once((0,), b"message")
        with Wallet(self.database("public"), SEED, SCOPE) as wallet:
            wallet.sign_once((0,), b"message")
            wallet.db.execute("UPDATE hs1_wallet_paths SET pk=?", (bytes(32),))
            with self.assertRaises(WalletStateError):
                wallet.recover_signature((0,), b"message")

    def test_corrupt_signer_result_burns_key_without_publishing_it(self):
        for result in (b"", bytes(2176), None):
            with Wallet(":memory:", SEED, SCOPE) as wallet:
                with mock.patch.object(ots, "sign", return_value=result):
                    with self.assertRaises(WalletStateError):
                        wallet.sign_once((0,), b"message")
                self.assertEqual(wallet.status((0,)), "reserved")
                with self.assertRaises(NoStoredSignature):
                    wallet.recover_signature((0,), b"message")


if __name__ == "__main__":
    unittest.main()
