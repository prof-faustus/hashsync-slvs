"""Defensive integration checks for the public-handle authority client.

Synthetic, disposable fixtures only. These tests exercise interface behaviour;
the in-process transport is not an authenticated or protected deployment.
"""
from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import hashsync_application as app
from hashsync_authority import (AccessDenied, BindingError, ConsumedKey,
                                KeyDescriptor, ReferenceAuthority)
from hashsync_authority_client import (AuthorityClientError, AuthorityWallet,
                                       InProcessAuthorityTransport)
import hashsync_native as native
import hashsync_ots as ots
import hashsync_policy as policy


SEED = bytes(range(32))
PRINCIPAL = b'authority-client-fixture'
NETWORK = hashlib.sha256(b'authority-client-synthetic-network').digest()


class TransportWrapper:
    """Explicit test seam for one response, not a production transport."""

    def __init__(self, transport, **overrides):
        self.transport, self.overrides = transport, overrides

    def __getattr__(self, name):
        return self.overrides.get(name, getattr(self.transport, name))


class AuthorityClientTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.authority = ReferenceAuthority(Path(self.temp.name) / 'authority.sqlite3', SEED)
        self.addCleanup(self.authority.close)
        self.transport = InProcessAuthorityTransport(self.authority, PRINCIPAL)
        self.wallet = AuthorityWallet(self.transport)

    def allocate(self, *, wallet=None, context=b'owner-allocation', role='owner'):
        return (wallet or self.wallet).allocate(scope=b'client-test', role=role, context=context)

    def native_case(self, descriptor=None):
        descriptor = descriptor or self.allocate()
        owner = policy.Key(descriptor.public_key, descriptor.b)
        coin = native.NativeCoin(app.OutPoint(hashlib.sha256(descriptor.handle).digest(), 0),
                                 1000, owner, NETWORK)
        transaction = app.Transaction(2, (app.TxInput(coin.outpoint),),
                                      (app.TxOutput(990, b'\x51'),))
        self.wallet.bind_native(descriptor.handle, coin,
                                observed_locking_script=coin.locking_script())
        return descriptor, owner, coin, transaction

    def test_public_cache_has_no_secret_material_and_restores_exact_result(self):
        descriptor, owner, coin, transaction = self.native_case()
        signature = self.wallet.sign_native(descriptor.handle, transaction, 0, coin, b'first')
        public_backup = self.wallet.descriptors
        self.assertEqual(tuple(asdict(descriptor)),
                         ('handle', 'public_key', 'b', 'role', 'context'))
        self.assertEqual(public_backup, (descriptor,))
        self.assertEqual(set(AuthorityWallet.__slots__),
                         {'_transport', '_descriptors', '_public_handles'})
        self.assertNotIn(SEED, tuple(asdict(descriptor).values()))
        restored = AuthorityWallet(self.transport, descriptors=public_backup)
        with patch.object(ots, 'sign', side_effect=AssertionError('must not sign during recovery')):
            self.assertEqual(restored.recover_native(descriptor.handle, transaction, 0, coin, b'first'),
                             signature)
            with self.assertRaises(ConsumedKey):
                restored.sign_native(descriptor.handle, transaction, 0, coin, b'first')
        self.assertEqual(restored.status(descriptor.handle), 'signed')
        signed = native.attach_native_witness(transaction, 0, coin,
                                              {policy.leaf_id(owner): signature})
        message, framed = app.decode_unlocking(signed.inputs[0].unlocking_script)
        self.assertEqual(message, native.native_spend_message(transaction, 0, coin))
        self.assertEqual(framed, b'\x01' + signature)

    def test_access_denied_with_another_principal_even_with_public_backup(self):
        descriptor, _, coin, transaction = self.native_case()
        stranger = AuthorityWallet(InProcessAuthorityTransport(self.authority, b'another-principal'),
                                   descriptors=self.wallet.descriptors)
        with patch.object(ots, 'sign', side_effect=AssertionError('unauthorised request must not sign')):
            for action in (lambda: stranger.describe(descriptor.handle),
                           lambda: stranger.status(descriptor.handle),
                           lambda: stranger.sign_native(descriptor.handle, transaction, 0, coin, b'x')):
                with self.assertRaises(AccessDenied):
                    action()
        self.assertEqual(self.wallet.status(descriptor.handle), 'allocated')

    def test_transport_unavailability_has_no_local_fallback_or_retry(self):
        descriptor, _, coin, transaction = self.native_case()
        calls = []

        def unavailable(*args):
            calls.append(args)
            raise ConnectionError('authority unavailable')

        offline = AuthorityWallet(TransportWrapper(self.transport, sign_native=unavailable),
                                  descriptors=self.wallet.descriptors)
        with patch.object(ots, 'sign', side_effect=AssertionError('no local fallback')):
            with self.assertRaises(ConnectionError):
                offline.sign_native(descriptor.handle, transaction, 0, coin, b'unavailable')
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.wallet.status(descriptor.handle), 'allocated')

    def test_lost_response_recovers_persisted_signature_without_recomputation(self):
        descriptor, _, coin, transaction = self.native_case()
        captured = []

        def lost_response(*args):
            captured.append(self.transport.sign_native(*args))
            raise ConnectionError('response lost after authority persisted')

        client = AuthorityWallet(TransportWrapper(self.transport, sign_native=lost_response),
                                 descriptors=self.wallet.descriptors)
        with self.assertRaises(ConnectionError):
            client.sign_native(descriptor.handle, transaction, 0, coin, b'lost')
        self.assertEqual(len(captured), 1)
        with patch.object(ots, 'sign', side_effect=AssertionError('never recompute')):
            self.assertEqual(client.recover_native(descriptor.handle, transaction, 0, coin, b'lost'),
                             captured[0])
        self.assertEqual(self.wallet.status(descriptor.handle), 'signed')

    def test_pinned_descriptor_rejects_every_changed_field(self):
        descriptor = self.allocate()
        changes = (
            replace(descriptor, handle=b'h' * 32),
            replace(descriptor, public_key=b'p' * 32),
            replace(descriptor, b=9),
            replace(descriptor, role='oracle'),
            replace(descriptor, context=b'changed-context'),
        )
        for changed in changes:
            with self.subTest(changed=changed):
                client = AuthorityWallet(TransportWrapper(self.transport, describe=lambda _: changed),
                                         descriptors=(descriptor,))
                with self.assertRaises(AuthorityClientError):
                    client.describe(descriptor.handle)
                self.assertEqual(client.descriptors, (descriptor,))

    def test_duplicate_public_key_cannot_be_pinned_under_another_handle(self):
        descriptor = self.allocate()
        alias = replace(descriptor, handle=b'a' * 32)
        with self.assertRaises(AuthorityClientError):
            AuthorityWallet(self.transport, descriptors=(descriptor, alias))

    def test_malformed_descriptor_and_wrong_allocation_context_are_rejected(self):
        malformed = (None, {}, b'not a descriptor')
        for value in malformed:
            client = AuthorityWallet(TransportWrapper(self.transport, allocate=lambda **_: value))
            with self.subTest(type=type(value)), self.assertRaises(AuthorityClientError):
                self.allocate(wallet=client)
        descriptor = self.allocate()
        wrong = replace(descriptor, context=b'wrong-request')
        client = AuthorityWallet(TransportWrapper(self.transport, allocate=lambda **_: wrong))
        with self.assertRaises(AuthorityClientError):
            self.allocate(wallet=client)

    def test_bad_signature_response_is_rejected_without_retry(self):
        descriptor, _, coin, transaction = self.native_case()
        for bad in (None, b'', b'\x00' * ots.signature_bytes(descriptor.b),
                    b'\x00' * (ots.signature_bytes(descriptor.b) + 1)):
            calls = []

            def wrong(*args):
                calls.append(args)
                return bad

            client = AuthorityWallet(TransportWrapper(self.transport, sign_native=wrong),
                                     descriptors=self.wallet.descriptors)
            with self.subTest(length=None if bad is None else len(bad)):
                with self.assertRaises(AuthorityClientError):
                    client.sign_native(descriptor.handle, transaction, 0, coin, b'bad-response')
                self.assertEqual(len(calls), 1)
        self.assertEqual(self.wallet.status(descriptor.handle), 'allocated')

    def test_valid_signature_for_another_message_is_not_accepted_as_response(self):
        descriptor, _, coin, transaction = self.native_case()
        signed_message = replace(transaction, locktime=11)
        signature = self.wallet.sign_native(descriptor.handle, signed_message, 0, coin, b'actual')
        client = AuthorityWallet(TransportWrapper(self.transport, sign_native=lambda *args: signature),
                                 descriptors=self.wallet.descriptors)
        with patch.object(ots, 'sign', side_effect=AssertionError('no retry')):
            with self.assertRaises(AuthorityClientError):
                client.sign_native(descriptor.handle, transaction, 0, coin, b'expected')

    def test_native_local_preflight_rejects_wrong_policy_or_observed_script(self):
        descriptor = self.allocate()
        wrong_key = policy.Key(hashlib.sha256(b'wrong-key').digest())
        coin = native.NativeCoin(app.OutPoint(b'o' * 32, 0), 1000, wrong_key, NETWORK)
        calls = []
        client = AuthorityWallet(TransportWrapper(self.transport,
                                 bind_native=lambda *args, **kwargs: calls.append(args)),
                                 descriptors=self.wallet.descriptors)
        with self.assertRaises(AuthorityClientError):
            client.bind_native(descriptor.handle, coin,
                               observed_locking_script=coin.locking_script())
        good = replace(coin, policy=policy.Key(descriptor.public_key, descriptor.b))
        with self.assertRaises(AuthorityClientError):
            client.bind_native(descriptor.handle, good, observed_locking_script=b'\x51')
        self.assertEqual(calls, [])
        self.assertEqual(self.wallet.status(descriptor.handle), 'allocated')

    def test_oracle_is_one_exact_attestation_recovered_for_independent_outputs(self):
        oracle = self.allocate(role='oracle', context=b'oracle-allocation')
        self.wallet.bind_oracle(oracle.handle, b'delivery-1', b'complete')
        attestation = self.wallet.sign_oracle(oracle.handle, b'delivery-1', b'complete', b'oracle-1')
        node = policy.Oracle(oracle.public_key, b'delivery-1', b'complete', oracle.b)
        signatures = []
        for i in range(2):
            owner = self.allocate(context=b'output-' + bytes([i]))
            condition = policy.All((policy.Key(owner.public_key, owner.b), node))
            coin = native.NativeCoin(app.OutPoint(bytes([i + 1]) * 32, 0), 1000,
                                     condition, NETWORK)
            transaction = app.Transaction(2, (app.TxInput(coin.outpoint),),
                                          (app.TxOutput(990, b'\x51'),))
            self.wallet.bind_native(owner.handle, coin,
                                    observed_locking_script=coin.locking_script())
            signature = self.wallet.sign_native(owner.handle, transaction, 0, coin,
                                                 b'owner-' + bytes([i]))
            signatures.append(signature)
            with patch.object(ots, 'sign', side_effect=AssertionError('copy attestation only')):
                self.assertEqual(self.wallet.recover_oracle(oracle.handle, b'delivery-1',
                                                            b'complete', b'oracle-1'), attestation)
            self.assertTrue(ots.verify(owner.public_key,
                                       native.native_spend_message(transaction, 0, coin),
                                       signature, owner.b))
        self.assertEqual(len(signatures), 2)
        with self.assertRaises(ConsumedKey):
            self.wallet.sign_oracle(oracle.handle, b'delivery-1', b'complete', b'oracle-1')
        with self.assertRaises((BindingError, ConsumedKey)):
            self.wallet.sign_oracle(oracle.handle, b'delivery-1', b'failed', b'oracle-2')

    def test_role_confusion_is_rejected_locally(self):
        owner, _, coin, transaction = self.native_case()
        oracle = self.allocate(role='oracle', context=b'oracle')
        with self.assertRaises(AuthorityClientError):
            self.wallet.bind_oracle(owner.handle, b'event', b'yes')
        with self.assertRaises(AuthorityClientError):
            self.wallet.sign_oracle(owner.handle, b'event', b'yes', b'x')
        with self.assertRaises(AuthorityClientError):
            self.wallet.sign_native(oracle.handle, transaction, 0, coin, b'x')
        self.assertEqual(self.wallet.status(owner.handle), 'allocated')
        self.assertEqual(self.wallet.status(oracle.handle), 'allocated')

    def test_invalid_status_and_missing_transport_methods_fail_closed(self):
        descriptor = self.allocate()
        client = AuthorityWallet(TransportWrapper(self.transport, status=lambda _: 'available-again'),
                                 descriptors=self.wallet.descriptors)
        with self.assertRaises(AuthorityClientError):
            client.status(descriptor.handle)
        with self.assertRaises(TypeError):
            AuthorityWallet(object())


if __name__ == '__main__':
    unittest.main()
