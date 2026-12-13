"""Integration regressions for observed transactions and independent HS1 outputs."""
from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

import bsv_script
import hashsync_application as app
import hashsync_policy as p
from hashsync_policy_script import run_policy
from hashsync_ots_state import Store
from hashsync_wallet import derive_key, scope_for


def h(data):
    return hashlib.sha256(data).digest()


class ContractApplicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.network = h(b'HS1 synthetic application network')
        self.context = app.ChainContext(1000, 1800000000)
        self.signers = {}
        self.counter = 0

    def key(self, b=4):
        self.counter += 1
        scope = scope_for(network=self.network, contract=self.id().encode(),
                          output=self.counter.to_bytes(4, 'big'))
        secret, public = derive_key(bytes(range(32)), (0,), scope=scope, b=b)
        return p.Key(public, b), secret

    def sign(self, secret, message, b=4):
        if b not in self.signers:
            self.signers[b] = Store(Path(self.temp.name) / ('signer-' + str(b)), b)
            self.addCleanup(self.signers[b].close)
        return self.signers[b].sign_once(secret, message)

    def coin(self, policy, label=b'funding', value=1000):
        return app.Coin(app.OutPoint(h(self.id().encode() + label), 0), value, policy)

    def transaction(self, coins, outputs=None, *, locktime=0, sequence=app.FINAL_SEQUENCE):
        return app.Transaction(2, tuple(app.TxInput(c.outpoint, sequence=sequence) for c in coins),
                               outputs or (app.TxOutput(sum(c.value for c in coins) - 10, b'\x51'),),
                               locktime)

    def attach(self, transaction, index, coin, keys, extra=None):
        message = app.spend_message(transaction, index, coin, self.network)
        witnesses = dict(extra or {})
        for key, secret in keys:
            witnesses[p.leaf_id(key)] = self.sign(secret, message, key.b)
        return app.attach_witness(transaction, index, coin, self.network, witnesses)

    def database(self):
        return Path(self.temp.name) / 'application.sqlite3'

    def test_both_profiles_roundtrip_and_observed_spend(self):
        for b in (4, 9):
            key, secret = self.key(b)
            coin = self.coin(key, str(b).encode())
            transaction = self.attach(self.transaction((coin,)), 0, coin, ((key, secret),))
            raw = transaction.serialize()
            self.assertEqual(app.parse_transaction(raw), transaction)
            self.assertTrue(app.validate_transaction(transaction, (coin,), self.network, self.context))
            self.assertEqual(len(app.decode_unlocking(transaction.inputs[0].unlocking_script)[0]),
                             p.SPEND_MESSAGE_BYTES)

    def test_actual_output_change_rejected_but_standalone_script_boundary_is_explicit(self):
        key, secret = self.key()
        coin = self.coin(key)
        transaction = self.attach(self.transaction((coin,)), 0, coin, ((key, secret),))
        changed = replace(transaction, outputs=(app.TxOutput(990, b'attacker'),))
        # The unchanged supplied envelope still passes the standalone program.
        # This test records the remaining native introspection gap deliberately.
        stack = app.decode_unlocking(changed.inputs[0].unlocking_script)
        self.assertTrue(run_policy(coin.locking_script(), list(stack))[0])
        with self.assertRaisesRegex(app.ApplicationError, 'observed transaction effects'):
            app.validate_transaction(changed, (coin,), self.network, self.context)

    def test_network_value_input_and_all_effect_fields_are_bound(self):
        key, secret = self.key()
        coin = self.coin(key)
        transaction = self.attach(self.transaction((coin,)), 0, coin, ((key, secret),))
        changed_transactions = (
            replace(transaction, version=3),
            replace(transaction, locktime=1),
            replace(transaction, inputs=(replace(transaction.inputs[0], sequence=123),)),
            replace(transaction, outputs=(app.TxOutput(989, b'\x51'),)),
            replace(transaction, outputs=(app.TxOutput(500, b'\x51'), app.TxOutput(490, b'\x51'))),
        )
        for changed in changed_transactions:
            with self.subTest(changed=changed), self.assertRaises(app.ApplicationError):
                app.validate_transaction(changed, (coin,), self.network, self.context)
        with self.assertRaises(app.ApplicationError):
            app.validate_transaction(transaction, (coin,), h(b'another network'), self.context)
        with self.assertRaises(app.ApplicationError):
            app.validate_transaction(transaction, (replace(coin, value=1001),), self.network, self.context)
        with self.assertRaises(ValueError):
            app.spend_message(transaction, 1, coin, self.network)

    def test_and_witnesses_do_not_authorise_separate_output(self):
        a1, sa1 = self.key()
        b1, sb1 = self.key()
        a2, _ = self.key()
        b2, _ = self.key()
        first = self.coin(p.All((a1, b1)), b'first')
        second = self.coin(p.All((a2, b2)), b'second')
        signed = self.attach(self.transaction((first,)), 0, first, ((a1, sa1), (b1, sb1)))
        copied = replace(self.transaction((second,)),
                         inputs=(app.TxInput(second.outpoint, signed.inputs[0].unlocking_script),))
        self.assertTrue(app.validate_input(signed, 0, first, self.network))
        with self.assertRaises(app.ApplicationError):
            app.validate_input(copied, 0, second, self.network)
        first_stack = app.decode_unlocking(signed.inputs[0].unlocking_script)
        second_message = app.spend_message(copied, 0, second, self.network)
        relabelled = [second_message, *first_stack[1:]]
        self.assertFalse(run_policy(second.locking_script(), relabelled)[0])

    def test_hash_claim_and_delayed_refund_are_distinct_authorities(self):
        recipient, recipient_secret = self.key()
        sender, sender_secret = self.key()
        preimage = b'publicly disclosed fulfilment secret'
        lock = p.HashLock(h(preimage))
        pay_outputs = (app.TxOutput(990, b'recipient'),)
        refund_outputs = (app.TxOutput(990, b'sender'),)
        policy = p.Any((
            p.All((recipient, lock, p.Outputs(app.outputs_commitment(pay_outputs)))),
            p.All((sender, p.After(200), p.Outputs(app.outputs_commitment(refund_outputs)))),
        ))
        coin = self.coin(policy)
        claim = self.attach(self.transaction((coin,), pay_outputs), 0, coin,
                            ((recipient, recipient_secret),), {p.leaf_id(lock): preimage})
        self.assertTrue(app.validate_transaction(claim, (coin,), self.network, app.ChainContext(10, 10)))
        refund = self.attach(self.transaction((coin,), refund_outputs, locktime=200, sequence=0),
                             0, coin, ((sender, sender_secret),))
        for height in (199, 200):
            with self.assertRaisesRegex(app.ApplicationError, 'not final'):
                app.validate_transaction(refund, (coin,), self.network, app.ChainContext(height, 10))
        self.assertTrue(app.validate_transaction(refund, (coin,), self.network, app.ChainContext(201, 10)))
        # Both are valid authorisations after the deadline, but the one output
        # is consumed only once in the application's atomic state history.
        with app.ApplicationStore(self.database(), self.network) as store:
            store.register(coin, observed_locking_script=coin.locking_script())
            self.assertTrue(store.accept(claim.serialize(), context=self.context)[0])
            with self.assertRaisesRegex(app.ApplicationError, 'already spent'):
                store.accept(refund.serialize(), context=self.context)

    def test_final_sequence_cannot_bypass_refund_condition(self):
        key, secret = self.key()
        coin = self.coin(p.All((key, p.After(200))))
        transaction = self.attach(self.transaction((coin,), locktime=200), 0, coin, ((key, secret),))
        self.assertTrue(app.is_final(transaction, app.ChainContext(10, 10)))
        with self.assertRaisesRegex(app.ApplicationError, 'policy authorisation'):
            app.validate_transaction(transaction, (coin,), self.network, app.ChainContext(10, 10))

    def test_oracle_attestation_copy_and_fixed_payout_rule(self):
        oracle_key, oracle_secret = self.key()
        oracle = p.Oracle(oracle_key.public_key, b'event:42', b'outcome:yes')
        attestation = self.sign(oracle_secret, p.oracle_message(oracle.event, oracle.outcome))
        outputs = (app.TxOutput(990, b'agreed payout'),)
        for index in range(2):
            owner, secret = self.key()
            coin = self.coin(p.All((owner, oracle, p.Outputs(app.outputs_commitment(outputs)))),
                             bytes([index]))
            transaction = self.attach(self.transaction((coin,), outputs), 0, coin, ((owner, secret),),
                                      {p.leaf_id(oracle): bytes(bytearray(attestation))})
            self.assertTrue(app.validate_transaction(transaction, (coin,), self.network, self.context))
        # A valid owner signature plus a valid oracle attestation cannot override
        # the pinned payout, even when the owner deliberately signs the wrong payee.
        owner, secret = self.key()
        coin = self.coin(p.All((owner, oracle, p.Outputs(app.outputs_commitment(outputs)))), b'wrong')
        wrong = self.transaction((coin,), (app.TxOutput(990, b'wrong payout'),))
        wrong = self.attach(wrong, 0, coin, ((owner, secret),), {p.leaf_id(oracle): attestation})
        with self.assertRaisesRegex(app.ApplicationError, 'policy authorisation'):
            app.validate_transaction(wrong, (coin,), self.network, self.context)

    def test_successor_registration_reopen_and_replay_does_not_rewind(self):
        first, secret1 = self.key()
        second, secret2 = self.key()
        coin = self.coin(first)
        successor_script = app.compile_policy(second)[0]
        transaction = self.attach(self.transaction((coin,), (app.TxOutput(990, successor_script),)),
                                  0, coin, ((first, secret1),))
        with app.ApplicationStore(self.database(), self.network) as store:
            store.register(coin, observed_locking_script=coin.locking_script())
            accepted, first_id = store.accept(transaction.serialize(), context=self.context,
                                              successor_policies={0: second})
            self.assertTrue(accepted)
        with app.ApplicationStore(self.database(), self.network) as store:
            successor, spent = store.coin(app.OutPoint(first_id, 0))
            self.assertIsNone(spent)
            next_tx = self.attach(self.transaction((successor,)), 0, successor, ((second, secret2),))
            _, next_id = store.accept(next_tx.serialize(), context=self.context)
            self.assertEqual(store.accept(transaction.serialize(), context=self.context,
                                          successor_policies={0: second}), (False, first_id))
            self.assertEqual(store.coin(successor.outpoint)[1], next_id)

    def test_invalid_second_input_does_not_consume_first(self):
        first, secret1 = self.key()
        second, secret2 = self.key(9)
        coins = (self.coin(first, b'1'), self.coin(second, b'2'))
        partial = self.attach(self.transaction(coins), 0, coins[0], ((first, secret1),))
        with app.ApplicationStore(self.database(), self.network) as store:
            for coin in coins:
                store.register(coin, observed_locking_script=coin.locking_script())
            with self.assertRaises(app.ApplicationError):
                store.accept(partial.serialize(), context=self.context)
            self.assertTrue(all(store.coin(coin.outpoint)[1] is None for coin in coins))
            complete = self.attach(partial, 1, coins[1], ((second, secret2),))
            self.assertTrue(store.accept(complete.serialize(), context=self.context)[0])
            self.assertTrue(all(store.coin(coin.outpoint)[1] == complete.txid() for coin in coins))

    def test_registration_and_successor_failures_leave_state_unchanged(self):
        key, secret = self.key()
        coin = self.coin(key)
        with app.ApplicationStore(self.database(), self.network) as store:
            with self.assertRaises(app.ApplicationError):
                store.register(coin, observed_locking_script=b'not the policy')
            store.register(coin, observed_locking_script=coin.locking_script())
            with self.assertRaises(sqlite3.IntegrityError):
                store.register(self.coin(key, b'reused key'), observed_locking_script=coin.locking_script())
            self.assertEqual(store.db.execute('SELECT COUNT(*) FROM hs1_app_outputs').fetchone(), (1,))
            # An otherwise valid successor that reuses the old signing key is
            # rejected atomically, including rollback of its input consumption.
            outputs = (app.TxOutput(990, coin.locking_script()),)
            transaction = self.attach(self.transaction((coin,), outputs), 0, coin, ((key, secret),))
            with self.assertRaises(sqlite3.IntegrityError):
                store.accept(transaction.serialize(), context=self.context, successor_policies={0: key})
            self.assertIsNone(store.coin(coin.outpoint)[1])
            self.assertEqual(store.db.execute('SELECT COUNT(*) FROM hs1_app_transactions').fetchone(), (0,))

    def test_parsing_canonical_encodings_and_bounds(self):
        key, _ = self.key()
        transaction = self.transaction((self.coin(key),))
        raw = transaction.serialize()
        invalid = (raw[:-1], raw + b'\x00', raw[:4] + b'\xfd\x01\x00' + raw[5:],
                   raw[:4] + b'\xfe\xff\xff\xff\xff' + raw[5:])
        for value in invalid:
            with self.assertRaises(ValueError):
                app.parse_transaction(value)
        for value in (32, 'raw', [1, 2, 3]):
            with self.assertRaises(TypeError):
                app.parse_transaction(value)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            replace(transaction, inputs=transaction.inputs * 2)
        with self.assertRaises(ValueError):
            app.TxOutput(True, b'\x51')
        with self.assertRaises(ValueError):
            app.OutPoint(bytes(32), True)
        for script in (b'\x76', b'\x4c\x01x', b'\x4d\x01', b'\x02x'):
            with self.assertRaises(ValueError):
                app.decode_unlocking(script)
        self.assertEqual(app.decode_unlocking(b'\x00\x01x'), (b'', b'x'))

    def test_conservation_network_context_and_active_transaction_guards(self):
        key, secret = self.key()
        coin = self.coin(key)
        transaction = self.attach(self.transaction((coin,), (app.TxOutput(1001, b'\x51'),)),
                                  0, coin, ((key, secret),))
        with self.assertRaisesRegex(app.ApplicationError, 'exceed'):
            app.validate_transaction(transaction, (coin,), self.network, self.context)
        with app.ApplicationStore(self.database(), self.network) as store:
            store.db.execute('BEGIN')
            with self.assertRaisesRegex(ValueError, 'idle'):
                store.register(coin, observed_locking_script=coin.locking_script())
            store.db.rollback()
            with self.assertRaises(ValueError):
                app.ApplicationStore(self.database(), h(b'different network'))


if __name__ == '__main__':
    unittest.main()
