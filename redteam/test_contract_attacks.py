"""Independent attacks on the observed-transaction adapter and policy boundary.

All funding data, keys and chain context are synthetic. Native Script does not
observe transaction outputs; these checks concern the explicitly trusted
application adapter. No transaction is broadcast or represented as consensus
validated. Each synthetic secret signs at most one new authorisation.
"""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest

import bsv_script
import hashsync_application as app
import hashsync_ots as ots
import hashsync_policy as p


NETWORK = hashlib.sha256(b"HS1 synthetic attack-test network").digest()
NOW = app.ChainContext(1000, 1_800_000_000)


def tag(value):
    return hashlib.sha256(value).digest()


def key():
    secret, public = ots.keygen()
    return secret, p.Key(public)


def coin(policy, label=b"funding", value=1000):
    return app.Coin(app.OutPoint(tag(label), 0), value, policy)


def unsigned(funding, *, outputs=None, locktime=0, sequence=app.FINAL_SEQUENCE):
    if outputs is None:
        outputs = (app.TxOutput(900, b"synthetic-recipient"),)
    return app.Transaction(1, (app.TxInput(funding.outpoint, sequence=sequence),),
                           tuple(outputs), locktime)


def authorise(transaction, funding, signing_keys, *, network=NETWORK, witnesses=None):
    message = app.spend_message(transaction, 0, funding, network)
    supplied = {} if witnesses is None else dict(witnesses)
    for secret, leaf in signing_keys:
        supplied[p.leaf_id(leaf)] = ots.sign(secret, message, leaf.b)
    return app.attach_witness(transaction, 0, funding, network, supplied)


class ContractAttackTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def database(self, label="application"):
        return Path(self.temp.name) / (label + ".sqlite3")

    def registered(self, funding, label="application"):
        store = app.ApplicationStore(self.database(label), NETWORK)
        self.addCleanup(store.close)
        store.register(funding, observed_locking_script=funding.locking_script())
        return store

    def test_output_substitution_amount_order_and_extra_output_reject_without_consumption(self):
        owner = key()
        funding = coin(owner[1])
        transaction = authorise(unsigned(funding, outputs=(
            app.TxOutput(500, b"recipient-one"), app.TxOutput(400, b"recipient-two"))),
            funding, (owner,))
        store = self.registered(funding)
        variants = (
            (app.TxOutput(500, b"attacker"), app.TxOutput(400, b"recipient-two")),
            (app.TxOutput(501, b"recipient-one"), app.TxOutput(399, b"recipient-two")),
            tuple(reversed(transaction.outputs)),
            transaction.outputs + (app.TxOutput(0, b"extra"),),
        )
        for outputs in variants:
            with self.subTest(outputs=outputs), self.assertRaises(app.ApplicationError):
                store.accept(replace(transaction, outputs=outputs).serialize(), context=NOW)
            self.assertIsNone(store.coin(funding.outpoint)[1])
        accepted, txid = store.accept(transaction.serialize(), context=NOW)
        self.assertTrue(accepted)
        self.assertEqual(store.coin(funding.outpoint)[1], txid)

    def test_copied_unlocking_script_cannot_spend_independently_keyed_output(self):
        first, second = key(), key()
        coin_one = coin(first[1], b"one")
        coin_two = coin(second[1], b"two")
        original = authorise(unsigned(coin_one), coin_one, (first,))
        attacker = replace(unsigned(coin_two), inputs=(app.TxInput(
            coin_two.outpoint, original.inputs[0].unlocking_script),))
        store = self.registered(coin_one)
        store.register(coin_two, observed_locking_script=coin_two.locking_script())
        with self.assertRaises(app.ApplicationError):
            store.accept(attacker.serialize(), context=NOW)
        self.assertIsNone(store.coin(coin_two.outpoint)[1])
        original_message_slots = app.decode_unlocking(original.inputs[0].unlocking_script)
        old_witness = p.unpack_witness(coin_one.policy, original_message_slots[1:])
        copied_signature = old_witness[p.leaf_id(first[1])]
        forged = app.attach_witness(unsigned(coin_two), 0, coin_two, NETWORK,
                                    {p.leaf_id(second[1]): copied_signature})
        with self.assertRaises(app.ApplicationError):
            store.accept(forged.serialize(), context=NOW)
        proper = authorise(unsigned(coin_two), coin_two, (second,))
        self.assertTrue(store.accept(proper.serialize(), context=NOW)[0])

    def test_copied_fulfilment_secret_is_not_owner_authority_for_another_output(self):
        secret = b"publicly revealed fulfilment witness"
        lock = p.HashLock(tag(secret))
        first, second = key(), key()
        coin_one = coin(p.All((first[1], lock)), b"one")
        coin_two = coin(p.All((second[1], lock)), b"two")
        witness = {p.leaf_id(lock): secret}
        original = authorise(unsigned(coin_one), coin_one, (first,), witnesses=witness)
        attacker = app.attach_witness(unsigned(coin_two), 0, coin_two, NETWORK, witness)
        store = self.registered(coin_one)
        store.register(coin_two, observed_locking_script=coin_two.locking_script())
        self.assertTrue(store.accept(original.serialize(), context=NOW)[0])
        with self.assertRaises(app.ApplicationError):
            store.accept(attacker.serialize(), context=NOW)
        self.assertIsNone(store.coin(coin_two.outpoint)[1])
        proper = authorise(unsigned(coin_two), coin_two, (second,), witnesses=witness)
        self.assertTrue(store.accept(proper.serialize(), context=NOW)[0])

    def test_wrong_network_and_wrong_parent_value_are_not_authorised(self):
        owner = key()
        funding = coin(owner[1])
        transaction = authorise(unsigned(funding), funding, (owner,))
        with self.assertRaises(app.ApplicationError):
            app.validate_transaction(transaction, (funding,), tag(b"other-network"), NOW)
        with self.assertRaises(app.ApplicationError):
            app.validate_transaction(transaction, (replace(funding, value=1001),), NETWORK, NOW)
        app.validate_transaction(transaction, (funding,), NETWORK, NOW)
        store = self.registered(funding)
        with self.assertRaises(ValueError):
            app.ApplicationStore(self.database(), tag(b"other-network"))
        self.assertTrue(store.accept(transaction.serialize(), context=NOW)[0])

    def test_input_order_index_and_sequence_are_bound(self):
        first, second = key(), key()
        coins = (coin(first[1], b"first"), coin(second[1], b"second"))
        transaction = app.Transaction(1, tuple(app.TxInput(c.outpoint) for c in coins),
                                      (app.TxOutput(1900, b"recipient"),))
        for index, (funding, signing_key) in enumerate(zip(coins, (first, second))):
            message = app.spend_message(transaction, index, funding, NETWORK)
            signature = ots.sign(signing_key[0], message)
            transaction = app.attach_witness(transaction, index, funding, NETWORK,
                                             {p.leaf_id(signing_key[1]): signature})
        app.validate_transaction(transaction, coins, NETWORK, NOW)
        swapped = replace(transaction, inputs=tuple(reversed(transaction.inputs)))
        with self.assertRaises(app.ApplicationError):
            app.validate_transaction(swapped, tuple(reversed(coins)), NETWORK, NOW)
        changed_input = replace(transaction.inputs[0], sequence=0)
        with self.assertRaises(app.ApplicationError):
            app.validate_transaction(replace(transaction, inputs=(changed_input, transaction.inputs[1])),
                                     coins, NETWORK, NOW)

    def test_duplicate_outpoints_reject_in_objects_and_raw_parser(self):
        funding = coin(key()[1])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            app.Transaction(1, (app.TxInput(funding.outpoint),) * 2, (app.TxOutput(1900, b"p"),))
        item = funding.outpoint.encode() + b"\x00" + b"\xff" * 4
        raw = b"\x01\x00\x00\x00\x02" + item * 2 + b"\x01" + app.TxOutput(1900, b"p").encode() + bytes(4)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            app.parse_transaction(raw)

    def test_duplicate_threshold_keys_and_malformed_counts_reject(self):
        one = key()[1]
        for policy in (p.Threshold(2, (one, one)), p.All((one, one)), p.Any((one, one))):
            with self.assertRaises(ValueError):
                p.validate_policy(policy)
        funding = coin(one)
        raw = unsigned(funding).serialize()
        # Input count one encoded using a forbidden longer CompactSize form.
        with self.assertRaisesRegex(ValueError, "noncanonical"):
            app.parse_transaction(raw[:4] + b"\xfd\x01\x00" + raw[5:])
        for cut in (0, 4, 5, 35, len(raw) - 1):
            with self.assertRaises(ValueError):
                app.parse_transaction(raw[:cut])
        with self.assertRaisesRegex(ValueError, "trailing"):
            app.parse_transaction(raw + b"\x00")
        with self.assertRaises(ValueError):
            app.parse_transaction(raw[:4] + b"\xff" + b"\xff" * 8)

    def test_noncanonical_and_nonpush_unlocking_scripts_reject(self):
        for script in (b"\x4c\x01x", b"\x4d\x01\x00x", b"\x51", b"\x76", b"\x4c", b"\x02x"):
            with self.subTest(script=script), self.assertRaises(ValueError):
                app.decode_unlocking(script)
        self.assertEqual(app.decode_unlocking(b"\x00\x01x"), (b"", b"x"))

    def test_refund_needs_actual_locktime_kind_sequence_and_chain_finality(self):
        owner = key()
        funding = coin(p.All((owner[1], p.After(150))))
        transaction = authorise(unsigned(funding, locktime=150, sequence=0xfffffffe),
                                funding, (owner,))
        store = self.registered(funding)
        for height in (149, 150):
            with self.assertRaisesRegex(app.ApplicationError, "not final"):
                store.accept(transaction.serialize(), context=app.ChainContext(height, NOW.median_time_past))
            self.assertIsNone(store.coin(funding.outpoint)[1])
        self.assertTrue(store.accept(transaction.serialize(),
                                     context=app.ChainContext(151, NOW.median_time_past))[0])
        for label, locktime, sequence in ((b"final-sequence", 150, app.FINAL_SEQUENCE),
                                         (b"wrong-kind", 600_000_000, 0),
                                         (b"too-early", 149, 0)):
            fresh = key()
            output = coin(p.All((fresh[1], p.After(150))), label)
            signed = authorise(unsigned(output, locktime=locktime, sequence=sequence), output, (fresh,))
            with self.assertRaises(app.ApplicationError):
                app.validate_transaction(signed, (output,), NETWORK, NOW)

    def test_payout_commitment_rejects_wrong_payout_even_with_valid_owner_signature(self):
        owner = key()
        required = (app.TxOutput(900, b"agreed-recipient"),)
        funding = coin(p.All((owner[1], p.Outputs(app.outputs_commitment(required)))))
        wrong = authorise(unsigned(funding, outputs=(app.TxOutput(900, b"substituted-recipient"),)),
                          funding, (owner,))
        with self.assertRaisesRegex(app.ApplicationError, "policy"):
            app.validate_transaction(wrong, (funding,), NETWORK, NOW)

    def test_exact_replay_is_idempotent_and_registration_context_is_pinned(self):
        owner, next_owner = key(), key()
        funding = coin(owner[1])
        successor_script = app.Coin(app.OutPoint(tag(b"placeholder"), 0), 900,
                                   next_owner[1]).locking_script()
        transaction = authorise(unsigned(funding, outputs=(app.TxOutput(900, successor_script),)),
                                funding, (owner,))
        store = self.registered(funding)
        accepted, txid = store.accept(transaction.serialize(), context=NOW,
                                      successor_policies={0: next_owner[1]})
        self.assertTrue(accepted)
        self.assertEqual(store.accept(transaction.serialize(), context=NOW,
                                      successor_policies={0: next_owner[1]}), (False, txid))
        with self.assertRaisesRegex(app.ApplicationError, "registration"):
            store.accept(transaction.serialize(), context=NOW, successor_policies={})
        self.assertIsNone(store.coin(app.OutPoint(txid, 0))[1])

    def test_failed_successor_registration_rolls_back_entire_spend(self):
        owner, next_owner = key(), key()
        funding = coin(owner[1])
        next_script = coin(next_owner[1], b"placeholder").locking_script()
        outputs = (app.TxOutput(400, next_script), app.TxOutput(500, next_script))
        transaction = authorise(unsigned(funding, outputs=outputs), funding, (owner,))
        store = self.registered(funding)
        with self.assertRaises(sqlite3.IntegrityError):
            store.accept(transaction.serialize(), context=NOW,
                         successor_policies={0: next_owner[1], 1: next_owner[1]})
        self.assertIsNone(store.coin(funding.outpoint)[1])
        self.assertEqual(store.db.execute("SELECT COUNT(*) FROM hs1_app_transactions").fetchone(), (0,))
        self.assertEqual(store.db.execute("SELECT COUNT(*) FROM hs1_app_outputs").fetchone(), (1,))
        self.assertEqual(store.db.execute("SELECT COUNT(*) FROM hs1_app_owner_keys").fetchone(), (1,))
        self.assertFalse(store.db.in_transaction)

    def test_concurrent_alternate_keys_cannot_double_spend_one_registered_output(self):
        first, second = key(), key()
        funding = coin(p.Any((first[1], second[1])))
        alternatives = (
            authorise(unsigned(funding, outputs=(app.TxOutput(900, b"first"),)), funding, (first,)),
            authorise(unsigned(funding, outputs=(app.TxOutput(900, b"second"),)), funding, (second,)),
        )
        store = self.registered(funding)
        barrier = Barrier(2)
        def attempt(transaction):
            with app.ApplicationStore(self.database(), NETWORK) as contender:
                barrier.wait(timeout=10)
                try:
                    return contender.accept(transaction.serialize(), context=NOW)[0]
                except app.ApplicationError:
                    return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, alternatives))
        self.assertEqual(sorted(results), [False, True])
        self.assertEqual(store.db.execute("SELECT COUNT(*) FROM hs1_app_transactions").fetchone(), (1,))
        self.assertIn(store.coin(funding.outpoint)[1], tuple(tx.txid() for tx in alternatives))

    def test_witness_trimming_changes_txid_before_acceptance_but_not_effects(self):
        # Boundary, not a claimed fix: redundant OR witnesses can be removed.
        # No output is redirected; pre-signed descendants using a raw txid need
        # separate protection. First-seen acceptance pins only the first variant
        # in this local database; it is not protection supplied by the network.
        first, second = key(), key()
        funding = coin(p.Any((first[1], second[1])))
        original = authorise(unsigned(funding), funding, (first, second))
        slots = app.decode_unlocking(original.inputs[0].unlocking_script)
        witnesses = p.unpack_witness(funding.policy, slots[1:])
        del witnesses[p.leaf_id(second[1])]
        trimmed = app.attach_witness(original, 0, funding, NETWORK, witnesses)
        self.assertNotEqual(original.txid(), trimmed.txid())
        self.assertEqual(original.effects_id(), trimmed.effects_id())
        self.assertEqual(original.outputs, trimmed.outputs)
        app.validate_transaction(original, (funding,), NETWORK, NOW)
        app.validate_transaction(trimmed, (funding,), NETWORK, NOW)
        store = self.registered(funding)
        self.assertTrue(store.accept(trimmed.serialize(), context=NOW)[0])
        with self.assertRaisesRegex(app.ApplicationError, "different witnesses"):
            store.accept(original.serialize(), context=NOW)


if __name__ == "__main__":
    unittest.main()
