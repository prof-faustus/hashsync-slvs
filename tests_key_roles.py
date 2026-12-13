"""Application-local owner/oracle role guards and atomic legacy migration."""
from dataclasses import replace
import hashlib
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

import hashsync_application as app
import hashsync_ots as ots
from hashsync_ots_state import Store
import hashsync_policy as policy


def digest(value):
    return hashlib.sha256(value).digest()


class KeyRoleTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / 'application.sqlite3'
        self.network = digest(b'public key-role fixture network')
        self.context = app.ChainContext(1000, 1800000000)
        self.signer = Store(self.root / 'one-use-signatures.sqlite3')
        self.addCleanup(self.signer.close)
        self.secrets = {}
        self.labels = set()

    def key(self, label):
        if label in self.labels:
            raise ValueError('test key label already allocated')
        self.labels.add(label)
        seed = digest(b'PUBLIC TEST KEY ONLY\x00' + self.id().encode() + label.encode())
        secret = b''.join(digest(seed + index.to_bytes(4, 'little'))
                          for index in range(ots.params(4).L))
        result = policy.Key(ots.public_key(secret))
        self.secrets[result.public_key] = secret
        return result

    def coin(self, label, descriptor, value=1000):
        return app.Coin(app.OutPoint(digest(self.id().encode() + label.encode()), 0), value, descriptor)

    def sign(self, key, message):
        return self.signer.sign_once(self.secrets[key.public_key], message)

    def signed_spend(self, coin, key, outputs, *, extras=None):
        transaction = app.Transaction(2, (app.TxInput(coin.outpoint),), tuple(outputs))
        message = app.spend_message(transaction, 0, coin, self.network)
        witnesses = dict(extras or {})
        witnesses[policy.leaf_id(key)] = self.sign(key, message)
        return app.attach_witness(transaction, 0, coin, self.network, witnesses)

    def register(self, store, coin):
        store.register(coin, observed_locking_script=coin.locking_script())

    def snapshot(self, database=None):
        """Logical DB/schema snapshot, independent of journal/checkpoint bytes."""
        with sqlite3.connect(database or self.database) as connection:
            schema = tuple(connection.execute(
                "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name"))
            tables = [row[1] for row in schema if row[0] == 'table']
            records = {name: tuple(sorted(connection.execute('SELECT * FROM ' + name), key=repr))
                       for name in tables}
            return schema, records

    def make_legacy(self, coins, *, database=None, omitted_owner=None, spent=()):
        destination = database or self.database
        with sqlite3.connect(destination) as connection:
            connection.executescript('''
                CREATE TABLE hs1_app_meta (id INTEGER PRIMARY KEY, network BLOB NOT NULL);
                CREATE TABLE hs1_app_outputs
                  (outpoint BLOB PRIMARY KEY, value BLOB NOT NULL, policy BLOB NOT NULL,
                   script BLOB NOT NULL, spent_by BLOB);
                CREATE TABLE hs1_app_owner_keys (pk BLOB PRIMARY KEY, outpoint BLOB NOT NULL);
                CREATE TABLE hs1_app_transactions
                  (txid BLOB PRIMARY KEY, effects BLOB UNIQUE NOT NULL, registrations BLOB NOT NULL);
            ''')
            connection.execute('INSERT INTO hs1_app_meta VALUES (1,?)', (self.network,))
            for coin in coins:
                spent_by = digest(b'public synthetic spent record') if coin in spent else None
                connection.execute('INSERT INTO hs1_app_outputs VALUES (?,?,?,?,?)',
                                   (coin.outpoint.encode(), coin.value.to_bytes(8, 'little'),
                                    policy.encode(coin.policy), coin.locking_script(), spent_by))
                for leaf in policy.ordered_leaves(coin.policy):
                    if type(leaf) is policy.Key and leaf.public_key != omitted_owner:
                        connection.execute('INSERT OR IGNORE INTO hs1_app_owner_keys VALUES (?,?)',
                                           (leaf.public_key, coin.outpoint.encode()))

    def test_owner_cannot_be_owner_of_another_output(self):
        owner = self.key('owner')
        with app.ApplicationStore(self.database, self.network) as store:
            self.register(store, self.coin('first', owner))
            before = self.snapshot()
            with self.assertRaises(sqlite3.IntegrityError):
                self.register(store, self.coin('second', owner))
            self.assertEqual(self.snapshot(), before)

    def test_owner_cannot_become_oracle_and_import_is_atomic(self):
        owner, new_owner = self.key('owner'), self.key('new-owner')
        oracle = policy.Oracle(owner.public_key, b'event', b'yes')
        with app.ApplicationStore(self.database, self.network) as store:
            self.register(store, self.coin('first', owner))
            before = self.snapshot()
            with self.assertRaises(sqlite3.IntegrityError):
                self.register(store, self.coin('second', policy.All((new_owner, oracle))))
            self.assertEqual(self.snapshot(), before)
            # The failed import did not consume the new owner's role.
            self.register(store, self.coin('third', new_owner))

    def test_oracle_cannot_become_owner(self):
        owner, oracle_key = self.key('owner'), self.key('oracle')
        oracle = policy.Oracle(oracle_key.public_key, b'event', b'yes')
        with app.ApplicationStore(self.database, self.network) as store:
            self.register(store, self.coin('first', policy.All((owner, oracle))))
            before = self.snapshot()
            with self.assertRaises(sqlite3.IntegrityError):
                self.register(store, self.coin('second', oracle_key))
            self.assertEqual(self.snapshot(), before)

    def test_oracle_requires_exact_profile_event_and_outcome(self):
        oracle_key = self.key('oracle')
        first_owner = self.key('first-owner')
        oracle = policy.Oracle(oracle_key.public_key, b'event\x00one', b'yes\x00')
        with app.ApplicationStore(self.database, self.network) as store:
            self.register(store, self.coin('first', policy.All((first_owner, oracle))))
            for label, alternative in (
                ('profile', replace(oracle, b=9)),
                ('event', replace(oracle, event=b'event\x00two')),
                ('outcome', replace(oracle, outcome=b'no\x00')),
            ):
                owner = self.key(label)
                before = self.snapshot()
                with self.subTest(field=label), self.assertRaises(sqlite3.IntegrityError):
                    self.register(store, self.coin(label, policy.All((owner, alternative))))
                self.assertEqual(self.snapshot(), before)

    def test_identical_oracle_attestation_can_be_copied_across_outputs(self):
        oracle_key = self.key('oracle')
        oracle = policy.Oracle(oracle_key.public_key, b'event', b'yes')
        attestation = self.sign(oracle_key, policy.oracle_message(oracle.event, oracle.outcome))
        with app.ApplicationStore(self.database, self.network) as store:
            for index in range(3):
                owner = self.key('owner-' + str(index))
                coin = self.coin(str(index), policy.All((owner, oracle)))
                self.register(store, coin)
                transaction = self.signed_spend(coin, owner, (app.TxOutput(990, b'\x51'),),
                                                extras={policy.leaf_id(oracle): attestation})
                self.assertTrue(store.accept(transaction.serialize(), context=self.context)[0])
            self.assertEqual(store.db.execute('SELECT COUNT(*) FROM hs1_app_key_roles').fetchone(), (4,))
        with app.ApplicationStore(self.database, self.network) as store:
            row = store.db.execute('SELECT role,profile,owner_outpoint,oracle_event,oracle_outcome '
                                   'FROM hs1_app_key_roles WHERE pk=?', (oracle_key.public_key,)).fetchone()
            self.assertEqual(row, ('oracle', 4, None, b'event', b'yes'))

    def test_spent_owner_keeps_its_one_use_role(self):
        owner, new_owner = self.key('owner'), self.key('new-owner')
        coin = self.coin('first', owner)
        with app.ApplicationStore(self.database, self.network) as store:
            self.register(store, coin)
            transaction = self.signed_spend(coin, owner, (app.TxOutput(990, b'\x51'),))
            store.accept(transaction.serialize(), context=self.context)
        with app.ApplicationStore(self.database, self.network) as store:
            before = self.snapshot()
            oracle = policy.Oracle(owner.public_key, b'event', b'yes')
            with self.assertRaises(sqlite3.IntegrityError):
                self.register(store, self.coin('later', policy.All((new_owner, oracle))))
            self.assertEqual(self.snapshot(), before)

    def test_conflicting_successor_rolls_back_entire_accept(self):
        owner, successor_owner = self.key('owner'), self.key('successor')
        coin = self.coin('funding', owner)
        descriptor = policy.All((successor_owner, policy.Oracle(owner.public_key, b'event', b'yes')))
        output = app.TxOutput(990, app.compile_policy(descriptor)[0])
        transaction = self.signed_spend(coin, owner, (output,))
        with app.ApplicationStore(self.database, self.network) as store:
            self.register(store, coin)
            before = self.snapshot()
            with self.assertRaises(sqlite3.IntegrityError):
                store.accept(transaction.serialize(), context=self.context, successor_policies={0: descriptor})
            self.assertEqual(self.snapshot(), before)
            self.assertIsNone(store.coin(coin.outpoint)[1])

    def test_conflict_between_successors_is_atomic(self):
        owner, a, b, oracle_key = (self.key(label) for label in ('owner', 'a', 'b', 'oracle'))
        coin = self.coin('funding', owner)
        first = policy.All((a, policy.Oracle(oracle_key.public_key, b'event', b'yes')))
        second = policy.All((b, policy.Oracle(oracle_key.public_key, b'event', b'no')))
        outputs = (app.TxOutput(400, app.compile_policy(first)[0]),
                   app.TxOutput(590, app.compile_policy(second)[0]))
        transaction = self.signed_spend(coin, owner, outputs)
        with app.ApplicationStore(self.database, self.network) as store:
            self.register(store, coin)
            before = self.snapshot()
            with self.assertRaises(sqlite3.IntegrityError):
                store.accept(transaction.serialize(), context=self.context, successor_policies={0: first, 1: second})
            self.assertEqual(self.snapshot(), before)

    def test_identical_oracle_in_multiple_successors_is_accepted(self):
        owner, a, b, oracle_key = (self.key(label) for label in ('owner', 'a', 'b', 'oracle'))
        coin = self.coin('funding', owner)
        oracle = policy.Oracle(oracle_key.public_key, b'event', b'yes')
        first, second = policy.All((a, oracle)), policy.All((b, oracle))
        outputs = (app.TxOutput(400, app.compile_policy(first)[0]),
                   app.TxOutput(590, app.compile_policy(second)[0]))
        transaction = self.signed_spend(coin, owner, outputs)
        with app.ApplicationStore(self.database, self.network) as store:
            self.register(store, coin)
            self.assertTrue(store.accept(transaction.serialize(), context=self.context,
                                         successor_policies={0: first, 1: second})[0])
            self.assertEqual(store.db.execute('SELECT COUNT(*) FROM hs1_app_key_roles').fetchone(), (4,))
            self.assertEqual(store.db.execute("SELECT COUNT(*) FROM hs1_app_key_roles WHERE role='oracle'").fetchone(),
                             (1,))

    def test_legacy_backfill_preserves_output_records_and_allows_same_oracle(self):
        a, b, oracle_key = (self.key(label) for label in ('a', 'b', 'oracle'))
        oracle = policy.Oracle(oracle_key.public_key, b'event', b'yes')
        coins = (self.coin('a', policy.All((a, oracle))), self.coin('b', policy.All((b, oracle))))
        self.make_legacy(coins, omitted_owner=b.public_key, spent=coins[:1])
        before = self.snapshot()[1]
        with app.ApplicationStore(self.database, self.network) as store:
            self.assertEqual(store.db.execute('SELECT COUNT(*) FROM hs1_app_key_roles').fetchone(), (3,))
            self.assertEqual(store.db.execute('SELECT COUNT(*) FROM hs1_app_owner_keys').fetchone(), (2,))
        after = self.snapshot()[1]
        for name in ('hs1_app_meta', 'hs1_app_outputs', 'hs1_app_transactions'):
            self.assertEqual(after[name], before[name])

    def test_legacy_owner_oracle_conflict_rolls_back_schema_and_records(self):
        owner, second_owner = self.key('owner'), self.key('second-owner')
        first = self.coin('first', owner)
        second = self.coin('second', policy.All((second_owner, policy.Oracle(owner.public_key, b'event', b'yes'))))
        self.make_legacy((first, second), spent=(first,))
        before = self.snapshot()
        with self.assertRaises(sqlite3.IntegrityError):
            app.ApplicationStore(self.database, self.network)
        self.assertEqual(self.snapshot(), before)
        self.assertNotIn('hs1_app_key_roles', self.snapshot()[1])

    def test_legacy_competing_oracles_and_reused_owner_fail_closed(self):
        oracle_key, a, b = (self.key(label) for label in ('oracle', 'a', 'b'))
        oracle = policy.Oracle(oracle_key.public_key, b'event', b'yes')
        first = self.coin('first', policy.All((a, oracle)))
        for label, descriptor in (
            ('different-event', policy.All((b, replace(oracle, event=b'other')))),
            ('different-outcome', policy.All((b, replace(oracle, outcome=b'no')))),
            ('different-profile', policy.All((b, replace(oracle, b=9)))),
            ('reused-owner', a),
        ):
            database = self.root / (label + '.sqlite3')
            self.make_legacy((first, self.coin(label, descriptor)), database=database)
            before = self.snapshot(database)
            with self.subTest(label=label), self.assertRaises(sqlite3.IntegrityError):
                app.ApplicationStore(database, self.network)
            self.assertEqual(self.snapshot(database), before)

    def test_inconsistent_existing_ledgers_are_not_silently_rewritten(self):
        owner = self.key('owner')
        coin = self.coin('first', owner)
        with app.ApplicationStore(self.database, self.network) as store:
            self.register(store, coin)
        with sqlite3.connect(self.database) as connection:
            connection.execute('UPDATE hs1_app_key_roles SET profile=9 WHERE pk=?', (owner.public_key,))
        before = self.snapshot()
        with self.assertRaises(sqlite3.IntegrityError):
            app.ApplicationStore(self.database, self.network)
        self.assertEqual(self.snapshot(), before)

    def test_legacy_unexplained_owner_reservation_is_preserved_and_rejected(self):
        owner = self.key('owner')
        self.make_legacy((self.coin('first', owner),))
        with sqlite3.connect(self.database) as connection:
            connection.execute('UPDATE hs1_app_owner_keys SET outpoint=?', (bytes(36),))
        before = self.snapshot()
        with self.assertRaises(sqlite3.IntegrityError):
            app.ApplicationStore(self.database, self.network)
        self.assertEqual(self.snapshot(), before)

    def test_separate_connections_observe_current_role_claims(self):
        a, b, oracle_key = (self.key(label) for label in ('a', 'b', 'oracle'))
        first = policy.All((a, policy.Oracle(oracle_key.public_key, b'event', b'yes')))
        second = policy.All((b, policy.Oracle(oracle_key.public_key, b'event', b'no')))
        with app.ApplicationStore(self.database, self.network) as store_a:
            with app.ApplicationStore(self.database, self.network) as store_b:
                self.register(store_a, self.coin('first', first))
                before = self.snapshot()
                with self.assertRaises(sqlite3.IntegrityError):
                    self.register(store_b, self.coin('second', second))
                self.assertEqual(self.snapshot(), before)


if __name__ == '__main__':
    unittest.main()
