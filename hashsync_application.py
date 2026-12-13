"""Observed-transaction application adapter for hierarchical HS1 contracts.

The adapter parses the actual transaction bytes supplied by its trusted observer,
reconstructs the spending authorisation, checks every supplied witness, enforces
the payout/locktime predicates and maintains a local output registry atomically.
It is NOT native transaction introspection: the emitted Script still receives an
envelope from its unlocking stack. A production consensus implementation must bind
that envelope to the transaction being executed before this can secure native
coins. No ECC operation or new opcode supplies that missing binding here.

Funding registration, the network identifier, candidate height and median time
are explicit trusted application inputs. This module does not discover a chain,
validate proof of work, establish consensus or broadcast transactions.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import sqlite3

import bsv_script
import hashsync_policy as policies
from hashsync_policy_script import compile_policy, policy_witness, run_policy

D_EFFECTS = b'HashSync-EFFECTS-v1\x00'
D_OUTPUTS = b'HashSync-OUTPUTS-v1\x00'
D_REGISTRATION = b'HashSync-REGISTRATION-v1\x00'
LOCKTIME_THRESHOLD = 500_000_000
FINAL_SEQUENCE = 0xffffffff
# Application resource limits, not claims about consensus/block-size limits.
MAX_TX_BYTES = 16 * 1024 * 1024
MAX_SCRIPT_BYTES = 2 * 1024 * 1024
MAX_INPUTS = 256
MAX_OUTPUTS = 1024
MAX_STACK_ITEMS = 257


class ApplicationError(ValueError):
    pass


def _bytes(value, label, size=None):
    if type(value) not in (bytes, bytearray, memoryview):
        raise TypeError(label + ' must be bytes-like')
    value = bytes(value)
    if size is not None and len(value) != size:
        raise ValueError(label + ' has the wrong length')
    return value


def _uint(value, bits, label):
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(label + ' must be an unsigned integer')
    return value


def _hash(value):
    return hashlib.sha256(value).digest()


def compact_size(value):
    value = _uint(value, 64, 'CompactSize')
    if value < 253:
        return bytes([value])
    if value <= 0xffff:
        return b'\xfd' + value.to_bytes(2, 'little')
    if value <= 0xffffffff:
        return b'\xfe' + value.to_bytes(4, 'little')
    return b'\xff' + value.to_bytes(8, 'little')


@dataclass(frozen=True)
class OutPoint:
    """txid is its 32-byte wire representation, not a display-order hex string."""
    txid: bytes
    index: int

    def __post_init__(self):
        object.__setattr__(self, 'txid', _bytes(self.txid, 'txid', 32))
        _uint(self.index, 32, 'output index')

    def encode(self):
        return self.txid + self.index.to_bytes(4, 'little')


@dataclass(frozen=True)
class TxInput:
    outpoint: OutPoint
    unlocking_script: bytes = b''
    sequence: int = FINAL_SEQUENCE

    def __post_init__(self):
        if type(self.outpoint) is not OutPoint:
            raise TypeError('OutPoint required')
        script = _bytes(self.unlocking_script, 'unlocking script')
        if len(script) > MAX_SCRIPT_BYTES:
            raise ValueError('unlocking script exceeds application limit')
        object.__setattr__(self, 'unlocking_script', script)
        _uint(self.sequence, 32, 'sequence')


@dataclass(frozen=True)
class TxOutput:
    value: int
    locking_script: bytes

    def __post_init__(self):
        _uint(self.value, 64, 'output value')
        script = _bytes(self.locking_script, 'locking script')
        if len(script) > MAX_SCRIPT_BYTES:
            raise ValueError('locking script exceeds application limit')
        object.__setattr__(self, 'locking_script', script)

    def encode(self):
        return (self.value.to_bytes(8, 'little') + compact_size(len(self.locking_script))
                + self.locking_script)


@dataclass(frozen=True)
class Transaction:
    version: int
    inputs: tuple
    outputs: tuple
    locktime: int = 0

    def __post_init__(self):
        _uint(self.version, 32, 'version')
        _uint(self.locktime, 32, 'locktime')
        for name, cls, maximum in (('inputs', TxInput, MAX_INPUTS),
                                    ('outputs', TxOutput, MAX_OUTPUTS)):
            values = getattr(self, name)
            if type(values) not in (tuple, list):
                raise TypeError(name + ' must be a tuple or list')
            values = tuple(values)
            if not 1 <= len(values) <= maximum or any(type(x) is not cls for x in values):
                raise ValueError('invalid ' + name)
            object.__setattr__(self, name, values)
        if len({x.outpoint for x in self.inputs}) != len(self.inputs):
            raise ValueError('duplicate input outpoint')

    def serialize(self, *, with_witness=True):
        if type(with_witness) is not bool:
            raise TypeError('with_witness must be bool')
        parts = [self.version.to_bytes(4, 'little'), compact_size(len(self.inputs))]
        for item in self.inputs:
            script = item.unlocking_script if with_witness else b''
            parts.extend((item.outpoint.encode(), compact_size(len(script)), script,
                          item.sequence.to_bytes(4, 'little')))
        parts.append(compact_size(len(self.outputs)))
        parts.extend(item.encode() for item in self.outputs)
        parts.append(self.locktime.to_bytes(4, 'little'))
        raw = b''.join(parts)
        if len(raw) > MAX_TX_BYTES:
            raise ValueError('transaction exceeds application limit')
        return raw

    def txid(self):
        return _hash(_hash(self.serialize()))

    def effects_id(self):
        return _hash(D_EFFECTS + self.serialize(with_witness=False))


class _Reader:
    def __init__(self, data):
        self.data = data
        self.position = 0

    def take(self, size):
        end = self.position + size
        if end > len(self.data):
            raise ValueError('truncated transaction')
        result = self.data[self.position:end]
        self.position = end
        return result

    def uint(self, size):
        return int.from_bytes(self.take(size), 'little')

    def count(self, limit):
        first = self.uint(1)
        if first < 253:
            result = first
        else:
            width = {253: 2, 254: 4, 255: 8}[first]
            result = self.uint(width)
            if result < {2: 253, 4: 0x10000, 8: 0x100000000}[width]:
                raise ValueError('noncanonical CompactSize')
        if result > limit:
            raise ValueError('serialized count exceeds application limit')
        return result


def parse_transaction(raw):
    raw = _bytes(raw, 'raw transaction')
    if not 10 <= len(raw) <= MAX_TX_BYTES:
        raise ValueError('transaction size outside application limits')
    reader = _Reader(raw)
    version = reader.uint(4)
    inputs = []
    for _ in range(reader.count(MAX_INPUTS)):
        outpoint = OutPoint(reader.take(32), reader.uint(4))
        script = reader.take(reader.count(MAX_SCRIPT_BYTES))
        inputs.append(TxInput(outpoint, script, reader.uint(4)))
    outputs = []
    for _ in range(reader.count(MAX_OUTPUTS)):
        value = reader.uint(8)
        outputs.append(TxOutput(value, reader.take(reader.count(MAX_SCRIPT_BYTES))))
    transaction = Transaction(version, tuple(inputs), tuple(outputs), reader.uint(4))
    if reader.position != len(raw):
        raise ValueError('trailing transaction bytes')
    return transaction


def outputs_commitment(outputs):
    if type(outputs) not in (tuple, list):
        raise TypeError('output tuple required')
    outputs = tuple(outputs)
    if not 1 <= len(outputs) <= MAX_OUTPUTS or any(type(x) is not TxOutput for x in outputs):
        raise ValueError('invalid payout outputs')
    return _hash(D_OUTPUTS + compact_size(len(outputs)) + b''.join(x.encode() for x in outputs))


@dataclass(frozen=True)
class Coin:
    outpoint: OutPoint
    value: int
    policy: object

    def __post_init__(self):
        if type(self.outpoint) is not OutPoint:
            raise TypeError('OutPoint required')
        _uint(self.value, 64, 'coin value')
        policies.validate_policy(self.policy)

    def locking_script(self):
        return compile_policy(self.policy)[0]


@dataclass(frozen=True)
class ChainContext:
    """Trusted candidate block height and median-time-past, supplied by observer."""
    candidate_height: int
    median_time_past: int

    def __post_init__(self):
        _uint(self.candidate_height, 32, 'candidate height')
        _uint(self.median_time_past, 32, 'median time')


def is_final(transaction, context):
    if type(transaction) is not Transaction or type(context) is not ChainContext:
        raise TypeError('transaction and explicit ChainContext required')
    if transaction.locktime == 0:
        return True
    threshold = (context.candidate_height if transaction.locktime < LOCKTIME_THRESHOLD
                 else context.median_time_past)
    return (transaction.locktime < threshold
            or all(x.sequence == FINAL_SEQUENCE for x in transaction.inputs))


def spend_message(transaction, input_index, coin, network):
    if type(transaction) is not Transaction or type(coin) is not Coin:
        raise TypeError('Transaction and Coin required')
    _uint(input_index, 32, 'input index')
    if input_index >= len(transaction.inputs) or transaction.inputs[input_index].outpoint != coin.outpoint:
        raise ValueError('input does not spend this coin')
    network = _bytes(network, 'network domain', 32)
    result = (policies.SPEND_DOMAIN + network + input_index.to_bytes(4, 'little')
              + coin.outpoint.encode() + coin.value.to_bytes(8, 'little')
              + _hash(coin.locking_script()) + policies.policy_id(coin.policy)
              + transaction.effects_id() + outputs_commitment(transaction.outputs)
              + transaction.locktime.to_bytes(4, 'little')
              + transaction.inputs[input_index].sequence.to_bytes(4, 'little'))
    if len(result) != policies.SPEND_MESSAGE_BYTES:
        raise RuntimeError('policy/application envelope mismatch')
    return result


def decode_unlocking(script):
    """Read the adapter's canonical push-only envelope, rejecting other opcodes."""
    script = _bytes(script, 'unlocking script')
    if len(script) > MAX_SCRIPT_BYTES:
        raise ValueError('unlocking script exceeds application limit')
    reader = _Reader(script)
    items = []
    while reader.position < len(script):
        start = reader.position
        opcode = reader.uint(1)
        if opcode <= 75:
            width = opcode
        elif opcode in (0x4c, 0x4d, 0x4e):
            width = reader.uint({0x4c: 1, 0x4d: 2, 0x4e: 4}[opcode])
        else:
            raise ValueError('non-push unlocking opcode')
        if width > MAX_SCRIPT_BYTES:
            raise ValueError('witness field exceeds application limit')
        value = reader.take(width)
        if script[start:reader.position] != bsv_script.pushdata(value):
            raise ValueError('noncanonical witness push')
        items.append(value)
        if len(items) > MAX_STACK_ITEMS:
            raise ValueError('too many witness items')
    return tuple(items)


def attach_witness(transaction, input_index, coin, network, witnesses):
    """Attach already generated witnesses; never re-sign while serializing."""
    message = spend_message(transaction, input_index, coin, network)
    stack = policy_witness(coin.policy, message, witnesses)
    script = b''.join(bsv_script.pushdata(x) for x in stack)
    inputs = list(transaction.inputs)
    inputs[input_index] = replace(inputs[input_index], unlocking_script=script)
    return replace(transaction, inputs=tuple(inputs))


def validate_input(transaction, input_index, coin, network):
    """Bind witnesses to observed effects in this application, then run both verifiers."""
    expected = spend_message(transaction, input_index, coin, network)
    stack = decode_unlocking(transaction.inputs[input_index].unlocking_script)
    if not stack or stack[0] != expected:
        raise ApplicationError('witness does not authorise observed transaction effects')
    witnesses = policies.unpack_witness(coin.policy, stack[1:])
    if not policies.verify(coin.policy, expected, witnesses):
        raise ApplicationError('policy authorisation failed')
    accepted, _ = run_policy(coin.locking_script(), list(stack))
    if not accepted:
        raise ApplicationError('compiled policy rejected authorisation')
    return True


def validate_transaction(transaction, coins, network, context):
    if type(transaction) is not Transaction or type(coins) not in (tuple, list):
        raise TypeError('transaction and ordered coin tuple required')
    coins = tuple(coins)
    if len(coins) != len(transaction.inputs) or any(type(c) is not Coin for c in coins):
        raise ValueError('one trusted coin per input required')
    if not is_final(transaction, context):
        raise ApplicationError('transaction is not final in supplied chain context')
    if sum(x.value for x in transaction.outputs) > sum(c.value for c in coins):
        raise ApplicationError('outputs exceed registered input value')
    for index, coin in enumerate(coins):
        validate_input(transaction, index, coin, network)
    return True


class ApplicationStore:
    """Local, crash-atomic acceptance and cross-output one-use key roles.

    An owner key belongs to one registered output for its entire recorded
    history. An oracle key can appear in several outputs only for exactly the
    same profile/event/outcome attestation. Importing an output establishes a
    trusted application record; this store does not discover uses elsewhere.
    Every open validates/backfills roles from all stored policies, including
    spent outputs. The role migration is one transaction and never rewrites
    the stored output policies, scripts or earlier transaction records.
    """
    def __init__(self, database, network):
        self.network = _bytes(network, 'network domain', 32)
        self.db = sqlite3.connect(database, timeout=30, isolation_level=None)
        try:
            self.db.execute('PRAGMA journal_mode=WAL')
            self.db.execute('PRAGMA synchronous=FULL')
            # executescript would implicitly commit a pending transaction.
            # Execute each DDL statement separately so an invalid historical
            # registry cannot leave a partly migrated schema or key ledger.
            self.db.execute('BEGIN IMMEDIATE')
            for statement in (
                'CREATE TABLE IF NOT EXISTS hs1_app_meta (id INTEGER PRIMARY KEY, network BLOB NOT NULL)',
                '''CREATE TABLE IF NOT EXISTS hs1_app_outputs
                   (outpoint BLOB PRIMARY KEY, value BLOB NOT NULL, policy BLOB NOT NULL,
                    script BLOB NOT NULL, spent_by BLOB)''',
                '''CREATE TABLE IF NOT EXISTS hs1_app_owner_keys
                   (pk BLOB PRIMARY KEY, outpoint BLOB NOT NULL)''',
                '''CREATE TABLE IF NOT EXISTS hs1_app_transactions
                   (txid BLOB PRIMARY KEY, effects BLOB UNIQUE NOT NULL, registrations BLOB NOT NULL)''',
                '''CREATE TABLE IF NOT EXISTS hs1_app_key_roles
                   (pk BLOB PRIMARY KEY, role TEXT NOT NULL, profile INTEGER NOT NULL,
                    owner_outpoint BLOB, oracle_event BLOB, oracle_outcome BLOB,
                    CHECK(role IN ('owner', 'oracle')),
                    CHECK(profile IN (4, 9)),
                    CHECK((role = 'owner' AND owner_outpoint IS NOT NULL
                           AND oracle_event IS NULL AND oracle_outcome IS NULL)
                       OR (role = 'oracle' AND owner_outpoint IS NULL
                           AND oracle_event IS NOT NULL AND oracle_outcome IS NOT NULL)))''',
            ):
                self.db.execute(statement)
            self.db.execute('INSERT OR IGNORE INTO hs1_app_meta VALUES (1,?)', (self.network,))
            if self.db.execute('SELECT network FROM hs1_app_meta WHERE id=1').fetchone() != (self.network,):
                raise ValueError('application database belongs to another network context')
            self._backfill_key_roles()
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self.db.close()

    def _idle(self):
        if self.db.in_transaction or self.db.isolation_level is not None:
            raise ValueError('idle autocommit connection required')

    @staticmethod
    def _policy_key_roles(descriptor, outpoint):
        """Exact role tuples; oracle identity is not reduced to a digest."""
        for leaf in policies.ordered_leaves(descriptor):
            if type(leaf) is policies.Key:
                yield leaf.public_key, ('owner', leaf.b, outpoint, None, None)
            elif type(leaf) is policies.Oracle:
                yield leaf.public_key, ('oracle', leaf.b, None, leaf.event, leaf.outcome)

    def _backfill_key_roles(self):
        """Validate all historical role claims before writing missing records."""
        expected = {}
        for outpoint, encoded in self.db.execute('SELECT outpoint,policy FROM hs1_app_outputs'):
            if type(outpoint) is not bytes or len(outpoint) != 36:
                raise ApplicationError('stored output has an invalid outpoint')
            descriptor = policies.decode(encoded)
            for public_key, role in self._policy_key_roles(descriptor, outpoint):
                old = expected.get(public_key)
                if old is not None and (old != role or role[0] != 'oracle'):
                    raise sqlite3.IntegrityError('historical one-use key role conflict')
                expected[public_key] = role

        # The earlier owner-only ledger must agree with recorded policies.
        # Never delete an unexplained reservation or reinterpret it as oracle
        # authority. Missing consistent entries can be backfilled below.
        for public_key, outpoint in self.db.execute('SELECT pk,outpoint FROM hs1_app_owner_keys'):
            role = expected.get(public_key)
            if role is None or role[0] != 'owner' or role[2] != outpoint:
                raise sqlite3.IntegrityError('stored owner ledger conflicts with output history')

        existing = {}
        for row in self.db.execute('''SELECT pk,role,profile,owner_outpoint,oracle_event,oracle_outcome
                                      FROM hs1_app_key_roles'''):
            public_key, role = row[0], tuple(row[1:])
            if expected.get(public_key) != role:
                raise sqlite3.IntegrityError('stored key role ledger conflicts with output history')
            existing[public_key] = role

        for public_key, role in expected.items():
            if public_key not in existing:
                self.db.execute('INSERT INTO hs1_app_key_roles VALUES (?,?,?,?,?,?)',
                                (public_key, *role))
            if role[0] == 'owner':
                self.db.execute('INSERT OR IGNORE INTO hs1_app_owner_keys VALUES (?,?)',
                                (public_key, role[2]))

    def _claim_key_roles(self, descriptor, outpoint):
        """Called only within the registering/accepting write transaction."""
        if not self.db.in_transaction:
            raise ApplicationError('key role claims require an active transaction')
        for public_key, role in self._policy_key_roles(descriptor, outpoint):
            old = self.db.execute('''SELECT role,profile,owner_outpoint,oracle_event,oracle_outcome
                                     FROM hs1_app_key_roles WHERE pk=?''', (public_key,)).fetchone()
            if old is None:
                self.db.execute('INSERT INTO hs1_app_key_roles VALUES (?,?,?,?,?,?)',
                                (public_key, *role))
            elif role[0] != 'oracle' or old != role:
                raise sqlite3.IntegrityError('one-use key role conflict')

    def _insert_coin(self, coin, script):
        encoded = policies.encode(coin.policy)
        self._claim_key_roles(coin.policy, coin.outpoint.encode())
        for leaf in policies.ordered_leaves(coin.policy):
            if type(leaf) is policies.Key:
                self.db.execute('INSERT INTO hs1_app_owner_keys VALUES (?,?)',
                                (leaf.public_key, coin.outpoint.encode()))
        self.db.execute('INSERT INTO hs1_app_outputs VALUES (?,?,?,?,NULL)',
                        (coin.outpoint.encode(), coin.value.to_bytes(8, 'little'), encoded, script))

    def register(self, coin, *, observed_locking_script):
        """Trusted funding import; the caller establishes existence and chain provenance."""
        self._idle()
        if type(coin) is not Coin:
            raise TypeError('Coin required')
        script = coin.locking_script()
        if _bytes(observed_locking_script, 'observed locking script') != script:
            raise ApplicationError('funding script does not match registered policy')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            self._insert_coin(coin, script)
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK')
            raise

    def coin(self, outpoint):
        if type(outpoint) is not OutPoint:
            raise TypeError('OutPoint required')
        row = self.db.execute('SELECT value,policy,script,spent_by FROM hs1_app_outputs WHERE outpoint=?',
                              (outpoint.encode(),)).fetchone()
        if row is None:
            raise ApplicationError('unknown funding output')
        result = Coin(outpoint, int.from_bytes(row[0], 'little'), policies.decode(row[1]))
        if result.locking_script() != row[2]:
            raise ApplicationError('stored policy and funding script disagree')
        return result, row[3]

    def accept(self, raw, *, context, successor_policies=None):
        """Validate observed bytes and atomically consume inputs/register chosen successors.

        successor_policies maps output indexes to their public policy objects.
        Other outputs are external payouts. Exact replay is idempotent; a witness
        mutation of the same effects is not silently accepted as a different txid.
        """
        self._idle()
        transaction = parse_transaction(raw)
        network = self.network
        if successor_policies is None:
            successor_policies = {}
        if type(successor_policies) is not dict:
            raise TypeError('successor_policies must be a dict')
        successor_policies = dict(successor_policies)
        registrations = []
        successors = []
        txid = transaction.txid()
        for index, policy in sorted(successor_policies.items(), key=lambda item: repr(item[0])):
            _uint(index, 32, 'successor index')
            if index >= len(transaction.outputs):
                raise ValueError('successor index out of range')
            output = transaction.outputs[index]
            coin = Coin(OutPoint(txid, index), output.value, policy)
            script = coin.locking_script()
            if script != output.locking_script:
                raise ApplicationError('successor policy does not match actual output script')
            registrations.append(index.to_bytes(4, 'little') + policies.policy_id(policy))
            successors.append((coin, script))
        registration_id = _hash(D_REGISTRATION + b''.join(registrations))
        trusted = [self.coin(item.outpoint)[0] for item in transaction.inputs]
        validate_transaction(transaction, trusted, network, context)
        effects = transaction.effects_id()
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old = self.db.execute('SELECT effects,registrations FROM hs1_app_transactions WHERE txid=?',
                                  (txid,)).fetchone()
            if old is not None:
                if old != (effects, registration_id):
                    raise ApplicationError('replay changes registration context')
                self.db.execute('COMMIT')
                return False, txid
            if self.db.execute('SELECT 1 FROM hs1_app_transactions WHERE effects=?', (effects,)).fetchone():
                raise ApplicationError('same effects have already been accepted with different witnesses')
            for coin in trusted:
                current, spent_by = self.coin(coin.outpoint)
                if current != coin or spent_by is not None:
                    raise ApplicationError('input already spent or registration changed')
            self.db.execute('INSERT INTO hs1_app_transactions VALUES (?,?,?)',
                            (txid, effects, registration_id))
            for coin in trusted:
                self.db.execute('UPDATE hs1_app_outputs SET spent_by=? WHERE outpoint=?',
                                (txid, coin.outpoint.encode()))
            for coin, script in successors:
                self._insert_coin(coin, script)
            self.db.execute('COMMIT')
            return True, txid
        except BaseException:
            self.db.execute('ROLLBACK')
            raise
