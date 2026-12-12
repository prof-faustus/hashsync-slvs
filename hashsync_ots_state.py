"""One-use persistence, rolling Merkle authorisation and private identity for HS1.

The public transition format contains no identity certificate or shared identity
authority. Native transaction-output binding and rollback-proof key storage are
separate requirements; these classes implement local application authorisation.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import secrets
import sqlite3

import hashsync_ots as ots

D_LEAF = b'HashSync-OTS-v1/L\x00'
D_NODE = b'HashSync-OTS-v1/N\x00'
D_EVENT = b'HashSync-OTS-v1/A\x00'
D_REF = b'HashSync-OTS-v1/R\x00'
D_CERT = b'HashSync-OTS-v1/I\x00'
ISSUER_POLICY = b'HS1:private-certificate'


def raw(value, label, width=None):
    if type(value) not in (bytes, bytearray, memoryview):
        raise TypeError(label + ' must be bytes-like')
    value = bytes(value)
    if width is not None and len(value) != width:
        raise ValueError(label + ' width')
    return value


def lp(value):
    return len(value).to_bytes(8, 'little') + value


def snapshot_path(path):
    if type(path) not in (tuple, list) or len(path) > 32:
        raise ValueError('invalid Merkle path')
    result = []
    for item in tuple(path):
        if type(item) not in (tuple, list) or len(item) != 2:
            raise ValueError('invalid path item')
        direction, sibling = tuple(item)
        if type(direction) is not int or direction not in (0, 1):
            raise ValueError('noncanonical direction')
        result.append((direction, raw(sibling, 'sibling', 32)))
    return tuple(result)


def leaf(public_key, policy, b=4):
    ots.params(b)
    return hashlib.sha256(D_LEAF + bytes([b]) + raw(public_key, 'public key', 32)
                          + lp(raw(policy, 'policy'))).digest()


def node(left, right):
    return hashlib.sha256(D_NODE + raw(left, 'left', 32) + raw(right, 'right', 32)).digest()


def tree(leaves):
    values = [raw(x, 'leaf', 32) for x in leaves]
    if not values or len(values) & (len(values) - 1):
        raise ValueError('nonempty power-of-two leaf count required')
    result = [tuple(values)]
    while len(values) > 1:
        values = [node(values[i], values[i + 1]) for i in range(0, len(values), 2)]
        result.append(tuple(values))
    return tuple(result)


def proof(levels, index):
    if type(index) is not int or not 0 <= index < len(levels[0]):
        raise ValueError('leaf index')
    result = []
    for level in levels[:-1]:
        result.append((index & 1, level[index ^ 1]))
        index //= 2
    return tuple(result)


def membership(root, public_key, policy, path, b=4):
    try:
        root = raw(root, 'root', 32)
        value = leaf(public_key, policy, b)
        for direction, sibling in snapshot_path(path):
            value = node(sibling, value) if direction else node(value, sibling)
        return value == root
    except (TypeError, ValueError):
        return False


@dataclass(frozen=True)
class Event:
    asset: bytes
    prior: bytes
    root: bytes
    public_key: bytes
    policy: bytes
    next_root: bytes
    action: bytes
    path: tuple
    signature: bytes = b''
    b: int = 4

    def __post_init__(self):
        ots.params(self.b)
        for field, width in (('asset', None), ('prior', 32), ('root', 32),
                             ('public_key', 32), ('policy', None), ('next_root', 32),
                             ('action', None), ('signature', None)):
            object.__setattr__(self, field, raw(getattr(self, field), field, width))
        object.__setattr__(self, 'path', snapshot_path(self.path))
        if not self.asset:
            raise ValueError('asset required')

    def message(self):
        return (D_EVENT + bytes([self.b]) + lp(self.asset) + self.prior + self.root
                + self.public_key + lp(self.policy) + self.next_root + lp(self.action))

    def reference(self):
        return hashlib.sha256(D_REF + self.message()).digest()

    def witness(self):
        # The trusted prior is embedded in the verifier, not duplicated here.
        path = b''.join(bytes([direction]) + sibling for direction, sibling in self.path)
        return [self.policy, self.next_root, self.action, path, self.signature, self.public_key]


class OneUseError(ValueError):
    pass


class Store:
    """Durable local use reservations; copied/restored databases are not prevented."""
    def __init__(self, database, b=4):
        ots.params(b)
        self.b = b
        self.db = sqlite3.connect(database, timeout=30, isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS hs1_consumed
                (pk BLOB PRIMARY KEY, profile INTEGER NOT NULL, digest BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS hs1_assets
                (asset BLOB PRIMARY KEY, profile INTEGER NOT NULL, ref BLOB NOT NULL, root BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS hs1_events
                (asset BLOB NOT NULL, prior BLOB NOT NULL, ref BLOB NOT NULL,
                 root BLOB NOT NULL, digest BLOB NOT NULL, PRIMARY KEY(asset,prior));
        ''')

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _idle(self):
        if self.db.in_transaction or self.db.isolation_level is not None:
            raise ValueError('idle autocommit connection required')

    def sign_once(self, secret, message):
        secret = raw(secret, 'secret')
        message = raw(message, 'message')
        key = ots.public_key(secret, self.b)
        self._idle()
        try:
            self.db.execute('INSERT INTO hs1_consumed VALUES (?,?,?)',
                            (key, self.b, hashlib.sha256(message).digest()))
        except sqlite3.IntegrityError as error:
            raise OneUseError('key already consumed') from error
        # Autocommit happens before computation or release of the signature.
        return ots.sign(secret, message, self.b)

    def register(self, asset, prior, root):
        self._idle()
        asset = raw(asset, 'asset')
        if not asset:
            raise ValueError('asset required')
        self.db.execute('INSERT INTO hs1_assets VALUES (?,?,?,?)',
                        (asset, self.b, raw(prior, 'prior', 32), raw(root, 'root', 32)))

    def head(self, asset):
        return self.db.execute('SELECT ref,root FROM hs1_assets WHERE asset=? AND profile=?',
                               (raw(asset, 'asset'), self.b)).fetchone()

    def accept(self, event, policy_check):
        self._idle()
        if type(event) is not Event or event.b != self.b:
            raise ValueError('event/profile mismatch')
        if not callable(policy_check) or policy_check(event) is not True:
            raise ValueError('policy rejected event')
        message = event.message()
        if (not membership(event.root, event.public_key, event.policy, event.path, self.b)
                or not ots.verify(event.public_key, message, event.signature, self.b)):
            raise ValueError('invalid event authorisation')
        ref = event.reference()
        digest = hashlib.sha256(message).digest()
        if ref == event.prior:
            raise ValueError('self-referential event')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old = self.db.execute('SELECT ref,root,digest FROM hs1_events WHERE asset=? AND prior=?',
                                  (event.asset, event.prior)).fetchone()
            if old is not None:
                if old != (ref, event.next_root, digest):
                    raise ValueError('conflicting successor')
                self.db.execute('COMMIT')
                return False, ref
            if self.head(event.asset) != (event.prior, event.root):
                raise ValueError('unknown or superseded state')
            if self.db.execute('SELECT 1 FROM hs1_events WHERE asset=? AND (prior=? OR ref=?)',
                               (event.asset, ref, ref)).fetchone():
                raise ValueError('successor reference already used')
            self.db.execute('INSERT INTO hs1_events VALUES (?,?,?,?,?)',
                            (event.asset, event.prior, ref, event.next_root, digest))
            self.db.execute('UPDATE hs1_assets SET ref=?,root=? WHERE asset=?',
                            (ref, event.next_root, event.asset))
            self.db.execute('COMMIT')
            return True, ref
        except BaseException:
            self.db.execute('ROLLBACK')
            raise


def compile_transition(root, asset, prior, depth, b=4):
    """Local Script: [policy,next_root,action,path,signature,public_key].

    Authorises a complete application event under a trusted root/prior. It does
    not inspect the native transaction's outputs.
    """
    from bsv_script import P, length_field
    from hashsync_ots_script import compile_ots_verifier
    ots.params(b)
    root = raw(root, 'root', 32)
    prior = raw(prior, 'prior', 32)
    asset = raw(asset, 'asset')
    if not asset or type(depth) is not int or not 0 <= depth <= 32:
        raise ValueError('asset/depth')
    p = P(['policy', 'next', 'action', 'path', 'sig', 'pk'])
    p.size('pk', 32)
    p.size('next', 32)
    p.size('path', 33 * depth)
    ld = p.push(D_LEAF + bytes([b]))
    pk_copy = p.copy('pk')
    policy_field = length_field(p, 'policy')
    leaf_input = p.join([ld, pk_copy, policy_field])
    value = p.unary('SHA256', leaf_input, True)
    path = 'path'
    for _ in range(depth):
        entry, path = p.split(path, 33)
        direction, sibling = p.split(entry, 1)
        number = p.unary('BIN2NUM', direction)
        zero, one = p.push(b'\x00'), p.push(b'\x01')
        expected = p.choose(number, [zero, one, one])
        p.eqverify(direction, expected, consume=(direction, expected))
        p.drop(zero)
        p.drop(one)
        left = p.choose(number, [value, sibling, sibling])
        right = p.choose(number, [sibling, value, value])
        joined = p.join([p.push(D_NODE), left, right])
        for item in (number, value, sibling):
            p.drop(item)
        value = p.unary('SHA256', joined, True)
    p.drop(path)
    trusted_root = p.push(root)
    p.eqverify(value, trusted_root, consume=(value,))
    event_domain = p.push(D_EVENT + bytes([b]) + lp(asset) + prior + root)
    message = p.join([event_domain, p.copy('pk'), length_field(p, 'policy'),
                      p.copy('next'), length_field(p, 'action')])
    p.keep_only([message, 'sig', 'pk'])
    p.move(message)
    p.move('sig')
    p.move('pk')
    verifier, stats = compile_ots_verifier(None, b)
    script = bytes(p.b) + verifier
    return script, {'script_bytes': len(script), 'prefix_bytes': len(p.b), 'verifier': stats}


def _timestamp(value):
    if type(value) is not int or not 0 <= value < 1 << 64:
        raise ValueError('unsigned timestamp required')
    return value


@dataclass(frozen=True)
class Certificate:
    authority_root: bytes
    issuer_public_key: bytes
    issuer_path: tuple
    credential_ref: bytes
    relationship_nonce: bytes
    operational_root: bytes
    policy: bytes
    not_before: int
    not_after: int
    signature: bytes = b''
    b: int = 4

    def __post_init__(self):
        ots.params(self.b)
        for name, width in (('authority_root', 32), ('issuer_public_key', 32),
                            ('credential_ref', None), ('relationship_nonce', 32),
                            ('operational_root', 32), ('policy', None), ('signature', None)):
            object.__setattr__(self, name, raw(getattr(self, name), name, width))
        object.__setattr__(self, 'issuer_path', snapshot_path(self.issuer_path))
        _timestamp(self.not_before)
        _timestamp(self.not_after)
        if self.not_after <= self.not_before or not self.credential_ref:
            raise ValueError('certificate context/interval')

    def message(self):
        return (D_CERT + bytes([self.b]) + self.authority_root + self.issuer_public_key
                + lp(self.credential_ref) + self.relationship_nonce + self.operational_root
                + lp(self.policy) + self.not_before.to_bytes(8, 'little')
                + self.not_after.to_bytes(8, 'little'))


def issue_identity(store, secret, *, authority_root, issuer_path, credential_ref,
                   operational_root, policy, not_before, not_after, relationship_nonce=None):
    if type(store) is not Store:
        raise TypeError('one-use Store required')
    secret = raw(secret, 'secret')
    cert = Certificate(authority_root, ots.public_key(secret, store.b), issuer_path,
                       credential_ref, secrets.token_bytes(32) if relationship_nonce is None
                       else relationship_nonce, operational_root, policy, not_before,
                       not_after, b'', store.b)
    if not membership(cert.authority_root, cert.issuer_public_key, ISSUER_POLICY,
                      cert.issuer_path, cert.b):
        raise ValueError('issuer is not in trusted authority tree')
    return replace(cert, signature=store.sign_once(secret, cert.message()))


def verify_identity(cert, *, trusted_authority_root, expected_credential_ref,
                    expected_operational_root, expected_policy, expected_relationship_nonce, now, b=4):
    try:
        ots.params(b)
        if type(cert) is not Certificate or cert.b != b:
            return False
        if cert.authority_root != raw(trusted_authority_root, 'trusted authority', 32):
            return False
        if cert.credential_ref != raw(expected_credential_ref, 'expected credential'):
            return False
        if cert.operational_root != raw(expected_operational_root, 'expected operational root', 32):
            return False
        if cert.policy != raw(expected_policy, 'expected policy'):
            return False
        if cert.relationship_nonce != raw(expected_relationship_nonce, 'expected nonce', 32):
            return False
        if not cert.not_before <= _timestamp(now) < cert.not_after:
            return False
        return (membership(cert.authority_root, cert.issuer_public_key, ISSUER_POLICY, cert.issuer_path, b)
                and ots.verify(cert.issuer_public_key, cert.message(), cert.signature, b))
    except (TypeError, ValueError, OverflowError):
        return False
