"""Application-level one-use and first-seen state controls for SLVS suites.

SQLite provides crash-atomic local state, not tamper-resistant storage or a
consensus covenant. No secret key is stored. A rollback or copied database can
violate the one-use rule; hardware-backed monotonic storage is still required.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import sqlite3
import seedlock as v

class OneUseError(ValueError): pass
class ConflictError(ValueError): pass
class StateTransactionError(RuntimeError): pass


def _snapshot_bytes(value, label):
    """Copy supported buffers once; never call an arbitrary object's __bytes__."""
    if type(value) not in (bytes, bytearray, memoryview):
        raise TypeError(label+' must be bytes, bytearray or memoryview')
    return bytes(value)


def _snapshot_path(path):
    if type(path) not in (tuple, list):
        raise TypeError('Merkle path must be a tuple or list')
    items=tuple(path)
    if len(items)>32:
        raise ValueError('unsupported Merkle depth')
    result=[]
    for item in items:
        if type(item) not in (tuple, list):
            raise TypeError('Merkle path entries must be pairs')
        pair=tuple(item)
        if len(pair)!=2:
            raise ValueError('Merkle path entries must be pairs')
        bit,sibling=pair
        if type(bit) is not int or bit not in (0,1):
            raise ValueError('Merkle direction must be integer zero or one')
        sibling=_snapshot_bytes(sibling,'Merkle sibling')
        if len(sibling)!=64:
            raise ValueError('Merkle sibling width')
        result.append((bit,sibling))
    return tuple(result)


def _snapshot_transition(t):
    if type(t) is not Transition:
        raise TypeError('expected a Transition')
    # The frozen dataclass is only shallowly immutable. Both verification and
    # persistence must use these same owned byte strings, never the source t.
    return Transition(
        *(_snapshot_bytes(getattr(t,name),name) for name in
          ('asset','prior','root','pk','policy','next_root','action')),
        _snapshot_path(t.path),
        _snapshot_bytes(t.signature,'signature'),
        _snapshot_bytes(t.next_ref,'successor reference'))

class StateStore:
    def __init__(self,path,*,suite=v):
        self.suite=suite
        self.db=sqlite3.connect(path,timeout=30,isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS consumed (pk BLOB PRIMARY KEY, message_digest BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS assets (asset BLOB PRIMARY KEY, ref BLOB NOT NULL, root BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS accepted (asset BLOB NOT NULL, prior BLOB NOT NULL, next_ref BLOB NOT NULL,
            next_root BLOB NOT NULL, message_digest BLOB NOT NULL, PRIMARY KEY(asset,prior));
        ''')
    def close(self):self.db.close()
    def _require_autocommit(self):
        # Otherwise INSERT can join a caller's transaction and release a
        # signature whose reservation is subsequently rolled back.
        if self.db.in_transaction or self.db.isolation_level is not None:
            raise StateTransactionError('state operations require an idle autocommit connection')
    def sign_once(self,k,message):
        k=_snapshot_bytes(k,'signing key')
        message=_snapshot_bytes(message,'message')
        pk=self.suite.public_key(k);digest=hashlib.sha256(message).digest()
        self._require_autocommit()
        try:
            # Commit BEFORE computing/releasing the signature. Even a failed
            # signing attempt burns the key. No exception can roll it back.
            self.db.execute('INSERT INTO consumed VALUES (?,?)',(pk,digest))
        except sqlite3.IntegrityError as e:raise OneUseError('key already consumed') from e
        return self.suite.sign(k,message)
    def register_asset(self,asset,ref,root):
        asset=_snapshot_bytes(asset,'asset')
        ref=_snapshot_bytes(ref,'reference')
        root=_snapshot_bytes(root,'root')
        if not asset or not ref or len(root)!=self.suite.PK_BYTES:raise ValueError('invalid initial state')
        self.db.execute('INSERT INTO assets VALUES (?,?,?)',(asset,ref,root))
    def accept(self,t):
        """t.action and next_ref MUST be reconstructed from the observed event.
        The observed reference is local application metadata, not Script introspection.
        The calling application must also enforce its independent policy semantics.
        A supplied next_ref is NOT authenticated by this method. It must come
        from the caller's trusted event adapter, not an untrusted relay envelope.
        """
        self._require_autocommit()
        t=_snapshot_transition(t)
        if not t.asset or not t.prior:raise ValueError('invalid transition context')
        if not t.next_ref or t.next_ref==t.prior:raise ValueError('invalid successor reference')
        msg=self.suite.transition_message(t.asset,t.prior,t.root,t.pk,t.policy,t.next_root,t.action)
        if not self.suite.membership(t.root,t.pk,t.policy,t.path) or not self.suite.verify(t.pk,msg,t.signature):
            raise ValueError('invalid transition authorisation')
        d=hashlib.sha256(msg).digest()
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old=self.db.execute('SELECT next_ref,next_root,message_digest FROM accepted WHERE asset=? AND prior=?',(t.asset,t.prior)).fetchone()
            if old is not None:
                if old==(t.next_ref,t.next_root,d):self.db.execute('COMMIT');return False
                raise ConflictError('conflicting transition already accepted')
            current=self.db.execute('SELECT ref,root FROM assets WHERE asset=?',(t.asset,)).fetchone()
            if current!=(t.prior,t.root):raise ConflictError('unknown or superseded state')
            if self.db.execute('SELECT 1 FROM accepted WHERE asset=? AND (prior=? OR next_ref=?)',(t.asset,t.next_ref,t.next_ref)).fetchone():raise ConflictError('successor reference already used')
            self.db.execute('INSERT INTO accepted VALUES (?,?,?,?,?)',(t.asset,t.prior,t.next_ref,t.next_root,d))
            self.db.execute('UPDATE assets SET ref=?,root=? WHERE asset=?',(t.next_ref,t.next_root,t.asset))
            self.db.execute('COMMIT');return True
        except BaseException:
            self.db.execute('ROLLBACK');raise

@dataclass(frozen=True)
class Transition:
    asset:bytes
    prior:bytes
    root:bytes
    pk:bytes
    policy:bytes
    next_root:bytes
    action:bytes
    path:tuple
    signature:bytes
    next_ref:bytes
