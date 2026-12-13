"""Private deterministic hierarchies and durable one-use signing for HS1.

This is a private-key hierarchy, not an extended-public-key/watch-only scheme.
The application assigns a distinct scope/path to every operational key, including
keys used for alternative off-chain transactions. ``scope_for`` frames network,
contract, output and purpose independently; path components identify the private
branches and key allocation within that scope. No scope or master fingerprint is
automatically published with a signature.

The caller must supply a high-entropy master seed. Checking its byte length
does not establish its entropy, and a human password is not a substitute.

Derivation version 1 uses HMAC-SHA256. Its fixed-width master HMAC key is
SHA256(D_SEED || uint32be(len(master_seed)) || master_seed), avoiding HMAC's
trailing-zero and long-key-normalisation aliases for variable-length seeds.
The root message is D_ROOT || byte(b) ||
uint32be(len(scope)) || scope. Each child uses its parent's secret HMAC output
as its HMAC key and D_CHILD || byte(depth) || uint32be(index) as its message.
Chain seed i is HMAC(child, D_CHAIN || uint16be(i)). Distinct chains therefore
use distinct PRF inputs; they are not successive states of one shared hash
chain. This adds a conditional HMAC pseudorandomness assumption to HS1's hash
assumptions. It neither establishes a concrete quantum-security bound nor
changes the existing HS1 public-key/signature wire format.

Wallet commits a key's consumption BEFORE computing a signature, then persists
the exact signature BEFORE returning it. A failed or interrupted signing attempt
can burn a key. ``sign_once`` never retries a consumed key; ``recover_signature``
only reads and verifies the exact stored signature for the exact stored message.
Restoring a seed alone does not recover consumption history. Restoring/cloning
the database, copying the secret hierarchy, or using derive_key/sign directly
can bypass these local protections. Deployment needs a single authoritative
state history and separate rollback/cloning controls. Python does not provide
guaranteed secret-memory erasure here.
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
import sqlite3

import hashsync_ots as ots
from hashsync_ots_state import OneUseError


D_SCOPE = b"HashSync-HD-v1/scope\x00"
D_SEED = b"HashSync-HD-v1/seed\x00"
D_ROOT = b"HashSync-HD-v1/root\x00"
D_CHILD = b"HashSync-HD-v1/child\x00"
D_CHAIN = b"HashSync-HD-v1/chain\x00"
D_BIND = b"HashSync-HD-v1/database\x00"
MAX_PATH_DEPTH = 32
MAX_SCOPE_BYTES = 4096
MAX_SCOPE_FIELD_BYTES = 1000
MAX_SEED_BYTES = 1024
_MAX_INDEX = (1 << 32) - 1


class WalletStateError(ValueError):
    """The database context or stored signing state does not match the wallet."""


class NoStoredSignature(WalletStateError):
    """No completed signature is available; a reserved key remains consumed."""


def _bytes(value, label):
    if type(value) not in (bytes, bytearray, memoryview):
        raise TypeError(label + " must be bytes, bytearray or memoryview")
    return bytes(value)


def _scope(value):
    result = _bytes(value, "scope")
    if not 1 <= len(result) <= MAX_SCOPE_BYTES:
        raise ValueError("scope must contain 1..4096 bytes")
    return result


def scope_for(*, network, contract, output, purpose=b"spend"):
    """Frame four nonempty private context fields, each at most 1,000 bytes.

    ``output`` identifies the output/allocation context; callers should use its
    canonical identifier, not a display label that can accidentally be reused.
    This scope is key-derivation context, not native transaction-output binding.
    """
    result = bytearray(D_SCOPE)
    for label, value in (("network", network), ("contract", contract),
                         ("output", output), ("purpose", purpose)):
        field = _bytes(value, label)
        if not 1 <= len(field) <= MAX_SCOPE_FIELD_BYTES:
            raise ValueError(label + " must contain 1..1000 bytes")
        result += len(field).to_bytes(4, "big") + field
    return _scope(result)


def _path(value, *, prefix=False):
    if type(value) is not tuple:
        raise TypeError("path must be a tuple of uint32 integers")
    maximum = MAX_PATH_DEPTH - 1 if prefix else MAX_PATH_DEPTH
    minimum = 0 if prefix else 1
    if not minimum <= len(value) <= maximum:
        raise ValueError("invalid path depth")
    if any(type(index) is not int or not 0 <= index <= _MAX_INDEX for index in value):
        raise ValueError("path components must be uint32 integers")
    return value


def _path_bytes(path):
    return bytes([len(path)]) + b"".join(index.to_bytes(4, "big") for index in path)


def _mac(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()


def _root(master_seed, scope, b):
    ots.params(b)
    seed = _bytes(master_seed, "master seed")
    if not 32 <= len(seed) <= MAX_SEED_BYTES:
        raise ValueError("master seed must contain 32..1024 bytes")
    scope = _scope(scope)
    master_key = hashlib.sha256(D_SEED + len(seed).to_bytes(4, "big") + seed).digest()
    return _mac(master_key, D_ROOT + bytes([b]) + len(scope).to_bytes(4, "big") + scope)


def _derive(root, path, b):
    child = root
    for depth, index in enumerate(path, 1):
        child = _mac(child, D_CHILD + bytes([depth]) + index.to_bytes(4, "big"))
    secret = b"".join(_mac(child, D_CHAIN + index.to_bytes(2, "big"))
                      for index in range(ots.params(b).L))
    return secret, ots.public_key(secret, b)


def derive_key(master_seed, path, *, scope, b=4):
    """Return deterministic (HS1 secret, public_key) for one private path.

    The same master seed, scope, profile and path reproduce the same key. This
    pure function DOES NOT enforce one-use. Use Wallet for signing state.
    """
    path = _path(path)
    return _derive(_root(master_seed, scope, b), path, b)


class Wallet:
    """One private scope/profile bound to one local SQLite consumption history.

    ``allocate(prefix)`` returns a fresh path reserved for future signing.
    ``sign_once(path, message)`` can also reserve a previously unallocated path.
    Concurrent connections to the same database serialize allocation/consumption.
    Returned public keys, signatures and paths contain no master secret.

    The database stores the private context, public keys, exact signed messages
    and signatures. It does not store the master seed or derived signing seeds.
    A database is private wallet state: identity-certificate messages may contain
    private information even though operational signatures are public objects.
    """

    def __init__(self, database, master_seed, scope, b=4):
        ots.params(b)
        self._scope = _scope(scope)
        self._b = b
        self._root_key = _root(master_seed, self._scope, b)
        self._fingerprint = _mac(self._root_key, D_BIND)
        if not isinstance(database, (str, Path)):
            raise TypeError("database must be a filename, Path or ':memory:'")
        self.db = sqlite3.connect(str(database), timeout=30, isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS hs1_wallet_meta (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    version INTEGER NOT NULL,
                    fingerprint BLOB NOT NULL,
                    scope BLOB NOT NULL,
                    profile INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS hs1_wallet_paths (
                    path BLOB PRIMARY KEY,
                    pk BLOB NOT NULL UNIQUE,
                    state TEXT NOT NULL CHECK(state IN ('allocated','reserved','signed')),
                    message BLOB,
                    signature BLOB,
                    CHECK((state='allocated' AND message IS NULL AND signature IS NULL)
                       OR (state='reserved' AND message IS NOT NULL AND signature IS NULL)
                       OR (state='signed' AND message IS NOT NULL AND signature IS NOT NULL))
                );
                CREATE TABLE IF NOT EXISTS hs1_wallet_counters (
                    prefix BLOB PRIMARY KEY,
                    next_index INTEGER NOT NULL CHECK(next_index>=0 AND next_index<=4294967296)
                );
            """)
            self.db.execute("BEGIN IMMEDIATE")
            expected = (1, self._fingerprint, self._scope, self._b)
            actual = self.db.execute(
                "SELECT version,fingerprint,scope,profile FROM hs1_wallet_meta WHERE singleton=1"
            ).fetchone()
            if actual is None:
                self.db.execute("INSERT INTO hs1_wallet_meta VALUES (1,?,?,?,?)", expected)
            elif actual != expected:
                raise WalletStateError("database belongs to a different seed, scope, profile or version")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            self.db.close()
            raise

    @property
    def b(self):
        return self._b

    @property
    def scope(self):
        return self._scope

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _idle(self):
        if self.db.in_transaction or self.db.isolation_level is not None:
            raise WalletStateError("idle autocommit connection required")

    def public_key(self, path):
        """Derive a public key without allocating or consuming its path."""
        return _derive(self._root_key, _path(path), self._b)[1]

    def allocate(self, prefix=()):
        """Atomically allocate the next unoccupied uint32 child of ``prefix``.

        Allocation is durable but does not yet consume the signing key. Signing
        an allocated path once changes it permanently to reserved/signed.
        """
        prefix = _path(prefix, prefix=True)
        encoded_prefix = _path_bytes(prefix)
        self._idle()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT next_index FROM hs1_wallet_counters WHERE prefix=?",
                                  (encoded_prefix,)).fetchone()
            index = 0 if row is None else row[0]
            while index <= _MAX_INDEX:
                path = prefix + (index,)
                if self.db.execute("SELECT 1 FROM hs1_wallet_paths WHERE path=?",
                                   (_path_bytes(path),)).fetchone() is None:
                    break
                index += 1
            else:
                raise WalletStateError("path allocation exhausted")
            public = self.public_key(path)
            self.db.execute("INSERT INTO hs1_wallet_paths VALUES (?,?,'allocated',NULL,NULL)",
                            (_path_bytes(path), public))
            self.db.execute("INSERT INTO hs1_wallet_counters VALUES (?,?) "
                            "ON CONFLICT(prefix) DO UPDATE SET next_index=excluded.next_index",
                            (encoded_prefix, index + 1))
            self.db.execute("COMMIT")
            return path
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def status(self, path):
        """Return None, 'allocated', 'reserved' or 'signed' for a private path."""
        self._idle()
        row = self.db.execute("SELECT state FROM hs1_wallet_paths WHERE path=?",
                              (_path_bytes(_path(path)),)).fetchone()
        return None if row is None else row[0]

    def _reserve(self, path, public, message):
        self._idle()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT pk,state FROM hs1_wallet_paths WHERE path=?",
                                  (path,)).fetchone()
            if row is None:
                self.db.execute("INSERT INTO hs1_wallet_paths VALUES (?,?,'reserved',?,NULL)",
                                (path, public, message))
            else:
                if row[0] != public:
                    raise WalletStateError("stored public key does not match private hierarchy")
                if row[1] != "allocated":
                    raise OneUseError("path already consumed; recover a stored signature instead")
                self.db.execute("UPDATE hs1_wallet_paths SET state='reserved',message=? WHERE path=?",
                                (message, path))
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def _persist_signature(self, path, public, message, signature):
        self._idle()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            count = self.db.execute(
                "UPDATE hs1_wallet_paths SET state='signed',signature=? "
                "WHERE path=? AND pk=? AND state='reserved' AND message=? AND signature IS NULL",
                (signature, path, public, message),
            ).rowcount
            if count != 1:
                raise WalletStateError("consumption reservation changed before signature persistence")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def sign_once(self, path, message):
        """Consume one key, persist one signature, then return that signature.

        A repeat call always raises OneUseError, even for identical message
        bytes. Use recover_signature for an exact saved retransmission.
        """
        self._idle()
        path = _path(path)
        message = _bytes(message, "message")
        if len(message) >= 1 << 64:
            raise ValueError("message length does not fit uint64")
        secret, public = _derive(self._root_key, path, self._b)
        encoded_path = _path_bytes(path)
        self._reserve(encoded_path, public, message)
        signature = ots.sign(secret, message, self._b)
        if type(signature) is not bytes or not ots.verify(public, message, signature, self._b):
            raise WalletStateError("signing failed verification; the key remains consumed")
        self._persist_signature(encoded_path, public, message, signature)
        return signature

    def recover_signature(self, path, message):
        """Return the exact stored signature for the exact message; never sign."""
        self._idle()
        path = _path(path)
        message = _bytes(message, "message")
        row = self.db.execute("SELECT pk,state,message,signature FROM hs1_wallet_paths WHERE path=?",
                              (_path_bytes(path),)).fetchone()
        if row is None or row[1] != "signed":
            raise NoStoredSignature("no completed signature; a reserved key must not be retried")
        public, _, stored_message, signature = row
        if stored_message != message:
            raise OneUseError("stored signature belongs to a different message")
        if public != self.public_key(path) or not ots.verify(public, message, signature, self._b):
            raise WalletStateError("stored signature or public key failed verification")
        return bytes(signature)
