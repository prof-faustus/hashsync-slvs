"""Reference authority-owned HS1 allocation, binding and one-use signing.

This is a software reference core, not a deployed protected signer. A trusted
transport must authenticate a client and supply its ``principal``; accepting a
principal byte string from an untrusted request does not authenticate anyone.
There is no network listener, hardware custody or rollback-resistant storage in
this module. Restoring/copying this authority's database, secret or execution
remains outside its guarantees. A client-facing adapter should expose only the
public descriptor/result API, never this object's internal state.

The reference authority owns allocation and the actual signature computation.
It reserves a key durably before computing, verifies and persists the result
before release, and never resumes a reserved computation. Recovery reads the
exact saved bytes. Owner keys require an immutable native-output binding;
oracle keys require one immutable event/outcome message. No generic signing
route bypasses those checks. Identity-issuer keys are not supported here yet.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3

import hashsync_application as app
import hashsync_native as native
import hashsync_ots as ots
from hashsync_ots_state import OneUseError
import hashsync_policy as policy
import hashsync_wallet as hierarchy


MAX_PRINCIPAL_BYTES = 256
MAX_ATTEMPT_BYTES = 128
MAX_CONTEXT_BYTES = 4096
MAX_MESSAGE_BYTES = policy.MAX_MESSAGE_BYTES
HANDLE_BYTES = 32
D_ROOT = b"HashSync-Authority-v1/root\x00"
D_DATABASE = b"HashSync-Authority-v1/database\x00"
_MAX_INDEX = (1 << 32) - 1


class AuthorityError(ValueError):
    """Authority state or operation is invalid."""


class AccessDenied(AuthorityError):
    """The trusted principal does not own the requested handle."""


class BindingError(AuthorityError):
    """Immutable role/output/message binding would be violated."""


class ConsumedKey(OneUseError):
    """A fresh signature cannot be computed with this key again."""


class NoStoredSignature(AuthorityError):
    """No completed exact result is available for recovery."""


def _bytes(value, label, *, maximum=None, width=None, nonempty=False):
    if type(value) not in (bytes, bytearray, memoryview):
        raise TypeError(label + " must be bytes-like")
    size = value.nbytes if type(value) is memoryview else len(value)
    if maximum is not None and size > maximum:
        raise ValueError(label + " exceeds size limit")
    if width is not None and size != width:
        raise ValueError(label + " has invalid length")
    if nonempty and not size:
        raise ValueError(label + " must be nonempty")
    return bytes(value)


def _principal(value):
    return _bytes(value, "authenticated principal", maximum=MAX_PRINCIPAL_BYTES,
                  nonempty=True)


def _handle(value):
    return _bytes(value, "key handle", width=HANDLE_BYTES)


def _attempt(value):
    return _bytes(value, "attempt identifier", maximum=MAX_ATTEMPT_BYTES, nonempty=True)


def _decode_path(value):
    if type(value) is not bytes or not value or len(value) != 1 + 4 * value[0]:
        raise AuthorityError("invalid stored derivation path")
    result = tuple(int.from_bytes(value[i:i + 4], "big")
                   for i in range(1, len(value), 4))
    return hierarchy._path(result)


@dataclass(frozen=True, slots=True)
class KeyDescriptor:
    handle: bytes
    public_key: bytes
    b: int
    role: str
    context: bytes


def _native_binding(coin):
    """Snapshot canonical native metadata; does not prove actual UTXO funding."""
    if type(coin) is not native.NativeCoin:
        raise TypeError("NativeCoin required")
    canonical_policy = policy.decode(policy.encode(coin.policy))
    point = app.OutPoint(coin.outpoint.txid, coin.outpoint.index)
    copied = native.NativeCoin(point, coin.value, canonical_policy, coin.network)
    encoded = policy.encode(canonical_policy)
    binding = (b"N" + copied.network + point.encode() + copied.value.to_bytes(8, "little")
               + len(encoded).to_bytes(4, "little") + encoded)
    return binding, copied


def _bound_coin(binding):
    if type(binding) is not bytes or len(binding) < 81 or binding[:1] != b"N":
        raise BindingError("owner has no valid native binding")
    size = int.from_bytes(binding[77:81], "little")
    if size != len(binding) - 81 or size > policy.MAX_POLICY_BYTES:
        raise BindingError("invalid stored native policy frame")
    point = app.OutPoint(binding[33:65], int.from_bytes(binding[65:69], "little"))
    result = native.NativeCoin(point, int.from_bytes(binding[69:77], "little"),
                               policy.decode(binding[81:]), binding[1:33])
    if _native_binding(result)[0] != binding:
        raise BindingError("noncanonical stored native binding")
    return result


class ReferenceAuthority:
    """Single-profile software reference authority, with one shared SQLite history.

    Construct this object only inside the intended authority boundary. The seed
    parameter is authority provisioning, not a client API. Seed entropy and the
    absence of other copies are deployment obligations. SQLite and Python do
    not themselves prevent administrator rollback or secret/process cloning.
    """

    def __init__(self, database, master_seed, b=4):
        ots.params(b)
        self._b = b
        self._root = hierarchy._root(master_seed, D_ROOT, b)
        self._pid = os.getpid()
        self._closed = False
        fingerprint = hmac.new(self._root, D_DATABASE, hashlib.sha256).digest()
        if not isinstance(database, (str, Path)):
            raise TypeError("database must be a persistent filename or Path")
        filename = str(database)
        if not filename or filename == ":memory:" or filename.startswith("file:"):
            raise ValueError("authority requires a persistent filesystem database")
        self.db = sqlite3.connect(filename, timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("BEGIN IMMEDIATE")
            for statement in (
                """CREATE TABLE IF NOT EXISTS hs1_authority_meta (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    version INTEGER NOT NULL, fingerprint BLOB NOT NULL,
                    profile INTEGER NOT NULL)""",
                """CREATE TABLE IF NOT EXISTS hs1_authority_keys (
                    handle BLOB PRIMARY KEY CHECK(length(handle)=32),
                    pk BLOB NOT NULL UNIQUE CHECK(length(pk)=32),
                    principal BLOB NOT NULL, scope BLOB NOT NULL,
                    path BLOB NOT NULL, role TEXT NOT NULL CHECK(role IN ('owner','oracle')),
                    context BLOB NOT NULL, binding BLOB,
                    state TEXT NOT NULL CHECK(state IN ('allocated','reserved','signed','burned')),
                    attempt BLOB, message BLOB, reservation BLOB, signature BLOB,
                    UNIQUE(scope,path), UNIQUE(principal,attempt),
                    CHECK((state='allocated' AND attempt IS NULL AND message IS NULL
                           AND reservation IS NULL AND signature IS NULL)
                       OR (state IN ('reserved','burned') AND attempt IS NOT NULL
                           AND message IS NOT NULL AND reservation IS NOT NULL
                           AND signature IS NULL AND binding IS NOT NULL)
                       OR (state='signed' AND attempt IS NOT NULL AND message IS NOT NULL
                           AND reservation IS NOT NULL AND signature IS NOT NULL
                           AND binding IS NOT NULL)))""",
                """CREATE TABLE IF NOT EXISTS hs1_authority_counters (
                    scope BLOB NOT NULL, prefix BLOB NOT NULL,
                    next_index INTEGER NOT NULL CHECK(next_index>=0 AND next_index<=4294967296),
                    PRIMARY KEY(scope,prefix))""",
                """CREATE TABLE IF NOT EXISTS hs1_authority_roles (
                    pk BLOB PRIMARY KEY CHECK(length(pk)=32), profile INTEGER NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('owner','oracle')), binding BLOB NOT NULL)""",
            ):
                self.db.execute(statement)
            row = self.db.execute("SELECT version,fingerprint,profile FROM hs1_authority_meta "
                                  "WHERE singleton=1").fetchone()
            expected = (1, fingerprint, b)
            if row is None:
                if self.db.execute("SELECT 1 FROM hs1_authority_keys LIMIT 1").fetchone():
                    raise AuthorityError("unbound authority history")
                self.db.execute("INSERT INTO hs1_authority_meta VALUES (1,?,?,?)", expected)
            elif tuple(row) != expected:
                raise AuthorityError("authority database belongs to another seed/profile/version")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            self.db.close()
            raise

    @property
    def b(self):
        return self._b

    def close(self):
        if not self._closed:
            self.db.close()
            self._closed = True

    def __enter__(self):
        self._idle()
        return self

    def __exit__(self, *_):
        self.close()

    def _idle(self):
        if self._closed or self._pid != os.getpid():
            raise AuthorityError("closed or process-inherited authority connection")
        if self.db.in_transaction or self.db.isolation_level is not None:
            raise AuthorityError("idle autocommit authority connection required")

    def _row(self, principal, handle):
        row = self.db.execute("SELECT * FROM hs1_authority_keys WHERE handle=? AND principal=?",
                              (handle, principal)).fetchone()
        if row is None:
            raise AccessDenied("unknown or unauthorised key handle")
        return row

    def _descriptor(self, row):
        return KeyDescriptor(bytes(row["handle"]), bytes(row["pk"]), self._b,
                             row["role"], bytes(row["context"]))

    def _derive(self, scope, path):
        return hierarchy.derive_key(self._root, path, scope=scope, b=self._b)

    def allocate(self, principal, *, scope, prefix=(), role="owner", context):
        principal = _principal(principal)
        scope = _bytes(scope, "scope", maximum=hierarchy.MAX_SCOPE_BYTES, nonempty=True)
        context = _bytes(context, "allocation context", maximum=MAX_CONTEXT_BYTES, nonempty=True)
        prefix = hierarchy._path(prefix, prefix=True)
        if type(role) is not str or role not in ("owner", "oracle"):
            raise ValueError("only owner and oracle roles are supported")
        encoded_prefix = hierarchy._path_bytes(prefix)
        self._idle()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT next_index FROM hs1_authority_counters "
                                  "WHERE scope=? AND prefix=?", (scope, encoded_prefix)).fetchone()
            index = 0 if row is None else row[0]
            while index <= _MAX_INDEX:
                path = hierarchy._path_bytes(prefix + (index,))
                if self.db.execute("SELECT 1 FROM hs1_authority_keys WHERE scope=? AND path=?",
                                   (scope, path)).fetchone() is None:
                    break
                index += 1
            else:
                raise AuthorityError("key allocation exhausted")
            _, public = self._derive(scope, prefix + (index,))
            if self.db.execute("SELECT 1 FROM hs1_authority_roles WHERE pk=?", (public,)).fetchone():
                raise BindingError("derived key already has a recorded policy role")
            handle = secrets.token_bytes(HANDLE_BYTES)
            self.db.execute("""INSERT INTO hs1_authority_keys
                (handle,pk,principal,scope,path,role,context,state)
                VALUES (?,?,?,?,?,?,?,'allocated')""",
                (handle, public, principal, scope, path, role, context))
            self.db.execute("""INSERT INTO hs1_authority_counters VALUES (?,?,?)
                ON CONFLICT(scope,prefix) DO UPDATE SET next_index=excluded.next_index""",
                (scope, encoded_prefix, index + 1))
            self.db.execute("COMMIT")
            return KeyDescriptor(handle, public, self._b, role, context)
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def describe(self, principal, handle):
        principal, handle = _principal(principal), _handle(handle)
        self._idle()
        return self._descriptor(self._row(principal, handle))

    def status(self, principal, handle):
        principal, handle = _principal(principal), _handle(handle)
        self._idle()
        return self._row(principal, handle)["state"]

    def _claim(self, public, b, role, binding, *, claim_handle):
        """Check known roles; write only the selected authorised handle's claim.

        A policy can mention another principal's public key. That observation
        does not authorise fixing its funding/attestation context. Each key's
        principal binds it independently, including in a joint policy. Unknown
        external keys likewise acquire no authoritative reservation here.
        """
        own = self.db.execute("SELECT handle,role,binding FROM hs1_authority_keys WHERE pk=?",
                              (public,)).fetchone()
        if own is not None and (b != self._b or own["role"] != role
                                or own["binding"] not in (None, binding)):
            raise BindingError("policy conflicts with authority key role/context")
        old = self.db.execute("SELECT profile,role,binding FROM hs1_authority_roles WHERE pk=?",
                              (public,)).fetchone()
        value = (b, role, binding)
        if old is not None and tuple(old) != value:
            raise BindingError("public key already bound to a different role/output/attestation")
        if own is None or own["handle"] != claim_handle:
            return
        if old is None:
            self.db.execute("INSERT INTO hs1_authority_roles VALUES (?,?,?,?)", (public,) + value)

    def _set_binding(self, row, binding):
        if row["binding"] is not None:
            if row["binding"] != binding:
                raise BindingError("key binding is immutable")
            return
        if row["state"] != "allocated":
            raise ConsumedKey("consumed key cannot receive a new binding")
        self.db.execute("UPDATE hs1_authority_keys SET binding=? WHERE handle=? AND binding IS NULL",
                        (binding, row["handle"]))

    def bind_native(self, principal, handle, coin, *, observed_locking_script):
        principal, handle = _principal(principal), _handle(handle)
        binding, coin = _native_binding(coin)
        observed = _bytes(observed_locking_script, "observed locking script",
                          maximum=app.MAX_SCRIPT_BYTES)
        if coin.locking_script() != observed:
            raise BindingError("observed script differs from native owner policy")
        self._idle()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self._row(principal, handle)
            if row["role"] != "owner":
                raise BindingError("native signing requires owner role")
            leaves = policy.ordered_leaves(coin.policy)
            if not any(type(leaf) is policy.Key and leaf.public_key == row["pk"]
                       and leaf.b == self._b for leaf in leaves):
                raise BindingError("allocated key is not an owner of this policy")
            self._set_binding(row, binding)
            for leaf in leaves:
                if type(leaf) is policy.Key:
                    self._claim(leaf.public_key, leaf.b, "owner", binding,
                                claim_handle=row["handle"])
                elif type(leaf) is policy.Oracle:
                    self._claim(leaf.public_key, leaf.b, "oracle",
                                b"O" + policy.oracle_message(leaf.event, leaf.outcome),
                                claim_handle=row["handle"])
            self.db.execute("COMMIT")
            return self._descriptor(row)
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def bind_oracle(self, principal, handle, event, outcome):
        principal, handle = _principal(principal), _handle(handle)
        binding = b"O" + policy.oracle_message(event, outcome)
        self._idle()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self._row(principal, handle)
            if row["role"] != "oracle":
                raise BindingError("oracle attestation requires oracle role")
            self._set_binding(row, binding)
            self._claim(row["pk"], self._b, "oracle", binding, claim_handle=row["handle"])
            self.db.execute("COMMIT")
            return self._descriptor(row)
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def _preflight(self, row, message):
        binding = row["binding"]
        if row["role"] == "oracle":
            if binding is None or binding[:1] != b"O" or binding[1:] != message:
                raise BindingError("message differs from fixed oracle attestation")
            return
        if row["role"] != "owner":
            raise BindingError("unsupported signing role")
        coin = _bound_coin(binding)
        prefix = native.D_NATIVE + coin.network + policy.policy_id(coin.policy)
        if len(message) != native.MESSAGE_BYTES or message[:len(prefix)] != prefix:
            raise BindingError("native envelope differs from fixed network/policy")
        preimage = message[len(prefix):]
        if preimage[68:104] != coin.outpoint.encode():
            raise BindingError("native envelope spends a different owner output")
        if preimage[175:183] != coin.value.to_bytes(8, "little"):
            raise BindingError("native envelope has a different input amount")
        native.helper_signatures(preimage)

    def _reserve(self, principal, handle, message, attempt):
        self._idle()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self._row(principal, handle)
            if row["state"] != "allocated":
                raise ConsumedKey("key already consumed; recover an exact saved result instead")
            self._preflight(row, message)
            if self.db.execute("SELECT 1 FROM hs1_authority_keys WHERE principal=? AND attempt=?",
                               (principal, attempt)).fetchone():
                raise AuthorityError("attempt identifier already assigned to another key/request")
            reservation = secrets.token_bytes(32)
            count = self.db.execute("""UPDATE hs1_authority_keys
                SET state='reserved',attempt=?,message=?,reservation=?
                WHERE handle=? AND principal=? AND state='allocated'""",
                (attempt, message, reservation, handle, principal)).rowcount
            if count != 1:
                raise AuthorityError("reservation did not consume exactly one key")
            self.db.execute("COMMIT")
            return row, reservation
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def _persist_signature(self, row, message, attempt, reservation, signature):
        self._idle()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            count = self.db.execute("""UPDATE hs1_authority_keys SET state='signed',signature=?
                WHERE handle=? AND principal=? AND pk=? AND role=? AND scope=? AND path=?
                AND context=? AND binding=?
                AND state='reserved' AND attempt=? AND message=? AND reservation=?
                AND signature IS NULL""",
                (signature, row["handle"], row["principal"], row["pk"],
                 row["role"], row["scope"], row["path"], row["context"],
                 row["binding"], attempt, message, reservation)).rowcount
            if count != 1:
                raise AuthorityError("reservation changed; signature cannot be released")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def _burn_failed(self, row, message, attempt, reservation):
        self._idle()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("""UPDATE hs1_authority_keys SET state='burned'
                WHERE handle=? AND principal=? AND state='reserved' AND message=?
                AND attempt=? AND reservation=? AND signature IS NULL""",
                (row["handle"], row["principal"], message, attempt, reservation))
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def _release_signature(self, row, message, attempt):
        return self.recover_signature(row["principal"], row["handle"], message, attempt)

    def sign_once(self, principal, handle, message, attempt_id):
        principal, handle = _principal(principal), _handle(handle)
        message = _bytes(message, "message", maximum=MAX_MESSAGE_BYTES)
        attempt = _attempt(attempt_id)
        # If this call raises after a reservation committed, no signing starts.
        # Reopening may observe reserved, but must never resume its computation.
        row, reservation = self._reserve(principal, handle, message, attempt)
        try:
            secret, public = self._derive(row["scope"], _decode_path(row["path"]))
            if public != row["pk"]:
                raise AuthorityError("derived public key differs from recorded key")
            signature = ots.sign(secret, message, self._b)
            if type(signature) is not bytes or not ots.verify(public, message, signature, self._b):
                raise AuthorityError("signature failed verification; key remains consumed")
            self._persist_signature(row, message, attempt, reservation, signature)
            return self._release_signature(row, message, attempt)
        except BaseException:
            try:
                self._burn_failed(row, message, attempt, reservation)
            except BaseException:
                # A storage outage can leave the durable state reserved. It is
                # still consumed, and no failure path returns a fresh signature.
                pass
            raise

    def sign_native(self, principal, handle, transaction, input_index, coin, attempt_id):
        principal, handle = _principal(principal), _handle(handle)
        binding, coin = _native_binding(coin)
        self._idle()
        row = self._row(principal, handle)
        if row["role"] != "owner" or row["binding"] != binding:
            raise BindingError("transaction coin differs from the fixed owner binding")
        if type(transaction) is not app.Transaction:
            raise TypeError("Transaction required")
        # Snapshot canonical transaction bytes before deriving the signed message.
        transaction = app.parse_transaction(transaction.serialize())
        message = native.native_spend_message(transaction, input_index, coin)
        return self.sign_once(principal, handle, message, attempt_id)

    def recover_signature(self, principal, handle, message, attempt_id):
        principal, handle = _principal(principal), _handle(handle)
        message = _bytes(message, "message", maximum=MAX_MESSAGE_BYTES)
        attempt = _attempt(attempt_id)
        self._idle()
        row = self._row(principal, handle)
        if row["state"] != "signed":
            raise NoStoredSignature("no completed result; consumed work cannot be resumed")
        if row["message"] != message or row["attempt"] != attempt:
            raise ConsumedKey("saved result belongs to a different exact request")
        self._preflight(row, message)
        _, public = self._derive(row["scope"], _decode_path(row["path"]))
        signature = row["signature"]
        if public != row["pk"] or type(signature) is not bytes \
                or not ots.verify(public, message, signature, self._b):
            raise AuthorityError("saved public key or signature failed verification")
        return bytes(signature)

    def burn(self, principal, handle):
        """Permanently abandon a reserved operation; never reopen its allowance."""
        principal, handle = _principal(principal), _handle(handle)
        self._idle()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self._row(principal, handle)
            if row["state"] == "burned":
                self.db.execute("COMMIT")
                return
            if row["state"] != "reserved":
                raise AuthorityError("only a reserved operation can be burned")
            self.db.execute("UPDATE hs1_authority_keys SET state='burned' "
                            "WHERE handle=? AND state='reserved'", (handle,))
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise


__all__ = ["ReferenceAuthority", "KeyDescriptor", "AuthorityError", "AccessDenied",
           "BindingError", "ConsumedKey", "NoStoredSignature", "MAX_PRINCIPAL_BYTES",
           "MAX_ATTEMPT_BYTES", "MAX_CONTEXT_BYTES", "MAX_MESSAGE_BYTES", "HANDLE_BYTES"]
