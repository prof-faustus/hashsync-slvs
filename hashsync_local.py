"""Linux local reference transport. The supervisor owns the listening socket."""
import json
import socket
import struct
import time

import hashsync_application as app
import hashsync_authority as auth
import hashsync_policy as policy
from hashsync_native import NativeCoin

LIMIT = 8 * 1024 * 1024
ERRORS = {e.__name__: e for e in (auth.AccessDenied, auth.BindingError,
                                   auth.ConsumedKey, auth.NoStoredSignature, ValueError)}


def _uid(sock):
    pid, uid, _ = struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if pid <= 0 or uid == 0xffffffff:
        raise PermissionError('unavailable peer identity')
    return uid


def _send(sock, obj):
    data = json.dumps(obj, separators=(',', ':'), allow_nan=False).encode()
    if len(data) > LIMIT:
        raise ValueError('local frame too large')
    sock.sendall(struct.pack('!I', len(data)) + data)


def _receive(sock):
    deadline = time.monotonic() + 10

    def read(n):
        buf = bytearray()
        while len(buf) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            sock.settimeout(remaining)
            chunk = sock.recv(min(65536, n - len(buf)))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return buf

    size, = struct.unpack('!I', read(4))
    if not 0 < size <= LIMIT:
        raise ValueError('invalid local frame')
    return json.loads(read(size).decode('utf-8'))


def _coin(c):
    return [c.outpoint.txid.hex(), c.outpoint.index, c.value,
            policy.encode(c.policy).hex(), c.network.hex()]


def _decode(c):
    txid, index, value, encoded, network = c
    return NativeCoin(app.OutPoint(bytes.fromhex(txid), index), value,
                      policy.decode(bytes.fromhex(encoded)), bytes.fromhex(network))


def _dispatch(a, principal, request):
    unhex = bytes.fromhex
    match request:
        case ['allocate', scope, list() as prefix, role, context]:
            result = a.allocate(principal, scope=unhex(scope), prefix=tuple(prefix),
                                role=role, context=unhex(context))
        case ['describe', h]:
            result = a.describe(principal, unhex(h))
        case ['status', h]:
            return a.status(principal, unhex(h))
        case ['bind_native', h, coin, script]:
            result = a.bind_native(principal, unhex(h), _decode(coin),
                                   observed_locking_script=unhex(script))
        case ['bind_oracle', h, event, outcome]:
            result = a.bind_oracle(principal, unhex(h), unhex(event), unhex(outcome))
        case ['sign_native', h, raw, index, coin, attempt]:
            tx = app.parse_transaction(unhex(raw))
            return a.sign_native(principal, unhex(h), tx, index, _decode(coin),
                                 unhex(attempt)).hex()
        case ['sign_once', h, message, attempt]:
            return a.sign_once(principal, unhex(h), unhex(message), unhex(attempt)).hex()
        case ['recover', h, message, attempt]:
            return a.recover_signature(principal, unhex(h), unhex(message), unhex(attempt)).hex()
        case _:
            raise ValueError('unknown operation')
    return [result.handle.hex(), result.public_key.hex(), result.b,
            result.role, result.context.hex()]


def serve(listener, authority, principals):
    """Map authenticated Linux UIDs to stable authority principals at startup."""
    if listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM:
        raise ValueError('local stream required')
    mapping = dict(principals)
    if not mapping or any(type(k) is not int or not 0 <= k < 0xffffffff or
                          type(v) is not bytes or not 0 < len(v) <= auth.MAX_PRINCIPAL_BYTES
                          for k, v in mapping.items()):
        raise ValueError('invalid UID mapping')
    while True:
        conn, _ = listener.accept()
        with conn:
            try:
                conn.settimeout(10)
                principal = mapping.get(_uid(conn))
                if principal is None:
                    continue
                request = _receive(conn)
                try:
                    reply = ['ok', _dispatch(authority, principal, request)]
                except (ValueError, TypeError, auth.ConsumedKey, OverflowError, RecursionError) as exc:
                    name = type(exc).__name__
                    reply = ['error', name if name in ERRORS else 'ValueError']
                conn.settimeout(10)
                _send(conn, reply)
            except (OSError, EOFError, ValueError, RecursionError):
                continue


class LocalTransport:
    """One connection per call. No automatic retry after uncertain delivery."""
    def __init__(self, path, server_uid):
        if type(server_uid) is not int or not 0 <= server_uid < 0xffffffff:
            raise ValueError('invalid server UID')
        self.path, self.server_uid = path, server_uid

    def _call(self, *args):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(10)
            sock.connect(self.path)
            if _uid(sock) != self.server_uid:
                raise PermissionError('unexpected authority UID')
            _send(sock, args)
            match _receive(sock):
                case ['ok', value]:
                    return value
                case ['error', str() as name] if name in ERRORS:
                    raise ERRORS[name]('authority rejected request')
                case _:
                    raise ValueError('invalid authority response')

    def _descriptor(self, *args):
        h, pk, b, role, ctx = self._call(*args)
        return auth.KeyDescriptor(bytes.fromhex(h), bytes.fromhex(pk), b, role, bytes.fromhex(ctx))

    def allocate(self, *, scope, prefix=(), role='owner', context):
        return self._descriptor('allocate', scope.hex(), prefix, role, context.hex())

    def describe(self, handle):
        return self._descriptor('describe', handle.hex())

    def status(self, handle):
        return self._call('status', handle.hex())

    def bind_native(self, handle, coin, *, observed_locking_script):
        return self._descriptor('bind_native', handle.hex(), _coin(coin), observed_locking_script.hex())

    def bind_oracle(self, handle, event, outcome):
        return self._descriptor('bind_oracle', handle.hex(), event.hex(), outcome.hex())

    def sign_native(self, handle, transaction, input_index, coin, attempt_id):
        return bytes.fromhex(self._call('sign_native', handle.hex(), transaction.serialize().hex(),
                                        input_index, _coin(coin), attempt_id.hex()))

    def sign_once(self, handle, message, attempt_id):
        return bytes.fromhex(self._call('sign_once', handle.hex(), message.hex(), attempt_id.hex()))

    def recover_signature(self, handle, message, attempt_id):
        return bytes.fromhex(self._call('recover', handle.hex(), message.hex(), attempt_id.hex()))
