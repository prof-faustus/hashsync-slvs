"""Public-handle client for the reference HS1 one-use authority.

``AuthorityWallet`` keeps public descriptors and a transport, not a seed or a
local signing fallback. A real transport must establish the authenticated
principal outside request bodies and preserve the authority's deployment
boundary. No network transport, credential scheme, HSM or clone protection is
implemented here.

``InProcessAuthorityTransport`` is explicitly a test/reference adapter. Its
Python object graph reaches the software authority and its secrets. It supplies
neither authentication nor process isolation, and must not be described as a
protected deployment.
"""

from __future__ import annotations

from typing import Protocol

import hashsync_native as native
import hashsync_ots as ots
import hashsync_policy as policies
from hashsync_authority import (
    KeyDescriptor, ReferenceAuthority, MAX_CONTEXT_BYTES, MAX_PRINCIPAL_BYTES,
    MAX_ATTEMPT_BYTES,
)


class AuthorityClientError(ValueError):
    """A public descriptor or authority result did not match the request."""


def _bytes(value, label, *, size=None, maximum=None, nonempty=False):
    if type(value) not in (bytes, bytearray, memoryview):
        raise TypeError(label + ' must be bytes, bytearray or memoryview')
    length = value.nbytes if type(value) is memoryview else len(value)
    if size is not None and length != size:
        raise ValueError(label + ' has the wrong length')
    if maximum is not None and length > maximum:
        raise ValueError(label + ' exceeds its size limit')
    if nonempty and not length:
        raise ValueError(label + ' must be nonempty')
    return bytes(value)


def _descriptor(value):
    if type(value) is not KeyDescriptor:
        raise AuthorityClientError('authority must return a KeyDescriptor')
    try:
        handle = _bytes(value.handle, 'handle', size=32)
        public_key = _bytes(value.public_key, 'public key', size=32)
        ots.params(value.b)
        if type(value.role) is not str or value.role not in ('owner', 'oracle'):
            raise ValueError('unsupported key role')
        context = _bytes(value.context, 'context', maximum=MAX_CONTEXT_BYTES,
                         nonempty=True)
    except (TypeError, ValueError) as error:
        raise AuthorityClientError('invalid authority descriptor') from error
    return KeyDescriptor(handle, public_key, value.b, value.role, context)


class AuthorityTransport(Protocol):
    """Principal-scoped operations supplied by an authenticated integration.

    This protocol is an API contract, not authentication. Implementations must
    bind the principal using their authenticated channel, not a caller's claim.
    """

    def allocate(self, *, scope, prefix=(), role='owner', context) -> KeyDescriptor: ...
    def describe(self, handle) -> KeyDescriptor: ...
    def status(self, handle) -> str: ...
    def bind_native(self, handle, coin, *, observed_locking_script) -> KeyDescriptor: ...
    def bind_oracle(self, handle, event, outcome) -> KeyDescriptor: ...
    def sign_native(self, handle, transaction, input_index, coin, attempt_id) -> bytes: ...
    def sign_once(self, handle, message, attempt_id) -> bytes: ...
    def recover_signature(self, handle, message, attempt_id) -> bytes: ...


class InProcessAuthorityTransport:
    """Non-isolated reference fixture; the supplied principal is trusted input.

    Possession of this object is not evidence of remote authentication. Keep
    this fixture out of any claim about client/authority process separation.
    """

    __slots__ = ('__authority', '__principal')

    def __init__(self, authority, principal):
        if not isinstance(authority, ReferenceAuthority):
            raise TypeError('ReferenceAuthority required')
        self.__authority = authority
        self.__principal = _bytes(principal, 'principal', maximum=MAX_PRINCIPAL_BYTES,
                                  nonempty=True)

    def allocate(self, *, scope, prefix=(), role='owner', context):
        return self.__authority.allocate(self.__principal, scope=scope, prefix=prefix,
                                         role=role, context=context)

    def describe(self, handle):
        return self.__authority.describe(self.__principal, handle)

    def status(self, handle):
        return self.__authority.status(self.__principal, handle)

    def bind_native(self, handle, coin, *, observed_locking_script):
        return self.__authority.bind_native(self.__principal, handle, coin,
                                           observed_locking_script=observed_locking_script)

    def bind_oracle(self, handle, event, outcome):
        return self.__authority.bind_oracle(self.__principal, handle, event, outcome)

    def sign_native(self, handle, transaction, input_index, coin, attempt_id):
        return self.__authority.sign_native(self.__principal, handle, transaction,
                                           input_index, coin, attempt_id)

    def sign_once(self, handle, message, attempt_id):
        return self.__authority.sign_once(self.__principal, handle, message, attempt_id)

    def recover_signature(self, handle, message, attempt_id):
        return self.__authority.recover_signature(self.__principal, handle, message,
                                                 attempt_id)


class AuthorityWallet:
    """Client-side public descriptors with verified, non-retrying responses.

    ``descriptors`` can restore the public cache after a client restart. They
    provide no fresh signing allowance: the authority decides consumption.
    Import them from the wallet's trusted backup/channel, not an arbitrary
    descriptor supplied by a counterparty. The first descriptor obtained from
    the authority is anchored by the transport's authentication and integrity.
    """

    __slots__ = ('_transport', '_descriptors', '_public_handles')

    def __init__(self, transport: AuthorityTransport, *, descriptors=()):
        for name in ('allocate', 'describe', 'status', 'bind_native', 'bind_oracle',
                     'sign_native', 'sign_once', 'recover_signature'):
            if not callable(getattr(transport, name, None)):
                raise TypeError('transport is missing ' + name)
        self._transport = transport
        self._descriptors = {}
        self._public_handles = {}
        for descriptor in descriptors:
            self._pin(descriptor)

    @property
    def descriptors(self):
        """Immutable public cache snapshot; contains no signing material."""
        return tuple(self._descriptors[handle] for handle in sorted(self._descriptors))

    def _pin(self, descriptor, *, expected_handle=None):
        descriptor = _descriptor(descriptor)
        if expected_handle is not None and descriptor.handle != expected_handle:
            raise AuthorityClientError('authority returned a different handle')
        previous = self._descriptors.get(descriptor.handle)
        if previous is not None and previous != descriptor:
            raise AuthorityClientError('authority changed a pinned descriptor')
        public_handle = self._public_handles.get(descriptor.public_key)
        if public_handle is not None and public_handle != descriptor.handle:
            raise AuthorityClientError('authority assigned a public key to another handle')
        self._descriptors[descriptor.handle] = descriptor
        self._public_handles[descriptor.public_key] = descriptor.handle
        return descriptor

    def _known(self, handle):
        handle = _bytes(handle, 'handle', size=32)
        return self._descriptors.get(handle) or self.describe(handle)

    def allocate(self, *, scope, prefix=(), role='owner', context):
        scope = _bytes(scope, 'scope', maximum=4096, nonempty=True)
        context = _bytes(context, 'context', maximum=MAX_CONTEXT_BYTES, nonempty=True)
        if type(prefix) is not tuple or len(prefix) > 31 or any(
                type(index) is not int or not 0 <= index <= 0xffffffff for index in prefix):
            raise ValueError('prefix must be a tuple of at most 31 uint32 indices')
        if type(role) is not str or role not in ('owner', 'oracle'):
            raise ValueError('unsupported key role')
        descriptor = _descriptor(self._transport.allocate(scope=scope, prefix=prefix,
                                                          role=role, context=context))
        if descriptor.role != role or descriptor.context != context:
            raise AuthorityClientError('allocated descriptor differs from requested role/context')
        return self._pin(descriptor)

    def describe(self, handle):
        handle = _bytes(handle, 'handle', size=32)
        return self._pin(self._transport.describe(handle), expected_handle=handle)

    def status(self, handle):
        descriptor = self._known(handle)
        value = self._transport.status(descriptor.handle)
        if type(value) is not str or value not in ('allocated', 'reserved', 'signed', 'burned'):
            raise AuthorityClientError('invalid authority state')
        return value

    @staticmethod
    def _owner(descriptor, coin):
        if descriptor.role != 'owner':
            raise AuthorityClientError('owner key required')
        if type(coin) is not native.NativeCoin:
            raise TypeError('NativeCoin required')
        if not any(type(leaf) is policies.Key and leaf.public_key == descriptor.public_key
                   and leaf.b == descriptor.b for leaf in policies.ordered_leaves(coin.policy)):
            raise AuthorityClientError('owner key is absent from native policy')

    def bind_native(self, handle, coin, *, observed_locking_script):
        descriptor = self._known(handle)
        self._owner(descriptor, coin)
        observed = _bytes(observed_locking_script, 'observed locking script',
                          maximum=2 * 1024 * 1024)
        if observed != coin.locking_script():
            raise AuthorityClientError('observed locking script differs from native policy')
        return self._pin(self._transport.bind_native(descriptor.handle, coin,
                                                    observed_locking_script=observed),
                         expected_handle=descriptor.handle)

    def bind_oracle(self, handle, event, outcome):
        descriptor = self._known(handle)
        if descriptor.role != 'oracle':
            raise AuthorityClientError('oracle key required')
        event = _bytes(event, 'event', maximum=policies.MAX_EVENT_BYTES, nonempty=True)
        outcome = _bytes(outcome, 'outcome', maximum=policies.MAX_OUTCOME_BYTES, nonempty=True)
        return self._pin(self._transport.bind_oracle(descriptor.handle, event, outcome),
                         expected_handle=descriptor.handle)

    @staticmethod
    def _signature(descriptor, message, signature):
        try:
            signature = _bytes(signature, 'signature', size=ots.signature_bytes(descriptor.b))
        except (TypeError, ValueError) as error:
            raise AuthorityClientError('authority returned a malformed signature') from error
        if not ots.verify(descriptor.public_key, message, signature, descriptor.b):
            raise AuthorityClientError('authority signature does not verify for the exact request')
        return signature

    def _native_request(self, handle, transaction, input_index, coin, attempt_id, *, recover):
        descriptor = self._known(handle)
        self._owner(descriptor, coin)
        attempt = _bytes(attempt_id, 'attempt ID', maximum=MAX_ATTEMPT_BYTES, nonempty=True)
        # This protects the client's expected result. The authority MUST repeat
        # the binding/preflight within its own trust boundary before consuming.
        message = native.native_spend_message(transaction, input_index, coin)
        if recover:
            signature = self._transport.recover_signature(descriptor.handle, message, attempt)
        else:
            signature = self._transport.sign_native(descriptor.handle, transaction,
                                                     input_index, coin, attempt)
        return self._signature(descriptor, message, signature)

    def sign_native(self, handle, transaction, input_index, coin, attempt_id):
        return self._native_request(handle, transaction, input_index, coin, attempt_id,
                                    recover=False)

    def recover_native(self, handle, transaction, input_index, coin, attempt_id):
        return self._native_request(handle, transaction, input_index, coin, attempt_id,
                                    recover=True)

    def _oracle_request(self, handle, event, outcome, attempt_id, *, recover):
        descriptor = self._known(handle)
        if descriptor.role != 'oracle':
            raise AuthorityClientError('oracle key required')
        attempt = _bytes(attempt_id, 'attempt ID', maximum=MAX_ATTEMPT_BYTES, nonempty=True)
        message = policies.oracle_message(event, outcome)
        if recover:
            signature = self._transport.recover_signature(descriptor.handle, message, attempt)
        else:
            signature = self._transport.sign_once(descriptor.handle, message, attempt)
        return self._signature(descriptor, message, signature)

    def sign_oracle(self, handle, event, outcome, attempt_id):
        return self._oracle_request(handle, event, outcome, attempt_id, recover=False)

    def recover_oracle(self, handle, event, outcome, attempt_id):
        return self._oracle_request(handle, event, outcome, attempt_id, recover=True)


__all__ = ['AuthorityClientError', 'AuthorityTransport', 'InProcessAuthorityTransport',
           'AuthorityWallet']
