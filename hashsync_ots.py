"""HashSync-OTS v1: experimental SHA-256 one-time chain signatures.

This raw core MUST sign at most one message with each key. Durable one-use
enforcement belongs to the calling application; copying a key or restoring an
old state defeats an in-memory guard. A published signature can be copied and
verified again for the same message. Signatures alone do not prevent replay or
prove that an output has already been spent.

The supported digit widths are b=4 and b=9. Let w=2**b, k=ceil(256/b), and
choose the smallest c with w**c > k*(w-1). There are L=k+c independent chains.
Each chain starts with an independently sampled 32-byte secret s. Its public
endpoint is H**w(s); the signature for digit d contains H**(d+1)(s), where H is
raw SHA-256. Verification applies H another w-1-d times. The one-step offset
means signing never deliberately emits a raw secret block, even for d=0; it
does not imply that accidental hash equalities are mathematically impossible.

The 256-bit message digest is decoded little-endian into exactly k base-w
digits, least-significant first. Its checksum is C=sum(w-1-d_i), encoded into
exactly c more digits in the same order. These complete digit vectors form an
antichain under componentwise order: increasing any data digit without
decreasing another makes C smaller, so at least one checksum digit must
decrease. Thus moving only forward along every disclosed chain cannot change
one complete valid digit vector into another. This explains the checksum's
role; it is not a complete cryptographic security reduction. Digest collisions,
chain preimages, multi-target attacks and the endpoint commitment still require
analysis under the relevant hash assumptions.

The message digest commits to the domain, profile, public key, a fresh 32-byte
nonce, uint64 little-endian message length and the message. Public sign() fixes
immutable key/message snapshots before sampling the nonce and exposes no nonce
override. The nonce is public and does not add 256 bits to SHA-256's security.

Wire sizes (nonce || L chain values): b=4 gives 2,176 bytes and b=9 gives 1,024
bytes. Both use a 32-byte public key. The b=9 profile trades smaller signatures
for longer chains. This is a custom research construction with conditional hash
security, not a claim of unconditional or established quantum security, a
standardized WOTS+ implementation, or a reviewed production signature scheme.
Only Python's standard library is used; there is no elliptic-curve operation.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import secrets


HASH_BYTES = 32
PK_BYTES = HASH_BYTES
NONCE_BYTES = 32
DEFAULT_B = 4
SUPPORTED_B = (4, 9)
D_MSG = b"HashSync-OTS-v1/M\x00"
D_KEY = b"HashSync-OTS-v1/K\x00"
_MAX_MESSAGE_BYTES = (1 << 64) - 1


@dataclass(frozen=True)
class Profile:
    """Derived sizes for one of the two explicitly supported profiles."""

    b: int
    w: int
    k: int
    c: int
    L: int

    @property
    def secret_bytes(self) -> int:
        return self.L * HASH_BYTES

    @property
    def signature_bytes(self) -> int:
        return NONCE_BYTES + self.secret_bytes


def _profile(b: int) -> Profile:
    w = 1 << b
    k = (8 * HASH_BYTES + b - 1) // b
    c = 0
    capacity = 1
    while capacity <= k * (w - 1):
        capacity *= w
        c += 1
    return Profile(b=b, w=w, k=k, c=c, L=k + c)


_PROFILES = {b: _profile(b) for b in SUPPORTED_B}


def params(b: int = DEFAULT_B) -> Profile:
    """Return the b=4 or b=9 profile; bools and implicit conversions fail."""
    if type(b) is not int or b not in _PROFILES:
        raise ValueError("digit width b must be the integer 4 or 9")
    return _PROFILES[b]


def secret_bytes(b: int = DEFAULT_B) -> int:
    return params(b).secret_bytes


def signature_bytes(b: int = DEFAULT_B) -> int:
    return params(b).signature_bytes


def _snapshot(value: bytes, label: str) -> bytes:
    # bytes(int), arbitrary iterables and subclasses with custom conversion
    # behavior must not be silently accepted as cryptographic inputs.
    if type(value) not in (bytes, bytearray, memoryview):
        raise TypeError(label + " must be bytes, bytearray or memoryview")
    return bytes(value)


def _fixed(value: bytes, size: int, label: str) -> bytes:
    result = _snapshot(value, label)
    if len(result) != size:
        raise ValueError(label + " has an invalid length")
    return result


def _message(value: bytes) -> bytes:
    result = _snapshot(value, "message")
    if len(result) > _MAX_MESSAGE_BYTES:
        raise ValueError("message length does not fit uint64")
    return result


def _chain(value: bytes, steps: int) -> bytes:
    for _ in range(steps):
        value = hashlib.sha256(value).digest()
    return value


def chain(value: bytes, steps: int) -> bytes:
    """Apply raw SHA-256 a nonnegative number of times to a 32-byte value."""
    value = _fixed(value, HASH_BYTES, "chain value")
    if type(steps) is not int or steps < 0:
        raise ValueError("chain steps must be a nonnegative integer")
    return _chain(value, steps)


def _public_key(secret: bytes, p: Profile) -> bytes:
    endpoints = b"".join(
        _chain(secret[offset:offset + HASH_BYTES], p.w)
        for offset in range(0, p.secret_bytes, HASH_BYTES)
    )
    return hashlib.sha256(D_KEY + bytes([p.b]) + endpoints).digest()


def public_key(secret: bytes, b: int = DEFAULT_B) -> bytes:
    """Commit to the ordered H**w endpoints of an exact-length secret key."""
    p = params(b)
    secret = _fixed(secret, p.secret_bytes, "secret key")
    return _public_key(secret, p)


def keygen(b: int = DEFAULT_B) -> tuple[bytes, bytes]:
    """Return (secret, public key), sampling each 32-byte chain seed freshly."""
    p = params(b)
    secret = b"".join(secrets.token_bytes(HASH_BYTES) for _ in range(p.L))
    return secret, _public_key(secret, p)


def _message_digest(pk: bytes, message: bytes, nonce: bytes, p: Profile) -> bytes:
    return hashlib.sha256(
        D_MSG + bytes([p.b]) + pk + nonce
        + len(message).to_bytes(8, "little") + message
    ).digest()


def message_digest(
    pk: bytes, message: bytes, nonce: bytes, b: int = DEFAULT_B
) -> bytes:
    """Return the canonical public digest; this helper does not sign anything."""
    p = params(b)
    pk = _fixed(pk, PK_BYTES, "public key")
    message = _message(message)
    nonce = _fixed(nonce, NONCE_BYTES, "nonce")
    return _message_digest(pk, message, nonce, p)


def _digits(digest: bytes, p: Profile) -> tuple[int, ...]:
    value = int.from_bytes(digest, "little")
    data = []
    for _ in range(p.k):
        data.append(value & (p.w - 1))
        value >>= p.b
    checksum = sum(p.w - 1 - digit for digit in data)
    check = []
    for _ in range(p.c):
        check.append(checksum & (p.w - 1))
        checksum >>= p.b
    return tuple(data + check)


def digits(digest: bytes, b: int = DEFAULT_B) -> tuple[int, ...]:
    """Return exactly k data and c checksum digits in least-significant order."""
    p = params(b)
    return _digits(_fixed(digest, HASH_BYTES, "digest"), p)


def _sign_snapshot(
    secret: bytes, pk: bytes, message: bytes, nonce: bytes, p: Profile
) -> bytes:
    values = _digits(_message_digest(pk, message, nonce, p), p)
    return nonce + b"".join(
        _chain(secret[i * HASH_BYTES:(i + 1) * HASH_BYTES], digit + 1)
        for i, digit in enumerate(values)
    )


def sign(secret: bytes, message: bytes, b: int = DEFAULT_B) -> bytes:
    """Sign ONCE per key; caller must enforce durable one-use of that key.

    The message and key are copied before fresh nonce generation. There is
    deliberately no public caller-selected nonce parameter.
    """
    p = params(b)
    secret = _fixed(secret, p.secret_bytes, "secret key")
    message = _message(message)
    pk = _public_key(secret, p)
    nonce = secrets.token_bytes(NONCE_BYTES)
    return _sign_snapshot(secret, pk, message, nonce, p)


def _sign_test_only(
    secret: bytes, message: bytes, nonce: bytes, b: int = DEFAULT_B
) -> bytes:
    """PRIVATE TEST ONLY: deterministic vector helper; never use in production.

    This bypasses fresh-nonce generation and does not enforce one-use. Its
    existence is for repeatable conformance tests, not a supported signing API.
    """
    p = params(b)
    secret = _fixed(secret, p.secret_bytes, "secret key")
    message = _message(message)
    nonce = _fixed(nonce, NONCE_BYTES, "nonce")
    return _sign_snapshot(secret, _public_key(secret, p), message, nonce, p)


def verify(
    pk: bytes, message: bytes, signature: bytes, b: int = DEFAULT_B
) -> bool:
    """Check the exact fixed-length wire format; malformed inputs return False."""
    try:
        p = params(b)
        pk = _fixed(pk, PK_BYTES, "public key")
        message = _message(message)
        signature = _fixed(signature, p.signature_bytes, "signature")
    except (TypeError, ValueError, OverflowError):
        return False
    nonce = signature[:NONCE_BYTES]
    values = _digits(_message_digest(pk, message, nonce, p), p)
    endpoints = b"".join(
        _chain(
            signature[NONCE_BYTES + i * HASH_BYTES:
                      NONCE_BYTES + (i + 1) * HASH_BYTES],
            p.w - 1 - digit,
        )
        for i, digit in enumerate(values)
    )
    candidate = hashlib.sha256(D_KEY + bytes([p.b]) + endpoints).digest()
    return secrets.compare_digest(candidate, pk)
