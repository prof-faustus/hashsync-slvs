"""Composable HS1 authorisation policies, independent of identity certificates.

Each successful policy path includes a ``Key`` signature on the caller's complete
spending message. Hash preimages and reusable copies of one oracle attestation are
additional conditions; neither is bearer authority by itself. The transaction
adapter must reconstruct that message from the observed transaction. This module
does not establish native Script transaction introspection or network consensus.

Policies have a bounded, canonical, domain-separated encoding. AND/OR/threshold
children are sorted by encoded bytes, so a permutation has the same commitment.
Every operational public key occurs at most once in a policy, including oracle
roles. Distinct keys do not by themselves prove distinct people or organisations.

Witnesses are an exact ``dict`` from ``leaf_id(leaf)`` to immutable or bytes-like
payloads. Missing leaves are false. Every supplied witness must be valid, even in
an unused OR arm. Wire slots follow ``ordered_leaves``: absent is ``b''``, present
is ``b'\x01' + payload``. This distinguishes an absent hash witness from the empty
preimage. No secret seed, authority certificate, or common identity marker is
needed by this public format. Public policies still disclose their encoded keys
and conditions; this module makes no hidden-branch or unlinkability claim.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import secrets

import hashsync_ots as ots


MAX_PREIMAGE_BYTES = 4096
MAX_MESSAGE_BYTES = 1 << 20
MAX_EVENT_BYTES = 256
MAX_OUTCOME_BYTES = 256
MAX_CHILDREN = 32
MAX_DEPTH = 16
MAX_NODES = 255
MAX_POLICY_BYTES = 1 << 20
LOCKTIME_THRESHOLD = 500000000
SPEND_DOMAIN = b"HashSync-SPEND-v1\x00"
SPEND_MESSAGE_BYTES = len(SPEND_DOMAIN) + 216

D_ENCODING = b"HashSync-Policy-v1/E\x00"
D_POLICY = b"HashSync-Policy-v1/P\x00"
D_LEAF = b"HashSync-Policy-v1/L\x00"
D_ORACLE = b"HashSync-Policy-v1/O\x00"


def _raw(value, label, *, width=None, maximum=None, nonempty=False):
    if type(value) not in (bytes, bytearray, memoryview):
        raise TypeError(label + " must be bytes, bytearray or memoryview")
    length = value.nbytes if type(value) is memoryview else len(value)
    if width is not None and length != width:
        raise ValueError(label + " has invalid length")
    if maximum is not None and length > maximum:
        raise ValueError(label + " exceeds size limit")
    if nonempty and not length:
        raise ValueError(label + " must be nonempty")
    return bytes(value)


def _tuple(value, label):
    if type(value) is not tuple:
        raise TypeError(label + " must be a tuple")
    if not 1 <= len(value) <= MAX_CHILDREN:
        raise ValueError(label + " must contain 1..32 nodes")
    return value


def _lp(value):
    return len(value).to_bytes(4, "little") + value


@dataclass(frozen=True)
class Key:
    """A signature on the complete current spending message."""

    public_key: bytes
    b: int = 4

    def __post_init__(self):
        ots.params(self.b)
        object.__setattr__(self, "public_key", _raw(self.public_key, "public key", width=32))


@dataclass(frozen=True)
class HashLock:
    """An additional SHA-256 preimage condition, never sufficient authority."""

    digest: bytes

    def __post_init__(self):
        object.__setattr__(self, "digest", _raw(self.digest, "hash condition", width=32))


@dataclass(frozen=True)
class Oracle:
    """One oracle signature over this exact event and outcome.

    Copying one attestation across contracts does not generate another signature.
    The issuer must not sign competing outcomes with the same one-use key.
    """

    public_key: bytes
    event: bytes
    outcome: bytes
    b: int = 4

    def __post_init__(self):
        ots.params(self.b)
        object.__setattr__(self, "public_key", _raw(self.public_key, "oracle key", width=32))
        object.__setattr__(self, "event", _raw(self.event, "oracle event", maximum=MAX_EVENT_BYTES,
                                              nonempty=True))
        object.__setattr__(self, "outcome", _raw(self.outcome, "oracle outcome",
                                                maximum=MAX_OUTCOME_BYTES, nonempty=True))


@dataclass(frozen=True)
class After:
    """Require the supplied spend envelope to encode a non-final delayed input.

    This checks the signed nLockTime/nSequence fields, not current wall time.
    The transaction adapter must derive them from the actual transaction and
    check finality using an explicit trusted chain height or median time.
    """

    minimum_locktime: int

    def __post_init__(self):
        if type(self.minimum_locktime) is not int or not 1 <= self.minimum_locktime <= 0xffffffff:
            raise ValueError("minimum locktime must be an integer in 1..0xffffffff")


@dataclass(frozen=True)
class Outputs:
    """Pin the output-vector digest supplied by the actual-transaction adapter."""

    digest: bytes

    def __post_init__(self):
        object.__setattr__(self, "digest", _raw(self.digest, "outputs commitment", width=32))


@dataclass(frozen=True)
class All:
    children: tuple

    def __post_init__(self):
        _tuple(self.children, "AND children")
        if any(type(child) not in NODE_TYPES for child in self.children):
            raise TypeError("invalid AND child")


@dataclass(frozen=True)
class Any:
    children: tuple

    def __post_init__(self):
        _tuple(self.children, "OR children")
        if any(type(child) not in NODE_TYPES for child in self.children):
            raise TypeError("invalid OR child")


@dataclass(frozen=True)
class Threshold:
    """At least ``required`` distinct authorised keys, not identity assertions."""

    required: int
    keys: tuple

    def __post_init__(self):
        _tuple(self.keys, "threshold keys")
        if type(self.required) is not int or not 1 <= self.required <= len(self.keys):
            raise ValueError("invalid threshold")
        if any(type(key) is not Key for key in self.keys):
            raise TypeError("threshold accepts Key nodes only")


LEAF_TYPES = (Key, HashLock, Oracle)
NODE_TYPES = LEAF_TYPES + (After, Outputs, All, Any, Threshold)


def _scan(node):
    """Bounded walk, including revalidation if Python objects were tampered with."""
    count = 0

    def visit(value, depth):
        nonlocal count
        count += 1
        if count > MAX_NODES or depth > MAX_DEPTH:
            raise ValueError("policy complexity limit exceeded")
        if type(value) not in NODE_TYPES:
            raise TypeError("invalid policy node")
        # Constructors are intentionally cheap; recursive bounds belong here.
        value.__post_init__()
        if type(value) in (All, Any):
            for child in value.children:
                visit(child, depth + 1)
        elif type(value) is Threshold:
            for child in value.keys:
                visit(child, depth + 1)

    visit(node, 0)


def _body(node):
    kind = type(node)
    if kind is Key:
        return b"K" + bytes([node.b]) + node.public_key
    if kind is HashLock:
        return b"H" + node.digest
    if kind is Oracle:
        return (b"O" + bytes([node.b]) + node.public_key
                + _lp(node.event) + _lp(node.outcome))
    if kind is After:
        return b"A" + node.minimum_locktime.to_bytes(4, "little")
    if kind is Outputs:
        return b"U" + node.digest
    if kind in (All, Any):
        parts = sorted(_body(child) for child in node.children)
        return (b"&" if kind is All else b"|") + len(parts).to_bytes(2, "little") + b"".join(
            _lp(part) for part in parts)
    if kind is Threshold:
        parts = sorted(_body(child) for child in node.keys)
        return (b"T" + node.required.to_bytes(2, "little") + len(parts).to_bytes(2, "little")
                + b"".join(_lp(part) for part in parts))
    raise TypeError("invalid policy node")


def encode(node):
    """Canonical syntactic encoding; conditions may be encoded as child nodes.

    Use ``validate_policy`` or ``policy_id`` for complete executable policies.
    Encoding a HashLock for a larger policy does not authorise a standalone lock.
    """
    _scan(node)
    return D_ENCODING + _body(node)


def decode(encoded):
    """Read a complete executable policy, rejecting noncanonical encodings.

    Lengths are fixed-width and all child frames must be consumed exactly.
    Count/depth/byte bounds are checked before descending or allocating nodes.
    """
    encoded = _raw(encoded, "policy encoding", maximum=MAX_POLICY_BYTES)
    if not encoded.startswith(D_ENCODING):
        raise ValueError("invalid policy encoding domain")
    count = 0

    def parse(data, depth):
        nonlocal count
        count += 1
        if count > MAX_NODES or depth > MAX_DEPTH:
            raise ValueError("policy complexity limit exceeded")
        position = 0

        def take(size):
            nonlocal position
            if size < 0 or size > len(data) - position:
                raise ValueError("truncated policy encoding")
            value = data[position:position + size]
            position += size
            return value

        def number(size):
            return int.from_bytes(take(size), "little")

        def field(maximum):
            size = number(4)
            if size > maximum:
                raise ValueError("oversized policy field")
            return take(size)

        tag = take(1)
        if tag == b"K":
            b = number(1)
            node = Key(take(32), b)
        elif tag == b"H":
            node = HashLock(take(32))
        elif tag == b"O":
            b = number(1)
            node = Oracle(take(32), field(MAX_EVENT_BYTES), field(MAX_OUTCOME_BYTES), b)
        elif tag == b"A":
            node = After(number(4))
        elif tag == b"U":
            node = Outputs(take(32))
        elif tag in (b"&", b"|", b"T"):
            required = number(2) if tag == b"T" else None
            size = number(2)
            if not 1 <= size <= MAX_CHILDREN:
                raise ValueError("invalid encoded child count")
            values = tuple(parse(field(MAX_POLICY_BYTES), depth + 1) for _ in range(size))
            node = Threshold(required, values) if tag == b"T" else (
                All(values) if tag == b"&" else Any(values))
        else:
            raise ValueError("unknown policy node tag")
        if position != len(data):
            raise ValueError("trailing policy bytes")
        return node

    policy = parse(encoded[len(D_ENCODING):], 0)
    validate_policy(policy)
    if encode(policy) != encoded:
        raise ValueError("noncanonical policy child order")
    return policy


def children(node):
    """Return children in canonical order, or an empty tuple for a leaf."""
    _scan(node)
    values = node.keys if type(node) is Threshold else (
        node.children if type(node) in (All, Any) else ())
    return tuple(sorted(values, key=_body))


def _leaves(node):
    if type(node) in LEAF_TYPES:
        return (node,)
    if type(node) in (After, Outputs):
        return ()
    values = node.keys if type(node) is Threshold else node.children
    return tuple(leaf for child in sorted(values, key=_body) for leaf in _leaves(child))


def _protected(node):
    if type(node) in (Key, Threshold):
        return True
    if type(node) in (HashLock, Oracle, After, Outputs):
        return False
    if type(node) is All:
        return any(_protected(child) for child in node.children)
    return all(_protected(child) for child in node.children)


def leaf_id(leaf):
    if type(leaf) not in LEAF_TYPES:
        raise TypeError("leaf required")
    return hashlib.sha256(D_LEAF + encode(leaf)).digest()


def validate_policy(policy):
    """Reject unsafe/ambiguous policies; return the supplied immutable policy."""
    _scan(policy)
    seen_leaves, seen_keys = set(), set()
    for leaf in _leaves(policy):
        identity = leaf_id(leaf)
        if identity in seen_leaves:
            raise ValueError("duplicate policy leaf")
        seen_leaves.add(identity)
        if type(leaf) in (Key, Oracle):
            if leaf.public_key in seen_keys:
                raise ValueError("public key reused across policy leaves")
            seen_keys.add(leaf.public_key)
    if not _protected(policy):
        raise ValueError("every successful branch must require an owner signature")
    return policy


def policy_id(policy):
    validate_policy(policy)
    return hashlib.sha256(D_POLICY + encode(policy)).digest()


def ordered_leaves(policy):
    validate_policy(policy)
    return _leaves(policy)


def oracle_message(event, outcome):
    event = _raw(event, "oracle event", maximum=MAX_EVENT_BYTES, nonempty=True)
    outcome = _raw(outcome, "oracle outcome", maximum=MAX_OUTCOME_BYTES, nonempty=True)
    return D_ORACLE + _lp(event) + _lp(outcome)


def spend_lock_fields(message):
    """Read signed fields only; this is not native transaction introspection."""
    message = _raw(message, "spend envelope", width=SPEND_MESSAGE_BYTES)
    if not message.startswith(SPEND_DOMAIN):
        raise ValueError("invalid spend envelope domain")
    return int.from_bytes(message[-8:-4], "little"), int.from_bytes(message[-4:], "little")


def after_satisfied(condition, message):
    try:
        if type(condition) is not After:
            return False
        condition.__post_init__()
        locktime, sequence = spend_lock_fields(message)
        minimum = condition.minimum_locktime
        return (sequence != 0xffffffff and locktime >= minimum
                and (locktime < LOCKTIME_THRESHOLD) == (minimum < LOCKTIME_THRESHOLD))
    except (TypeError, ValueError):
        return False


def outputs_satisfied(condition, message):
    try:
        if type(condition) is not Outputs:
            return False
        condition.__post_init__()
        message = _raw(message, "spend envelope", width=SPEND_MESSAGE_BYTES)
        spend_lock_fields(message)
        return secrets.compare_digest(message[-40:-8], condition.digest)
    except (TypeError, ValueError):
        return False


def has_after(policy):
    """Whether a policy requires spend-envelope framing, including unused arms."""
    _scan(policy)

    def walk(node):
        if type(node) is After:
            return True
        values = node.keys if type(node) is Threshold else (
            node.children if type(node) in (All, Any) else ())
        return any(walk(child) for child in values)

    return walk(policy)


def needs_spend_message(policy):
    """Whether signed context predicates require exact spend-envelope framing."""
    _scan(policy)

    def walk(node):
        if type(node) in (After, Outputs):
            return True
        values = node.keys if type(node) is Threshold else (
            node.children if type(node) in (All, Any) else ())
        return any(walk(child) for child in values)

    return walk(policy)


def _payload(leaf, value):
    if type(leaf) is HashLock:
        return _raw(value, "preimage", maximum=MAX_PREIMAGE_BYTES)
    return _raw(value, "signature", width=ots.signature_bytes(leaf.b))


def _snapshot_witnesses(policy, witnesses):
    if type(witnesses) is not dict:
        raise TypeError("witnesses must be a dict")
    leaves = ordered_leaves(policy)
    known = {leaf_id(leaf): leaf for leaf in leaves}
    result = {}
    for identifier, payload in tuple(witnesses.items()):
        if type(identifier) is not bytes or len(identifier) != 32 or identifier not in known:
            raise ValueError("unknown or malformed witness identifier")
        result[identifier] = _payload(known[identifier], payload)
    return leaves, result


def pack_witness(policy, witnesses):
    """Encode canonical slots; syntactically valid bytes may still be invalid proofs."""
    leaves, snapshot = _snapshot_witnesses(policy, witnesses)
    return tuple(b"\x01" + snapshot[leaf_id(leaf)] if leaf_id(leaf) in snapshot else b""
                 for leaf in leaves)


def unpack_witness(policy, slots):
    leaves = ordered_leaves(policy)
    if type(slots) not in (tuple, list) or len(slots) != len(leaves):
        raise ValueError("invalid witness slot count")
    result = {}
    for leaf, value in zip(leaves, tuple(slots)):
        maximum = MAX_PREIMAGE_BYTES if type(leaf) is HashLock else ots.signature_bytes(leaf.b)
        value = _raw(value, "wire witness", maximum=maximum + 1)
        if not value:
            continue
        if value[:1] != b"\x01":
            raise ValueError("noncanonical witness presence marker")
        result[leaf_id(leaf)] = _payload(leaf, value[1:])
    return result


def _evaluate(node, present, message):
    if type(node) in LEAF_TYPES:
        return leaf_id(node) in present
    if type(node) is After:
        return after_satisfied(node, message)
    if type(node) is Outputs:
        return outputs_satisfied(node, message)
    if type(node) is All:
        return all(_evaluate(child, present, message) for child in node.children)
    if type(node) is Any:
        return any(_evaluate(child, present, message) for child in node.children)
    return sum(leaf_id(key) in present for key in node.keys) >= node.required


def verify(policy, message, witnesses):
    """Verify all supplied witnesses, then the Boolean authorisation expression.

    Invalid arguments and malformed/unknown/wrong-message witnesses return False.
    Message bytes must be reconstructed by the caller from the actual operation.
    """
    try:
        message = _raw(message, "spending message", maximum=MAX_MESSAGE_BYTES)
        leaves, snapshot = _snapshot_witnesses(policy, witnesses)
        if needs_spend_message(policy):
            spend_lock_fields(message)
        for leaf in leaves:
            identifier = leaf_id(leaf)
            if identifier not in snapshot:
                continue
            payload = snapshot[identifier]
            if type(leaf) is HashLock:
                if not secrets.compare_digest(hashlib.sha256(payload).digest(), leaf.digest):
                    return False
            elif type(leaf) is Key:
                if not ots.verify(leaf.public_key, message, payload, leaf.b):
                    return False
            elif not ots.verify(leaf.public_key, oracle_message(leaf.event, leaf.outcome), payload, leaf.b):
                return False
        return _evaluate(policy, snapshot, message)
    except (TypeError, ValueError, OverflowError):
        return False
