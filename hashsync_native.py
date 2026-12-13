"""HS1 authorisation AND native BSV transaction binding.

The versioned native path signs a canonical ForkID preimage with HS1. The
locking program derives two public-parameter ECDSA checks from that exact
preimage. Both checks and the HS1 policy must pass in the same execution.
There is no EC signing secret and no ECDSA-only authorisation branch.

The binding proof establishes equality of native SHA256d scalars modulo the
secp256k1 order. It still assumes appropriate hash and HS1 security. This is
not an unconditional security proof or a claim of live-network acceptance.
See docs/NATIVE_BINDING_PROOF.md and the pinned native validation results.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib

from bsv_script import OP, P, pushdata, pushnum
import hashsync_application as app
import hashsync_policy as policies
from hashsync_policy_script import _compile_policy, _bounded_top_size


D_NATIVE = b'HashSync-NATIVE-v1\x00'
ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
R = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
Q1 = bytes.fromhex('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
Q2 = bytes.fromhex('02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5')
SIGHASH = 0x41
CODESEPARATOR = b'\xab'
CHECKSIG = b'\xac'
CHECKSIGVERIFY = b'\xad'
# Both native checks see this exact same suffix after one code separator.
BINDING_SUFFIX = pushdata(Q2) + CHECKSIGVERIFY + pushdata(Q1) + CHECKSIG
PREIMAGE_BYTES = 227
MESSAGE_PREFIX_BYTES = len(D_NATIVE) + 64
MESSAGE_BYTES = MESSAGE_PREFIX_BYTES + PREIMAGE_BYTES


class NativeBindingError(ValueError):
    pass


def hash256(value):
    return hashlib.sha256(hashlib.sha256(value).digest()).digest()


def _native_push(value):
    if len(value) == 1 and 1 <= value[0] <= 16:
        return pushnum(value[0])
    if value == b'\x81':
        return pushnum(-1)
    return pushdata(value)


def _bytes(value, label, length=None):
    if type(value) not in (bytes, bytearray, memoryview):
        raise TypeError(label + ' must be bytes-like')
    value = bytes(value)
    if length is not None and len(value) != length:
        raise ValueError(label + ' has the wrong length')
    return value


def _nodes(policy):
    yield policy
    if type(policy) in (policies.All, policies.Any, policies.Threshold):
        for child in policies.children(policy):
            yield from _nodes(child)


def needs_output_witness(policy):
    policies.validate_policy(policy)
    return any(type(node) is policies.Outputs for node in _nodes(policy))


@dataclass(frozen=True)
class NativeCoin:
    outpoint: app.OutPoint
    value: int
    policy: object
    network: bytes

    def __post_init__(self):
        if type(self.outpoint) is not app.OutPoint:
            raise TypeError('OutPoint required')
        app._uint(self.value, 64, 'coin value')
        policies.validate_policy(self.policy)
        object.__setattr__(self, 'network', _bytes(self.network, 'network domain', 32))

    def locking_script(self):
        return compile_native_policy(self.policy, self.network)[0]


def native_preimage(transaction, input_index, coin):
    """Construct exact SIGHASH_ALL|FORKID bytes for this input and suffix.

    This covers all ordered outpoints/sequences and all output serialisations,
    plus this input's value, outpoint, sequence and scriptCode. It deliberately
    excludes unlocking-script bytes; it is not a transaction-ID commitment.
    """
    if type(transaction) is not app.Transaction or type(coin) is not NativeCoin:
        raise TypeError('Transaction and NativeCoin required')
    app._uint(input_index, 32, 'input index')
    if input_index >= len(transaction.inputs):
        raise ValueError('input index out of range')
    current = transaction.inputs[input_index]
    if current.outpoint != coin.outpoint:
        raise ValueError('input does not spend this coin')
    result = b''.join((
        transaction.version.to_bytes(4, 'little'),
        hash256(b''.join(item.outpoint.encode() for item in transaction.inputs)),
        hash256(b''.join(item.sequence.to_bytes(4, 'little') for item in transaction.inputs)),
        current.outpoint.encode(),
        app.compact_size(len(BINDING_SUFFIX)), BINDING_SUFFIX,
        coin.value.to_bytes(8, 'little'), current.sequence.to_bytes(4, 'little'),
        hash256(b''.join(item.encode() for item in transaction.outputs)),
        transaction.locktime.to_bytes(4, 'little'), SIGHASH.to_bytes(4, 'little'),
    ))
    if len(result) != PREIMAGE_BYTES:
        raise RuntimeError('native preimage layout mismatch')
    return result


def _check_preimage(preimage):
    preimage = _bytes(preimage, 'native preimage', PREIMAGE_BYTES)
    if preimage[104:175] != b'\x46' + BINDING_SUFFIX:
        raise NativeBindingError('wrong native scriptCode')
    if preimage[223:227] != SIGHASH.to_bytes(4, 'little'):
        raise NativeBindingError('native hash type must be ALL|FORKID')
    return preimage


def _der_integer(value):
    raw = value.to_bytes((value.bit_length() + 7) // 8, 'big')
    if raw[0] & 0x80:
        raw = b'\x00' + raw
    return b'\x02' + bytes([len(raw)]) + raw


def helper_signatures(preimage):
    """Public reference encoding; the locking program computes these itself.

    Call before one-use signing. A zero scalar rejects this transaction
    candidate; callers must not consume a key and then try a new signature.
    """
    preimage = _check_preimage(preimage)
    z = int.from_bytes(hash256(preimage), 'big') % ORDER
    result = []
    for multiplier in (1, 2):
        scalar = (z + multiplier * R) % ORDER
        if scalar == 0:
            raise NativeBindingError('exceptional native scalar; choose a new unsigned transaction')
        scalar = min(scalar, ORDER - scalar)
        body = _der_integer(R) + _der_integer(scalar)
        result.append(b'\x30' + bytes([len(body)]) + body + bytes([SIGHASH]))
    return tuple(result)


def native_spend_message(transaction, input_index, coin):
    """Prepare and preflight the complete message before invoking sign_once."""
    preimage = native_preimage(transaction, input_index, coin)
    helper_signatures(preimage)
    return D_NATIVE + coin.network + policies.policy_id(coin.policy) + preimage


def _slice(p, value, start, length):
    prefix, rest = p.split(p.copy(value), start)
    p.drop(prefix)
    result, suffix = p.split(rest, length)
    p.drop(suffix)
    return result


def _positive(p, value):
    return p.unary('BIN2NUM', p.cat(value, p.push(b'\x00')), True)


def _reverse32(p, value):
    return p.join(list(reversed(p.parts(value, 32, 1))))


def _count_encoding(p, value):
    """Consume a bounded positive count; emit canonical CompactSize bytes."""
    p.move(value)
    # Both branches preserve one stack item. Numeric arithmetic has already
    # bounded this count to 1..MAX_OUTPUTS (1024).
    p.emit('DUP')
    p.b += pushnum(253)
    p.emit('DIV')
    p.emit('IF')
    p.b += pushnum(3)
    p.emit('NUM2BIN')
    p.b += pushnum(2)
    p.emit('SPLIT')
    p.emit('DROP')
    p.b += pushdata(b'\xfd')
    p.emit('SWAP')
    p.emit('CAT')
    p.emit('ELSE')
    p.b += pushnum(2)
    p.emit('NUM2BIN')
    p.b += pushnum(1)
    p.emit('SPLIT')
    p.emit('DROP')
    p.emit('ENDIF')
    p.maxdepth = max(p.maxdepth, len(p.s) + 2)
    return value


def _native_fields(p, *, outputs_required):
    """Fields used by existing policy predicates, from the native envelope."""
    p.size('message', MESSAGE_BYTES)
    preimage = _slice(p, 'message', MESSAGE_PREFIX_BYTES, PREIMAGE_BYTES)
    sequence = _positive(p, _slice(p, preimage, 183, 4))
    locktime = _positive(p, _slice(p, preimage, 219, 4))
    outputs_hash = _slice(p, preimage, 187, 32)
    p.drop(preimage)
    if outputs_required:
        p.size('output_count', 4)
        count = _positive(p, 'output_count')
        p.copy(count)
        p.emit('VERIFY')
        p.s.pop()
        maximum = p.num(app.MAX_OUTPUTS + 1)
        quotient = p.op('DIV', count, maximum, consume=(maximum,))
        zero = p.num(0)
        p.op('NUMEQUALVERIFY', quotient, zero, consume=(quotient, zero), nout=0)
        p.copy('output_bytes')
        p.b += _bounded_top_size(app.MAX_TX_BYTES)
        p.drop(p.s[-1])
        candidate = p.unary('SHA256', 'output_bytes')
        candidate = p.unary('SHA256', candidate, True)
        p.eqverify(candidate, outputs_hash, consume=(candidate, outputs_hash))
        count = _count_encoding(p, count)
        framed = p.join([p.push(app.D_OUTPUTS), count, 'output_bytes'])
        outputs_hash = p.unary('SHA256', framed, True)
    return locktime, sequence, outputs_hash


def _helper_script(p, z, multiplier):
    """Derive canonical fixed-r/low-S DER bytes using ordinary Script ops."""
    constant = p.num(multiplier * R)
    value = p.op('ADD', z, constant, consume=(constant,))
    order = p.num(ORDER)
    value = p.op('MOD', value, order, consume=(value, order))
    p.copy(value)
    p.emit('VERIFY')
    p.s.pop()
    # t -> min(t,n-t). The quotient is exactly zero or one for 0<t<n.
    p.move(value)
    p.emit('DUP')
    p.b += pushnum(ORDER // 2 + 1)
    p.emit('DIV')
    p.emit('IF')
    p.b += pushnum(ORDER)
    p.emit('SWAP')
    p.emit('SUB')
    p.emit('ENDIF')
    p.maxdepth = max(p.maxdepth, len(p.s) + 2)
    # Minimal positive Script-number bytes are little-endian signed magnitude.
    # Reverse the corresponding width to obtain the canonical DER integer,
    # including a required leading zero for short integers with a high bit.
    copy = p.copy(value)
    p.emit('SIZE')
    length = p.mark()
    p.drop(copy)
    width = p.num(32)
    padded = p.op('NUM2BIN', value, width, consume=(value, width))
    big_endian = _reverse32(p, padded)
    width = p.num(32)
    skip = p.op('SUB', width, length, consume=(width,))
    zeroes, raw = p.op('SPLIT', big_endian, skip, consume=(big_endian, skip), nout=2)
    p.drop(zeroes)
    total = p.num(36)
    total = p.op('ADD', total, length, consume=(total,))
    one = p.num(1)
    total = p.op('NUM2BIN', total, one, consume=(total, one))
    one = p.num(1)
    length = p.op('NUM2BIN', length, one, consume=(length, one))
    return p.join([p.push(b'\x30'), total,
                   p.push(b'\x02\x20' + R.to_bytes(32, 'big') + b'\x02'),
                   length, raw, p.push(bytes([SIGHASH]))])


def compile_native_policy(policy, network):
    """Compile mandatory HS1 policy AND both native binding equations.

    Stack: [native_message, *policy_slots], followed by [count_u32le,
    concatenated_outputs] only when the policy contains Outputs predicates.
    No ECDSA signature is supplied in the unlocking stack.
    """
    policies.validate_policy(policy)
    network = _bytes(network, 'network domain', 32)
    leaves = policies.ordered_leaves(policy)
    slots = tuple(('slot', index) for index in range(len(leaves)))
    outputs_required = needs_output_witness(policy)
    extras = ('output_count', 'output_bytes') if outputs_required else ()
    names = ('message', *slots, *extras)
    prefix = P(names)
    prefix.copy('message')
    for name in names:
        prefix.move(name)
    # The policy compiler operates on its suffix and retains this extra copy
    # beneath it. Successful policy verification leaves [message_copy, true].
    policy_script, policy_stats = _compile_policy(
        policy, additional_inputs=extras,
        context_parser=lambda p: _native_fields(p, outputs_required=outputs_required),
    )
    p = P(['message'])
    p.size('message', MESSAGE_BYTES)
    header, preimage = p.split('message', MESSAGE_PREFIX_BYTES)
    fixed_header = p.push(D_NATIVE + network + policies.policy_id(policy))
    p.eqverify(header, fixed_header, consume=(header, fixed_header))
    script_code = _slice(p, preimage, 104, 71)
    expected = p.push(b'\x46' + BINDING_SUFFIX)
    p.eqverify(script_code, expected, consume=(script_code, expected))
    hash_type = _slice(p, preimage, 223, 4)
    expected = p.push(SIGHASH.to_bytes(4, 'little'))
    p.eqverify(hash_type, expected, consume=(hash_type, expected))
    digest = p.unary('SHA256', preimage, True)
    digest = p.unary('SHA256', digest, True)
    z = _positive(p, _reverse32(p, digest))
    order = p.num(ORDER)
    z = p.op('MOD', z, order, consume=(z, order))
    first = _helper_script(p, z, 1)
    second = _helper_script(p, z, 2)
    p.keep_only([first, second])
    p.move(first)
    p.move(second)
    script = (bytes(prefix.b) + policy_script + bytes([OP['VERIFY']])
              + bytes(p.b) + CODESEPARATOR + BINDING_SUFFIX)
    return script, {
        'format': 'HashSync-NATIVE-v1',
        'policy_id': policies.policy_id(policy).hex(),
        'script_bytes': len(script),
        'policy_script_bytes': len(policy_script),
        'binding_bytes': len(script) - len(policy_script),
        'signature_leaf_count': policy_stats['signature_leaf_count'],
        'message_bytes': MESSAGE_BYTES,
        'native_preimage_bytes': PREIMAGE_BYTES,
        'native_script_code_bytes': len(BINDING_SUFFIX),
        'native_signature_checks': 2,
        'native_hash_type': SIGHASH,
        'public_parameter_binding': True,
        'native_transaction_output_binding': True,
        'initial_stack_items': len(names),
        'requires_output_witness': outputs_required,
        'max_stack_items': max(prefix.maxdepth, 1 + policy_stats['max_stack_items'], p.maxdepth),
    }


def native_witness(coin, message, witnesses, outputs):
    """Frame already generated HS1 witnesses; never sign during serialisation."""
    if type(coin) is not NativeCoin:
        raise TypeError('NativeCoin required')
    message = _bytes(message, 'native message', MESSAGE_BYTES)
    if message[:MESSAGE_PREFIX_BYTES] != D_NATIVE + coin.network + policies.policy_id(coin.policy):
        raise NativeBindingError('native message belongs to a different policy or network')
    preimage = _check_preimage(message[MESSAGE_PREFIX_BYTES:])
    if preimage[68:104] != coin.outpoint.encode() or preimage[175:183] != coin.value.to_bytes(8, 'little'):
        raise NativeBindingError('native message belongs to a different input')
    helper_signatures(preimage)
    if type(outputs) not in (tuple, list) or not 1 <= len(outputs) <= app.MAX_OUTPUTS:
        raise ValueError('bounded output vector required')
    if any(type(output) is not app.TxOutput for output in outputs):
        raise TypeError('TxOutput required')
    output_bytes = b''.join(output.encode() for output in outputs)
    if hash256(output_bytes) != preimage[187:219]:
        raise NativeBindingError('outputs do not match native message')
    fields = [message, *policies.pack_witness(coin.policy, witnesses)]
    if needs_output_witness(coin.policy):
        fields.extend((len(outputs).to_bytes(4, 'little'), output_bytes))
    return tuple(fields)


def attach_native_witness(transaction, input_index, coin, witnesses):
    message = native_spend_message(transaction, input_index, coin)
    fields = native_witness(coin, message, witnesses, transaction.outputs)
    script = b''.join(_native_push(value) for value in fields)
    inputs = list(transaction.inputs)
    inputs[input_index] = replace(inputs[input_index], unlocking_script=script)
    return replace(transaction, inputs=tuple(inputs))


__all__ = [
    'NativeCoin', 'NativeBindingError', 'compile_native_policy',
    'native_preimage', 'native_spend_message', 'helper_signatures',
    'native_witness', 'attach_native_witness', 'needs_output_witness',
]
