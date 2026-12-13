"""Compile explicit HS1 authorisation policies to ordinary local Script bytecode.

The trusted policy and its public keys are fixed at compilation. The initial
stack is ``[message, *slots]``, where slot order is ``ordered_leaves(policy)``.
An absent slot is empty; a present slot is ``b'\x01' + payload``. Presence is
distinct from an empty hash preimage. Every present witness is validated,
including witnesses in OR alternatives that are not needed for satisfaction.

This is a local interpreter/compiler result. The program checks supplied
message bytes. It does not observe a spending transaction, provide native
transaction-output binding, or establish production BSV consensus acceptance.
There are no elliptic-curve signature operations or invented opcodes.
"""

from __future__ import annotations

import hashsync_policy as policy_core
from bsv_script import OP, P, execute, pushdata, pushnum, truth
from hashsync_ots_script import compile_ots_verifier


def _op(name):
    return bytes([OP[name]])


def _bounded_top_size(limit):
    """Leave top item unchanged and require 0 <= byte length <= limit."""
    # Lengths are nonnegative. floor(length / (limit+1)) == 0 is exactly
    # length <= limit and needs no new comparison opcode.
    return (_op('SIZE') + pushnum(limit + 1) + _op('DIV') + pushnum(0)
            + _op('NUMEQUALVERIFY'))


def _leaf_program(leaf):
    """Consume [message, slot] above any prefix; leave exactly one Boolean."""
    # OP_SIZE does not consume the slot. The branch therefore starts with
    # the same [message, slot] suffix regardless of presence.
    prefix = (_op('SIZE') + pushnum(0) + _op('NUMEQUAL') + _op('IF')
              + _op('DROP') + _op('DROP') + pushnum(0) + _op('ELSE'))
    # Present slots need exactly one fixed marker before their raw payload.
    present = (pushnum(1) + _op('SPLIT') + _op('SWAP')
               + pushnum(1) + _op('EQUALVERIFY'))
    if type(leaf) is policy_core.Key:
        check, _ = compile_ots_verifier(leaf.public_key, leaf.b)
    elif type(leaf) is policy_core.Oracle:
        # Oracle attestation signs the canonical event/outcome once. It is
        # deliberately independent of this owner's spending message.
        fixed_message = policy_core.oracle_message(leaf.event, leaf.outcome)
        check = (_op('SWAP') + _op('DROP') + pushdata(fixed_message)
                 + _op('SWAP')
                 + compile_ots_verifier(leaf.public_key, leaf.b)[0])
    elif type(leaf) is policy_core.HashLock:
        check = (_op('SWAP') + _op('DROP')
                 + _bounded_top_size(policy_core.MAX_PREIMAGE_BYTES)
                 + _op('SHA256') + pushdata(leaf.digest)
                 + _op('EQUALVERIFY') + pushnum(1))
    else:
        raise TypeError('unsupported policy leaf')
    return prefix + present + check + _op('ENDIF')


def _nonzero(p, value):
    zero = p.num(0)
    is_zero = p.op('NUMEQUAL', value, zero, consume=(value, zero))
    zero = p.num(0)
    return p.op('NUMEQUAL', is_zero, zero, consume=(is_zero, zero))


def _sum(p, values):
    values = tuple(values)
    if not values:
        raise ValueError('empty Boolean expression')
    result = values[0]
    for value in values[1:]:
        result = p.op('ADD', result, value, consume=(result, value))
    return result


def _lock_fields(p):
    """Parse the supplied envelope once; retain output digest and u32 fields."""
    p.size('message', policy_core.SPEND_MESSAGE_BYTES)
    message = p.copy('message')
    domain, body = p.split(message, len(policy_core.SPEND_DOMAIN))
    expected = p.push(policy_core.SPEND_DOMAIN)
    p.eqverify(domain, expected, consume=(domain, expected))
    header_bytes = policy_core.SPEND_MESSAGE_BYTES - len(policy_core.SPEND_DOMAIN) - 40
    header, suffix = p.split(body, header_bytes)
    p.drop(header)
    outputs_hash, suffix = p.split(suffix, 32)
    locktime, sequence = p.split(suffix, 4)
    locktime = p.cat(locktime, p.push(b'\x00'))
    locktime = p.unary('BIN2NUM', locktime, True)
    sequence = p.cat(sequence, p.push(b'\x00'))
    sequence = p.unary('BIN2NUM', sequence, True)
    return locktime, sequence, outputs_hash


def _after_result(p, node, fields):
    locktime, sequence, _ = fields
    one = p.num(1)
    shifted = p.op('ADD', locktime, one, consume=(one,))
    divisor = p.num(node.minimum_locktime + 1)
    quotient = p.op('DIV', shifted, divisor, consume=(shifted, divisor))
    minimum_met = _nonzero(p, quotient)
    threshold = p.num(policy_core.LOCKTIME_THRESHOLD)
    quotient = p.op('DIV', locktime, threshold, consume=(threshold,))
    current_kind = _nonzero(p, quotient)
    expected_kind = p.num(int(node.minimum_locktime >= policy_core.LOCKTIME_THRESHOLD))
    kind_matches = p.op('NUMEQUAL', current_kind, expected_kind,
                        consume=(current_kind, expected_kind))
    maximum = p.num(0xffffffff)
    final_sequence = p.op('NUMEQUAL', sequence, maximum, consume=(maximum,))
    zero = p.num(0)
    sequence_enabled = p.op('NUMEQUAL', final_sequence, zero,
                            consume=(final_sequence, zero))
    total = _sum(p, (minimum_met, kind_matches, sequence_enabled))
    three = p.num(3)
    return p.op('NUMEQUAL', total, three, consume=(total, three))


def _expression(p, node, leaf_results, lock_fields):
    if type(node) in (policy_core.Key, policy_core.HashLock, policy_core.Oracle):
        return p.copy(leaf_results[policy_core.leaf_id(node)])
    if type(node) is policy_core.After:
        return _after_result(p, node, lock_fields)
    if type(node) is policy_core.Outputs:
        expected = p.push(node.digest)
        return p.op('EQUAL', lock_fields[2], expected, consume=(expected,))
    values = tuple(_expression(p, child, leaf_results, lock_fields)
                   for child in policy_core.children(node))
    total = _sum(p, values)
    if type(node) is policy_core.All:
        count = p.num(len(values))
        return p.op('NUMEQUAL', total, count, consume=(total, count))
    if type(node) is policy_core.Any:
        return _nonzero(p, total)
    if type(node) is policy_core.Threshold:
        count = p.num(node.required)
        quotient = p.op('DIV', total, count, consume=(total, count))
        return _nonzero(p, quotient)
    raise TypeError('unsupported policy node')


def _opcode_counts(script):
    """Count executable opcodes without interpreting bytes inside pushes."""
    reverse = {value: name for name, value in OP.items()}
    result = {}
    cursor = 0
    while cursor < len(script):
        opcode = script[cursor]
        cursor += 1
        if opcode <= 75:
            cursor += opcode
        elif opcode in (0x4c, 0x4d, 0x4e):
            width = {0x4c: 1, 0x4d: 2, 0x4e: 4}[opcode]
            size = int.from_bytes(script[cursor:cursor + width], 'little')
            cursor += width + size
        elif opcode in reverse:
            name = reverse[opcode]
            result[name] = result.get(name, 0) + 1
        elif opcode == 0x4f or 0x51 <= opcode <= 0x60:
            pass
        else:
            raise ValueError('compiler emitted unsupported opcode')
    if cursor != len(script):
        raise ValueError('compiler emitted truncated push')
    return result


def _compile_policy(policy, *, additional_inputs=(), context_parser=None):
    """Return ``(script_bytes, statistics)`` with all policy keys pinned.

    All Boolean results are derived from absent/valid witnesses. Callers do
    not supply trusted truth flags, selected keys, or a replacement policy.
    The explicit Script can reveal exercised conditions; this API makes no
    signature aggregation or scriptless-contract privacy claim.
    """
    policy_core.validate_policy(policy)
    leaves = policy_core.ordered_leaves(policy)
    slot_names = tuple(('slot', index) for index in range(len(leaves)))
    p = P(['message', *slot_names, *additional_inputs])
    p.copy('message')
    p.b += _bounded_top_size(policy_core.MAX_MESSAGE_BYTES)
    p.drop(p.s[-1])
    parse_fields = _lock_fields if context_parser is None else context_parser
    lock_fields = parse_fields(p) if policy_core.needs_spend_message(policy) else None
    leaf_results = {}
    maximum_items = p.maxdepth
    for leaf, slot in zip(leaves, slot_names):
        p.copy('message')
        # A slot is consumed once. Move it into the leaf suffix instead of
        # retaining a second full signature until the complete policy ends.
        p.move(slot)
        prefix_items = len(p.s) - 2
        p.b += _leaf_program(leaf)
        p.s.pop()
        p.s.pop()
        result = p.mark()
        leaf_results[policy_core.leaf_id(leaf)] = result
        if type(leaf) in (policy_core.Key, policy_core.Oracle):
            signature_stats = compile_ots_verifier(leaf.public_key, leaf.b)[1]
            maximum_items = max(maximum_items,
                                prefix_items + signature_stats['max_stack_items'],
                                prefix_items + 5)
        else:
            maximum_items = max(maximum_items, prefix_items + 5)
    result = _expression(p, policy, leaf_results, lock_fields)
    p.keep_only([result])
    p.move(result)
    p.emit('VERIFY')
    p.s.pop()
    p.num(1)
    if len(p.s) != 1:
        raise RuntimeError('invalid compiler final stack')
    script = bytes(p.b)
    return script, {
        'policy_id': policy_core.policy_id(policy).hex(),
        'script_bytes': len(script),
        'leaf_count': len(leaves),
        'initial_stack_items': 1 + len(leaves) + len(additional_inputs),
        'max_stack_items': max(maximum_items, p.maxdepth),
        'signature_leaf_count': sum(type(x) is policy_core.Key for x in leaves),
        'oracle_leaf_count': sum(type(x) is policy_core.Oracle for x in leaves),
        'hashlock_leaf_count': sum(type(x) is policy_core.HashLock for x in leaves),
        'requires_spend_envelope': lock_fields is not None,
        'opcode_counts': _opcode_counts(script),
        'native_transaction_output_binding': False,
        'production_node_validated': False,
    }


def compile_policy(policy):
    """Compile the existing application-message policy format unchanged.

    Native transaction binding uses the separate, versioned compiler in
    ``hashsync_native``. This entry point retains its original semantics.
    """
    return _compile_policy(policy)


def policy_witness(policy, message, witnesses):
    """Return immutable stack fields in the compiler's canonical leaf order.

    Unknown witness IDs or invalid framing fail before serialization. Signature
    and preimage correctness remains the responsibility of the actual verifier.
    """
    if type(message) not in (bytes, bytearray, memoryview):
        raise TypeError('message must be bytes-like')
    message = bytes(message)
    if len(message) > policy_core.MAX_MESSAGE_BYTES:
        raise ValueError('message byte limit')
    return [message, *policy_core.pack_witness(policy, witnesses)]


def run_policy(script, stack):
    """Execute emitted bytecode locally; require exactly one true result."""
    try:
        result, steps = execute(script, stack)
        return len(result) == 1 and truth(result[0]), steps
    except (ValueError, AssertionError, IndexError, OverflowError,
            ZeroDivisionError, TypeError) as error:
        return False, str(error)


__all__ = ['compile_policy', 'policy_witness', 'run_policy']
