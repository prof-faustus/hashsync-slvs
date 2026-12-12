"""Native-opcode verifier for the HashSync SHA-256 one-time signature.

``compile_ots_verifier(public_key, b)`` fixes a 32-byte owner key in the
locking script.  The initial stack is ``[message, signature]``; a successful
execution leaves ``[b'\x01']``.  The diagnostic dynamic-key form accepts
``[message, signature, public_key]`` and must be preceded by a trusted-key
check when used inside an application.

This module emits ordinary bytecode supported by the repository's independent
``bsv_script.execute`` interpreter.  It does not use CHECKSIG, invented
opcodes, or runtime loops.  Local interpreter success is not production BSV
node validation, consensus acceptance, or transaction-output binding.
"""
from __future__ import annotations

from bsv_script import P, execute, pushnum, truth
from hashsync_ots import D_KEY, D_MSG, DEFAULT_B, PK_BYTES, params


def _continue_chain(p: P, value, remaining, bits: int):
    """Hash by a nonnegative ``bits``-bit count, using unrolled bit blocks.

    With ``[..., remaining, value]`` on the stack, each bit conditionally
    executes 1, 2, 4, ... SHA256 opcodes.  DIV/MOD act on a nonnegative Script
    number, so truncating division has the required integer semantics.  Both
    paths through a conditional have the same stack shape.
    """
    p.move(remaining)
    p.move(value)
    p.maxdepth = max(p.maxdepth, len(p.s) + 2)
    for bit in range(bits - 1):
        p.emit('OVER')
        p.b += pushnum(2)
        p.emit('MOD')
        p.emit('IF')
        for _ in range(1 << bit):
            p.emit('SHA256')
        p.emit('ENDIF')
        p.emit('SWAP')
        p.b += pushnum(2)
        p.emit('DIV')
        p.emit('SWAP')
    # After bits-1 divisions the remaining number is already 0 or 1.
    # Consume it directly instead of copying, reducing modulo two, and
    # dropping it after the branch.
    p.emit('SWAP')
    p.emit('IF')
    for _ in range(1 << (bits - 1)):
        p.emit('SHA256')
    p.emit('ENDIF')
    p.s.remove(remaining)
    return value


def _take_digit(p: P, number, width: int, *, last: bool = False):
    p.move(number)
    if last:
        # The bounded digest/checksum fits the declared number of digits,
        # so its final quotient is zero and its last remainder is itself.
        return number, None
    p.maxdepth = max(p.maxdepth, len(p.s) + 2)
    # [n] -> [n, n//w] -> [n//w, n] -> [n//w, n%w].
    # Reuse the original number label for its updated quotient.
    p.emit('DUP')
    p.b += pushnum(width)
    p.emit('DIV')
    p.emit('SWAP')
    p.b += pushnum(width)
    p.emit('MOD')
    digit = p.mark()
    return digit, number


def _complement(p: P, digit, maximum: int):
    p.move(digit)
    p.maxdepth = max(p.maxdepth, len(p.s) + 1)
    p.b += pushnum(maximum)
    p.emit('SWAP')
    p.emit('SUB')
    return digit


def _add_to_checksum(p: P, checksum, remaining):
    p.move(remaining)
    p.move(checksum)
    p.maxdepth = max(p.maxdepth, len(p.s) + 1)
    p.emit('OVER')
    p.emit('ADD')
    return checksum


def _take_block(p: P, signature):
    p.move(signature)
    p.maxdepth = max(p.maxdepth, len(p.s) + 1)
    p.b += pushnum(32)
    p.emit('SPLIT')
    p.s.pop()
    value = p.mark()
    signature = p.mark()
    return value, signature


def _append_endpoint(p: P, endpoints, endpoint):
    p.move(endpoint)
    p.move(endpoints)
    p.emit('SWAP')
    p.emit('CAT')
    p.s.pop()
    p.s.pop()
    p.s.append(endpoints)
    return endpoints


def compile_ots_verifier(public_key: bytes | None, b: int = DEFAULT_B):
    """Return ``(script_bytes, statistics)`` for an OTS verifier.

    A supplied public key is embedded in the script.  ``None`` selects the
    diagnostic dynamic-key form, which does not itself establish ownership.
    The compiler checks the profile and fixed key before emitting bytecode.
    On-chain witnesses must contain the exact nonce-plus-chain encoding;
    trailing or truncated signature bytes are rejected by OP_SIZE.
    """
    profile = params(b)
    if public_key is not None and (
        type(public_key) is not bytes or len(public_key) != PK_BYTES
    ):
        raise ValueError('public key must be exactly 32 immutable bytes')
    fixed = public_key is not None
    p = P(['M', 'S'] if fixed else ['M', 'S', 'PK'])
    key = p.push(public_key) if fixed else 'PK'
    if not fixed:
        p.size(key, PK_BYTES)
    p.size('S', profile.signature_bytes)
    nonce, signature = p.split('S', 32)

    # A positive eight-byte NUM2BIN is the unsigned little-endian byte length
    # for every byte string representable in the local Python harness.
    message_copy = p.copy('M')
    p.emit('SIZE')
    length = p.mark()
    width = p.num(8)
    length = p.op('NUM2BIN', length, width, consume=(length, width))
    p.drop(message_copy)
    domain = p.push(D_MSG + bytes([b]))
    key_copy = p.copy(key)
    preimage = p.join([domain, key_copy, nonce, length, 'M'])
    digest = p.unary('SHA256', preimage, True)

    # Script numbers are signed magnitude.  Appending a zero byte preserves
    # all 256 digest bits and forces a nonnegative little-endian integer.
    zero = p.push(b'\x00')
    digest = p.cat(digest, zero)
    digest = p.unary('BIN2NUM', digest, True)
    checksum = p.num(0)
    endpoints = p.push(D_KEY + bytes([b]))

    for index in range(profile.k):
        digit, digest = _take_digit(p, digest, profile.w,
                                    last=index + 1 == profile.k)
        remaining = _complement(p, digit, profile.w - 1)
        checksum = _add_to_checksum(p, checksum, remaining)
        value, signature = _take_block(p, signature)
        endpoint = _continue_chain(p, value, remaining, b)
        endpoints = _append_endpoint(p, endpoints, endpoint)
    assert digest is None

    for index in range(profile.c):
        last = index + 1 == profile.c
        digit, checksum = _take_digit(p, checksum, profile.w, last=last)
        remaining = _complement(p, digit, profile.w - 1)
        if last:
            # The exact total-length check and previous splits leave exactly
            # one final 32-byte chain value, with no remainder to preserve.
            value, signature = signature, None
        else:
            value, signature = _take_block(p, signature)
        endpoint = _continue_chain(p, value, remaining, b)
        endpoints = _append_endpoint(p, endpoints, endpoint)
    assert checksum is None and signature is None
    candidate = p.unary('SHA256', endpoints, True)
    p.eqverify(candidate, key, consume=(candidate, key))
    p.keep_only([])
    p.num(1)
    assert len(p.s) == 1
    script = bytes(p.b)
    stats = {
        'b': b,
        'w': profile.w,
        'data_chains': profile.k,
        'checksum_chains': profile.c,
        'chains': profile.L,
        'signature_bytes': profile.signature_bytes,
        'script_bytes': len(script),
        'fixed_public_key': fixed,
        'initial_stack_items': 2 if fixed else 3,
        'max_stack_items': p.maxdepth,
        'opcode_counts': dict(p.counts),
        'static_sha256_opcodes': p.counts.get('SHA256', 0),
    }
    return script, stats


def run_ots_verify(script: bytes, message: bytes, signature: bytes, *,
                   public_key: bytes | None = None):
    """Run the local interpreter and return ``(accepted, steps_or_error)``.

    Omit ``public_key`` for a fixed-key script.  Supply it only for a
    diagnostic dynamic-key script or a wrapper expecting that stack input.
    A successful result requires exactly one truthy final stack item.
    """
    stack = [message, signature]
    if public_key is not None:
        stack.append(public_key)
    try:
        result, steps = execute(script, stack)
        return len(result) == 1 and truth(result[0]), steps
    except (ValueError, AssertionError, IndexError, OverflowError,
            ZeroDivisionError) as error:
        return False, str(error)


__all__ = ['compile_ots_verifier', 'run_ots_verify']
