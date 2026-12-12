"""Independent adversarial checks; never edits a baseline source/artifact.

Run from the repository root with ``python redteam/test_vm_attacks.py``.
Pass ``--full`` for metered 512-round executions. These checks report local
interpreter observations; they are not a production-node conformance claim.
"""
from __future__ import annotations

import argparse
import inspect
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import seedlock as v
import compact as c
import bsv_script as b


def require(ok, label):
    if not ok:
        raise AssertionError(label)


def accepted(script, args):
    try:
        out, _ = b.execute(script, args)
        return out == [b'\x01']
    except (ValueError, AssertionError, IndexError, OverflowError):
        return False


def differential():
    positives = mutations = 0
    for compact in (False, True):
        sign = c.sign if compact else v.sign
        verify = c.verify if compact else v.verify
        for rounds in (1, 2, 4, 8):
            p = v.Params(rounds)
            script, _ = b.compile_verifier(rounds, compact_format=compact)
            for message in (b'', b'\x80\x00\xff', bytes(range(256))):
                secret, public = v.keygen()
                signature = sign(secret, message, p)
                require(verify(public, message, signature, p), 'reference positive')
                require(accepted(script, [message, signature, public]), 'dynamic Script positive')
                fixed, _ = b.compile_verifier(rounds, public, compact_format=compact)
                require(accepted(fixed, [message, signature]), 'fixed Script positive')
                positives += 2
                # Nonce, challenge, delta, output shares, tag, seed and log data.
                offsets = (0, 40, 167, 168, 208, 272, 336,
                           168 + v.PUBLIC_HEADER, 168 + v.PUBLIC_HEADER + 40,
                           len(signature) - 1)
                for pos in offsets:
                    changed = bytearray(signature)
                    changed[pos] ^= 1
                    changed = bytes(changed)
                    ref = verify(public, message, changed, p)
                    native = accepted(script, [message, changed, public])
                    require(ref == native, 'reference/Script mutation disagreement')
                    require(not ref, 'altered signature accepted')
                    mutations += 1
                for changed in (signature[:-1], signature + b'\x00'):
                    require(not verify(public, message, changed, p), 'reference length')
                    require(not accepted(script, [message, changed, public]), 'Script length')
                    mutations += 1
    return {'positive_script_checks': positives, 'mutated_signature_checks': mutations}


def directions():
    tested = 0
    for compact in (False, True):
        sign = c.sign if compact else v.sign
        p = v.Params(2)
        keys = [v.keygen(), v.keygen()]
        policy = b'policy'
        tree = v.tree([v.leaf(pk, policy) for _, pk in keys])
        root = tree[-1][0]
        asset, prior, action = b'asset', b'prior', b'action'
        successor = bytes(range(64))
        script, _ = b.compile_transition(root, asset, 1, 2, compact_format=compact)
        for index, (secret, public) in enumerate(keys):
            message = v.transition_message(asset, prior, root, public, policy, successor, action)
            signature = sign(secret, message, p)
            path = v.proof(tree, index)
            sibling = path[0][1]
            for direction in range(256):
                args = [prior, policy, successor, action, bytes([direction]) + sibling, signature, public]
                require(accepted(script, args) == (direction == index), 'noncanonical/wrong path accepted')
                tested += 1
    return {'direction_encodings_tested': tested}


def malformed_vm_observations():
    # The interpreter skips every unknown byte in a dead branch, including
    # 0x65 / 0x66. These byte values are not in its supported opcode dictionary.
    skipped = []
    for opcode in (0x65, 0x66, 0xff):
        program = b'\x00\x63' + bytes([opcode]) + b'\x68\x51'
        require(accepted(program, []) == (opcode == 0xff), 'disabled conditional validation')
        require(not accepted(bytes([opcode]), []), 'active unknown opcode accepted')
        if accepted(program, []):skipped.append(hex(opcode))
    # max_steps is not a byte/heap budget. This safe-sized reproduction turns
    # a compact program into a 16 MiB item before its third step completes.
    requested = 16 * 1024 * 1024
    program = b.pushnum(0) + b.pushnum(requested) + bytes([b.OP['NUM2BIN']])
    out, steps = b.execute(program, max_steps=3)
    require(len(out) == 1 and len(out[0]) == requested, 'allocation reproduction')
    return {'unsupported_inactive_opcodes_accepted': skipped,
            'num2bin_program_bytes': len(program), 'num2bin_output_bytes': len(out[0]),
            'num2bin_steps': steps}


def parameter_boundary():
    secret, public = v.keygen()
    p = v.Params(3)
    signature = v.sign(secret, b'non-power-of-two profile', p)
    require(v.verify(public, b'non-power-of-two profile', signature, p), 'Params(3) reference')
    try:
        b.compile_verifier(3)
    except ValueError as error:
        return {'reference_rounds_3': 'accepted', 'compiler_rounds_3': str(error)}
    raise AssertionError('compiler parameter behavior changed')


class MeteredStack(list):
    pc = 0
    latest = None

    def __init__(self, values=()):
        super().__init__(values)
        MeteredStack.latest = self
        self.live = sum(map(len, self))
        self.max_live = self.live
        self.max_item = max(map(len, self), default=0)
        self.max_items = len(self)
        self.max_items_pc = 0

    def append(self, value):
        super().append(value)
        self.live += len(value)
        self.max_live = max(self.max_live, self.live)
        self.max_item = max(self.max_item, len(value))
        if len(self) > self.max_items:
            self.max_items = len(self)
            self.max_items_pc = MeteredStack.pc

    def pop(self, index=-1):
        value = super().pop(index)
        self.live -= len(value)
        return value

    def extend(self, values):
        for value in values:
            self.append(value)


def resource_measurements():
    # Instrument only local stack accounting, leaving actual bytecode and
    # operations unchanged. Bytes count sums stack element lengths; shared
    # Python-object allocations, temporary objects and RSS are not measured.
    measured = b.execute
    result = []
    for compact in (False, True):
        secret, public = v.keygen()
        message = b'red team resource accounting'
        signature = (c.sign if compact else v.sign)(secret, message)
        script, info = b.compile_verifier(512, compact_format=compact)
        start = time.perf_counter()
        out, steps = measured(script, [message, signature, public])
        require(out == [b'\x01'], 'metered default profile')
        valid_seconds = time.perf_counter() - start
        record = {'profile': 'C2' if compact else 'v1', 'script_bytes': len(script),
                       'signature_bytes': len(signature), 'steps': steps,
                       'max_stack_items': out.peak_items,
                       'max_items_pc': None,
                       'compiler_reported_max_stack_items': info['max_stack_items'],
                       'largest_stack_item_bytes': out.peak_element_bytes,
                       'max_logical_stack_bytes': out.peak_bytes,
                       'seconds': round(valid_seconds, 3)}
        # The attacker needs only the public signature to force all MPC work
        # before a changed message fails at the final challenge comparison.
        del secret
        start = time.perf_counter()
        try:
            measured(script, [message + b' altered by an attacker', signature, public])
        except ValueError as error:
            record['changed_message_error'] = str(error)
            record['changed_message_seconds'] = round(time.perf_counter() - start, 3)
        else:
            raise AssertionError('changed message accepted')
        result.append(record)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--full', action='store_true')
    args = parser.parse_args()
    results = {'differential': differential(), 'merkle_directions': directions(),
               'vm_observations': malformed_vm_observations(),
               'parameter_boundary': parameter_boundary()}
    if args.full:
        results['full_profile_resources'] = resource_measurements()
    print(json.dumps(results, indent=2))
