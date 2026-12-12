"""Execute both kilobyte HS1 profiles and measure complete raw transaction layouts.

Uses synthetic identities and outpoints; no network calls or native custody claim.
The database, secrets, certificates and full signatures are never printed.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import hashsync_ots as ots
from hashsync_ots_script import compile_ots_verifier
from hashsync_ots_state import (Store, Event, OneUseError, ISSUER_POLICY, leaf,
                               tree, proof, compile_transition, issue_identity, verify_identity)
import bsv_script


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def compact_size(value):
    if value < 253:
        return bytes([value])
    if value <= 0xffff:
        return b'\xfd' + struct.pack('<H', value)
    if value <= 0xffffffff:
        return b'\xfe' + struct.pack('<I', value)
    return b'\xff' + struct.pack('<Q', value)


def transaction_layout(unlocking_script, locking_script):
    """One-input/one-output serialization with an explicitly synthetic outpoint."""
    return (struct.pack('<I', 2) + b'\x01' + b'\x11' * 32 + struct.pack('<I', 0)
            + compact_size(len(unlocking_script)) + unlocking_script
            + struct.pack('<I', 0xffffffff) + b'\x01' + struct.pack('<Q', 1)
            + compact_size(len(locking_script)) + locking_script + struct.pack('<I', 0))


def profile_run(b):
    started = time.perf_counter()
    issuer_secret, issuer_pk = ots.keygen(b)
    authority_root = leaf(issuer_pk, ISSUER_POLICY, b)
    keys = [[ots.keygen(b), ots.keygen(b)] for _ in range(3)]
    policy = b'example:record'
    trees = [tree([leaf(pk, policy, b) for _, pk in pair]) for pair in keys]
    roots = [levels[-1][0] for levels in trees]
    asset = b'example-application-log'
    prior = hashlib.sha256(b'HS1 example genesis').digest()
    actions = (b'record:one', b'record:two')
    credential = b'synthetic-private-credential'
    relationship_nonce = hashlib.sha256(b'HS1 synthetic relationship').digest()
    now = int(time.time())
    context = dict(trusted_authority_root=authority_root,
                   expected_credential_ref=credential, expected_operational_root=roots[0],
                   expected_policy=policy, expected_relationship_nonce=relationship_nonce,
                   now=now, b=b)

    def policy_check(event):
        return event.asset == asset and event.policy == policy and event.action in actions

    with TemporaryDirectory(prefix='hashsync-kilobyte-') as directory:
        database = Path(directory) / 'one-use.sqlite3'
        with Store(database, b) as store:
            certificate = issue_identity(store, issuer_secret, authority_root=authority_root,
                                         issuer_path=(), credential_ref=credential,
                                         operational_root=roots[0], policy=policy,
                                         not_before=now - 1, not_after=now + 3600,
                                         relationship_nonce=relationship_nonce)
            require(verify_identity(certificate, **context), 'private identity certificate')
            store.register(asset, prior, roots[0])
            first = Event(asset, prior, roots[0], keys[0][0][1], policy, roots[1],
                          actions[0], proof(trees[0], 0), b=b)
            first = replace(first, signature=store.sign_once(keys[0][0][0], first.message()))
            copied = bytes(bytearray(first.signature))
            require(ots.verify(first.public_key, first.message(), copied, b), 'public signature copy')
            changed = replace(first, action=actions[1])
            head_before = store.head(asset)
            try:
                store.accept(changed, policy_check)
            except ValueError as error:
                require(str(error) == 'invalid event authorisation', 'changed action failure reason')
            else:
                raise RuntimeError('changed action accepted')
            require(store.head(asset) == head_before, 'rejected event preserves state')
            script, _ = compile_transition(first.root, asset, prior, 1, b)
            stack, steps = bsv_script.execute(script, first.witness())
            require(stack == [b'\x01'], 'compiled rolling verifier')
            try:
                changed_stack, _ = bsv_script.execute(script, changed.witness())
            except (ValueError, IndexError, RuntimeError):
                changed_stack = []
            require(changed_stack != [b'\x01'], 'Script rejects changed action')
            accepted, first_ref = store.accept(first, policy_check)
            require(accepted, 'first event accepted')
            unlocking = b''.join(bsv_script.pushdata(item) for item in first.witness())
            successor_script, _ = compile_transition(first.next_root, asset, first_ref, 1, b)
            transaction = transaction_layout(unlocking, successor_script)
            fixed_script, _ = compile_ots_verifier(first.public_key, b)
            # All private identity fields are deliberately absent from the
            # public event fields, which were independently constructed above.
            public_fields = (first.message(), *first.witness(), script, successor_script)
            for private_value in (authority_root, credential, relationship_nonce):
                require(all(private_value not in field for field in public_fields),
                        'private identity marker absent from public format')
        with Store(database, b) as reopened:
            require(reopened.head(asset) == (first_ref, roots[1]), 'state persists after reopen')
            try:
                reopened.sign_once(keys[0][0][0], b'another message')
            except OneUseError:
                pass
            else:
                raise RuntimeError('one-use state lost after reopen')
            require(reopened.accept(first, policy_check) == (False, first_ref), 'idempotent replay')
            second = Event(asset, first_ref, roots[1], keys[1][1][1], policy, roots[2],
                           actions[1], proof(trees[1], 1), b=b)
            second = replace(second, signature=reopened.sign_once(keys[1][1][0], second.message()))
            accepted, second_ref = reopened.accept(second, policy_check)
            require(accepted, 'second event accepted')
            require(reopened.accept(first, policy_check) == (False, first_ref), 'old replay idempotent')
            require(reopened.head(asset) == (second_ref, roots[2]), 'old replay does not rewind state')
    require(len(first.signature) == (2176 if b == 4 else 1024), 'fixed signature byte budget')
    require(len(transaction) < (10000 if b == 4 else 25000), 'whole transaction byte budget')
    return dict(profile='HS1-' + str(b), status='passed', signature_bytes=len(first.signature),
                public_key_bytes=32, fixed_key_verifier_bytes=len(fixed_script),
                rolling_verifier_bytes=len(script), successor_verifier_bytes=len(successor_script),
                unlocking_script_bytes=len(unlocking),
                supporting_unlock_bytes=len(unlocking) - len(first.signature),
                transaction_framing_bytes=len(transaction) - len(unlocking) - len(successor_script),
                one_input_one_successor_output_bytes=len(transaction),
                merkle_depth=1, application_message_bytes=len(first.message()),
                local_script_steps=steps, peak_logical_stack_bytes=stack.peak_bytes,
                peak_stack_items=stack.peak_items, elapsed_seconds=round(time.perf_counter() - started, 3),
                checks=['public_copy', 'changed_action_reference_and_script_rejected', 'identity_verified',
                        'identity_markers_absent', 'one_use_persists_after_reopen', 'two_successors',
                        'replay_does_not_rewind', 'transaction_size_budget'],
                boundaries=['Synthetic serialization only; native transaction-output binding and production-node validation remain open.',
                            'Hash-based computational security; tests are not an unconditional quantum-security proof.',
                            'Identity trust and database rollback/copy protection require deployment controls.'])


if __name__ == '__main__':
    print(json.dumps({'profiles': [profile_run(4), profile_run(9)]}, indent=2))
