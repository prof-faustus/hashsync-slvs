"""Reference authority/client workflow with public synthetic transaction fixtures.

Creates fresh random, disposable authority material and never broadcasts or
funds a transaction. The in-process adapter has no deployment isolation. Default
output is a receipt; --vectors emits JSONL for the existing native interpreter
harness without implementing CHECKSIG in Python.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import hashsync_application as app
from hashsync_authority import ReferenceAuthority
from hashsync_authority_client import AuthorityWallet, InProcessAuthorityTransport
import hashsync_native as native
import hashsync_policy as policy
from native_validation.generate_vectors import Case


NETWORK = hashlib.sha256(b'HS1 authority example; synthetic network only').digest()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def build_cases():
    """Return public valid fixtures and receipts; discard authority state.

    None of these fixture outpoints corresponds to asserted live funding.
    Keeping and verifying returned signatures does not require the discarded
    authority, but no additional signature can be generated from this receipt.
    """
    cases, receipts = [], []
    for b in (4, 9):
        with TemporaryDirectory(prefix='hs1-authority-example-') as directory:
            with ReferenceAuthority(Path(directory) / 'authority.sqlite3',
                                    secrets.token_bytes(32), b=b) as authority:
                transport = InProcessAuthorityTransport(authority, b'fixture-owner')
                wallet = AuthorityWallet(transport)
                sequence = 0

                def allocate(role='owner'):
                    nonlocal sequence
                    sequence += 1
                    return wallet.allocate(scope=b'authority-demo', prefix=(sequence,),
                                           role=role,
                                           context=b'demo-allocation-' + sequence.to_bytes(4, 'big'))

                def owner_node(descriptor):
                    return policy.Key(descriptor.public_key, descriptor.b)

                def spend(label, owners, condition, extra=None):
                    successor = allocate()
                    successor_script = native.compile_native_policy(owner_node(successor), NETWORK)[0]
                    coin = native.NativeCoin(
                        app.OutPoint(hashlib.sha256(label.encode() + bytes([b])).digest(), 0),
                        10_000, condition, NETWORK)
                    unsigned = app.Transaction(2, (app.TxInput(coin.outpoint),),
                                               (app.TxOutput(9_990, successor_script),))
                    witnesses = dict(extra or {})
                    lengths = []
                    for index, descriptor in enumerate(owners):
                        wallet.bind_native(descriptor.handle, coin,
                                           observed_locking_script=coin.locking_script())
                        attempt = label.encode() + b'/' + str(index).encode()
                        signature = wallet.sign_native(descriptor.handle, unsigned, 0, coin, attempt)
                        # Restore only the client's public cache. The same
                        # authority retains consumption and exact-result state.
                        restored = AuthorityWallet(transport, descriptors=wallet.descriptors)
                        recovered = restored.recover_native(descriptor.handle, unsigned, 0, coin, attempt)
                        require(signature == recovered, 'recovery changed signature bytes')
                        require(restored.status(descriptor.handle) == 'signed', 'key was not consumed')
                        witnesses[policy.leaf_id(owner_node(descriptor))] = signature
                        lengths.append(len(signature))
                    transaction = native.attach_native_witness(unsigned, 0, coin, witnesses)
                    cases.append(Case('authority-' + label + '-b' + str(b), transaction, coin))
                    receipts.append({
                        'case': label, 'profile': 'HS1-' + str(b),
                        'owner_signature_bytes': lengths,
                        'unlocking_script_bytes': len(transaction.inputs[0].unlocking_script),
                        'successor_locking_script_bytes': len(successor_script),
                        'complete_transaction_bytes': len(transaction.serialize()),
                        'exact_result_recovery': True,
                    })

                direct = allocate()
                spend('single-owner', (direct,), owner_node(direct))
                first, second = allocate(), allocate()
                spend('two-owner-and', (first, second),
                      policy.All((owner_node(first), owner_node(second))))
                chosen, unused = allocate(), allocate()
                spend('two-owner-or', (chosen,),
                      policy.Any((owner_node(chosen), owner_node(unused))))
                require(wallet.status(unused.handle) == 'allocated',
                        'an unselected OR key was consumed')

                oracle = allocate('oracle')
                wallet.bind_oracle(oracle.handle, b'fixture-delivery', b'complete')
                attestation = wallet.sign_oracle(oracle.handle, b'fixture-delivery', b'complete',
                                                 b'oracle-attestation')
                oracle_node = policy.Oracle(oracle.public_key, b'fixture-delivery', b'complete', b)
                for index in range(2):
                    owner = allocate()
                    copied = wallet.recover_oracle(oracle.handle, b'fixture-delivery', b'complete',
                                                    b'oracle-attestation')
                    require(copied == attestation, 'oracle recovery changed attestation')
                    spend('oracle-copy-' + str(index + 1), (owner,),
                          policy.All((owner_node(owner), oracle_node)),
                          {policy.leaf_id(oracle_node): copied})

                # Only public descriptor fields are needed by the client cache;
                # the transport fixture itself deliberately lacks isolation.
                require(all(set(asdict(descriptor)) ==
                            {'handle', 'public_key', 'b', 'role', 'context'}
                            for descriptor in wallet.descriptors), 'unexpected descriptor material')

    return tuple(cases), tuple(receipts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vectors', action='store_true')
    parser.add_argument('--policy-flags', action='store_true')
    arguments = parser.parse_args()
    cases, receipts = build_cases()
    if arguments.vectors:
        for case in cases:
            for era in ('genesis', 'chronicle'):
                print(json.dumps(case.vector(era=era, policy_flags=arguments.policy_flags),
                                 sort_keys=True, separators=(',', ':')))
    else:
        print(json.dumps({
            'status': 'reference-client-workflow-passed',
            'fixtures': receipts,
            'scope': 'Synthetic one-use authority interface and native transaction construction',
            'deployment_protected': False,
            'native_interpreter_executed_by_this_example': False,
            'notes': [
                'No transactions were funded or broadcast.',
                'No secret material or private descriptors are printed.',
                'The in-process transport is not authentication or process isolation.',
                'Run --vectors through the pinned native harness for Script execution evidence.',
            ],
        }, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
