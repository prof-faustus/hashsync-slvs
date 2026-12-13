"""Exercise hierarchical HS1 contracts on synthetic, locally observed transactions.

No external calls, native coins, real credentials or secret material are printed.
The receipts describe application acceptance and local Script execution, not
production-chain execution or native transaction introspection.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import hashsync_application as app
import hashsync_policy as policy
from hashsync_policy_script import compile_policy
from hashsync_wallet import Wallet, scope_for
from hashsync_identity_wallet import issue_identity
from hashsync_ots_state import (ISSUER_POLICY, OneUseError, leaf, tree, proof,
                               verify_identity)


def require(value, label):
    if not value:
        raise RuntimeError(label)


def sha(data):
    return hashlib.sha256(data).digest()


def profile_run(b):
    network = sha(b'HS1 demonstration network, not a live chain')
    context = app.ChainContext(1001, 1800000000)
    rows = []
    checks = []
    public_artifacts = []
    with TemporaryDirectory(prefix='hs1-contracts-') as directory, ExitStack() as resources:
        wallets = {}
        for name in ('alice', 'bob', 'carol', 'oracle', 'issuer'):
            scope = scope_for(network=network, contract=b'contract-demo',
                              output=b'private-allocation-pool', purpose=name.encode())
            wallets[name] = resources.enter_context(Wallet(
                Path(directory) / (name + '.sqlite3'), secrets.token_bytes(32), scope, b))
        ledger = resources.enter_context(app.ApplicationStore(Path(directory) / 'application.sqlite3', network))
        allocation = 0

        def key(name):
            nonlocal allocation
            allocation += 1
            wallet = wallets[name]
            path = wallet.allocate(prefix=(allocation,))
            return policy.Key(wallet.public_key(path), b), wallet, path

        def registered(condition, label):
            coin = app.Coin(app.OutPoint(sha(label.encode() + bytes([b])), 0), 5000, condition)
            ledger.register(coin, observed_locking_script=coin.locking_script())
            public_artifacts.append(coin.locking_script())
            return coin

        def payout(name='alice'):
            owner, _, _ = key(name)
            script = compile_policy(owner)[0]
            return (app.TxOutput(4990, script),), owner

        def unsigned(coin, outputs, *, locktime=0, sequence=app.FINAL_SEQUENCE):
            return app.Transaction(2, (app.TxInput(coin.outpoint, sequence=sequence),), outputs, locktime)

        def signed(transaction, coin, signers, extra=None):
            message = app.spend_message(transaction, 0, coin, network)
            witnesses = dict(extra or {})
            for node, wallet, path in signers:
                witnesses[policy.leaf_id(node)] = wallet.sign_once(path, message)
            return app.attach_witness(transaction, 0, coin, network, witnesses), witnesses

        def record(name, transaction, coin, witnesses, successor):
            accepted, txid = ledger.accept(transaction.serialize(), context=context,
                                           successor_policies={0: successor})
            require(accepted, name + ': application accepts')
            require(ledger.coin(app.OutPoint(txid, 0))[1] is None, name + ': successor registered')
            leaves = {policy.leaf_id(x): x for x in policy.ordered_leaves(coin.policy)}
            signature_lengths = [len(value) for identifier, value in witnesses.items()
                                 if type(leaves[identifier]) in (policy.Key, policy.Oracle)]
            rows.append(dict(name=name, signature_count=len(signature_lengths),
                             signature_bytes=signature_lengths,
                             spent_policy_script_bytes=len(coin.locking_script()),
                             unlocking_script_bytes=len(transaction.inputs[0].unlocking_script),
                             successor_script_bytes=len(transaction.outputs[0].locking_script),
                             total_transaction_bytes=len(transaction.serialize()),
                             application_accepted=True))
            public_artifacts.extend((transaction.serialize(), app.spend_message(transaction, 0, coin, network)))
            return txid

        # Two independent outputs, both requiring the same two participants but
        # always different operational keys. Revealing the first never signs the second.
        a1, b1, a2, b2 = key('alice'), key('bob'), key('alice'), key('bob')
        first = registered(policy.All((a1[0], b1[0])), 'joint-output-one')
        second = registered(policy.All((a2[0], b2[0])), 'joint-output-two')
        outputs1, next1 = payout()
        tx1, witness1 = signed(unsigned(first, outputs1), first, (a1, b1))
        record('A AND B / independent output 1', tx1, first, witness1, next1)
        copied = replace(unsigned(second, outputs1), inputs=(
            app.TxInput(second.outpoint, tx1.inputs[0].unlocking_script),))
        try:
            app.validate_input(copied, 0, second, network)
        except app.ApplicationError:
            checks.append('released_joint_witness_cannot_spend_independent_output')
        else:
            raise RuntimeError('copied joint authority accepted')
        outputs2, next2 = payout('bob')
        tx2, witness2 = signed(unsigned(second, outputs2), second, (a2, b2))
        record('A AND B / independent output 2', tx2, second, witness2, next2)

        recovered = a1[1].recover_signature(a1[2], app.spend_message(tx1, 0, first, network))
        require(recovered == witness1[policy.leaf_id(a1[0])], 'exact saved signature recovery')
        try:
            a1[1].sign_once(a1[2], b'another authorisation')
        except OneUseError:
            checks.append('one_use_refusal_and_exact_signature_recovery')
        else:
            raise RuntimeError('hierarchical key signed twice')

        for name in ('A OR B', 'A AND (B OR C)', 'two of three'):
            aa, bb, cc = key('alice'), key('bob'), key('carol')
            if name == 'A OR B':
                condition, signers = policy.Any((aa[0], bb[0])), (aa,)
            elif name == 'A AND (B OR C)':
                condition, signers = policy.All((aa[0], policy.Any((bb[0], cc[0])))), (aa, cc)
            else:
                condition, signers = policy.Threshold(2, (aa[0], bb[0], cc[0])), (aa, bb)
            coin = registered(condition, name)
            outputs, successor = payout()
            transaction, witnesses = signed(unsigned(coin, outputs), coin, signers)
            record(name, transaction, coin, witnesses, successor)
        checks.append('boolean_and_threshold_policies')

        # Fulfilment and refund are alternatives for the same outpoint. Correct
        # signatures for different alternatives use independent one-use keys.
        recipient, sender = key('bob'), key('alice')
        fulfilment = secrets.token_bytes(32)
        lock = policy.HashLock(sha(fulfilment))
        claim_outputs, claim_successor = payout('bob')
        refund_outputs, refund_successor = payout('alice')
        condition = policy.Any((
            policy.All((recipient[0], lock, policy.Outputs(app.outputs_commitment(claim_outputs)))),
            policy.All((sender[0], policy.After(1000), policy.Outputs(app.outputs_commitment(refund_outputs)))),
        ))
        conditional = registered(condition, 'claim-or-refund')
        claim, claim_witness = signed(unsigned(conditional, claim_outputs), conditional,
                                      (recipient,), {policy.leaf_id(lock): fulfilment})
        refund, refund_witness = signed(unsigned(conditional, refund_outputs, locktime=1000, sequence=0),
                                        conditional, (sender,))
        require(app.validate_transaction(claim, (conditional,), network, app.ChainContext(10, 10)),
                'fulfilment before deadline')
        try:
            app.validate_transaction(refund, (conditional,), network, app.ChainContext(1000, 10))
        except app.ApplicationError:
            checks.append('refund_waits_for_transaction_finality')
        else:
            raise RuntimeError('early refund accepted')
        require(app.validate_transaction(refund, (conditional,), network, context), 'refund after deadline')
        record('hash fulfilment with delayed refund', claim, conditional, claim_witness, claim_successor)
        try:
            ledger.accept(refund.serialize(), context=context, successor_policies={0: refund_successor})
        except app.ApplicationError:
            checks.append('competing_same_outpoint_alternative_rejected_atomically')
        else:
            raise RuntimeError('competing refund consumed output again')

        # One oracle attestation is produced once, then copied into two separately
        # authorised contracts with independently pinned payout vectors.
        oracle_key, oracle_wallet, oracle_path = key('oracle')
        attestor = policy.Oracle(oracle_key.public_key, b'event:delivery-42', b'delivered', b)
        attestation = oracle_wallet.sign_once(oracle_path, policy.oracle_message(attestor.event, attestor.outcome))
        for index in range(2):
            owner = key('alice')
            outputs, successor = payout('bob')
            condition = policy.All((owner[0], attestor, policy.Outputs(app.outputs_commitment(outputs))))
            coin = registered(condition, 'oracle-contract-' + str(index))
            transaction, witnesses = signed(unsigned(coin, outputs), coin, (owner,),
                                            {policy.leaf_id(attestor): bytes(bytearray(attestation))})
            redirected = replace(transaction, outputs=(app.TxOutput(4990, b'changed recipient'),))
            try:
                app.validate_transaction(redirected, (coin,), network, context)
            except app.ApplicationError:
                pass
            else:
                raise RuntimeError('changed observed payout accepted')
            record('oracle attestation copy / contract ' + str(index + 1), transaction, coin,
                   witnesses, successor)
        checks.extend(('one_oracle_attestation_copied_to_independent_contracts',
                       'observed_payout_substitution_rejected'))

        # The identity relationship remains private. Its operational Merkle tree
        # links Alice's independent keys without publishing a common issuer marker.
        issuer1, issuer2 = key('issuer'), key('issuer')
        issuers = tree([leaf(x[0].public_key, ISSUER_POLICY, b) for x in (issuer1, issuer2)])
        operational_policy = b'HS1 private participant relationship'
        operations = tree([leaf(x[0].public_key, operational_policy, b) for x in (a1, a2)])
        authority_root, operational_root = issuers[-1][0], operations[-1][0]
        credential = b'synthetic-private-participant'
        relationship_nonce = secrets.token_bytes(32)
        certificate = issue_identity(
            issuer1[1], issuer1[2], authority_root=authority_root, issuer_path=proof(issuers, 0),
            credential_ref=credential, operational_root=operational_root, policy=operational_policy,
            not_before=100, not_after=200, relationship_nonce=relationship_nonce)
        require(verify_identity(certificate, trusted_authority_root=authority_root,
                                expected_credential_ref=credential, expected_operational_root=operational_root,
                                expected_policy=operational_policy, expected_relationship_nonce=relationship_nonce,
                                now=150, b=b), 'offline hierarchical identity issuer')
        for private_marker in (authority_root, operational_root, credential, relationship_nonce):
            require(all(private_marker not in data for data in public_artifacts), 'identity marker stays private')
        checks.append('private_identity_certificate_for_hierarchical_operational_keys')

    return dict(profile='HS1-' + str(b), status='passed', signature_bytes=2176 if b == 4 else 1024,
                scenarios=rows, checks=checks,
                boundaries=[
                    'Synthetic funding and explicit trusted chain context; no native coins were spent.',
                    'Actual-byte binding is enforced by the application adapter, not by native Script introspection.',
                    'No production-node validation, channel protocol, adaptor extraction or signature aggregation.',
                    'Explicit policy programs reveal their branches; private identity certificates remain off-chain.',
                    'Local state is not rollback-resistant or network consensus; raw transaction IDs remain witness-malleable.',
                    'Conditional hash/HMAC security; no unconditional or quantified quantum-security claim.'])


if __name__ == '__main__':
    print(json.dumps({'profiles': [profile_run(4), profile_run(9)]}, indent=2))
