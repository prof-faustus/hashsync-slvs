"""Regression tests for the state-layer attacks found in the red-team review.

All cryptographic signatures use the complete 512-round profile. Verification
hooks coordinate mutation timing; they call the real verifier and never replace
its result. The next_ref test records an external-observation requirement, not
a fixed cryptographic guarantee.
"""
from __future__ import annotations
from dataclasses import replace
import hashlib
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import seedlock as v
import seedlock_v2 as v2
from state import StateStore,Transition,OneUseError,ConflictError,StateTransactionError


class StateAttackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key,cls.pk=v.keygen()
        cls.asset=b'redteam-asset'
        cls.prior=b'prior-observed-reference'
        cls.policy=b'pay'
        cls.root=v.leaf(cls.pk,cls.policy)
        cls.next_root=bytes(range(64))
        cls.action=b'pay the authorised recipient'
        cls.message=v.transition_message(cls.asset,cls.prior,cls.root,cls.pk,
                                        cls.policy,cls.next_root,cls.action)
        cls.signature=v.sign(cls.key,cls.message)
        cls.transition=Transition(cls.asset,cls.prior,cls.root,cls.pk,
            cls.policy,cls.next_root,cls.action,(),cls.signature,b'next-observed-reference')

    def setUp(self):
        self.temp=TemporaryDirectory()
        self.path=Path(self.temp.name)/'state.db'
        self.store=StateStore(self.path)
        self.store.register_asset(self.asset,self.prior,self.root)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_verified_root_cannot_be_replaced_by_concurrent_buffer_mutation(self):
        mutable=bytearray(self.next_root)
        attacker_root=bytes(reversed(range(64)))
        transition=replace(self.transition,next_root=mutable)
        verified=threading.Event()
        mutated=threading.Event()
        original_verify=v.verify
        worker_errors=[]

        def pause_after_real_verification(*args,**kwargs):
            result=original_verify(*args,**kwargs)
            self.assertTrue(result)
            verified.set()
            if not mutated.wait(10):
                raise AssertionError('mutation worker did not finish')
            return result

        def mutate():
            try:
                if not verified.wait(10):
                    raise AssertionError('real verification did not finish')
                mutable[:]=attacker_root
            except BaseException as exc:
                worker_errors.append(exc)
            finally:
                mutated.set()

        worker=threading.Thread(target=mutate)
        worker.start()
        try:
            with patch.object(v,'verify',side_effect=pause_after_real_verification):
                self.assertTrue(self.store.accept(transition))
        finally:
            verified.set()
            worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertEqual(worker_errors,[])
        self.assertEqual(bytes(mutable),attacker_root)
        stored=self.store.db.execute('SELECT root FROM assets WHERE asset=?',(self.asset,)).fetchone()[0]
        self.assertEqual(stored,self.next_root)
        altered=v.transition_message(self.asset,self.prior,self.root,self.pk,
                                     self.policy,attacker_root,self.action)
        self.assertFalse(original_verify(self.pk,altered,self.signature))

    def test_signer_snapshots_key_and_message_before_reservation_and_signing(self):
        secret,public=v.keygen()
        replacement_secret,replacement_public=v.keygen()
        key_buffer=bytearray(secret)
        message_buffer=bytearray(b'original approved message')
        original_message=bytes(message_buffer)
        original_sign=v.sign

        def mutate_then_sign(key,message):
            self.assertIs(type(key),bytes)
            self.assertIs(type(message),bytes)
            key_buffer[:]=replacement_secret
            message_buffer[:]=b'replaced message'
            return original_sign(key,message)

        with patch.object(v,'sign',side_effect=mutate_then_sign):
            signature=self.store.sign_once(key_buffer,message_buffer)
        self.assertTrue(v.verify(public,original_message,signature))
        self.assertFalse(v.verify(replacement_public,bytes(message_buffer),signature))
        record=self.store.db.execute('SELECT message_digest FROM consumed WHERE pk=?',(public,)).fetchone()
        self.assertEqual(record,(hashlib.sha256(original_message).digest(),))
        with self.assertRaises(OneUseError):
            self.store.sign_once(secret,b'a different message')

    def test_open_caller_transaction_cannot_release_uncommitted_signature(self):
        key,public=v.keygen()
        self.store.db.execute('BEGIN')
        with patch.object(v,'sign',wraps=v.sign) as signer:
            with self.assertRaises(StateTransactionError):
                self.store.sign_once(key,b'first')
            signer.assert_not_called()
        self.assertTrue(self.store.db.in_transaction)
        self.store.db.execute('ROLLBACK')
        self.assertIsNone(self.store.db.execute('SELECT pk FROM consumed WHERE pk=?',(public,)).fetchone())
        signature=self.store.sign_once(key,b'first legitimate signature')
        self.assertTrue(v.verify(public,b'first legitimate signature',signature))
        self.assertFalse(self.store.db.in_transaction)
        with self.assertRaises(OneUseError):
            self.store.sign_once(key,b'second')

    def test_implicit_transaction_mode_is_rejected_before_signing(self):
        key,_=v.keygen()
        self.store.db.isolation_level='DEFERRED'
        with patch.object(v,'sign',wraps=v.sign) as signer:
            with self.assertRaises(StateTransactionError):
                self.store.sign_once(key,b'will not be released')
            signer.assert_not_called()
        self.assertFalse(self.store.db.in_transaction)

    def test_canonical_path_and_bytes_validation_precedes_verification(self):
        invalid_paths=(None,iter(()),((0,),),((2,bytes(64)),),
                       ((True,bytes(64)),),((0,bytes(63)),),
                       ((0,'not bytes'),),tuple((0,bytes(64)) for _ in range(33)))
        with patch.object(v,'verify',wraps=v.verify) as verifier:
            for path in invalid_paths:
                with self.subTest(path=repr(path)[:80]):
                    with self.assertRaises((TypeError,ValueError)):
                        self.store.accept(replace(self.transition,path=path))
            for field in ('asset','prior','root','pk','policy','next_root','action','signature','next_ref'):
                with self.subTest(field=field):
                    with self.assertRaises(TypeError):
                        self.store.accept(replace(self.transition,**{field:'text instead of bytes'}))
            verifier.assert_not_called()

    def test_state_acceptance_does_not_adopt_callers_open_transaction(self):
        self.store.db.execute('BEGIN')
        with self.assertRaises(StateTransactionError):
            self.store.accept(self.transition)
        self.assertTrue(self.store.db.in_transaction)
        self.store.db.execute('ROLLBACK')
        self.assertTrue(self.store.accept(self.transition))

    def test_unsigned_reference_requires_trusted_event_adapter(self):
        # Intentional surviving boundary: a signature cannot authenticate a
        # caller-provided event identifier omitted from its signed message.
        relay_modified=replace(self.transition,next_ref=b'relay-supplied-reference')
        self.assertTrue(self.store.accept(relay_modified))
        with self.assertRaises(ConflictError):
            self.store.accept(self.transition)
        row=self.store.db.execute('SELECT ref FROM assets WHERE asset=?',(self.asset,)).fetchone()
        self.assertEqual(row,(b'relay-supplied-reference',))

    def test_modified_action_fails_without_advancing_state(self):
        with self.assertRaises(ValueError):
            self.store.accept(replace(self.transition,action=b'pay attacker'))
        self.assertEqual(self.store.db.execute('SELECT ref,root FROM assets WHERE asset=?',
                         (self.asset,)).fetchone(),(self.prior,self.root))

    def test_v2_suite_and_cross_profile_consumption(self):
        key,public=v2.keygen()
        store2=StateStore(self.path,suite=v2)
        try:
            sig=store2.sign_once(key,b'v2 message')
            self.assertTrue(v2.verify(public,b'v2 message',sig))
            self.assertFalse(v.verify(public,b'v2 message',sig))
            with self.assertRaises(OneUseError):
                self.store.sign_once(key,b'v1 reuse must fail')
        finally:
            store2.close()

    def test_v2_transition_uses_v2_membership_and_message_domains(self):
        key,public=v2.keygen()
        policy=b'v2-pay';root=v2.leaf(public,policy)
        asset=b'v2-asset';prior=b'v2-prior';successor=bytes([17])*64
        msg=v2.transition_message(asset,prior,root,public,policy,successor,b'v2 action')
        store2=StateStore(self.path,suite=v2)
        try:
            store2.register_asset(asset,prior,root)
            signature=store2.sign_once(key,msg)
            transition=Transition(asset,prior,root,public,policy,successor,b'v2 action',(),signature,b'v2-next')
            self.assertTrue(store2.accept(transition))
            self.assertFalse(store2.accept(transition))
        finally:
            store2.close()


if __name__=='__main__':
    unittest.main(verbosity=2)
