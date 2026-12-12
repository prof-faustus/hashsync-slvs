"""Pinned-profile API and deterministic application reference checks."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import api
import seedlock_v2 as v
from state import StateStore,ConflictError

class ApplicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=TemporaryDirectory();cls.path=Path(cls.temp.name)/'state.db'
        cls.store=StateStore(cls.path,suite=v)
        cls.keys=[v.keygen(),v.keygen()];cls.policy=b'pay'
        cls.tree=v.tree([v.leaf(pk,cls.policy) for _,pk in cls.keys]);cls.root=cls.tree[-1][0]
        cls.asset=b'application-asset';cls.prior=b'trusted-genesis-ref'
        cls.store.register_asset(cls.asset,cls.prior,cls.root)
        cls.events=[]
        for index,(secret,public) in enumerate(cls.keys):
            action=b'pay Alice 10' if index==0 else b'pay Bob 10'
            nxt=v.leaf(v.keygen()[1],cls.policy)
            message=v.transition_message(cls.asset,cls.prior,cls.root,public,cls.policy,nxt,action)
            cls.events.append(dict(asset=cls.asset,prior=cls.prior,root=cls.root,public_key=public,
                policy=cls.policy,next_root=nxt,action=action,path=v.proof(cls.tree,index),
                signature=cls.store.sign_once(secret,message)))
    @classmethod
    def tearDownClass(cls):cls.store.close();cls.temp.cleanup()
    def test_reference_policy_replay_and_conflict(self):
        event=self.events[0]
        with self.assertRaises(ValueError):api.accept_application_event(self.store,**event,policy_check=lambda _:False)
        self.assertEqual(self.store.db.execute('SELECT ref FROM assets').fetchone()[0],self.prior)
        result,ref=api.accept_application_event(self.store,**event,policy_check=lambda t:t.action==b'pay Alice 10')
        self.assertTrue(result);self.assertEqual(len(ref),64)
        result2,ref2=api.accept_application_event(self.store,**event,policy_check=lambda _:True)
        self.assertFalse(result2);self.assertEqual(ref,ref2)
        self.assertEqual(self.store.db.execute('SELECT ref FROM assets').fetchone()[0],ref)
        with self.assertRaises(TypeError):api.accept_application_event(self.store,**event,next_ref=b'relay-invented-id',policy_check=lambda _:True)
        with self.assertRaises(ConflictError):api.accept_application_event(self.store,**self.events[1],policy_check=lambda _:True)
    def test_reduced_profile_rejected_by_pinned_api(self):
        secret,public=v.keygen();signature=v.sign(secret,b'four rounds',v.Params(4))
        self.assertFalse(api.verify(public,b'four rounds',signature))
    def test_context_and_compiler_inputs(self):
        with self.assertRaises(ValueError):api.compile_owned_verifier(bytes(63))
        with self.assertRaises(ValueError):api.compile_application_template(self.root,b'',self.prior,1)
        with self.assertRaises(TypeError):api.compile_application_template(self.root,self.asset,self.prior,True)
    def test_buffer_subclasses_do_not_run_conversion_hooks(self):
        class CallbackBytes(bytes):
            def __bytes__(self):raise AssertionError('conversion hook must not run')
        with self.assertRaises(TypeError):v.public_key(CallbackBytes(40))
        with self.assertRaises(TypeError):api.compile_owned_verifier(CallbackBytes(64))
        self.assertFalse(api.verify(CallbackBytes(64),b'message',b'invalid'))

if __name__=='__main__':unittest.main(verbosity=2)
