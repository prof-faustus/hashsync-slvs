"""Full-profile off-chain identity certificates and context mismatch tests."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import secrets
import unittest
import identity as i
import seedlock_v2 as v
from state import StateStore,OneUseError


class IdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=TemporaryDirectory();cls.store=StateStore(Path(cls.temp.name)/'identity.db',suite=v)
        cls.keys=[v.keygen(),v.keygen()]
        cls.tree=v.tree([i.issuer_leaf(pk) for _,pk in cls.keys])
        cls.root=cls.tree[-1][0];cls.certificates=[]
        for index,(secret,public) in enumerate(cls.keys):
            operational=v.leaf(v.keygen()[1],b'payment')
            cert=i.issue(secret,authority_root=cls.root,issuer_path=v.proof(cls.tree,index),
                credential_ref=b'private identity credential',operational_root=operational,
                policy=b'payment',not_before=100,not_after=200,sign_once=cls.store.sign_once)
            cls.certificates.append(cert)
    @classmethod
    def tearDownClass(cls):cls.store.close();cls.temp.cleanup()
    def context(self,certificate):
        return dict(trusted_authority_root=self.root,expected_credential_ref=b'private identity credential',
                    expected_operational_root=certificate.operational_root,expected_policy=b'payment',
                    expected_relationship_nonce=certificate.relationship_nonce,now=150)
    def test_two_independent_issuer_keys(self):
        for cert in self.certificates:self.assertTrue(i.verify(cert,**self.context(cert)))
        self.assertNotEqual(self.certificates[0].issuer_public_key,self.certificates[1].issuer_public_key)
        self.assertNotEqual(self.certificates[0].relationship_nonce,self.certificates[1].relationship_nonce)
        with self.assertRaises(OneUseError):self.store.sign_once(self.keys[0][0],b'cannot reuse identity key')
    def test_expected_context_is_mandatory(self):
        cert=self.certificates[0]
        for field,value in (('trusted_authority_root',secrets.token_bytes(64)),
                            ('expected_credential_ref',b'different person'),
                            ('expected_operational_root',secrets.token_bytes(64)),
                            ('expected_policy',b'admin'),('expected_relationship_nonce',secrets.token_bytes(40))):
            context=self.context(cert);context[field]=value
            self.assertFalse(i.verify(cert,**context),field)
    def test_validity_boundaries(self):
        cert=self.certificates[0]
        for when,result in ((99,False),(100,True),(199,True),(200,False),(True,False),(-1,False)):
            context=self.context(cert);context['now']=when
            self.assertEqual(i.verify(cert,**context),result)
    def test_signed_fields_cannot_be_changed(self):
        cert=self.certificates[0]
        for field,value in (('not_after',250),('not_before',90),('issuer_public_key',self.keys[1][1]),
                            ('signature',cert.signature[:-1]),('policy',b'admin')):
            changed=replace(cert,**{field:value});context=self.context(changed)
            if field=='policy':context['expected_policy']=b'admin'
            self.assertFalse(i.verify(changed,**context),field)
    def test_mutable_inputs_are_snapshotted(self):
        cert=self.certificates[0];nonce=bytearray(cert.relationship_nonce)
        copied=replace(cert,relationship_nonce=nonce);nonce[0]^=1
        self.assertEqual(copied.relationship_nonce,cert.relationship_nonce)
        self.assertTrue(i.verify(copied,**self.context(copied)))
    def test_identity_data_absent_from_transition(self):
        cert=self.certificates[0];pk=v.keygen()[1]
        msg=v.transition_message(b'asset',b'prior',cert.operational_root,pk,b'payment',secrets.token_bytes(64),b'pay Alice')
        for secret_identity_field in (cert.credential_ref,cert.relationship_nonce,cert.authority_root):
            self.assertNotIn(secret_identity_field,msg)
    def test_path_validation(self):
        cert=self.certificates[0]
        for direction in (True,-1,2,1.0):
            with self.assertRaises(ValueError):replace(cert,issuer_path=((direction,bytes(64)),))
        with self.assertRaises(ValueError):replace(cert,issuer_path=tuple((0,bytes(64)) for _ in range(33)))

if __name__=='__main__':unittest.main(verbosity=2)
