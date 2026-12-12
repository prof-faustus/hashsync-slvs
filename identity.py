"""Off-chain identity certificates for independently generated operational roots.

A relying party pins an identity authority root using its own identity evidence.
Each certificate consumes one distinct issuer key in that private Merkle tree.
Neither the certificate nor the authority root is inserted in on-chain messages.
This gives explicit certificate verification, not a proof against graph analysis.
"""
from __future__ import annotations
from dataclasses import dataclass
import secrets
import seedlock_v2 as default_suite

CERT_DOMAIN=b'HSID-v2\x00'
ISSUER_POLICY=b'HSID-v2:one-use-certificate'
MAX_DEPTH=32


def _bytes(value,label,width=None):
    if type(value) not in (bytes,bytearray,memoryview):
        raise TypeError(label+' must be bytes-like')
    value=bytes(value)
    if width is not None and len(value)!=width:raise ValueError(label+' width')
    return value


def _time(value):
    if type(value) is not int or not 0<=value<(1<<64):raise ValueError('unsigned integer time required')
    return value


def _path(value):
    if type(value) not in (tuple,list):raise ValueError('invalid certificate path')
    items=tuple(value)
    if len(items)>MAX_DEPTH:raise ValueError('invalid certificate path')
    result=[]
    for pair in items:
        if type(pair) not in (tuple,list):raise ValueError('invalid path item')
        pair=tuple(pair)
        if len(pair)!=2:raise ValueError('invalid path item')
        direction,sibling=pair
        if type(direction) is not int or direction not in (0,1):raise ValueError('noncanonical path direction')
        result.append((direction,_bytes(sibling,'sibling',64)))
    return tuple(result)


@dataclass(frozen=True)
class Certificate:
    authority_root:bytes
    issuer_public_key:bytes
    issuer_path:tuple
    credential_ref:bytes
    relationship_nonce:bytes
    operational_root:bytes
    policy:bytes
    not_before:int
    not_after:int
    signature:bytes
    profile:bytes=b'SLVS-v2\x00'

    def __post_init__(self):
        for name,width in (('authority_root',64),('issuer_public_key',64),('credential_ref',None),
                           ('relationship_nonce',40),('operational_root',64),('policy',None),
                           ('signature',None),('profile',8)):
            object.__setattr__(self,name,_bytes(getattr(self,name),name,width))
        object.__setattr__(self,'issuer_path',_path(self.issuer_path))
        _time(self.not_before);_time(self.not_after)
        if self.not_after<=self.not_before:raise ValueError('empty validity interval')
        if not self.credential_ref:raise ValueError('credential reference required')

    def message(self):
        fields=(self.profile,self.authority_root,self.issuer_public_key,self.credential_ref,
                self.relationship_nonce,self.operational_root,self.policy,
                self.not_before.to_bytes(8,'little'),self.not_after.to_bytes(8,'little'))
        return CERT_DOMAIN+b''.join(len(x).to_bytes(8,'little')+x for x in fields)


def issuer_leaf(public_key,*,suite=default_suite):
    return suite.leaf(_bytes(public_key,'issuer public key',64),ISSUER_POLICY)


def issue(secret,*,authority_root,issuer_path,credential_ref,operational_root,policy,
          not_before,not_after,sign_once,relationship_nonce=None,suite=default_suite):
    """sign_once must consume the key durably; StateStore.sign_once is supported.

    Supplied nonces must be independently fresh. Omitting one draws 40 random
    bytes. This module has no network calls and keeps the certificate off-chain.
    """
    secret=_bytes(secret,'secret',40)
    nonce=secrets.token_bytes(40) if relationship_nonce is None else relationship_nonce
    certificate=Certificate(authority_root,suite.public_key(secret),issuer_path,credential_ref,
                            nonce,operational_root,policy,not_before,not_after,b'',suite.VERSION)
    if not suite.membership(certificate.authority_root,certificate.issuer_public_key,
                            ISSUER_POLICY,certificate.issuer_path):
        raise ValueError('issuer key is not authorised by the identity root')
    signature=_bytes(sign_once(secret,certificate.message()),'signature')
    if len(signature)!=suite.DEFAULT.sigbytes or not suite.verify(certificate.issuer_public_key,certificate.message(),signature):
        raise ValueError('certificate signing callback returned an invalid signature/profile')
    from dataclasses import replace
    return replace(certificate,signature=signature)


def verify(certificate,*,trusted_authority_root,expected_credential_ref,expected_operational_root,
           expected_policy,expected_relationship_nonce,now,suite=default_suite):
    """All expected values come from relying-party context, never from the certificate.

    Trusting a self-supplied authority root would only prove self-signing.
    Validity uses [not_before, not_after). Identity evidence, revocation and
    authority-root replacement are separate relying-party policy decisions.
    """
    try:
        if type(certificate) is not Certificate:return False
        trusted=_bytes(trusted_authority_root,'trusted authority root',64)
        expected_ref=_bytes(expected_credential_ref,'credential reference')
        expected_root=_bytes(expected_operational_root,'operational root',64)
        expected_policy=_bytes(expected_policy,'policy')
        expected_nonce=_bytes(expected_relationship_nonce,'relationship nonce',40)
        _time(now)
        if certificate.profile!=suite.VERSION:return False
        if certificate.authority_root!=trusted or certificate.credential_ref!=expected_ref:return False
        if certificate.operational_root!=expected_root or certificate.policy!=expected_policy:return False
        if certificate.relationship_nonce!=expected_nonce:return False
        if not certificate.not_before<=now<certificate.not_after:return False
        if len(certificate.signature)!=suite.DEFAULT.sigbytes:return False
        if not suite.membership(trusted,certificate.issuer_public_key,ISSUER_POLICY,certificate.issuer_path):return False
        return suite.verify(certificate.issuer_public_key,certificate.message(),certificate.signature)
    except (TypeError,ValueError,OverflowError):
        return False
