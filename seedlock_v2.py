"""SLVS v2 full-transcript research profile.

The expansion component counter precedes the complete domain/input. This
removes the v1 identical-prefix chaining-state factorisation; it does not
establish a complete quantum security reduction. V1 remains available for
reproducing the audited baseline. No EC or network dependencies.
"""
from __future__ import annotations
import hashlib
import secrets
from seedlock import (KEY_BYTES, SEED_BYTES, NONCE_BYTES, PK_BYTES, TAG_BYTES,
    CHALLENGE_BYTES, GATES, LOG_BYTES, PUBLIC_HEADER, HEADER, Params, DEFAULT,
    xor, xor3, words, to_columns, from_columns, trits, mpc_all, mpc_pair)
from seedlock import public_key as _public_key

VERSION=b'SLVS-v2\x00'
PREFIX_COUNTER=True
D_TAG=VERSION+b'T'
D_MASK=VERSION+b'M'
D_TAPE=VERSION+b'R'
D_PAD=VERSION+b'X'
D_CHALLENGE=VERSION+b'C'
D_LEAF=VERSION+b'L'
D_NODE=VERSION+b'N'
D_MSG=VERSION+b'A'
D_CERT=VERSION+b'I'

def _snapshot(value,label):
    if type(value) not in (bytes,bytearray,memoryview):
        raise TypeError(label+' must be bytes-like')
    return bytes(value)

def public_key(k):
    return _public_key(_snapshot(k,'key'))

def keygen():
    key=secrets.token_bytes(KEY_BYTES)
    return key,public_key(key)

def H(d,x,out):
    if type(d) is not bytes or len(d)!=9:
        raise ValueError('domain must have exactly nine bytes')
    if type(out) is not int or not 0<=out<=32*(1<<32):
        raise ValueError('invalid expansion size')
    x=_snapshot(x,'hash input')
    # The counter changes the first compression block, not just the suffix.
    return b''.join(hashlib.sha256(i.to_bytes(4,'little')+d+x).digest()
                    for i in range((out+31)//32))[:out]

def challenge(pk,message,nonce,headers,ciphercols):
    return H(D_CHALLENGE,pk+nonce+len(message).to_bytes(8,'little')+message+
             headers+b''.join(ciphercols),CHALLENGE_BYTES)

def trits(u,r):
    x=int.from_bytes(u,'little');out=[]
    for _ in range(r):x,t=divmod(x,3);out.append(t)
    return out

def sign(k:bytes,message:bytes,p=DEFAULT)->bytes:
    """Use exactly once per key. Enforce durable one-use outside this pure function."""
    k=_snapshot(k,'key');message=_snapshot(message,'message')
    pk=public_key(k);nonce=secrets.token_bytes(NONCE_BYTES)
    recs=[];used=set()
    for _ in range(p.rounds):
        ss=[]
        for j in range(3):
            while True:
                s=secrets.token_bytes(SEED_BYTES)
                if s not in used:used.add(s);ss.append(s);break
        masks=[H(D_MASK,s,KEY_BYTES) for s in ss]
        delta=xor(k,xor3(*masks));shares=[xor(masks[0],delta),masks[1],masks[2]]
        tapes=[words(H(D_TAPE,s,LOG_BYTES)) for s in ss]
        logs,outs=mpc_all(shares,tapes)
        if xor3(*outs)!=pk:raise AssertionError('MPC correctness failure')
        tags=[H(D_TAG,s,TAG_BYTES) for s in ss]
        cs=[xor(log,H(D_PAD,s,LOG_BYTES)) for log,s in zip(logs,ss)]
        header=delta+outs[0]+outs[1]+b''.join(tags)
        recs.append((header,ss,cs))
    headers=b''.join(rec[0] for rec in recs)
    cols=[to_columns([rec[2][i] for rec in recs]) for i in range(3)]
    u=challenge(pk,message,nonce,headers,cols);es=trits(u,p.rounds)
    out_headers=[];nextrows=[];hiddenrows=[]
    for e,(hdr,ss,cs) in zip(es,recs):
        j,h=(e+1)%3,(e+2)%3
        out_headers.append(hdr+ss[e]+ss[j]);nextrows.append(cs[j]);hiddenrows.append(cs[h])
    sig=nonce+u+b''.join(out_headers)+to_columns(nextrows)+to_columns(hiddenrows)
    assert len(sig)==p.sigbytes
    return sig

def verify(pk:bytes,message:bytes,sig:bytes,p=DEFAULT)->bool:
    try:pk=_snapshot(pk,'public key');message=_snapshot(message,'message');sig=_snapshot(sig,'signature')
    except (TypeError,ValueError):return False
    if len(pk)!=PK_BYTES or len(sig)!=p.sigbytes:return False
    nonce=sig[:NONCE_BYTES];u=sig[NONCE_BYTES:NONCE_BYTES+CHALLENGE_BYTES]
    es=trits(u,p.rounds);off=NONCE_BYTES+CHALLENGE_BYTES
    headers=[];records=[]
    for _ in range(p.rounds):
        hdr=sig[off:off+PUBLIC_HEADER];ss=sig[off+PUBLIC_HEADER:off+HEADER]
        off+=HEADER;headers.append(hdr);records.append((hdr,ss[:SEED_BYTES],ss[SEED_BYTES:]))
    rowsj=from_columns(sig[off:off+p.rounds*LOG_BYTES],p.rounds)
    rowsh=from_columns(sig[off+p.rounds*LOG_BYTES:],p.rounds)
    absrows=[[],[],[]]
    for e,(hdr,si,sj),cj,ch in zip(es,records,rowsj,rowsh):
        j,h=(e+1)%3,(e+2)%3
        if si==sj:return False
        delta=hdr[:KEY_BYTES];o0=hdr[KEY_BYTES:KEY_BYTES+PK_BYTES]
        o1=hdr[KEY_BYTES+PK_BYTES:KEY_BYTES+2*PK_BYTES]
        os=(o0,o1,xor3(pk,o0,o1))
        tb=hdr[KEY_BYTES+2*PK_BYTES:];tags=[tb[i*TAG_BYTES:(i+1)*TAG_BYTES] for i in range(3)]
        if H(D_TAG,si,TAG_BYTES)!=tags[e] or H(D_TAG,sj,TAG_BYTES)!=tags[j]:return False
        xi=H(D_MASK,si,KEY_BYTES);xj=H(D_MASK,sj,KEY_BYTES)
        if e==0:xi=xor(xi,delta)
        if j==0:xj=xor(xj,delta)
        lj=words(xor(cj,H(D_PAD,sj,LOG_BYTES)))
        li,oi,oj=mpc_pair(xi,xj,words(H(D_TAPE,si,LOG_BYTES)),words(H(D_TAPE,sj,LOG_BYTES)),lj)
        if oi!=os[e] or oj!=os[j]:return False
        ci=xor(li,H(D_PAD,si,LOG_BYTES));arr=[None,None,None];arr[e]=ci;arr[j]=cj;arr[h]=ch
        for q in range(3):absrows[q].append(arr[q])
    cols=[to_columns(rows) for rows in absrows]
    return secrets.compare_digest(u,challenge(pk,message,nonce,b''.join(headers),cols))

# Authenticated application-state succession; no native-transaction introspection claim.
def fields(*xs):return b''.join(len(x).to_bytes(8,'little')+x for x in xs)
def leaf(pk,policy):
    if len(pk)!=PK_BYTES:raise ValueError('key width')
    return H(D_LEAF,fields(pk,policy),64)
def node(l,r):
    if len(l)!=64 or len(r)!=64:raise ValueError('node width')
    return H(D_NODE,l+r,64)
def tree(leaves):
    if not leaves or len(leaves)&(len(leaves)-1):raise ValueError('power of two leaves')
    lev=[list(leaves)]
    while len(lev[-1])>1:lev.append([node(lev[-1][i],lev[-1][i+1]) for i in range(0,len(lev[-1]),2)])
    return lev

def proof(t,i):
    if not 0<=i<len(t[0]):raise ValueError('index')
    out=[]
    for level in t[:-1]:out.append((i&1,level[i^1]));i//=2
    return out

def membership(root,pk,policy,path):
    x=leaf(pk,policy)
    for bit,s in path:
        if bit not in (0,1) or len(s)!=64:return False
        x=node(s,x) if bit else node(x,s)
    return secrets.compare_digest(x,root)

def transition_message(asset_id,prior_ref,current_root,branch_pk,policy,next_root,action):
    if len(current_root)!=64 or len(next_root)!=64 or len(branch_pk)!=64:raise ValueError('root/key width')
    return D_MSG+fields(asset_id,prior_ref,current_root,branch_pk,policy,next_root,action)
def identity_message(credential_ref,relationship_nonce,root,policy,validity):
    if len(root)!=64 or len(relationship_nonce)<32:raise ValueError('certificate width')
    return D_CERT+fields(credential_ref,relationship_nonce,root,policy,validity)
