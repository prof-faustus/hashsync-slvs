"""SLVS-C3: experimental compressed encrypted-view transcript.

C3 uses the v2 prefix-counter expansion and a distinct profile domain. This format has not inherited v1's quantum
soundness theorem: replacing full ciphertexts by hash commitments needs a new
computational-binding reduction. No network access or EC operations.
"""
from __future__ import annotations
import secrets
import seedlock_v2 as v

VIEW_BYTES = 64
D_VIEW = b'SLVS-c3\x00V'
D_CHALLENGE = b'SLVS-c3\x00C'

def signature_bytes(p=v.DEFAULT):
    return v.NONCE_BYTES + v.CHALLENGE_BYTES + p.rounds*(v.HEADER+VIEW_BYTES+v.LOG_BYTES)

def view_commitment(ciphertext):
    if len(ciphertext)!=v.LOG_BYTES: raise ValueError('view length')
    return v.H(D_VIEW,ciphertext,VIEW_BYTES)

def challenge(pk,message,nonce,headers,commitments):
    return v.H(D_CHALLENGE,pk+nonce+len(message).to_bytes(8,'little')+message+headers+commitments,v.CHALLENGE_BYTES)

def sign(k:bytes,message:bytes,p=v.DEFAULT)->bytes:
    """Experimental; each key must be fresh across all SLVS versions."""
    k=v._snapshot(k,'key');message=v._snapshot(message,'message')
    pk=v.public_key(k);nonce=secrets.token_bytes(v.NONCE_BYTES)
    recs=[];used=set()
    for _ in range(p.rounds):
        ss=[]
        for _ in range(3):
            while True:
                s=secrets.token_bytes(v.SEED_BYTES)
                if s not in used: used.add(s);ss.append(s);break
        masks=[v.H(v.D_MASK,s,v.KEY_BYTES) for s in ss]
        delta=v.xor(k,v.xor3(*masks))
        shares=[v.xor(masks[0],delta),masks[1],masks[2]]
        tapes=[v.words(v.H(v.D_TAPE,s,v.LOG_BYTES)) for s in ss]
        logs,outs=v.mpc_all(shares,tapes)
        if v.xor3(*outs)!=pk: raise RuntimeError('shared circuit failed')
        tags=[v.H(v.D_TAG,s,v.TAG_BYTES) for s in ss]
        cs=[v.xor(log,v.H(v.D_PAD,s,v.LOG_BYTES)) for log,s in zip(logs,ss)]
        hdr=delta+outs[0]+outs[1]+b''.join(tags)
        recs.append((hdr,ss,cs,[view_commitment(c) for c in cs]))
    hdrs=b''.join(r[0] for r in recs)
    commits=b''.join(b''.join(r[3]) for r in recs)
    u=challenge(pk,message,nonce,hdrs,commits)
    headers=[];nextrows=[]
    for e,(hdr,ss,cs,vs) in zip(v.trits(u,p.rounds),recs):
        j,h=(e+1)%3,(e+2)%3
        headers.append(hdr+ss[e]+ss[j]+vs[h]);nextrows.append(cs[j])
    sig=nonce+u+b''.join(headers)+v.to_columns(nextrows)
    if len(sig)!=signature_bytes(p): raise RuntimeError('wire size')
    return sig

def verify(pk:bytes,message:bytes,sig:bytes,p=v.DEFAULT)->bool:
    try:pk=v._snapshot(pk,'public key');message=v._snapshot(message,'message');sig=v._snapshot(sig,'signature')
    except (TypeError,ValueError):return False
    if len(pk)!=v.PK_BYTES or len(sig)!=signature_bytes(p): return False
    nonce=sig[:v.NONCE_BYTES];u=sig[v.NONCE_BYTES:v.NONCE_BYTES+v.CHALLENGE_BYTES]
    off=v.NONCE_BYTES+v.CHALLENGE_BYTES;headers=[];records=[]
    for _ in range(p.rounds):
        hdr=sig[off:off+v.PUBLIC_HEADER];ss=sig[off+v.PUBLIC_HEADER:off+v.HEADER]
        vh=sig[off+v.HEADER:off+v.HEADER+VIEW_BYTES]
        off+=v.HEADER+VIEW_BYTES;headers.append(hdr)
        records.append((hdr,ss[:v.SEED_BYTES],ss[v.SEED_BYTES:],vh))
    rows=v.from_columns(sig[off:],p.rounds);commits=[]
    for e,(hdr,si,sj,vh),cj in zip(v.trits(u,p.rounds),records,rows):
        j,h=(e+1)%3,(e+2)%3
        if si==sj:return False
        delta=hdr[:v.KEY_BYTES];o0=hdr[v.KEY_BYTES:v.KEY_BYTES+v.PK_BYTES]
        o1=hdr[v.KEY_BYTES+v.PK_BYTES:v.KEY_BYTES+2*v.PK_BYTES]
        os=(o0,o1,v.xor3(pk,o0,o1));tb=hdr[v.KEY_BYTES+2*v.PK_BYTES:]
        tags=[tb[i*v.TAG_BYTES:(i+1)*v.TAG_BYTES] for i in range(3)]
        if v.H(v.D_TAG,si,v.TAG_BYTES)!=tags[e] or v.H(v.D_TAG,sj,v.TAG_BYTES)!=tags[j]:return False
        xi=v.H(v.D_MASK,si,v.KEY_BYTES);xj=v.H(v.D_MASK,sj,v.KEY_BYTES)
        if e==0:xi=v.xor(xi,delta)
        if j==0:xj=v.xor(xj,delta)
        lj=v.words(v.xor(cj,v.H(v.D_PAD,sj,v.LOG_BYTES)))
        li,oi,oj=v.mpc_pair(xi,xj,v.words(v.H(v.D_TAPE,si,v.LOG_BYTES)),v.words(v.H(v.D_TAPE,sj,v.LOG_BYTES)),lj)
        if oi!=os[e] or oj!=os[j]:return False
        ci=v.xor(li,v.H(v.D_PAD,si,v.LOG_BYTES));arr=[None]*3
        arr[e]=view_commitment(ci);arr[j]=view_commitment(cj);arr[h]=vh
        commits.append(b''.join(arr))
    return secrets.compare_digest(u,challenge(pk,message,nonce,b''.join(headers),b''.join(commits)))
