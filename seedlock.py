"""Seed-locked view signature (SLVS), independent reference implementation.
Hash-only proof of a concealed SHA3-512 preimage, with a SHA-256-based
seed-locked view commitment and message-bound challenge. No network access.
This is a research prototype, not a production wallet or a consensus covenant.
"""
from __future__ import annotations
import hashlib, secrets, struct, time, argparse
from dataclasses import dataclass

VERSION = b'SLVS-v1\x00'
KEY_BYTES = SEED_BYTES = NONCE_BYTES = 40
PK_BYTES = 64
TAG_BYTES = 112
CHALLENGE_BYTES = 128
GATES = 24*25
LOG_BYTES = GATES*8
PUBLIC_HEADER = KEY_BYTES + 2*PK_BYTES + 3*TAG_BYTES
HEADER = PUBLIC_HEADER + 2*SEED_BYTES
MASK64 = (1 << 64)-1
# Domains are disjoint, fixed-width in the following byte encodings.
D_TAG = VERSION+b'T'
D_MASK = VERSION+b'M'
D_TAPE = VERSION+b'R'
D_PAD = VERSION+b'X'
D_CHALLENGE = VERSION+b'C'
D_LEAF = VERSION+b'L'
D_NODE = VERSION+b'N'
D_MSG = VERSION+b'A'
D_CERT = VERSION+b'I'
RC = (
0x0000000000000001,0x0000000000008082,0x800000000000808a,0x8000000080008000,
0x000000000000808b,0x0000000080000001,0x8000000080008081,0x8000000000008009,
0x000000000000008a,0x0000000000000088,0x0000000080008009,0x000000008000000a,
0x000000008000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,
0x8000000000008002,0x8000000000000080,0x000000000000800a,0x800000008000000a,
0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008)
ROT = (0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14)

@dataclass(frozen=True)
class Params:
    rounds: int = 512
    def __post_init__(self):
        if not 1 <= self.rounds <= 512: raise ValueError('rounds must be 1..512')
    @property
    def sigbytes(self):
        return NONCE_BYTES+CHALLENGE_BYTES+self.rounds*(HEADER+2*LOG_BYTES)

DEFAULT = Params()

def H(d: bytes, x: bytes, out: int) -> bytes:
    return b''.join(hashlib.sha256(d+x+i.to_bytes(4,'little')).digest()
                    for i in range((out+31)//32))[:out]

def xor(a: bytes,b: bytes) -> bytes:
    if len(a)!=len(b): raise ValueError('xor width')
    return (int.from_bytes(a,'big')^int.from_bytes(b,'big')).to_bytes(len(a),'big')

def xor3(a,b,c): return xor(xor(a,b),c)
def rev8(b):
    assert len(b)%8==0
    return b''.join(b[i:i+8][::-1] for i in range(0,len(b),8))
def public_key(k: bytes) -> bytes:
    if len(k)!=KEY_BYTES: raise ValueError('key width')
    return rev8(hashlib.sha3_512(rev8(k)).digest())
def keygen():
    k=secrets.token_bytes(KEY_BYTES)
    return k,public_key(k)
def words(b):
    if len(b)%8: raise ValueError('word width')
    return list(struct.unpack('>'+str(len(b)//8)+'Q',b))
def pack(w): return struct.pack('>'+str(len(w))+'Q',*w)
def rol(x,n):
    if n==0:return x
    return ((x<<n)|(x>>(64-n)))&MASK64

def init(share):
    s=words(share)+[0]*20
    s[5]^=0x06
    s[8]^=1<<63
    return s

def linear(a):
    c=[a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20] for x in range(5)]
    d=[c[(x-1)%5]^rol(c[(x+1)%5],1) for x in range(5)]
    b=[0]*25
    for y in range(5):
        for x in range(5):
            i=x+5*y
            b[y+5*((2*x+3*y)%5)]=rol(a[i]^d[x],ROT[i])
    return b

def mpc_all(shares,tapes):
    a=[init(s) for s in shares]; logs=[[],[],[]]
    for rnd,rc in enumerate(RC):
        b=[linear(x) for x in a]; a=[[0]*25 for _ in range(3)]
        for y in range(5):
            for x in range(5):
                idx=x+5*y; g=rnd*25+idx
                u=[b[p][(x+1)%5+5*y]^MASK64 for p in range(3)]
                v=[b[p][(x+2)%5+5*y] for p in range(3)]
                for p in range(3):
                    j=(p+1)%3
                    z=(u[p]&v[p])^(u[p]&v[j])^(u[j]&v[p])^tapes[p][g]^tapes[j][g]
                    logs[p].append(z);a[p][idx]=b[p][idx]^z
        for p in range(3): a[p][0]^=rc
    return [pack(x) for x in logs],[pack(x[:8]) for x in a]

def mpc_pair(share_i,share_j,tape_i,tape_j,log_j):
    ai,aj=init(share_i),init(share_j);li=[]
    for rnd,rc in enumerate(RC):
        bi,bj=linear(ai),linear(aj);ai=[0]*25;aj=[0]*25
        for y in range(5):
            for x in range(5):
                idx=x+5*y;g=rnd*25+idx
                ui,uj=bi[(x+1)%5+5*y]^MASK64,bj[(x+1)%5+5*y]^MASK64
                vi,vj=bi[(x+2)%5+5*y],bj[(x+2)%5+5*y]
                z=(ui&vi)^(ui&vj)^(uj&vi)^tape_i[g]^tape_j[g]
                li.append(z);ai[idx]=bi[idx]^z;aj[idx]=bj[idx]^log_j[g]
        ai[0]^=rc;aj[0]^=rc
    return pack(li),pack(ai[:8]),pack(aj[:8])

def to_columns(rows):
    """8-byte lanes, round-major -> gate-major. Fixed-width rows."""
    if not rows:return b''
    n=len(rows[0]); assert n%8==0 and all(len(x)==n for x in rows)
    return b''.join(row[i:i+8] for i in range(0,n,8) for row in rows)

def from_columns(col,r):
    if len(col)%(r*8):raise ValueError('column width')
    return [b''.join(col[i*8+j*r*8:i*8+j*r*8+8]
                     for j in range(len(col)//(r*8))) for i in range(r)]

def challenge(pk,message,nonce,headers,ciphercols):
    return H(D_CHALLENGE,pk+nonce+len(message).to_bytes(8,'little')+message+
             headers+b''.join(ciphercols),CHALLENGE_BYTES)

def trits(u,r):
    x=int.from_bytes(u,'little');out=[]
    for _ in range(r):x,t=divmod(x,3);out.append(t)
    return out

def sign(k:bytes,message:bytes,p=DEFAULT)->bytes:
    """Use exactly once per key. Enforce durable one-use outside this pure function."""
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

def selftest(rounds=512):
    p=Params(rounds);k,pk=keygen();m=b'one-time test: successor root and recipient'
    t=time.perf_counter();s=sign(k,m,p);ts=time.perf_counter()-t
    t=time.perf_counter();ok=verify(pk,m,s,p);tv=time.perf_counter()-t
    assert ok and not verify(pk,m+b'!',s,p)
    assert not verify(bytes(64),m,s,p)
    for pos in [0,40,168,168+PUBLIC_HEADER,168+HEADER, len(s)-1]:
        b=bytearray(s);b[pos]^=1;assert not verify(pk,m,bytes(b),p),pos
    # Canonical SHA3 correctness, share computation, and all three opening choices.
    for _ in range(8):
        kk=secrets.token_bytes(40);a=secrets.token_bytes(40);b=secrets.token_bytes(40);c=xor3(kk,a,b)
        tp=[words(secrets.token_bytes(LOG_BYTES)) for j in range(3)]
        ls,os=mpc_all([a,b,c],tp);assert xor3(*os)==public_key(kk)
        for i in range(3):
            j=(i+1)%3;li,oi,oj=mpc_pair([a,b,c][i],[a,b,c][j],tp[i],tp[j],words(ls[j]))
            assert (li,oi,oj)==(ls[i],os[i],os[j])
    keys=[keygen() for _ in range(4)];pols=[b'payment',b'recovery',b'transfer',b'admin'];tr=tree([leaf(q[1],po) for q,po in zip(keys,pols)])
    for i in range(4):assert membership(tr[-1][0],keys[i][1],pols[i],proof(tr,i))
    assert not membership(tr[-1][0],keys[1][1],pols[0],proof(tr,0))
    print(f'rounds={rounds} signature_bytes={len(s)} sign_seconds={ts:.3f} verify_seconds={tv:.3f}')
    print('PASS: correct signature, changed message/key, 6 wire mutations, 8x all MPC opening choices, 4 Merkle paths, wrong Merkle leaf')

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--rounds',type=int,default=512);args=a.parse_args();selftest(args.rounds)
