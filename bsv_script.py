"""Native-opcode generator and independent byte-stack reference interpreter.
SLVS application-message verifier. No CHECKSIG or CHECKMULTISIG opcodes.
Assumes restored BSV byte-string operations, fixed-width big-endian bit shifts,
large elements and large script numbers. Not tested on a production node.
"""
from __future__ import annotations
import hashlib, math, struct, time, argparse
from bisect import bisect_left
from pathlib import Path
from seedlock import *

OP = dict(IF=0x63,ELSE=0x67,ENDIF=0x68,VERIFY=0x69,DROP=0x75,DUP=0x76,
          NIP=0x77,OVER=0x78,PICK=0x79,ROLL=0x7a,SWAP=0x7c,CAT=0x7e,SPLIT=0x7f,NUM2BIN=0x80,BIN2NUM=0x81,
          SIZE=0x82,INVERT=0x83,AND=0x84,OR=0x85,XOR=0x86,EQUAL=0x87,EQUALVERIFY=0x88,
          ADD=0x93,SUB=0x94,DIV=0x96,MOD=0x97,LSHIFT=0x98,RSHIFT=0x99,
          NUMEQUAL=0x9c,NUMEQUALVERIFY=0x9d,SHA256=0xa8)

def snum(x):
    if x==0:return b''
    n=abs(x);b=n.to_bytes((n.bit_length()+7)//8,'little')
    if b[-1]&128:b+=b'\x80' if x<0 else b'\0'
    elif x<0:b=b[:-1]+bytes([b[-1]|128])
    return b

def to_num(b):
    if not b:return 0
    sign=b[-1]&128
    n=int.from_bytes(b[:-1]+bytes([b[-1]&127]),'little')
    return -n if sign else n

def pushdata(b):
    n=len(b)
    if n==0:return b'\0'
    if n<76:return bytes([n])+b
    if n<=255:return b'\x4c'+bytes([n])+b
    if n<=65535:return b'\x4d'+struct.pack('<H',n)+b
    if n<=0xffffffff:return b'\x4e'+struct.pack('<I',n)+b
    raise ValueError('push too large')

def pushnum(n):
    if n==0:return b'\0'
    if 1<=n<=16:return bytes([0x50+n])
    if n==-1:return b'\x4f'
    return pushdata(snum(n))

class Stack:
    """Monotonic order labels; fast lookup and C-level list shifts."""
    def __init__(self,items=()):
        self.ids=[];self.pos={};self.val={};self.counter=0
        for x in items:self.append(x)
    def __len__(self):return len(self.ids)
    def __getitem__(self,i):return self.val[self.ids[i]]
    def append(self,x):
        assert x not in self.pos
        self.counter+=1;t=self.counter;self.ids.append(t);self.pos[x]=t;self.val[t]=x
    def index(self,x):return bisect_left(self.ids,self.pos[x])
    def remove(self,x):
        t=self.pos.pop(x);i=bisect_left(self.ids,t);self.ids.pop(i);del self.val[t]
    def pop(self):
        t=self.ids.pop();x=self.val.pop(t);del self.pos[x];return x
    def copy(self):return [self.val[t] for t in self.ids]

class P:
    def __init__(self,inputs=(),*,prefix_counter=False):
        self.prefix_counter=prefix_counter
        self.s=Stack(inputs);self.b=bytearray();self.n=0;self.maxdepth=len(inputs);self.counts={};self.masks={}
    def fresh(self):self.n+=1;return self.n
    def emit(self,k):self.b.append(OP[k]);self.counts[k]=self.counts.get(k,0)+1
    def mark(self,x=None):
        if x is None:x=self.fresh()
        self.s.append(x);self.maxdepth=max(self.maxdepth,len(self.s));return x
    def push(self,b):self.b+=pushdata(b);return self.mark()
    def num(self,n):self.b+=pushnum(n);return self.mark()
    def depth(self,x):return len(self.s)-1-self.s.index(x)
    def copy(self,x):
        d=self.depth(x)
        if d==0:self.emit('DUP')
        else:self.b+=pushnum(d);self.emit('PICK')
        return self.mark()
    def move(self,x):
        d=self.depth(x)
        if d:
            self.maxdepth=max(self.maxdepth,len(self.s)+1)
            self.b+=pushnum(d);self.emit('ROLL');self.s.remove(x);self.s.append(x)
        return x
    def drop(self,x):self.move(x);self.emit('DROP');self.s.pop()
    def keep_only(self,xs):
        ss=set(xs)
        for x in self.s.copy()[::-1]:
            if x not in ss:self.drop(x)
    def op(self,k,*xs,consume=(),nout=1):
        cs=set(consume)
        for x in xs:
            if x in cs:self.move(x);cs.remove(x)
            else:self.copy(x)
        self.emit(k)
        for _ in xs:self.s.pop()
        return self.mark() if nout==1 else tuple(self.mark() for _ in range(nout))
    def unary(self,k,x,consume=False):return self.op(k,x,consume=(x,) if consume else ())
    def binary(self,k,x,y,consume=()):return self.op(k,x,y,consume=consume)
    def split(self,x,n):
        v=self.num(n);return self.op('SPLIT',x,v,consume=(x,v),nout=2)
    def split_keep(self,x,n):
        v=self.num(n);return self.op('SPLIT',x,v,consume=(v,),nout=2)
    def cat(self,x,y):return self.op('CAT',x,y,consume=(x,y))
    def cat_keep(self,x,y):return self.op('CAT',x,y)
    def join(self,xs):
        if not xs:return self.push(b'')
        xs=list(xs)
        while len(xs)>1:
            xs=[self.cat(xs[i],xs[i+1]) if i+1<len(xs) else xs[i] for i in range(0,len(xs),2)]
        return xs[0]
    def parts(self,x,n,w):
        if n==1:return [x]
        a=n//2;l,r=self.split(x,a*w);return self.parts(l,a,w)+self.parts(r,n-a,w)
    def size(self,x,n):
        # OP_SIZE leaves the original argument and pushes the length.
        self.copy(x);self.emit('SIZE');s=self.mark();c=self.num(n)
        self.op('NUMEQUALVERIFY',s,c,consume=(s,c),nout=0)
        self.drop(self.s[-1])
    def eqverify(self,x,y,consume=()):self.op('EQUALVERIFY',x,y,consume=consume,nout=0)
    def repeat(self,x,n):
        if n<1:raise ValueError('repeat')
        # Build n copies via powers of two; consume original.
        out=[];p=x
        while n:
            if n&1:out.append(self.copy(p))
            n>>=1
            if n:
                d=self.copy(p);p=self.cat(p,d)
        self.drop(p);return self.join(out)
    def _emit_copy(self,x):
        d=self.depth(x)
        if d==0:self.emit('DUP')
        else:self.b+=pushnum(d);self.emit('PICK')
    def choose(self,e,vs):
        self.cmpnum(e,0);self.emit('IF');self.s.pop()
        self._emit_copy(vs[0]);self.emit('ELSE')
        self.cmpnum(e,1);self.emit('IF');self.s.pop()
        self._emit_copy(vs[1]);self.emit('ELSE');self._emit_copy(vs[2]);self.emit('ENDIF')
        self.emit('ENDIF');return self.mark()
    def cmpnum(self,x,n):
        y=self.num(n);return self.op('NUMEQUAL',x,y,consume=(y,))
    def select_const(self,e,n,yes,no):
        self.cmpnum(e,n);self.emit('IF');self.s.pop()
        self.b+=pushdata(yes);self.emit('ELSE');self.b+=pushdata(no);self.emit('ENDIF')
        return self.mark()
    def expand(self,d,x,n):
        # Fixed prefix and streaming accumulator. Native OP_OVER/OP_NIP avoid
        # storing and repeatedly rolling hundreds of individual digest blocks.
        v=self.push(d);prefix=self.op('CAT',v,x,consume=(v,));acc=self.push(b'')
        for j in range((n+31)//32):
            self.maxdepth=max(self.maxdepth,len(self.s)+2)
            self.emit('OVER');self.b+=pushdata(j.to_bytes(4,'little'))
            if self.prefix_counter:self.emit('SWAP')
            self.emit('CAT');self.emit('SHA256');self.emit('CAT')
        self.emit('NIP');self.s.pop();self.s.pop();a=self.mark()
        if n%32:
            a,tail=self.split(a,n);self.drop(tail)
        return a
    def xors(self,xs,consume=()):
        xs=list(xs);cs=set(consume);a=self.copy(xs[0]) if xs[0] not in cs else xs[0]
        for x in xs[1:]:a=self.op('XOR',a,x,consume=(a,x) if x in cs else (a,))
        return a
    def shift(self,x,n,left=True,consume=False):
        s=self.num(n);return self.op('LSHIFT' if left else 'RSHIFT',x,s,consume=(x,s) if consume else (s,))
    def rot(self,x,n,r):
        if n==0:return self.copy(x)
        if n not in self.masks:raise ValueError('rotation mask missing')
        ml,mr=self.masks[n]
        l=self.shift(x,n,True);l=self.op('AND',l,ml,consume=(l,))
        z=self.shift(x,64-n,False);z=self.op('AND',z,mr,consume=(z,))
        return self.op('XOR',l,z,consume=(l,z))
    def pad(self,x,n,z):
        return self.op('CAT',x,z,consume=(x,)) if n else x

# Efficient transpose via bit-position swaps in the index of 8-byte words.
def mask_pattern(p,a,b,totalbits,which):
    # low bit position a, high b. A selects bit a=1,b=0; B selects a=0,b=1.
    # Build a single period by doubling small constant runs, then repeat.
    z=p.repeat(p.push(b'\0'*8),1<<a);o=p.repeat(p.push(b'\xff'*8),1<<a)
    pair=p.cat(z,o) if which==0 else p.cat(o,z)
    half=p.repeat(pair,1<<(b-a-1));zeros=p.repeat(p.push(b'\0'*8),1<<b)
    period=p.cat(half,zeros) if which==0 else p.cat(zeros,half)
    return p.repeat(period,1<<(totalbits-b-1))

def swap_index_bits(p,x,a,b,totalbits):
    if a==b:return x
    if a>b:a,b=b,a
    ma=mask_pattern(p,a,b,totalbits,0);mb=mask_pattern(p,a,b,totalbits,1)
    stay=p.op('OR',ma,mb);stay=p.unary('INVERT',stay,True)
    v0=p.op('AND',x,stay,consume=(stay,));v1=p.op('AND',x,ma,consume=(ma,));v2=p.op('AND',x,mb,consume=(x,mb))
    d=((1<<b)-(1<<a))*64
    v1=p.shift(v1,d,False,True);v2=p.shift(v2,d,True,True)
    v=p.op('OR',v0,v1,consume=(v0,v1));return p.op('OR',v,v2,consume=(v,v2))

def transpose(p,x,r,c):
    """Both r,c powers of two. Transposes r rows of c 64-bit words."""
    assert r&(r-1)==0 and c&(c-1)==0
    a=r.bit_length()-1;b=c.bit_length()-1;N=a+b
    # Input bit positions: columns 0..b-1; rows b..b+a-1.
    # Target: rows 0..a-1; columns a..a+b-1.
    target=list(range(b,N))+list(range(b));cur=list(range(N))
    for j in range(N):
        if cur[j]!=target[j]:
            k=cur.index(target[j]);x=swap_index_bits(p,x,j,k,N);cur[j],cur[k]=cur[k],cur[j]
    assert cur==target;return x

def transpose_rows(p,rows,r,cols,zpad):
    c=1<<(cols-1).bit_length();assert len(rows)==r
    padded=[p.pad(x,c-cols,zpad) for x in rows]
    x=transpose(p,p.join(padded),r,c)
    if c!=cols:
        x,t=p.split(x,r*cols*8);p.drop(t)
    return x

def columns_to_rows(p,x,r,cols):
    """Inverse of transpose_rows for a gate-major array of 8-byte lanes."""
    c=1<<(cols-1).bit_length()
    if c!=cols:
        pad=p.repeat(p.push(b'\0'*8),r*(c-cols));x=p.cat(x,pad)
    x=transpose(p,x,c,r);rows=p.parts(x,r,c*8)
    if c!=cols:
        out=[]
        for row in rows:
            a,b=p.split(row,cols*8);p.drop(b);out.append(a)
        return out
    return rows

def constant_lane(p,x,r):return p.repeat(p.push(x.to_bytes(8,'big')),r)

def make_masks(p,r):
    for n in sorted(set(ROT)|{1}):
        if not n:continue
        p.masks[n]=(constant_lane(p,MASK64^((1<<n)-1),r),constant_lane(p,(1<<n)-1,r))

def linear_batch(p,a,r):
    c=[p.xors([a[x+5*y] for y in range(5)]) for x in range(5)]
    d=[]
    for x in range(5):
        z=p.rot(c[(x+1)%5],1,r);d.append(p.op('XOR',c[(x-1)%5],z,consume=(z,)))
    for x in c:p.drop(x)
    b=[None]*25
    for y in range(5):
        for x in range(5):
            i=x+5*y;v=p.op('XOR',a[i],d[x],consume=(a[i],));z=p.rot(v,ROT[i],r);p.drop(v);b[y+5*((2*x+3*y)%5)]=z
    for x in d:p.drop(x)
    return b

def init_batch(p,x,r):
    a=p.parts(x,5,r*8)
    for i in range(5,25):a.append(constant_lane(p,6 if i==5 else (1<<63) if i==8 else 0,r))
    return a

def mpc_batch(p,xi,xj,ti,tj,lj,r):
    ai=init_batch(p,xi,r);aj=init_batch(p,xj,r)
    t1=p.parts(ti,GATES,r*8);t2=p.parts(tj,GATES,r*8);l2=p.parts(lj,GATES,r*8);l1=[]
    for rnd,rc in enumerate(RC):
        bi,bj=linear_batch(p,ai,r),linear_batch(p,aj,r);ai=[];aj=[]
        for y in range(5):
            for x in range(5):
                idx=x+5*y;g=rnd*25+idx
                ui=p.unary('INVERT',bi[(x+1)%5+5*y]);uj=p.unary('INVERT',bj[(x+1)%5+5*y]);vi=bi[(x+2)%5+5*y];vj=bj[(x+2)%5+5*y]
                a=p.op('AND',ui,vi);b=p.op('AND',ui,vj,consume=(ui,));c=p.op('AND',uj,vi,consume=(uj,))
                z=p.xors([a,b,c,t1[g],t2[g]],consume=(a,b,c,t1[g],t2[g]));l1.append(z)
                ai.append(p.op('XOR',bi[idx],z));aj.append(p.op('XOR',bj[idx],l2[g],consume=(l2[g],)))
        for x in bi+bj:p.drop(x)
        k=constant_lane(p,rc,r)
        ai[0]=p.op('XOR',ai[0],k,consume=(ai[0],));aj[0]=p.op('XOR',aj[0],k,consume=(aj[0],k))
    for x in ai[8:]+aj[8:]:p.drop(x)
    return p.join(l1),p.join(ai[:8]),p.join(aj[:8])

def compile_verifier(rounds=512,pk=None,*,compact_format=False,profile="v1"):
    """Unlocking stack: [message, signature], if fixed pk; else [message,signature,pk]."""
    if rounds&(rounds-1) or not 1<=rounds<=512:raise ValueError('power-of-two rounds')
    if profile=='v1':
        import seedlock as base
        import compact as c2
    elif profile=='v2':
        import seedlock_v2 as base
        import compact_v2 as c2
    else:raise ValueError('unknown signature profile')
    if pk is not None and (type(pk) is not bytes or len(pk)!=64):raise ValueError('public key width/type')
    q=Params(rounds);p=P(['M','sig'] if pk is not None else ['M','sig','PK'],prefix_counter=profile=='v2')
    key=p.push(pk) if pk is not None else 'PK';p.size(key,64);p.size('sig',c2.signature_bytes(q) if compact_format else q.sigbytes)
    nonce,rest=p.split('sig',NONCE_BYTES);u,rest=p.split(rest,CHALLENGE_BYTES)
    width=HEADER+(c2.VIEW_BYTES if compact_format else 0)
    hdrs,rest=p.split(rest,rounds*width)
    if compact_format:cj=rest;ch=None
    else:cj,ch=p.split(rest,rounds*LOG_BYTES)
    headers=p.parts(hdrs,rounds,width)
    zero=p.push(b'\0');uc=p.op('CAT',u,zero,consume=(zero,));num=p.unary('BIN2NUM',uc,True)
    xs_i=[];xs_j=[];ts_i=[];ts_j=[];pads_i=[];pads_j=[];os_i=[];os_j=[];ms0=[];ms1=[];public=[]
    hidden=[];challenges=[]
    for hdr in headers:
        three=p.num(3);e=p.op('MOD',num,three);num=p.op('DIV',num,three,consume=(num,three))
        if compact_format:
            hdr,hc=p.split(hdr,HEADER);hidden.append(hc);challenges.append(e)
        h,ss=p.split(hdr,PUBLIC_HEADER);public.append(p.copy(h));si,sj=p.split(ss,SEED_BYTES)
        delta,rest=p.split(h,KEY_BYTES);o0,rest=p.split(rest,PK_BYTES);o1,tagbytes=p.split(rest,PK_BYTES);tags=p.parts(tagbytes,3,TAG_BYTES)
        o2=p.xors([key,o0,o1]);outs=[o0,o1,o2]
        tag_i=p.choose(e,tags);tag_j=p.choose(e,tags[1:]+tags[:1])
        chk=p.expand(base.D_TAG,si,TAG_BYTES);p.eqverify(chk,tag_i,consume=(chk,tag_i))
        chk=p.expand(base.D_TAG,sj,TAG_BYTES);p.eqverify(chk,tag_j,consume=(chk,tag_j))
        # Reject reuse within a pair. Across-round distinctness is a signer-side
        # privacy rule; it is not needed for the verifier's false-key soundness.
        dup=p.op('EQUAL',si,sj);c=p.num(0);p.op('NUMEQUALVERIFY',dup,c,consume=(dup,c),nout=0)
        for x in tags:p.drop(x)
        mi=p.expand(base.D_MASK,si,KEY_BYTES);mj=p.expand(base.D_MASK,sj,KEY_BYTES)
        m=p.select_const(e,0,b'\xff'*KEY_BYTES,b'\0'*KEY_BYTES);z=p.op('AND',delta,m,consume=(m,));mi=p.op('XOR',mi,z,consume=(mi,z))
        m=p.select_const(e,2,b'\xff'*KEY_BYTES,b'\0'*KEY_BYTES);z=p.op('AND',delta,m,consume=(delta,m));mj=p.op('XOR',mj,z,consume=(mj,z))
        xs_i.append(mi);xs_j.append(mj)
        ts_i.append(p.expand(base.D_TAPE,si,LOG_BYTES));ts_j.append(p.expand(base.D_TAPE,sj,LOG_BYTES))
        pads_i.append(p.expand(base.D_PAD,si,LOG_BYTES));pads_j.append(p.expand(base.D_PAD,sj,LOG_BYTES))
        os_i.append(p.choose(e,outs));os_j.append(p.choose(e,outs[1:]+outs[:1]))
        if not compact_format:
            ms0.append(p.select_const(e,0,b'\xff'*8,b'\0'*8));ms1.append(p.select_const(e,1,b'\xff'*8,b'\0'*8))
        for x in ([si,sj] if compact_format else [si,sj,e])+outs:p.drop(x)
    p.drop(num)
    # Batch the 512 independent proof repetitions into vectors of 64-bit lanes.
    z5=p.push(b'\0'*(8*3));z600=p.push(b'\0'*(8*(1024-600)))
    xi=transpose_rows(p,xs_i,rounds,5,z5);xj=transpose_rows(p,xs_j,rounds,5,z5)
    ti=transpose_rows(p,ts_i,rounds,600,z600);tj=transpose_rows(p,ts_j,rounds,600,z600)
    pi=transpose_rows(p,pads_i,rounds,600,z600);pj=transpose_rows(p,pads_j,rounds,600,z600)
    oi=transpose_rows(p,os_i,rounds,8,z5);oj=transpose_rows(p,os_j,rounds,8,z5)
    p.drop(z5);p.drop(z600)
    lj=p.op('XOR',cj,pj,consume=(pj,))
    make_masks(p,rounds)
    li,vi,vj=mpc_batch(p,xi,xj,ti,tj,lj,rounds)
    for pair in p.masks.values():
        for x in pair:p.drop(x)
    p.eqverify(vi,oi,consume=(vi,oi));p.eqverify(vj,oj,consume=(vj,oj))
    ci=p.op('XOR',li,pi,consume=(li,pi))
    if compact_format:
        rows_i=columns_to_rows(p,ci,rounds,GATES)
        rows_j=columns_to_rows(p,cj,rounds,GATES)
        records=[]
        for e,ri,rj,vh in zip(challenges,rows_i,rows_j,hidden):
            vi=p.expand(c2.D_VIEW,ri,c2.VIEW_BYTES);p.drop(ri)
            vj=p.expand(c2.D_VIEW,rj,c2.VIEW_BYTES);p.drop(rj)
            records.extend([p.choose(e,[vi,vh,vj]),p.choose(e,[vj,vi,vh]),p.choose(e,[vh,vj,vi])])
            for x in [e,vi,vj,vh]:p.drop(x)
        pub=p.join(public);cols=p.join(records);M='M'
    else:
        m0=p.repeat(p.join(ms0),GATES);m1=p.repeat(p.join(ms1),GATES);m2=p.op('XOR',m0,m1);m2=p.unary('INVERT',m2,True)
        def masked(a,b,c):
            aa=p.op('AND',a,m0);bb=p.op('AND',b,m1);cc=p.op('AND',c,m2)
            return p.xors([aa,bb,cc],consume=(aa,bb,cc))
        c0=masked(ci,ch,cj);c1=masked(cj,ci,ch);c2=masked(ch,cj,ci)
        for x in [ci,cj,ch,m0,m1,m2]:p.drop(x)
        pub=p.join(public);cols=p.join([c0,c1,c2]);M='M'
    # Challenge input: pk || nonce || uint64(len(M)) || M || public headers || ciphertext columns.
    p.copy(M);p.emit('SIZE');ln=p.mark();sz=p.num(8);lb=p.op('NUM2BIN',ln,sz,consume=(ln,sz));p.drop(p.s[-2])
    full=p.join([key,nonce,lb,M,pub,cols]);v=p.expand(c2.D_CHALLENGE if compact_format else base.D_CHALLENGE,full,CHALLENGE_BYTES);p.drop(full)
    p.eqverify(v,u,consume=(v,u));p.keep_only([]);p.num(1)
    return bytes(p.b),dict(max_stack_items=p.maxdepth,opcode_counts=p.counts,script_bytes=len(p.b))

def length_field(p,x):
    p.copy(x);p.emit('SIZE');n=p.mark();w=p.num(8)
    a=p.op('NUM2BIN',n,w,consume=(n,w));p.drop(p.s[-2])
    return p.op('CAT',a,x,consume=(a,))

def compile_transition(root,asset_id,depth,rounds=512,*,compact_format=False,profile="v1",expected_prior=None):
    """Stack [prior_ref, policy, next_root, action, path, sig, pk].
    Path is exactly depth repetitions of a direction byte and 64-byte sibling.
    This verifies the signed application transition and membership, not native
    transaction outputs or native satoshi custody. Depth may vary by successor.
    """
    if len(root)!=64 or not 0<=depth<=32:raise ValueError('root/depth')
    if profile=='v1':import seedlock as base
    elif profile=='v2':import seedlock_v2 as base
    else:raise ValueError('unknown signature profile')
    if expected_prior is not None and (type(expected_prior) is not bytes or not expected_prior):raise ValueError('expected prior reference')
    p=P(['prior','policy','next','action','path','sig','PK'],prefix_counter=profile=='v2')
    if expected_prior is not None:
        ref=p.push(expected_prior);p.eqverify('prior',ref,consume=(ref,))
    key='PK';p.size(key,64);p.size('next',64);p.size('path',65*depth)
    f1=length_field(p,key);f2=length_field(p,'policy');f=p.cat(f1,f2)
    x=p.expand(base.D_LEAF,f,64);p.drop(f);path='path'
    for _ in range(depth):
        entry,path=p.split(path,65);dr,sib=p.split(entry,1)
        # OP_BIN2NUM then comparison to 0 or 1; enforce exact one-byte encoding.
        n=p.unary('BIN2NUM',dr);zero=p.push(b'\0');one=p.push(b'\1')
        expected=p.choose(n,[zero,one,one]);p.eqverify(dr,expected,consume=(dr,expected));p.drop(zero);p.drop(one)
        l=p.choose(n,[x,sib,sib]);r=p.choose(n,[sib,x,x]);v=p.cat(l,r)
        for a in [n,x,sib]:p.drop(a)
        x=p.expand(base.D_NODE,v,64);p.drop(v)
    p.drop(path);rt=p.push(root);p.eqverify(x,rt,consume=(x,))
    aid=p.push(asset_id);domain=p.push(base.D_MSG)
    f=[length_field(p,a) for a in [aid,'prior',rt,key,'policy','next','action']]
    msg=p.join([domain]+f)
    p.keep_only([msg,'sig',key]);p.move(msg);p.move('sig');p.move(key)
    assert p.s.copy()==[msg,'sig',key]
    v,stats=compile_verifier(rounds,compact_format=compact_format,profile=profile);sc=bytes(p.b)+v
    return sc,dict(script_bytes=len(sc),prefix_bytes=len(p.b),verifier_stats=stats)

# Local semantics interpreter: actual bytecode parsing; no DSL shortcuts.
# Deliberately no CHECKSIG or transaction opcodes. Not a production BSV node.
REV={v:k for k,v in OP.items()}

def truth(b):return any(b[:-1]) or bool(b and (b[-1]&127))
@dataclass(frozen=True)
class ExecutionLimits:
    """Local harness limits, not claims about BSV consensus or miner policy."""
    max_script_bytes:int=16*1024*1024
    max_element_bytes:int=16*1024*1024
    max_stack_bytes:int=64*1024*1024
    max_stack_items:int=8192
    max_number_bytes:int=512
    max_conditional_depth:int=128
    def __post_init__(self):
        for value in (self.max_script_bytes,self.max_element_bytes,self.max_stack_bytes,
                      self.max_stack_items,self.max_number_bytes,self.max_conditional_depth):
            if type(value) is not int or value<1:raise ValueError('positive execution limits required')

DEFAULT_LIMITS=ExecutionLimits()

class ResourceLimitError(ValueError):pass

class _ByteStack(list):
    def __init__(self,values,limits):
        super().__init__();self.limits=limits;self.live_bytes=0
        self.peak_bytes=0;self.peak_items=0;self.peak_element_bytes=0
        self.extend(values)
    def reserve(self,size,items=1):
        if size>self.limits.max_element_bytes:raise ResourceLimitError('element byte limit')
        if len(self)+items>self.limits.max_stack_items:raise ResourceLimitError('stack item limit')
        if self.live_bytes+size>self.limits.max_stack_bytes:raise ResourceLimitError('stack byte limit')
    def append(self,value):
        if type(value) is not bytes:raise ValueError('stack elements must be immutable bytes')
        self.reserve(len(value))
        super().append(value);self.live_bytes+=len(value)
        self.peak_bytes=max(self.peak_bytes,self.live_bytes)
        self.peak_items=max(self.peak_items,len(self))
        self.peak_element_bytes=max(self.peak_element_bytes,len(value))
    def pop(self,index=-1):
        value=super().pop(index);self.live_bytes-=len(value);return value
    def extend(self,values):
        for value in values:self.append(value)

def execute(script,stack=(),max_steps=20_000_000,*,limits=DEFAULT_LIMITS):
    if type(script) is not bytes:raise ValueError('script must be immutable bytes')
    if len(script)>limits.max_script_bytes:raise ResourceLimitError('script byte limit')
    if type(max_steps) is not int or max_steps<1:raise ValueError('positive step limit required')
    def number(value):
        if len(value)>limits.max_number_bytes:raise ResourceLimitError('number byte limit')
        return to_num(value)
    s=_ByteStack(stack,limits);i=0;steps=0;conds=[];inactive=0
    while i<len(script):
        steps+=1
        if steps>max_steps:raise ValueError('step limit')
        op=script[i];i+=1
        if op in (0x65,0x66):raise ValueError('disabled conditional opcode')
        if op<=75 or op in (0x4c,0x4d,0x4e):
            if op<=75:n=op
            else:
                w={0x4c:1,0x4d:2,0x4e:4}[op]
                if i+w>len(script):raise ValueError('truncated push length')
                n=int.from_bytes(script[i:i+w],'little');i+=w
            if i+n>len(script):raise ValueError('truncated push')
            if inactive==0:
                s.reserve(n)
                s.append(script[i:i+n])
            i+=n;continue
        if 0x51<=op<=0x60:
            if inactive==0:s.append(bytes([op-0x50]))
            continue
        if op==0x4f:
            if inactive==0:s.append(b'\x81')
            continue
        k=REV.get(op)
        if k=='IF':
            if len(conds)>=limits.max_conditional_depth:raise ResourceLimitError('conditional nesting limit')
            active=truth(s.pop()) if inactive==0 else False
            conds.append(active);inactive+=int(not active);continue
        if k=='ELSE':
            if not conds:raise ValueError('ELSE without IF')
            inactive+=1 if conds[-1] else -1
            conds[-1]=not conds[-1];continue
        if k=='ENDIF':
            if not conds:raise ValueError('ENDIF without IF')
            inactive-=int(not conds.pop());continue
        if inactive:continue
        if k=='DUP':s.append(s[-1])
        elif k=='OVER':s.append(s[-2])
        elif k=='NIP':s.pop(-2)
        elif k=='SWAP':
            if len(s)<2:raise ValueError('stack underflow')
            right=s.pop();left=s.pop();s.append(right);s.append(left)
        elif k=='DROP':s.pop()
        elif k in ('PICK','ROLL'):
            d=number(s.pop())
            if not 0<=d<len(s):raise ValueError('invalid stack index')
            s.append(s[-1-d] if k=='PICK' else s.pop(-1-d))
        elif k=='CAT':
            b=s.pop();a=s.pop()
            if len(a)+len(b)>limits.max_element_bytes:raise ResourceLimitError('concatenation byte limit')
            s.append(a+b)
        elif k=='SPLIT':
            n=number(s.pop());b=s.pop()
            if not 0<=n<=len(b):raise ValueError('invalid split position')
            s.extend((b[:n],b[n:]))
        elif k=='SIZE':s.append(snum(len(s[-1])))
        elif k=='BIN2NUM':s.append(snum(number(s.pop())))
        elif k=='NUM2BIN':
            n=number(s.pop());v=number(s.pop());b=snum(v)
            s.reserve(n)
            if len(b)>n or n<0:raise ValueError('invalid NUM2BIN width')
            if not b:s.append(bytes(n))
            elif len(b)==n:s.append(b)
            else:s.append((b[:-1]+bytes([b[-1]&127])).ljust(n-1,b'\0')+bytes([128 if v<0 else 0]))
        elif k in ('AND','OR','XOR'):
            b=s.pop();a=s.pop()
            if len(a)!=len(b):raise ValueError('unequal bitwise operand widths')
            aa=int.from_bytes(a,'big');bb=int.from_bytes(b,'big')
            v=aa&bb if k=='AND' else aa|bb if k=='OR' else aa^bb;s.append(v.to_bytes(len(a),'big'))
        elif k=='INVERT':a=s.pop();s.append((int.from_bytes(a,'big')^((1<<(8*len(a)))-1)).to_bytes(len(a),'big'))
        elif k in ('LSHIFT','RSHIFT'):
            n=number(s.pop());a=s.pop()
            if n<0:raise ValueError('negative shift')
            if n>=8*len(a):s.append(bytes(len(a)));continue
            v=int.from_bytes(a,'big');v=((v<<n)&((1<<(8*len(a)))-1)) if k=='LSHIFT' else v>>n;s.append(v.to_bytes(len(a),'big'))
        elif k in ('EQUAL','EQUALVERIFY'):
            b=s.pop();a=s.pop();v=a==b
            if k=='EQUALVERIFY':
                if not v:raise ValueError(f'EQUALVERIFY failed at {i}')
            else:s.append(b'\x01' if v else b'')
        elif k in ('NUMEQUAL','NUMEQUALVERIFY','ADD','SUB','DIV','MOD'):
            b=number(s.pop());a=number(s.pop())
            if k=='NUMEQUALVERIFY':
                if a!=b:raise ValueError(f'NUMEQUALVERIFY failed at {i}: {a} != {b}')
            elif k=='NUMEQUAL':s.append(snum(int(a==b)))
            elif k=='ADD':s.append(snum(a+b))
            elif k=='SUB':s.append(snum(a-b))
            elif k in ('DIV','MOD'):
                if b==0:raise ValueError('division by zero')
                q=(abs(a)//abs(b))*(-1 if (a<0)!=(b<0) else 1)
                s.append(snum(q if k=='DIV' else a-q*b))
        elif k=='SHA256':s.append(hashlib.sha256(s.pop()).digest())
        elif k=='VERIFY':
            if not truth(s.pop()):raise ValueError('VERIFY failed')
        else:raise ValueError(f'unsupported opcode {op:#x} at {i}')
    if conds:raise ValueError('unclosed conditional')
    return s,steps

def runverify(script,pk,message,sig,fixed=False):
    try:
        out,n=execute(script,[message,sig] if fixed else [message,sig,pk]);return len(out)==1 and truth(out[0]),n
    except (ValueError,AssertionError,IndexError,OverflowError,ZeroDivisionError) as e:
        return False,str(e)

def main(argv=None):
    ap=argparse.ArgumentParser(description='Compile a hash-only SLVS research verifier. Native transaction binding is not implemented.')
    ap.add_argument('--profile',choices=('v2','v1'),default='v2')
    ap.add_argument('--rounds',type=int,default=512,help='512 by default; reduced values are insecure test profiles')
    ap.add_argument('--allow-insecure-test-profile',action='store_true',help='explicitly enable a reduced-round research run')
    ap.add_argument('--output')
    ap.add_argument('--compact',action='store_true',help='experimental compact format; computational-binding proof remains open')
    mode=ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--public-key',help='trusted 64-byte public key, encoded as hex')
    mode.add_argument('--diagnostic-dynamic-key',action='store_true',help='diagnostic only: witness supplies its own key; no owner is fixed')
    mode.add_argument('--test',action='store_true',help='generate one fresh test key and test a verifier fixed to that key')
    a=ap.parse_args(argv)
    if not 1<=a.rounds<=512 or a.rounds&(a.rounds-1):ap.error('rounds must be a power of two from 1 to 512')
    if a.rounds!=512 and not a.allow_insecure_test_profile:
        ap.error('reduced-round profiles require --allow-insecure-test-profile')
    if a.profile=='v2':
        import seedlock_v2 as base
        import compact_v2 as compact_base
    else:
        import seedlock as base
        import compact as compact_base
    pk=None
    if a.public_key is not None:
        try:pk=bytes.fromhex(a.public_key)
        except ValueError:ap.error('public key must be hexadecimal')
        if len(pk)!=64:ap.error('public key must contain exactly 64 bytes')
    elif a.test:k,pk=base.keygen()
    print('profile',a.profile,'rounds',a.rounds,'key mode','fixed' if pk is not None else 'diagnostic dynamic',flush=True)
    t=time.perf_counter();sc,info=compile_verifier(a.rounds,pk,compact_format=a.compact,profile=a.profile)
    print('compile',round(time.perf_counter()-t,3),info,flush=True)
    if a.output:Path(a.output).write_bytes(sc)
    if a.test:
        msg=b'test signed transition';sig=(compact_base.sign if a.compact else base.sign)(k,msg,Params(a.rounds))
        t=time.perf_counter();ok,steps=runverify(sc,pk,msg,sig,True)
        print('script verify',ok,steps,'seconds',round(time.perf_counter()-t,3),flush=True)
        if not ok:raise RuntimeError('genuine signature rejected')
        ok,x=runverify(sc,pk,msg+b'!',sig,True);print('changed message',ok,x,flush=True)
        if ok:raise RuntimeError('changed message accepted')

if __name__=='__main__':main()
