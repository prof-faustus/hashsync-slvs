"""Test genuine signatures, copied signatures, mutations, rolling and identity links."""
import time, json, hashlib
from pathlib import Path
from seedlock import *
from bsv_script import *

def check(cond,label):
    if not cond: raise AssertionError(label)
    print('PASS',label,flush=True)
def rejects(sc,stack):
    try:
        out,_=execute(sc,stack)
    except (ValueError,AssertionError,IndexError,OverflowError,ZeroDivisionError):
        return True
    return out != [b'\x01']
def opcodes(sc):
    i=0
    while i<len(sc):
        op=sc[i];i+=1
        if op<=75:i+=op
        elif op in (0x4c,0x4d,0x4e):
            w={0x4c:1,0x4d:2,0x4e:4}[op];n=int.from_bytes(sc[i:i+w],'little');i+=w+n
        else:yield op
    assert i==len(sc)

def run():
    p=Params(512);k,pk=keygen();m=b'complete message: pay Alice; successor R1'
    t=time.perf_counter();s=sign(k,m,p);st=time.perf_counter()-t
    t=time.perf_counter();ok=verify(pk,m,s,p);vt=time.perf_counter()-t
    check(ok,'full 512-round reference verification')
    check(not verify(pk,m+b'!',s,p),'full signature cannot authenticate a changed message')
    check(not verify(bytes(64),m,s,p),'wrong verification key rejected')
    for pos in [0,40,168,168+PUBLIC_HEADER,168+HEADER,len(s)-1]:
        altered=bytearray(s);altered[pos]^=1
        check(not verify(pk,m,bytes(altered),p),f'wire mutation at byte {pos} rejected')
    sc=Path('slvs512.bsvscript').read_bytes()
    sc2,info=compile_verifier(512);check(sc==sc2,'deterministic full bytecode build')
    ops=set(opcodes(sc));check(not ops.intersection({0xac,0xad,0xae,0xaf}),'no CHECKSIG/CHECKMULTISIG opcodes')
    t=time.perf_counter();ok,steps=runverify(sc,pk,m,s);svt=time.perf_counter()-t
    check(ok,'full native-opcode bytecode accepted by local stack interpreter')
    check(rejects(sc,[m+b'!',s,pk]),'full bytecode rejects copied signature on changed message')
    # Same signature (not another signing operation) is verified again from stored public data.
    check(verify(pk,m,s,p),'archived signature remains publicly verifiable')
    # Independent offline identity certification, full parameter set.
    ik,ip=keygen();keys=[keygen() for _ in range(4)];pol=[b'pay',b'recover',b'rotate',b'admin']
    tr=tree([leaf(pub,pd) for (_,pub),pd in zip(keys,pol)]);root=tr[-1][0]
    cert=identity_message(b'private credential reference',secrets.token_bytes(32),root,b'policy',b'validity')
    cs=sign(ik,cert,p);check(verify(ip,cert,cs,p),'independent offline identity certificate')
    check(not verify(ip,cert+b'x',cs,p),'modified identity certificate rejected')
    aid=b'asset-instance';prior=b'prior-state-reference';nroot=secrets.token_bytes(64);action=b'canonical action: recipient Alice; amount 123';ix=2;sk,pk=keys[ix]
    msg=transition_message(aid,prior,root,pk,pol[ix],nroot,action);sig=sign(sk,msg,p)
    path=b''.join(bytes([d])+h for d,h in proof(tr,ix));ts,ti=compile_transition(root,aid,2,512)
    args=[prior,pol[ix],nroot,action,path,sig,pk]
    check(not rejects(ts,args),'full 512-round rolling-Merkle native-opcode template')
    changed=args.copy();changed[2]=bytes([nroot[0]^1])+nroot[1:]
    check(rejects(ts,changed),'full rolling template rejects substituted successor root')
    # More mutation coverage at small functional parameters; not a security profile.
    p4=Params(4);k4,pk4=keygen();t4=tree([leaf(pk4,b'pay'),leaf(secrets.token_bytes(64),b'recovery')]);r4=t4[-1][0]
    nxt=secrets.token_bytes(64);m4=transition_message(aid,prior,r4,pk4,b'pay',nxt,action);s4=sign(k4,m4,p4)
    path4=b''.join(bytes([d])+h for d,h in proof(t4,0));q4,_=compile_transition(r4,aid,1,4)
    a4=[prior,b'pay',nxt,action,path4,s4,pk4]
    check(not rejects(q4,a4),'small-profile rolling template accepts genuine fields')
    for i,label in enumerate(['prior reference','policy','successor root','action','Merkle path','signature','verification key']):
        v=a4.copy();v[i]=bytes([v[i][0]^1])+v[i][1:];check(rejects(q4,v),'rolling template rejects changed '+label)
    # All MPC opening combinations against the native SHA3-512 reference.
    for _ in range(12):
        kx=secrets.token_bytes(40);a=secrets.token_bytes(40);b=secrets.token_bytes(40);c=xor3(kx,a,b)
        tapes=[words(secrets.token_bytes(LOG_BYTES)) for i in range(3)];ls,os=mpc_all([a,b,c],tapes)
        assert xor3(*os)==public_key(kx)
        for i in range(3):
            j=(i+1)%3;assert mpc_pair([a,b,c][i],[a,b,c][j],tapes[i],tapes[j],words(ls[j]))==(ls[i],os[i],os[j])
    print('PASS 36 independent MPC opening checks',flush=True)
    print(json.dumps(dict(rounds=512,signature_bytes=len(s),verifier_script_bytes=len(sc),transition_script_bytes=len(ts),reference_sign_seconds=round(st,3),reference_verify_seconds=round(vt,3),local_script_verify_seconds=round(svt,3),executed_script_steps=steps,script_sha256=hashlib.sha256(sc).hexdigest()),indent=2),flush=True)
if __name__=='__main__':run()
