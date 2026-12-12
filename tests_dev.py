"""Development regressions: compact format, local VM, and one-use state."""
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import hashlib,json,secrets,time
import seedlock as v
import compact as c
from bsv_script import compile_verifier,compile_transition,runverify,execute
from state import StateStore,Transition,OneUseError,ConflictError
from tests import check,rejects,opcodes


def compact_tests():
    p=v.DEFAULT;k,pk=v.keygen();m=b'HashSync compact v2 development vector'
    t=time.perf_counter();sig=c.sign(k,m,p);st=time.perf_counter()-t
    t=time.perf_counter();ok=c.verify(pk,m,sig,p);vt=time.perf_counter()-t
    check(ok,'C2 full 512-round reference verification')
    check(len(sig)==c.signature_bytes(p)==2789544,'C2 exact wire size')
    check(not c.verify(pk,m+b'x',sig,p),'C2 rejects changed message')
    check(not c.verify(bytes(64),m,sig,p),'C2 rejects wrong public key')
    check(not v.verify(pk,m,sig,p),'v1 rejects C2 signature')
    for bad in (sig[:-1],sig+b'\0'):
        check(not c.verify(pk,m,bad,p),'C2 rejects noncanonical signature length')
    for pos in [0,40,168,168+v.PUBLIC_HEADER,168+v.HEADER,168+p.rounds*(v.HEADER+c.VIEW_BYTES),len(sig)-1]:
        bad=bytearray(sig);bad[pos]^=1
        check(not c.verify(pk,m,bytes(bad),p),f'C2 rejects mutation at byte {pos}')
    t=time.perf_counter();sc,stats=compile_verifier(512,compact_format=True);ct=time.perf_counter()-t
    check(not set(opcodes(sc)).intersection({0xac,0xad,0xae,0xaf}),'C2 no CHECKSIG/CHECKMULTISIG opcodes')
    t=time.perf_counter();ok,steps=runverify(sc,pk,m,sig);svt=time.perf_counter()-t
    check(ok,'C2 full 512-round native-opcode local interpreter')
    check(rejects(sc,[m+b'x',sig,pk]),'C2 full Script rejects changed message')
    check(rejects(sc,[m,sig,bytes(64)]),'C2 full Script rejects wrong public key')
    # Build full-size artifact; compare reference and Script on additional small
    # parameter sets without using them as a security profile.
    Path('slvs-c2-512.bsvscript').write_bytes(sc)
    print(json.dumps(dict(rounds=512,signature_bytes=len(sig),signature_reduction_pct=round(100*(1-len(sig)/p.sigbytes),4),
        verifier_script_bytes=len(sc),compile_seconds=round(ct,3),reference_sign_seconds=round(st,3),reference_verify_seconds=round(vt,3),
        local_script_verify_seconds=round(svt,3),executed_script_steps=steps,script_sha256=hashlib.sha256(sc).hexdigest()),indent=2),flush=True)
    for rounds in (1,4,8):
        q=v.Params(rounds);sk,pk=v.keygen();msg=secrets.token_bytes(37);s=c.sign(sk,msg,q)
        fixed,_=compile_verifier(rounds,pk,compact_format=True)
        check(c.verify(pk,msg,s,q) and runverify(fixed,pk,msg,s,True)[0],f'C2 fixed-key Script agrees at {rounds} test rounds')
        check(not c.verify(pk,msg,v.sign(v.keygen()[0],msg,q),q),f'C2 rejects v1 wire at {rounds} test rounds')
    q=v.Params(4);sk,pk=v.keygen();aid=b'asset';prior=b'outpoint';policy=b'transfer';nxt=secrets.token_bytes(64);action=b'observed action'
    t=v.tree([v.leaf(pk,policy),v.leaf(v.keygen()[1],b'recover')]);root=t[-1][0]
    msg=v.transition_message(aid,prior,root,pk,policy,nxt,action);s=c.sign(sk,msg,q)
    path=b''.join(bytes([d])+h for d,h in v.proof(t,0));sc,_=compile_transition(root,aid,1,4,compact_format=True)
    args=[prior,policy,nxt,action,path,s,pk]
    check(not rejects(sc,args),'C2 rolling Script accepts signed transition')
    for i,label in enumerate(('prior','policy','successor root','action','path','signature','key')):
        changed=args.copy();changed[i]=bytes([changed[i][0]^1])+changed[i][1:]
        check(rejects(sc,changed),'C2 rolling Script rejects changed '+label)


def state_tests():
    with TemporaryDirectory() as d:
        path=Path(d)/'state.db';store=StateStore(path)
        k,pk=v.keygen();m=b'one use only';s=store.sign_once(k,m)
        check(v.verify(pk,m,s),'durable signer releases valid full-profile signature')
        store.close();store=StateStore(path)
        try:store.sign_once(k,m+b'!')
        except OneUseError:check(True,'consumed key remains blocked after reopening database')
        else:raise AssertionError('key reuse permitted')
        sk,pk=v.keygen()
        with patch('state.v.sign',side_effect=RuntimeError('simulated signing failure')):
            try:store.sign_once(sk,b'failure')
            except RuntimeError:pass
        try:store.sign_once(sk,b'retry')
        except OneUseError:check(True,'failed signing attempt still consumes key')
        else:raise AssertionError('failed signing attempt reactivated key')
        # Race two independent connections to the same local durable registry.
        sk,pk=v.keygen()
        def attempt(msg):
            local=StateStore(path)
            try:return msg,local.sign_once(sk,msg)
            except OneUseError:return None
            finally:local.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(attempt,[b'parallel A',b'parallel B']))
        check(sum(x is not None for x in results)==1,'concurrent signing race admits exactly one signature')
        result=next(x for x in results if x is not None)
        check(v.verify(pk,*result),'winning concurrent signature verifies')
        # Each conflicting transition has an independent one-time signing key.
        # One-use signatures do not prohibit conflicting branches; the local
        # first-seen application registry handles them atomically.
        aid=b'asset-a';prior=b'outpoint-a';policy=b'pay';keys=[v.keygen(),v.keygen()]
        t=v.tree([v.leaf(pk,policy) for _,pk in keys]);root=t[-1][0];store.register_asset(aid,prior,root)
        nxt_k,nxt_pk=v.keygen();nxt_t=v.tree([v.leaf(nxt_pk,policy)]);nxt_root=nxt_t[-1][0]
        def transition(ix,action,nr,ref):
            sk,pk=keys[ix];msg=v.transition_message(aid,prior,root,pk,policy,nr,action)
            return Transition(aid,prior,root,pk,policy,nr,action,tuple(v.proof(t,ix)),store.sign_once(sk,msg),ref)
        a=transition(0,b'pay Alice',nxt_root,b'outpoint-b')
        b=transition(1,b'pay Bob',secrets.token_bytes(64),b'outpoint-c')
        try:store.accept(replace(a,action=b'pay Mallory'))
        except ValueError:check(True,'observed action substitution rejected before first-seen update')
        else:raise AssertionError('substituted action accepted')
        check(store.accept(a),'first valid observed transition accepted')
        check(not store.accept(a),'exact replay is idempotent')
        try:store.accept(b)
        except ConflictError:check(True,'different valid branch cannot replace accepted transition')
        else:raise AssertionError('conflicting transition accepted')
        # Reconstruct the fields explicitly for the second transition.
        newroot=secrets.token_bytes(64);msg=v.transition_message(aid,a.next_ref,nxt_root,nxt_pk,policy,newroot,b'next action')
        z=Transition(aid,a.next_ref,nxt_root,nxt_pk,policy,newroot,b'next action',(),store.sign_once(nxt_k,msg),b'outpoint-d')
        check(store.accept(z),'successor authorisation advances to freshly generated tree')
        store.close()
        store=StateStore(path)
        check(not store.accept(a),'historical exact replay remains idempotent across restart')
        store.close()

if __name__=='__main__':
    compact_tests();state_tests()
