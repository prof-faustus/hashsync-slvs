"""Version migration, prefix-counter encoding and full-profile regressions."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import secrets
import time
import seedlock as legacy
import compact as legacy_compact
import seedlock_v2 as v
import compact_v2 as c
import bsv_script as b
import api
from redteam.crypto_hash_expansion import prefix_state


def check(ok,label):
    if not ok:raise AssertionError(label)
    print('PASS',label,flush=True)


def run():
    # Check exact byte encodings independently rather than treating any changed
    # digest as evidence that all cryptographic assumptions have been proved.
    for domain in (v.D_TAG,v.D_CHALLENGE,v.D_NODE,c.D_VIEW):
        for size in (0,40,55,56,64,128,4800):
            data=bytes((i*17+3)%256 for i in range(size))
            expected=b''.join(hashlib.sha256(i.to_bytes(4,'little')+domain+data).digest() for i in range(4))
            check(v.H(domain,data,128)==expected,'exact prefix encoding '+str(size)+' '+domain[-1:].decode())
    data=bytes((i*7+9)%256 for i in range(4800))
    prefixes=[(i.to_bytes(4,'little')+c.D_VIEW+data)[:64] for i in range(4)]
    states=[prefix_state(part) for part in prefixes]
    check(len(set(prefixes))==len(set(states))==4,'components already diverge in their first compression block')
    check(b.compile_verifier()[0]==Path('slvs512.bsvscript').read_bytes(),'v1 bytecode remains exact')
    check(b.compile_verifier(compact_format=True)[0]==Path('slvs-c2-512.bsvscript').read_bytes(),'C2 bytecode remains exact')
    p=v.Params(4)
    for compact in (False,True):
        module=c if compact else v
        old=legacy_compact if compact else legacy
        sk,pk=v.keygen();msg=b'new version';sig=module.sign(sk,msg,p)
        check(not old.verify(pk,msg,sig,p),'legacy verifier rejects new profile '+str(compact))
        sk0,pk0=legacy.keygen();sig0=old.sign(sk0,msg,p)
        check(not module.verify(pk0,msg,sig0,p),'new verifier rejects legacy profile '+str(compact))
        check(not api.verify(pk,msg,sig),'pinned API rejects reduced-round signature '+str(compact))
    stats=[]
    for compact in (False,True):
        module=c if compact else v
        sk,pk=v.keygen();msg=b'full-profile public signature: authorise Alice and fresh successor'
        start=time.perf_counter();sig=module.sign(sk,msg);sign_seconds=time.perf_counter()-start
        check(module.verify(pk,msg,sig),'full-profile reference verification '+str(compact))
        check(not module.verify(pk,msg+b' changed',sig),'changed message rejected '+str(compact))
        sc,info=b.compile_verifier(512,pk,compact_format=compact,profile='v2')
        start=time.perf_counter();stack,steps=b.execute(sc,[msg,sig]);elapsed=time.perf_counter()-start
        check(stack==[b'\x01'],'full-profile fixed-key Script '+str(compact))
        # This is a generated research artefact, deliberately fixed to a public
        # test key. Never present it as a reusable production locking script.
        stats.append(dict(profile='C3' if compact else 'v2',rounds=512,signature_bytes=len(sig),
            fixed_verifier_bytes=len(sc),steps=steps,logical_stack_bytes=stack.peak_bytes,
            largest_item_bytes=stack.peak_element_bytes,stack_items=stack.peak_items,
            sign_seconds=round(sign_seconds,3),script_seconds=round(elapsed,3)))
        if not compact:
            check(api.verify(pk,msg,sig),'pinned API accepts full v2 signature')
            outsider_sk,outsider_pk=v.keygen();outsider_sig=v.sign(outsider_sk,msg)
            check(not b.runverify(sc,outsider_pk,msg,outsider_sig,True)[0],'fixed-key Script rejects unrelated signing key')
    # Complete application context is fixed before compiling a new template.
    sk,pk=v.keygen();policy=b'pay';root=v.leaf(pk,policy);nroot=secrets.token_bytes(64)
    asset=b'asset-1';prior=b'prior-1';action=b'pay Alice 123'
    msg=v.transition_message(asset,prior,root,pk,policy,nroot,action);sig=v.sign(sk,msg)
    template,_=api.compile_application_template(root,asset,prior,0)
    args=[prior,policy,nroot,action,b'',sig,pk]
    check(b.execute(template,args)[0]==[b'\x01'],'full-profile v2 rolling transition')
    for index,label in ((0,'prior'),(2,'successor root'),(3,'action')):
        changed=args.copy();changed[index]=bytes([changed[index][0]^1])+changed[index][1:]
        try:out,_=b.execute(template,changed)
        except (ValueError,IndexError):out=[]
        check(out!=[b'\x01'],'v2 template rejects changed '+label)
    Path('redteam/v2-profile-results.json').write_text(json.dumps(stats,indent=2)+'\n')
    print(json.dumps(stats,indent=2),flush=True)

if __name__=='__main__':run()
