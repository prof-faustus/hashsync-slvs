"""Adversarial control: forge a deliberately insecure 4-round test profile.

This does not break the supported 512-round profile. It constructs a round
with exactly two accepted opening choices, confirming that the proof's 2/3
soundness factor is necessary and testing the verifier independently of sign().
"""
from __future__ import annotations
import hashlib
import json
import pathlib
import sys

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import seedlock as v

def derive(label,n):
    return hashlib.shake_256(label).digest(n)

def run():
    p=v.Params(4)
    pk=bytes([0xa5])*64
    k=bytes([0x17])*40
    assert v.public_key(k)!=pk
    message=b'red-team control: no target signing key known'
    recs=[]
    opening_counts=[]
    for rnd in range(p.rounds):
        seeds=[derive(b'seed'+rnd.to_bytes(4,'little')+bytes([i]),v.SEED_BYTES) for i in range(3)]
        masks=[v.H(v.D_MASK,s,v.KEY_BYTES) for s in seeds]
        delta=v.xor(k,v.xor3(*masks))
        shares=[v.xor(masks[0],delta),masks[1],masks[2]]
        tapes=[v.words(v.H(v.D_TAPE,s,v.LOG_BYTES)) for s in seeds]
        logs,outs=v.mpc_all(shares,tapes)
        bad=rnd%3
        diff=v.xor(v.xor3(*outs),pk)
        altered=bytearray(logs[bad])
        # The first eight outputs are the first eight final-round words.
        start=23*25*8
        altered[start:start+64]=v.xor(altered[start:start+64],diff)
        logs[bad]=bytes(altered)
        outs[bad]=v.xor(outs[bad],diff)
        assert v.xor3(*outs)==pk
        accepted=[]
        for e in range(3):
            j=(e+1)%3
            li,oi,oj=v.mpc_pair(shares[e],shares[j],tapes[e],tapes[j],v.words(logs[j]))
            if li==logs[e] and oi==outs[e] and oj==outs[j]:
                accepted.append(e)
        assert len(accepted)==2 and bad not in accepted
        opening_counts.append({'round':rnd,'bad_party':bad,'accepted_openings':accepted})
        tags=[v.H(v.D_TAG,s,v.TAG_BYTES) for s in seeds]
        cs=[v.xor(log,v.H(v.D_PAD,s,v.LOG_BYTES)) for log,s in zip(logs,seeds)]
        header=delta+outs[0]+outs[1]+b''.join(tags)
        recs.append((header,seeds,cs,bad))
    headers=b''.join(rec[0] for rec in recs)
    cols=[v.to_columns([rec[2][i] for rec in recs]) for i in range(3)]
    attempts=0
    while True:
        nonce=attempts.to_bytes(v.NONCE_BYTES,'little')
        u=v.challenge(pk,message,nonce,headers,cols)
        es=v.trits(u,p.rounds)
        attempts+=1
        if all(e!=rec[3] for e,rec in zip(es,recs)):
            break
        if attempts>10000:
            raise RuntimeError('control nonce search exceeded bound')
    hs=[];adjacent=[];hidden=[]
    for e,(hdr,seeds,cs,bad) in zip(es,recs):
        j,h=(e+1)%3,(e+2)%3
        hs.append(hdr+seeds[e]+seeds[j])
        adjacent.append(cs[j]);hidden.append(cs[h])
    signature=nonce+u+b''.join(hs)+v.to_columns(adjacent)+v.to_columns(hidden)
    assert v.verify(pk,message,signature,p)
    assert not v.verify(pk,message,signature)  # Full-profile length gate.
    print(json.dumps({'status':'expected reduced-round control accepted',
                      'rounds':p.rounds,'attempts':attempts,
                      'opening_checks':opening_counts,
                      'target_private_key_known':False,
                      'sign_function_called':False,
                      'default_512_round_profile_accepts':False},indent=2))

if __name__=='__main__':
    run()
