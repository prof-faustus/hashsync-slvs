"""Exact structural check of SLVS's SHA256 suffix-counter expansion.

This is not a computed collision and not a signature forgery. It demonstrates
the actual 256-bit common-prefix state through which all expansion components
factor for fixed-length, fixed-suffix, multi-block inputs. No external packages.
"""
from __future__ import annotations
import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import seedlock as v
import compact

IV = (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
K = (
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2)
MASK = (1 << 32) - 1

def ror(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK

def compress(state, block):
    if len(block) != 64:
        raise ValueError('SHA256 compression requires one block')
    w = [int.from_bytes(block[i:i+4], 'big') for i in range(0, 64, 4)]
    for i in range(16, 64):
        s0 = ror(w[i-15], 7) ^ ror(w[i-15], 18) ^ (w[i-15] >> 3)
        s1 = ror(w[i-2], 17) ^ ror(w[i-2], 19) ^ (w[i-2] >> 10)
        w.append((w[i-16] + s0 + w[i-7] + s1) & MASK)
    a,b,c,d,e,f,g,h = state
    for k, x in zip(K, w):
        s1 = ror(e,6) ^ ror(e,11) ^ ror(e,25)
        ch = (e & f) ^ ((~e & MASK) & g)
        t1 = (h + s1 + ch + k + x) & MASK
        s0 = ror(a,2) ^ ror(a,13) ^ ror(a,22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & MASK
        h,g,f,e,d,c,b,a = g,f,e,(d+t1)&MASK,c,b,a,(t1+t2)&MASK
    return tuple((x+y)&MASK for x,y in zip(state,(a,b,c,d,e,f,g,h)))

def prefix_state(blocks):
    if len(blocks) % 64:
        raise ValueError('unaligned prefix')
    state = IV
    for i in range(0,len(blocks),64):
        state = compress(state,blocks[i:i+64])
    return state

def finish(state, prefix_len, suffix):
    if prefix_len % 64:
        raise ValueError('unaligned prefix length')
    size = prefix_len + len(suffix)
    padded = suffix + b'\x80' + bytes((55-size)%64) + (size*8).to_bytes(8,'big')
    for i in range(0,len(padded),64):
        state = compress(state,padded[i:i+64])
    return b''.join(word.to_bytes(4,'big') for word in state)

def factored_expand(domain, x, n):
    base = domain + x
    cut = len(base) // 64 * 64
    state = prefix_state(base[:cut])
    tail = base[cut:]
    expanded = b''.join(finish(state,cut,tail+i.to_bytes(4,'little'))
                        for i in range((n+31)//32))[:n]
    return expanded,cut,len(tail)

def run():
    checks=[]
    for size in (0,1,53,55,56,63,64,65,121,128,137,4809):
        data=bytes((i*17+3)%256 for i in range(size))
        cut=len(data)//64*64
        assert finish(prefix_state(data[:cut]),cut,data[cut:])==hashlib.sha256(data).digest()
    checks.append({'test':'SHA256 implementation cross-check','cases':12,'passed':True})
    cases=[
        ('c2_view',compact.D_VIEW,bytes((i*7+9)%256 for i in range(v.LOG_BYTES)),64),
        ('merkle_node',v.D_NODE,bytes(range(128)),64),
        ('long_challenge',v.D_CHALLENGE,bytes((i*11+1)%256 for i in range(16384)),128),
        ('short_seed_tag',v.D_TAG,bytes(range(40)),112),
    ]
    for label,d,x,n in cases:
        got,cut,tail=factored_expand(d,x,n)
        assert got==v.H(d,x,n)
        checks.append({'test':label,'output_bits':n*8,'common_prefix_state_bits':256,
                       'absorbed_prefix_bytes':cut,'fixed_tail_bytes':tail,
                       'free_prefix_bottleneck_applies':cut>len(d),'passed':True})
    # Show the exact message-substitution boundary. A same-state, same-length
    # alternative message here would preserve the entire challenge, every
    # counter output, and thus an existing signature. This does NOT find one.
    pk=bytes(range(64)); nonce=bytes(range(40))
    message=bytes((i*13+5)%256 for i in range(135))
    common=v.D_CHALLENGE+pk+nonce+len(message).to_bytes(8,'little')+message
    assert len(common)==256
    transcript=bytes((i*19+7)%256 for i in range(4096))
    state=prefix_state(common)
    got=b''.join(finish(state,len(common),transcript+i.to_bytes(4,'little')) for i in range(4))
    actual=v.H(v.D_CHALLENGE,pk+nonce+len(message).to_bytes(8,'little')+message+transcript,128)
    assert got==actual
    checks.append({'test':'message-boundary continuation','prefix_bytes':len(common),
                   'state_bits':256,'challenge_bits':1024,'passed':True,
                   'collision_found':False,'forgery_demonstrated':False})
    print(json.dumps({'status':'structural factorisation verified','checks':checks},indent=2))

if __name__=='__main__':
    run()
