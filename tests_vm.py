"""Fail-closed local interpreter checks, including under python -O."""
from bsv_script import execute,OP,pushnum,to_num

def expect_failure(code,stack=()):
    try:execute(code,stack)
    except (ValueError,IndexError):return
    raise RuntimeError('malformed program accepted')

cases=[(b'\x4c',()),(b'\x4d\x00',()),(b'\x4e\x01\x00',()),(b'\x02\x00',()),
       (bytes([OP['ELSE']]),()),(bytes([OP['ENDIF']]),()),(bytes([OP['IF']]),(b'\x01',)),
       (bytes([OP['PICK']]),(b'\x01',b'\x81')),(bytes([OP['SPLIT']]),(b'x',b'\x02')),
       (bytes([OP['XOR']]),(b'x',b'yy')),(bytes([OP['NUM2BIN']]),(b'\x01',b'\x00')),
       (bytes([OP['LSHIFT']]),(b'x',b'\x81')),(bytes([OP['DIV']]),(b'\x01',b''))]
for code,stack in cases:expect_failure(code,stack)
for a,b,q,r in [(-7,3,-2,-1),(7,-3,-2,1),(-7,-3,2,-1),(7,3,2,1)]:
    for name,ans in [('DIV',q),('MOD',r)]:
        out,_=execute(pushnum(a)+pushnum(b)+bytes([OP[name]]))
        if to_num(out[0])!=ans:raise RuntimeError('incorrect signed arithmetic')
print(f'PASS {len(cases)} malformed interpreter inputs rejected')
print('PASS 8 signed division and remainder cases')
