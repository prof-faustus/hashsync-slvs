"""Resource and disabled-opcode regression tests for the local Script harness."""
from dataclasses import replace
import unittest
import bsv_script as b

class InterpreterLimitTests(unittest.TestCase):
    def test_huge_num2bin_rejected_before_allocation(self):
        script=b.pushnum(0)+b.pushnum(1<<40)+bytes([b.OP['NUM2BIN']])
        with self.assertRaises(b.ResourceLimitError):b.execute(script)
    def test_total_budget_checked_before_num2bin(self):
        limits=replace(b.DEFAULT_LIMITS,max_element_bytes=1<<30,max_stack_bytes=1024)
        script=b.pushnum(0)+b.pushnum(1<<28)+bytes([b.OP['NUM2BIN']])
        with self.assertRaises(b.ResourceLimitError):b.execute(script,limits=limits)
    def test_disabled_conditionals_fail_in_dead_branches(self):
        for opcode in (0x65,0x66):
            for conditional in (b'\x00',b'\x51'):
                with self.assertRaises(ValueError):b.execute(conditional+b'\x63'+bytes([opcode])+b'\x68\x51')
    def test_push_and_concat_limits(self):
        limits=replace(b.DEFAULT_LIMITS,max_element_bytes=8)
        with self.assertRaises(b.ResourceLimitError):b.execute(b.pushdata(b'123456789'),limits=limits)
        with self.assertRaises(b.ResourceLimitError):b.execute(bytes([b.OP['CAT']]),[b'12345',b'6789'],limits=limits)
        self.assertEqual(b.execute(bytes([b.OP['CAT']]),[b'1234',b'5678'],limits=limits)[0],[b'12345678'])
    def test_initial_and_duplicated_stack_budget(self):
        limits=replace(b.DEFAULT_LIMITS,max_stack_bytes=10,max_stack_items=4)
        with self.assertRaises(b.ResourceLimitError):b.execute(b'',[b'a'*11],limits=limits)
        with self.assertRaises(b.ResourceLimitError):b.execute(bytes([b.OP['DUP']]),[b'a'*6],limits=limits)
        with self.assertRaises(b.ResourceLimitError):b.execute(b'\x51'*5,limits=limits)
    def test_numeric_and_step_budgets(self):
        limits=replace(b.DEFAULT_LIMITS,max_number_bytes=2)
        with self.assertRaises(b.ResourceLimitError):b.execute(bytes([b.OP['BIN2NUM']]),[b'\x01\x01\x01'],limits=limits)
        with self.assertRaises(ValueError):b.execute(b'\x51\x51',max_steps=1)
    def test_peak_accounting_including_swap(self):
        out,_=b.execute(bytes([b.OP['SWAP'],b.OP['CAT']]),[b'abc',b'd'])
        self.assertEqual(out,[b'dabc']);self.assertEqual(out.live_bytes,4)
        self.assertEqual(out.peak_bytes,4);self.assertEqual(out.peak_items,2)
        self.assertEqual(out.peak_element_bytes,4)
    def test_limit_types_and_script_type(self):
        for value in (0,-1,True,1.5):
            with self.assertRaises(ValueError):b.ExecutionLimits(max_stack_items=value)
        with self.assertRaises(ValueError):b.execute(bytearray(b'\x51'))
        with self.assertRaises(ValueError):b.execute(b'',[bytearray(b'\x01')])
    def test_script_size_gate(self):
        limits=replace(b.DEFAULT_LIMITS,max_script_bytes=2)
        with self.assertRaises(b.ResourceLimitError):b.execute(b'\x51'*3,limits=limits)
    def test_conditional_nesting_is_bounded_in_active_and_inactive_branches(self):
        limits=replace(b.DEFAULT_LIMITS,max_conditional_depth=3)
        script=b'\x51\x63'*3+b'\x51'+b'\x68'*3
        self.assertEqual(b.execute(script,limits=limits)[0],[b'\x01'])
        for condition in (b'\x00',b'\x51'):
            script=(condition+b'\x63')*4+b'\x68'*4
            with self.assertRaises(b.ResourceLimitError):b.execute(script,limits=limits)
    def test_nested_else_preserves_parent_branch_state(self):
        for outer in (0,1):
            for inner in (0,1):
                script=(b.pushnum(outer)+b'\x63'+b.pushnum(inner)+b'\x63'+
                        b.pushdata(b'a')+b'\x67'+b.pushdata(b'b')+b'\x68\x67'+
                        b.pushdata(b'c')+b'\x68')
                expected=b'c' if not outer else (b'a' if inner else b'b')
                self.assertEqual(b.execute(script)[0],[expected])

if __name__=='__main__':unittest.main(verbosity=2)
