from unittest import TestCase

from sct_nios2_isa.model import COPROCESSOR, Flow
from sct_nios2_isa.r2 import decode_r2


class R2Tests(TestCase):
    def test_mixed_width_and_final_halfword(self):
        # GAS 2.42 cdx_push.d, add-r2.d, cdx_pop.d, and cdx_ret.d.
        data = (
            (0x8021).to_bytes(2, "little")
            + (0xFFFF2104).to_bytes(4, "little")
            + (0x0021).to_bytes(2, "little")
        )
        expected = (("push.n", 2), ("addi", 4), ("pop.n", 2))
        offset = 0
        for mnemonic, size in expected:
            result = decode_r2(data[offset:], 0x1000 + offset)
            self.assertEqual((result.mnemonic, result.size), (mnemonic, size))
            offset += result.size
        self.assertEqual(decode_r2((0xE009).to_bytes(2, "little"), 0).flow, Flow.RETURN)

    def test_invalid_and_truncated_long(self):
        self.assertIsNone(decode_r2(b"\x04\x21", 0))
        self.assertIsNone(decode_r2(b"\x04\x21\xff", 0))
        self.assertIsNone(decode_r2(b"\x09\xe0", 1))
        self.assertIsNone(decode_r2(b"\x0a\0\0\0", 0))
        self.assertIsNone(decode_r2(b"\x49\xe0", 0))  # nonzero reserved ret.n field

    def test_scaled_cdx_branch(self):
        # GNU GAS 2.42 brn.d and cdx_relax.d.
        back = decode_r2((0xFF43).to_bytes(2, "little"), 4)
        self.assertEqual((back.flow, back.operands[0].value), (Flow.JUMP, 0))
        cond = decode_r2((0x02EB).to_bytes(2, "little"), 2)
        self.assertEqual((cond.flow, cond.operands[0].value, cond.operands[1].value), (Flow.BRANCH, 3, 6))

    def test_register_lists_and_stack_update(self):
        push = decode_r2((0x8021).to_bytes(2, "little"), 0)
        pop = decode_r2((0x0021).to_bytes(2, "little"), 0)
        self.assertEqual((push.operands[0].value, push.stack_delta), (1 << 31, -4))
        self.assertEqual((pop.operands[0].value, pop.stack_delta, pop.flow), (1 << 31, 4, Flow.RETURN))

    def test_full_width_list_writeback_and_return(self):
        # GNU GAS 2.42 ldwm.d: ldwm {r2,r7,r11},(r13)++,writeback,ret.
        result = decode_r2((0xC2215B68).to_bytes(4, "little"), 2)
        regs, base = result.operands
        self.assertEqual((result.flow, regs.value, regs.write, base.base, base.update), (Flow.RETURN, 0x884, True, 13, 12))

    def test_immediate_table_and_custom_register_files(self):
        # The ANDI.N mask index 15 encodes 65535, not the literal 15.
        mask = decode_r2((0xF8CB).to_bytes(2, "little"), 0)
        self.assertEqual(tuple(op.value for op in mask.operands), (4, 3, 65535))
        word = (24 << 24) | (1 << 22) | (1 << 16) | (3 << 11) | (2 << 6) | 48
        custom = decode_r2(word.to_bytes(4, "little"), 0)
        self.assertEqual(tuple(op.value for op in custom.operands), (24, COPROCESSOR + 1, COPROCESSOR + 2, 3))
