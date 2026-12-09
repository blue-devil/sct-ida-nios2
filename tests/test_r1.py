from unittest import TestCase

from sct_nios2_isa.model import COPROCESSOR, Flow, Kind
from sct_nios2_isa.r1 import decode_r1


class R1Tests(TestCase):
    def test_both_byte_orders(self):
        # GNU GAS 2.42 complex.d: ldw r2,-1(r3).
        for byteorder in ("little", "big"):
            with self.subTest(byteorder=byteorder):
                result = decode_r1(
                    (0x18BFFFD7).to_bytes(4, byteorder), 0x1000, byteorder=byteorder
                )
                self.assertEqual((result.mnemonic, result.size), ("ldw", 4))
                dst, addr = result.operands
                self.assertEqual((dst.value, dst.write), (2, True))
                self.assertEqual((addr.kind, addr.base, addr.value, addr.width), (Kind.MEM, 3, -1, 4))

    def test_alignment_and_reserved_bits(self):
        self.assertIsNone(decode_r1(b"\x06\0\0\0", 2, byteorder="little"))
        self.assertIsNone(decode_r1(b"\x06\0\0", 0, byteorder="little"))
        self.assertIsNone(decode_r1(b"\xff\xff\xff\xff", 0, byteorder="little"))
        self.assertIsNone(decode_r1((0x21400006).to_bytes(4, "little"), 0, byteorder="little"))

    def test_pc_relative_and_absolute_flow(self):
        # GNU branch.d: beq r4,r5; substitute a signed displacement of -8.
        result = decode_r1((0x21400026 | (0xFFF8 << 6)).to_bytes(4, "little"), 0x1004, byteorder="little")
        self.assertEqual((result.flow, result.operands[2].value), (Flow.BRANCH, 0x1000))
        result = decode_r1(bytes(4), 0x0FFFFFFC, byteorder="little")
        self.assertEqual((result.flow, result.operands[0].value), (Flow.CALL, 0))

    def test_operand_roles_and_custom_register_files(self):
        # GNU GAS 2.42 custom.d: custom 24,c1,c2,r3.
        result = decode_r1((0x10C28632).to_bytes(4, "little"), 0, byteorder="little")
        self.assertEqual(result.mnemonic, "custom")
        self.assertEqual(tuple(op.value for op in result.operands), (24, COPROCESSOR + 1, COPROCESSOR + 2, 3))
        self.assertEqual(tuple(op.write for op in result.operands), (False, True, False, False))
