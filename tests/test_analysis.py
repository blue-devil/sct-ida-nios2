from unittest import TestCase

from sct_nios2_isa.analysis import register_value, stack_change, switch_pattern
from sct_nios2_isa.model import Flow, Instruction, imm, mem, reg, target


def op(name, *operands, flow=Flow.NEXT):
    return Instruction(name, 4, operands, flow)


class AnalysisTests(TestCase):
    def test_stack_and_split_constants(self):
        self.assertEqual(stack_change(op("addi", reg(27, write=True), reg(27), imm(-24))), -24)
        history = (
            (0x1000, op("orhi", reg(4, write=True), reg(0), imm(1))),
            (0x1004, op("addi", reg(4, write=True), reg(4), imm(-4))),
        )
        self.assertEqual(register_value(history, 4), 0xFFFC)
        self.assertEqual(register_value((history[0], (0x1004, op("ori", reg(4, write=True), reg(4), imm(0xFFFC)))), 4), 0x1FFFC)

    def test_gp_and_indirect_target(self):
        startup = ((0x1000, op("addi", reg(26, write=True), reg(0), imm(0x1000))),)
        load = (0x1004, op("ldw", reg(2, write=True), mem(26, 4)))
        self.assertEqual(register_value((*startup, load), 2, read_word={0x1004: 0x2000}.get), 0x2000)
        self.assertEqual(register_value((load,), 2, gp=0x1000, read_word={0x1004: 0x2000}.get), 0x2000)

    def test_ambiguous_definition_no_ref(self):
        load = (0x1000, op("ldw", reg(2, write=True), mem(26, 4)))
        barrier = (0x1004, op("callr", reg(4), flow=Flow.INDIRECT_CALL))
        self.assertIsNone(register_value((load, barrier), 2, gp=0x1000, read_word={0x1004: 0x2000}.get))

    def test_guarded_jump_table(self):
        bounds = (
            (0x1000, op("addi", reg(3, write=True), reg(0), imm(3))),
            (0x1004, op("bgeu", reg(4), reg(3), target(0x2000), flow=Flow.BRANCH)),
        )
        body = (
            (0x1008, op("addi", reg(8, write=True), reg(0), imm(0x3000))),
            (0x100C, op("slli", reg(5, write=True), reg(4), imm(2))),
            (0x1010, op("add", reg(5, write=True), reg(5), reg(8))),
            (0x1014, op("ldw", reg(2, write=True), mem(5, 0))),
        )
        found = switch_pattern(bounds + body, 2, 0x1018)
        self.assertEqual((found.table, found.count, found.default, found.relative_base), (0x3000, 3, 0x2000, None))
        relative = (0x1018, op("add", reg(2, write=True), reg(8), reg(2)))
        self.assertEqual(switch_pattern(bounds + body + (relative,), 2, 0x101C).relative_base, 0x3000)
        self.assertIsNone(switch_pattern(body, 2, 0x1018))
        clobber = (0x1008, op("addi", reg(4, write=True), reg(4), imm(1)))
        self.assertIsNone(switch_pattern(bounds + (clobber,) + body, 2, 0x1018))
