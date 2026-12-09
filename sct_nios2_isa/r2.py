"""Nios II R2 word and CDX halfword formats."""

from .model import (
    FP,
    RA,
    SP,
    ZERO,
    Flow,
    Instruction,
    custom,
    field,
    imm,
    immediate_instruction,
    mem,
    reg,
    register_instruction,
    reglist,
    signed,
    target,
)

_PRIMARY = {
    2: "br", 4: "addi", 6: "ldbu", 7: "ldb", 12: "andi", 14: "ldhu", 15: "ldh",
    18: "bge", 20: "ori", 22: "cmpgei", 23: "ldw", 26: "blt", 28: "xori", 30: "cmplti",
    31: "andci", 34: "bne", 36: "muli", 38: "cmpnei", 39: "stb", 42: "beq",
    44: "andhi", 46: "cmpeqi", 47: "sth", 50: "bgeu", 52: "orhi", 54: "cmpgeui",
    55: "stw", 58: "bltu", 60: "xorhi", 62: "cmpltui", 63: "andchi",
}
_EXTENDED = {
    0: "wrpie", 1: "eret", 2: "roli", 3: "rol", 4: "flushp", 5: "ret", 6: "nor",
    7: "mulxuu", 8: "eni", 9: "bret", 11: "ror", 12: "flushi", 13: "jmp",
    14: "and", 16: "cmpge", 18: "slli", 19: "sll", 20: "wrprs", 22: "or", 23: "mulxsu",
    24: "cmplt", 26: "srli", 27: "srl", 28: "nextpc", 29: "callr", 30: "xor", 31: "mulxss",
    32: "cmpne", 35: "insert", 36: "divu", 37: "div", 38: "rdctl", 39: "mul", 40: "cmpeq",
    41: "initi", 43: "merge", 45: "trap", 46: "wrctl", 48: "cmpgeu", 49: "add",
    51: "extract", 52: "break", 53: "ldex", 54: "sync", 55: "ldsex", 56: "cmpltu",
    57: "sub", 58: "srai", 59: "sra", 61: "stex", 63: "stsex",
}
_SHORT_IMM = {0: "ldbio", 1: "stbio", 2: "ldbuio", 4: "ldhio", 5: "sthio", 6: "ldhuio", 7: "rdprs", 8: "ldwio", 9: "stwio"}
_CACHE = ("initd", "initda", "flushd", "flushda")
_CDX_MEMORY = {5: ("ldbu.n", 1), 13: ("ldhu.n", 2), 21: ("ldw.n", 4), 37: ("stb.n", 1), 45: ("sth.n", 2), 53: ("stw.n", 4)}
_CDX_REGISTER = {0: "and.n", 2: "or.n", 3: "xor.n", 4: "sll.n", 5: "srl.n", 6: "not.n", 7: "neg.n"}
_CDX_OPCODES = frozenset((1, 3, 9, 11, 17, 19, 25, 27, 29, 33, 35, 41, 43, 51, 59, 61, *_CDX_MEMORY))
_COMPACT_REGS = (16, 17, 2, 3, 4, 5, 6, 7)
_SHIFTS = (1, 2, 3, 8, 12, 16, 24, 31)
_MASKS = (1, 2, 3, 4, 8, 15, 16, 31, 32, 63, 127, 128, 255, 2047, 65280, 65535)
MNEMONICS = (
    *_PRIMARY.values(), *_EXTENDED.values(), *_SHORT_IMM.values(), *_CACHE,
    *(name for name, _ in _CDX_MEMORY.values()), *_CDX_REGISTER.values(),
    "call", "jmpi", "custom", "ldwm", "stwm", "add.n", "sub.n", "addi.n", "subi.n", "andi.n",
    "slli.n", "srli.n", "br.n", "beqz.n", "bnez.n", "callr.n", "jmpr.n", "ret.n", "break.n", "trap.n",
    "mov.n", "movi.n", "ldwsp.n", "stwsp.n", "stbz.n", "stwz.n", "push.n", "pop.n", "spaddi.n", "spinci.n", "spdeci.n",
)


def _register(word: int, a: int, b: int) -> Instruction | None:
    name = _EXTENDED.get(word >> 26)
    if name is None:
        return None
    c, n = field(word, 16, 5), field(word, 21, 5)
    if name in ("insert", "merge", "extract"):
        return Instruction(name, 4, (reg(b, write=True, read=name == "merge"), reg(a), imm(n, width=1), imm(c, width=1)))
    if name in ("ldex", "ldsex"):
        return None if b or n else Instruction(name, 4, (reg(c, write=True), mem(a, 0)))
    if name in ("stex", "stsex"):
        return None if n else Instruction(name, 4, (reg(c, write=True), reg(b), mem(a, 0, store=True)))
    return register_instruction(name, a, b, c, n)


def _extended_immediate(word: int, a: int, b: int, address: int) -> Instruction | None:
    subop, value = word >> 28, field(word, 16, 12)
    if subop == 3:
        return None if b >= len(_CACHE) else immediate_instruction(_CACHE[b], a, 0, value, address, 12)
    if subop in (12, 13):
        load = subop == 12
        returns = bool(b & 8)
        if not value or b & 16 or (returns and not load):
            return None
        if b & 4:
            mask = ((value & 0x3FF) << 14) | ((value & 0x400) << (FP - 10)) | ((value & 0x800) << (RA - 11))
        else:
            mask = value << 2
        descending = not (b & 1)
        count = value.bit_count()
        delta = ((-4 if descending else 4) * count) if b & 2 else 0
        operands = (reglist(mask, load=load, descending=descending), mem(a, 0, store=not load, update=delta, descending=descending))
        return Instruction("ldwm" if load else "stwm", 4, operands, Flow.RETURN if returns else Flow.NEXT, delta if a == SP else 0)
    name = _SHORT_IMM.get(subop)
    return immediate_instruction(name, a, b, value, address, 12) if name else None


def _short_register(word: int, a: int, b: int) -> Instruction | None:
    subop = word >> 12
    if subop < 8:
        name = _CDX_REGISTER.get(subop)
        if name is None:
            return None
        if subop in (6, 7):
            dst, src = (b, a) if subop == 6 else (a, b)
            return Instruction(name, 2, (reg(dst, write=True), reg(src)))
        return Instruction(name, 2, (reg(a, write=True), reg(a), reg(b)))
    if word & 0x800:
        return None
    value = field(word, 6, 5)
    if subop == 8:
        return Instruction("callr.n", 2, (reg(value),), Flow.INDIRECT_CALL)
    if subop == 10:
        return Instruction("jmpr.n", 2, (reg(value),), Flow.INDIRECT_JUMP)
    if subop in (12, 13):
        return Instruction("trap.n" if subop == 13 else "break.n", 2, (imm(value, width=1),), Flow.NEXT if subop == 13 else Flow.STOP)
    if subop == 14 and not value:
        return Instruction("ret.n", 2, flow=Flow.RETURN)
    return None


def _short(word: int, opcode: int, address: int) -> Instruction | None:
    a, b = _COMPACT_REGS[field(word, 6, 3)], _COMPACT_REGS[field(word, 9, 3)]
    selector = word >> 15
    top = word >> 12
    if opcode in _CDX_MEMORY:
        name, width = _CDX_MEMORY[opcode]
        store = opcode in (37, 45, 53)
        return Instruction(name, 2, (reg(b, write=not store), mem(a, width * top, width, store=store)))
    if opcode == 1:
        return Instruction("sub.n" if selector else "add.n", 2, (reg(_COMPACT_REGS[top & 7], write=True), reg(a), reg(b)))
    if opcode == 3:
        return Instruction("br.n", 2, (target(address + 2 + 2 * signed(word >> 6, 10)),), Flow.JUMP)
    if opcode == 9:
        return _short_register(word, a, b)
    if opcode == 11:
        return Instruction("andi.n", 2, (reg(b, write=True), reg(a), imm(_MASKS[top])))
    if opcode in (17, 25):
        if opcode == 17:
            name, value = ("subi.n" if selector else "addi.n"), 1 << (top & 7)
        else:
            name, value = ("srli.n" if selector else "slli.n"), _SHIFTS[top & 7]
        return Instruction(name, 2, (reg(b, write=True), reg(a), imm(value, width=1)))
    if opcode in (19, 51):
        store = opcode == 51
        return Instruction("stwsp.n" if store else "ldwsp.n", 2, (reg(word >> 11, write=not store), mem(SP, 4 * field(word, 6, 5), store=store)))
    if opcode == 27:
        encoded = word >> 9
        value = {125: 255, 126: -2, 127: -1}.get(encoded, encoded)
        return Instruction("movi.n", 2, (reg(a, write=True), imm(value, width=1, is_signed=value < 0)))
    if opcode == 29:
        width = 1 if selector else 4
        return Instruction("stbz.n" if selector else "stwz.n", 2, (reg(ZERO), mem(a, width * field(word, 9, 6), width, store=True)))
    if opcode == 33:
        mask = (1 << RA) | ((1 << FP) if word & 0x2000 else 0)
        if word & 0x4000:
            mask |= ((2 << field(word, 10, 3)) - 1) << 16
        adjust = 4 * field(word, 6, 4)
        delta = (4 * mask.bit_count() + adjust) * (-1 if selector else 1)
        return Instruction("push.n" if selector else "pop.n", 2, (reglist(mask, load=not selector, descending=bool(selector)), imm(adjust, width=1)), Flow.NEXT if selector else Flow.RETURN, delta)
    if opcode in (35, 43):
        dest = target(address + 2 + 2 * signed(word >> 9, 7))
        return Instruction("bnez.n" if opcode == 35 else "beqz.n", 2, (reg(a), dest), Flow.BRANCH)
    if opcode == 41:
        if word & 0x6000:
            return None
        adjust = 4 * field(word, 6, 7)
        return Instruction("spdeci.n" if selector else "spinci.n", 2, (imm(adjust),), stack_delta=-adjust if selector else adjust)
    if opcode == 59:
        return Instruction("mov.n", 2, (reg(word >> 11, write=True), reg(field(word, 6, 5))))
    if opcode == 61:
        return Instruction("spaddi.n", 2, (reg(a, write=True), imm(4 * (word >> 9))))
    return None


def r2_size(halfword: int) -> int:
    return 2 if halfword & 63 in _CDX_OPCODES else 4


def decode_r2(data: bytes, address: int) -> Instruction | None:
    if address & 1 or len(data) < 2:
        return None
    halfword = int.from_bytes(data[:2], "little")
    opcode = halfword & 63
    if r2_size(halfword) == 2:
        return _short(halfword, opcode, address)
    if len(data) < 4:
        return None
    word = int.from_bytes(data[:4], "little")
    if opcode in (0, 8):
        dest = target((address & 0xF0000000) | ((word >> 6) << 2))
        return Instruction("jmpi", 4, (dest,), Flow.JUMP) if opcode else Instruction("call", 4, (dest,), Flow.CALL)
    a, b = field(word, 6, 5), field(word, 11, 5)
    if opcode == 32:
        return _register(word, a, b)
    if opcode == 40:
        return _extended_immediate(word, a, b, address)
    if opcode == 48:
        return custom(word >> 24, a, b, field(word, 16, 5), (bool(word & (1 << 21)), bool(word & (1 << 22)), bool(word & (1 << 23))))
    name = _PRIMARY.get(opcode)
    return immediate_instruction(name, a, b, word >> 16, address) if name else None
