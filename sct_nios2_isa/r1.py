"""Nios II R1 word formats from the Altera instruction reference."""

from typing import Literal

from .model import (
    Flow,
    Instruction,
    custom,
    field,
    immediate_instruction,
    register_instruction,
    target,
)

_PRIMARY = {
    3: "ldbu", 4: "addi", 5: "stb", 6: "br", 7: "ldb", 8: "cmpgei",
    11: "ldhu", 12: "andi", 13: "sth", 14: "bge", 15: "ldh", 16: "cmplti",
    19: "initda", 20: "ori", 21: "stw", 22: "blt", 23: "ldw", 24: "cmpnei",
    27: "flushda", 28: "xori", 30: "bne", 32: "cmpeqi", 35: "ldbuio", 36: "muli",
    37: "stbio", 38: "beq", 39: "ldbio", 40: "cmpgeui", 43: "ldhuio", 44: "andhi",
    45: "sthio", 46: "bgeu", 47: "ldhio", 48: "cmpltui", 51: "initd", 52: "orhi",
    53: "stwio", 54: "bltu", 55: "ldwio", 56: "rdprs", 59: "flushd", 60: "xorhi",
}
_EXTENDED = {
    1: "eret", 2: "roli", 3: "rol", 4: "flushp", 5: "ret", 6: "nor", 7: "mulxuu",
    8: "cmpge", 9: "bret", 11: "ror", 12: "flushi", 13: "jmp", 14: "and", 16: "cmplt",
    18: "slli", 19: "sll", 20: "wrprs", 22: "or", 23: "mulxsu", 24: "cmpne",
    26: "srli", 27: "srl", 28: "nextpc", 29: "callr", 30: "xor", 31: "mulxss",
    32: "cmpeq", 36: "divu", 37: "div", 38: "rdctl", 39: "mul", 40: "cmpgeu", 41: "initi",
    45: "trap", 46: "wrctl", 48: "cmpltu", 49: "add", 52: "break", 54: "sync",
    57: "sub", 58: "srai", 59: "sra",
}
MNEMONICS = (*_PRIMARY.values(), *_EXTENDED.values(), "call", "jmpi", "custom")


def decode_r1(data: bytes, address: int, *, byteorder: Literal["little", "big"]) -> Instruction | None:
    if address & 3 or len(data) < 4:
        return None
    word = int.from_bytes(data[:4], byteorder)
    opcode = word & 63
    if opcode in (0, 1):
        dest = target((address & 0xF0000000) | ((word >> 6) << 2))
        return Instruction("jmpi", 4, (dest,), Flow.JUMP) if opcode else Instruction("call", 4, (dest,), Flow.CALL)
    a, b, c = word >> 27, field(word, 22, 5), field(word, 17, 5)
    if opcode == 50:
        return custom(field(word, 6, 8), a, b, c, (bool(word & (1 << 16)), bool(word & (1 << 15)), bool(word & (1 << 14))))
    if opcode == 58:
        name = _EXTENDED.get(field(word, 11, 6))
        return register_instruction(name, a, b, c, field(word, 6, 5)) if name else None
    name = _PRIMARY.get(opcode)
    return immediate_instruction(name, a, b, field(word, 6, 16), address) if name else None
