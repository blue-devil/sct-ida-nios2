"""Operand and flow semantics shared by the two decoders."""

from dataclasses import dataclass
from enum import Enum, auto

ZERO, GP, SP, FP, RA = 0, 26, 27, 28, 31
CONTROL, COPROCESSOR = 32, 64
ADDRESS_MASK = 0xFFFFFFFF


class Kind(Enum):
    REG = auto()
    IMM = auto()
    NEAR = auto()
    MEM = auto()
    REGLIST = auto()


class Flow(Enum):
    NEXT = auto()
    BRANCH = auto()
    JUMP = auto()
    CALL = auto()
    INDIRECT_JUMP = auto()
    INDIRECT_CALL = auto()
    RETURN = auto()
    STOP = auto()


@dataclass(frozen=True, slots=True)
class Operand:
    kind: Kind
    value: int
    width: int = 4
    base: int = ZERO
    write: bool = False
    read: bool = True
    signed: bool = False
    update: int = 0
    descending: bool = False


@dataclass(frozen=True, slots=True)
class Instruction:
    mnemonic: str
    size: int
    operands: tuple[Operand, ...] = ()
    flow: Flow = Flow.NEXT
    stack_delta: int = 0


def field(word: int, start: int, width: int) -> int:
    return (word >> start) & ((1 << width) - 1)


def signed(value: int, width: int) -> int:
    top = 1 << (width - 1)
    return (value ^ top) - top


def reg(value: int, *, write: bool = False, read: bool | None = None) -> Operand:
    return Operand(Kind.REG, value, write=write, read=(not write if read is None else read))


def imm(value: int, *, width: int = 2, is_signed: bool = False) -> Operand:
    return Operand(Kind.IMM, value, width=width, signed=is_signed)


def target(value: int) -> Operand:
    return Operand(Kind.NEAR, value & ADDRESS_MASK)


def mem(base: int, value: int, width: int = 4, *, store: bool = False, update: int = 0, descending: bool = False) -> Operand:
    return Operand(Kind.MEM, value, width, base, store, not store, True, update, descending)


def reglist(mask: int, *, load: bool, descending: bool = False) -> Operand:
    return Operand(Kind.REGLIST, mask, write=load, read=not load, descending=descending)


def custom(opcode: int, a: int, b: int, c: int, use_gpr: tuple[bool, bool, bool]) -> Instruction:
    src_a, src_b, dst = (r if ordinary else COPROCESSOR + r for r, ordinary in zip((a, b, c), use_gpr, strict=True))
    return Instruction("custom", 4, (imm(opcode, width=1), reg(dst, write=True), reg(src_a), reg(src_b)))


CONDITIONAL = frozenset(("beq", "bne", "bge", "blt", "bgeu", "bltu", "beqz.n", "bnez.n"))
SIGNED_IMMEDIATE = frozenset(("addi", "muli", "cmpeqi", "cmpnei", "cmpgei", "cmplti", "rdprs"))
TRAP_FIELDS = {"break": 30, "trap": 29, "eni": 0}
REGISTER_RETURNS = {"eret": (29, 30, 0), "bret": (30, 0, 0), "ret": (31, 0, 0)}


def immediate_instruction(name: str, a: int, b: int, literal: int, address: int, bits: int = 16) -> Instruction | None:
    if name == "br" or name in CONDITIONAL:
        branch = target(address + 4 + signed(literal, bits))
        if name == "br":
            return None if a or b else Instruction(name, 4, (branch,), Flow.JUMP)
        return Instruction(name, 4, (reg(a), reg(b), branch), Flow.BRANCH)
    if name[:2] in ("ld", "st"):
        store = name.startswith("st")
        width = {"b": 1, "h": 2, "w": 4}[name[2]]
        return Instruction(name, 4, (reg(b, write=not store), mem(a, signed(literal, bits), width, store=store)))
    if name in ("initd", "initda", "flushd", "flushda"):
        return None if b else Instruction(name, 4, (mem(a, signed(literal, bits)),))
    sign_extends = name in SIGNED_IMMEDIATE
    return Instruction(name, 4, (reg(b, write=True), reg(a), imm(signed(literal, bits) if sign_extends else literal, is_signed=sign_extends)))


def register_instruction(name: str, a: int, b: int, c: int, n: int) -> Instruction | None:
    if name in REGISTER_RETURNS:
        return Instruction(name, 4, flow=Flow.RETURN) if not n and (a, b, c) == REGISTER_RETURNS[name] else None
    if name in TRAP_FIELDS:
        if a or b or c != TRAP_FIELDS[name] or (name == "eni" and n > 1):
            return None
        return Instruction(name, 4, (imm(n, width=1),), Flow.STOP if name == "break" else Flow.NEXT)
    if name in ("flushi", "initi", "jmp", "callr"):
        if b or n or c != (RA if name == "callr" else ZERO):
            return None
        flow = {"jmp": Flow.INDIRECT_JUMP, "callr": Flow.INDIRECT_CALL}.get(name, Flow.NEXT)
        return Instruction(name, 4, (reg(a),), flow)
    if name in ("flushp", "sync"):
        return None if a or b or c or n else Instruction(name, 4)
    if name == "nextpc":
        return None if a or b or n else Instruction(name, 4, (reg(c, write=True),))
    if name == "rdctl":
        return None if a or b else Instruction(name, 4, (reg(c, write=True), reg(CONTROL + n)))
    if name == "wrctl":
        return None if b or c else Instruction(name, 4, (reg(CONTROL + n, write=True), reg(a)))
    if name in ("wrprs", "wrpie"):
        return None if b or n else Instruction(name, 4, (reg(c, write=True), reg(a)))
    if name in ("roli", "slli", "srli", "srai"):
        return None if b else Instruction(name, 4, (reg(c, write=True), reg(a), imm(n, width=1)))
    return None if n else Instruction(name, 4, (reg(c, write=True), reg(a), reg(b)))
