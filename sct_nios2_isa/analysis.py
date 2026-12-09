"""Conservative Nios II ABI analysis for a proved predecessor chain."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from operator import add, or_, sub

from .model import ADDRESS_MASK, FP, GP, SP, ZERO, Flow, Instruction, Kind

History = Sequence[tuple[int, Instruction]]
_CALLER_SAVED = frozenset((*range(1, 16), 24, 25, 31))
_BINARY = {"add": add, "sub": sub, "or": or_}
_IMMEDIATE = {"addi": add, "subi": sub, "ori": or_, "orhi": or_}


def stack_change(insn: Instruction) -> int:
    if insn.stack_delta:
        return insn.stack_delta
    ops = insn.operands
    name = insn.mnemonic.removesuffix(".n")
    if name in ("addi", "subi") and ops[0].value == ops[1].value == SP:
        return ops[2].value if name == "addi" else -ops[2].value
    return 0


def frame_copy(insn: Instruction) -> tuple[int, int] | None:
    ops = insn.operands
    if not ops or ops[0].kind != Kind.REG or ops[0].value not in (SP, FP):
        return None
    name = insn.mnemonic.removesuffix(".n")
    if name == "mov":
        source, delta = ops[1].value, 0
    elif name in ("add", "or") and ZERO in (ops[1].value, ops[2].value):
        source, delta = ops[1].value or ops[2].value, 0
    elif name in ("addi", "subi"):
        source, delta = ops[1].value, ops[2].value * (-1 if name == "subi" else 1)
    else:
        return None
    return (source, delta) if source in (SP, FP) and source != ops[0].value else None


def writes_register(insn: Instruction, number: int) -> bool:
    if number == ZERO:
        return False
    if insn.flow in (Flow.CALL, Flow.INDIRECT_CALL) and number in _CALLER_SAVED:
        return True
    if number == SP and insn.stack_delta:
        return True
    return any(
        (op.kind == Kind.REG and op.write and op.value == number)
        or (op.kind == Kind.REGLIST and op.write and number < 32 and op.value & (1 << number))
        or (op.kind == Kind.MEM and op.update and op.base == number)
        for op in insn.operands
    )


def _definition(history: History, number: int, end: int) -> int | None:
    return next((i for i in range(end - 1, -1, -1) if writes_register(history[i][1], number)), None)


def register_value(
    history: History, number: int, *, gp: int | None = None,
    read_word: Callable[[int], int | None] | None = None,
) -> int | None:
    def resolve(r: int, end: int) -> int | None:
        if r == ZERO:
            return 0
        index = _definition(history, r, end)
        if index is None:
            return gp if r == GP else None
        ea, insn = history[index]
        ops = insn.operands
        if not ops or ops[0].kind != Kind.REG or not ops[0].write or ops[0].value != r:
            return None
        name = insn.mnemonic.removesuffix(".n")
        if name == "nextpc":
            return (ea + insn.size) & ADDRESS_MASK
        if name == "movi":
            return ops[1].value & ADDRESS_MASK
        if name == "mov":
            return resolve(ops[1].value, index)
        if name in _BINARY:
            lhs = resolve(ops[1].value, index)
            rhs = resolve(ops[2].value, index)
            return _BINARY[name](lhs, rhs) & ADDRESS_MASK if lhs is not None and rhs is not None else None
        if name in _IMMEDIATE or name == "slli":
            lhs = resolve(ops[1].value, index)
            if lhs is None:
                return None
            rhs = ops[2].value
            if name == "slli":
                return (lhs << rhs) & ADDRESS_MASK
            return _IMMEDIATE[name](lhs, rhs << 16 if name == "orhi" else rhs) & ADDRESS_MASK
        if name == "ldw" and read_word is not None:
            base = resolve(ops[1].base, index)
            return read_word((base + ops[1].value) & ADDRESS_MASK) if base is not None else None
        return None

    return resolve(number, len(history))


@dataclass(frozen=True, slots=True)
class Switch:
    table: int
    count: int
    default: int
    index: int
    relative_base: int | None


def switch_pattern(history: History, jump_register: int, jump_address: int) -> Switch | None:
    end = len(history)
    index = _definition(history, jump_register, end)
    if index is None:
        return None
    insn = history[index][1]
    relative_base = None
    if insn.mnemonic in ("add", "add.n"):
        for offset, base in ((insn.operands[1], insn.operands[2]), (insn.operands[2], insn.operands[1])):
            candidate = _definition(history, offset.value, index)
            if candidate is not None and history[candidate][1].mnemonic in ("ldw", "ldw.n"):
                relative_base = register_value(history[:index], base.value)
                if relative_base is not None:
                    index = candidate
                    insn = history[index][1]
                    break
    if insn.mnemonic not in ("ldw", "ldw.n"):
        return None
    access = insn.operands[1]
    combine = _definition(history, access.base, index)
    if combine is None:
        return None
    insn = history[combine][1]
    if insn.mnemonic not in ("add", "add.n"):
        return None
    for scaled, base in ((insn.operands[1], insn.operands[2]), (insn.operands[2], insn.operands[1])):
        scale = _definition(history, scaled.value, combine)
        if scale is None:
            continue
        shift = history[scale][1]
        if shift.mnemonic not in ("slli", "slli.n") or shift.operands[2].value != 2:
            continue
        table_base = register_value(history[:combine], base.value)
        if table_base is None:
            continue
        source = shift.operands[1].value
        for guard in range(scale - 1, -1, -1):
            ea, branch = history[guard]
            if writes_register(branch, source):
                break
            if branch.mnemonic not in ("bgeu", "bltu") or branch.operands[0].value != source:
                continue
            bound = register_value(history[:guard], branch.operands[1].value)
            if bound is None or not 1 <= bound <= 4096:
                continue
            following = history[guard + 1][0]
            dest = branch.operands[2].value
            next_ea = ea + branch.size
            in_range, default = (next_ea, dest) if branch.mnemonic == "bgeu" else (dest, next_ea)
            if following != in_range or default == jump_address or any(a == default for a, _ in history[guard + 1:]):
                continue
            return Switch((table_base + access.value) & ADDRESS_MASK, bound, default, source, relative_base)
    return None
