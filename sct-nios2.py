# fmt: off
r"""
   _______________________________________________________________________
  |  ______ __          ,.'   __.'.__  .   ______               ___       |
  | |      |  |         /b`  '-.   .-'  d\|      ;             |   |      |
  | |   __ |  |        .5h     /.'.\    =5|   _   \            |   |      |
  | |.  1 \|  |        (0=h    '   '    =C)   1\   \        .--:.  |      |
  | |   1_/|  |        ?3==,          .==7|   | \   \       |__|   |      |
  | |.     | .-- -.-----{=`==oo____oo==`=}|   |  |.----.-- -.--:.  |      |
  | |.  __ | |  V |  ^__|'"o58888888888,; |.  |  ||  ^_|  V |  |.  |      |
  | |:  1 \|_|____|_____| `?88P^\,?88^\P  |.  | / |____|\___|__|:  |___   |
  | |:  1_/   /            C8?\__d88\_/'  |:  1/   / .         |:  1   |  |
  | |::.. .  /             `8o8888/\88P   |::.. . /            |::.. . |  |
  | `-------'               '7oo88oo8P    `------'             `-------'  |
  |                     Cooo##~\/\/\/~====>         0xacab.org/bluedevil  |
  |                                                     sr.ht/~bluedevil  |
  | Freedom doesn't come from second-hand thoughts.                       |
  |_______________________________________________________________________|
  | @author       : Blue DeviL                                            |
  | @tester       : ErrorInside                                           |
  | @IDE          : Vi iMproved                                           |
  | @template     : Blue DeviL                                            |
  | @date         : 08/12/2026                                            |
  | @license      : SCT-PL                                                |
  | @tox          : 51810CE765773E2293BC58C2E62F94671BEC5A                |
  |               : E6E2A6DD530AC32DC6FF955F02952DE82B3B6E                |
  |_______________________________________________________________________|
  |                                                                       |
  |                Altera NIOS II IDA Pro Processor Module                |
  \_______________________________________________________________________/
  |                                                                       |
  | SCT IDA NIOS II Processor Module and Loader                           |
  | Copyright (C) 2026  Blue DeviL // SCT                                 |
  |                                                                       |
  | This program is free software: you can redistribute it and/or modify  |
  | it under the terms of the GNU Affero General Public License as        |
  | published bythe Free Software Foundation, either version 3 of the     |
  | License, or (at your option) any later version.                       |
  |                                                                       |
  | This program is distributed in the hope that it will be useful,       |
  | but WITHOUT ANY WARRANTY; without even the implied warranty of        |
  | MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the         |
  | GNU Affero General Public License for more details.                   |
  |                                                                       |
  | You should have received a copy of the GNU Affero General Public      |
  | License along with this program.  If not, see                         |
  | <https://www.gnu.org/licenses/>.                                      |
  \_______________________________________________________________________/
"""

import sys
from pathlib import Path
from typing import ClassVar

import ida_auto
import ida_bytes
import ida_frame
import ida_funcs
import ida_ida
import ida_idp
import ida_nalt
import ida_netnode
import ida_segment
import ida_ua
import ida_xref
from ida_idaapi import BADADDR

_ROOT = str(Path(__file__).resolve().parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sct_nios2_isa import r1, r2
from sct_nios2_isa.analysis import (
    frame_copy,
    register_value,
    stack_change,
    switch_pattern,
    writes_register,
)
from sct_nios2_isa.model import (
    ADDRESS_MASK,
    CONDITIONAL,
    FP,
    GP,
    SP,
    ZERO,
    Flow,
    Kind,
    signed,
)

_PROCESSORS = ["sctn2r1", "sctn2r2"]
_METADATA = "$ sct-nios2 elf"
_NAMES = (
    "zero", "at", *(f"r{i}" for i in range(2, 24)), "et", "bt", "gp", "sp", "fp", "ea", "ba", "ra",
    "status", "estatus", "bstatus", "ienable", "ipending", "cpuid", "ctl6", "exception", "pteaddr",
    "tlbacc", "tlbmisc", "eccinj", "badaddr", "config", "mpubase", "mpuacc", *(f"ctl{i}" for i in range(16, 32)),
    *(f"c{i}" for i in range(32)), "CS", "DS",
)
_USE = (ida_idp.CF_USE1, ida_idp.CF_USE2, ida_idp.CF_USE3, ida_idp.CF_USE4)
_CHG = (ida_idp.CF_CHG1, ida_idp.CF_CHG2)
_JUMPS = {"br", "br.n", "jmpi", "jmp", "jmpr.n"}
_CALLS = {"call", "callr", "callr.n"}
_RETURNS = {"ret", "ret.n", "eret", "bret", "pop.n"}
_STOP = _JUMPS | _RETURNS | {"break", "break.n"}
_ONE_INPUT = _JUMPS | _CALLS | {"flushi", "initi", "initd", "initda", "flushd", "flushda", "eni", "trap", "trap.n", "break", "break.n", "spinci.n", "spdeci.n"}
_TWO_OPERANDS = {"mov.n", "movi.n", "not.n", "neg.n", "ldex", "ldsex", "rdctl", "wrctl", "wrpie", "wrprs", "spaddi.n"}
_STOP_FLOW = {Flow.STOP, Flow.JUMP, Flow.RETURN, Flow.INDIRECT_JUMP}
_TYPES = {Kind.REG: ida_ua.o_reg, Kind.IMM: ida_ua.o_imm, Kind.NEAR: ida_ua.o_near, Kind.MEM: ida_ua.o_displ, Kind.REGLIST: ida_ua.o_idpspec0}
_WIDTHS = {1: ida_ua.dt_byte, 2: ida_ua.dt_word, 4: ida_ua.dt_dword}
_VALUE_WIDTH = {ida_ua.dt_byte: ida_ua.OOFW_8, ida_ua.dt_word: ida_ua.OOFW_16, ida_ua.dt_dword: ida_ua.OOFW_32}


def _features(name):
    if name in _CALLS:
        return _USE[0] | ida_idp.CF_CALL | (ida_idp.CF_JUMP if name != "call" else 0)

    if name in _STOP:
        inputs = _USE[0] if name in _ONE_INPUT else (_USE[1] | _CHG[0] if name == "pop.n" else 0)
        return inputs | ida_idp.CF_STOP | (ida_idp.CF_JUMP if name in ("jmp", "jmpr.n") else 0)

    if name in CONDITIONAL:
        return _USE[0] | _USE[1] | (0 if name.endswith(".n") else _USE[2])

    if name in _ONE_INPUT:
        return _USE[0]

    if name in ("flushp", "sync"):
        return 0

    if name == "nextpc":
        return _CHG[0]

    if name == "custom":
        return _USE[0] | _CHG[1] | _USE[2] | _USE[3]

    if name.startswith("ld") or name in _TWO_OPERANDS:
        return _CHG[0] | _USE[1]

    if name in ("stex", "stsex"):
        return _CHG[0] | _USE[1] | ida_idp.CF_CHG3

    if name.startswith("st"):
        return _USE[0] | _CHG[1]

    if name == "push.n":
        return _USE[0] | _USE[1]

    if name in ("merge", "insert", "extract"):
        return _CHG[0] | _USE[1] | _USE[2] | _USE[3] | (_USE[0] if name == "merge" else 0)

    return _CHG[0] | _USE[1] | _USE[2]


_MNEMONICS = sorted(set(r1.MNEMONICS) | set(r2.MNEMONICS))
_ITYPES = {name: i for i, name in enumerate(_MNEMONICS)}


def _value_flags(op):
    if op.type == ida_ua.o_displ:
        return ida_ua.OOF_ADDR | ida_ua.OOFW_32 | ida_ua.OOFS_IFSIGN

    return _VALUE_WIDTH[op.dtype] | (ida_ua.OOFS_IFSIGN if op.specflag1 & 1 else ida_ua.OOFS_NOSIGN)


def _alias(decoded):
    ops = decoded.operands
    if decoded.mnemonic == "add" and ops[2].value == ZERO:
        return ("mov", (0, 1)) if ops[0].value or ops[1].value else ("nop", ())

    if decoded.mnemonic == "mov.n" and not (ops[0].value or ops[1].value):
        return "nop.n", ()

    if decoded.mnemonic in ("addi", "ori", "orhi") and ops[1].value == ZERO:
        return {"addi": "movi", "ori": "movui", "orhi": "movhi"}[decoded.mnemonic], (0, 2)

    return None


class Nios2Processor(ida_idp.processor_t):
    id = 0x8C72
    flag = ida_idp.PR_USE32 | ida_idp.PR_DEFSEG32 | ida_idp.PR_RNAMESOK | ida_idp.PRN_HEX | ida_idp.PR_NO_SEGMOVE

    cnbits = dnbits = 8
    psnames = _PROCESSORS
    plnames: ClassVar[list[str]] = ["SCT Nios II R1 (Classic)", "SCT Nios II R2 (CDX)"]

    reg_names: ClassVar[list[str]] = list(_NAMES)
    reg_first_sreg = reg_code_sreg = len(_NAMES) - 2
    reg_last_sreg = reg_data_sreg = len(_NAMES) - 1
    segreg_size = 0

    instruc: ClassVar[list[dict]] = [{"name": n, "feature": _features(n)} for n in _MNEMONICS]
    instruc_start = 0
    instruc_end = len(instruc)
    icode_return = _ITYPES["ret"]

    assembler: ClassVar[dict] = {
        "flag": ida_idp.ASH_HEXF3 | ida_idp.AS_COLON | ida_idp.AS_UNEQU,
        "name": "GNU Nios II syntax", "origin": ".org", "end": "", "cmnt": "#",
        "ascsep": '"', "accsep": "'", "esccodes": "\\\"'", "a_ascii": ".ascii",
        "a_byte": ".byte", "a_word": ".hword", "a_dword": ".word", "a_qword": ".quad",
        "a_float": ".float", "a_double": ".double", "a_bss": ".space %s", "a_equ": ".equ",
        "a_seg": "", "a_curip": ".", "a_public": ".global", "a_weak": ".weak", "a_extrn": ".extern",
        "a_comdef": ".comm", "a_align": ".balign",
        "lbrace": "(", "rbrace": ")", "a_mod": "%", "a_band": "&", "a_bor": "|", "a_xor": "^",
        "a_bnot": "~", "a_shl": "<<", "a_shr": ">>",
    }

    def __init__(self):
        super().__init__()
        self.revision2 = False

    def ev_newprc(self, pnum, keep_cfg):
        self.revision2 = pnum == 1
        return 1

    def ev_newfile(self, filename):
        return self.ev_oldfile(filename)

    def ev_oldfile(self, filename):
        self.revision2 = ida_ida.inf_get_procname() == _PROCESSORS[1]
        return 1

    def _decode(self, ea):
        minimum = 2 if self.revision2 else 4
        if ea & (minimum - 1) or not all(ida_bytes.is_loaded(ea + i) for i in range(minimum)):
            return None
        data = ida_bytes.get_bytes(ea, minimum)
        if not self.revision2:
            return r1.decode_r1(data, ea, byteorder="big" if ida_ida.inf_is_be() else "little")
        if r2.r2_size(int.from_bytes(data, "little")) == 4:
            if not (ida_bytes.is_loaded(ea + 2) and ida_bytes.is_loaded(ea + 3)):
                return None
            data = ida_bytes.get_bytes(ea, 4)
        return r2.decode_r2(data, ea)

    def ev_ana_insn(self, insn):
        decoded = self._decode(insn.ea)
        if decoded is None:
            return 0

        insn.itype = _ITYPES[decoded.mnemonic]
        insn.size = decoded.size

        for i, src in enumerate(decoded.operands):
            op = insn[i]
            op.type, op.dtype = _TYPES[src.kind], _WIDTHS[src.width]
            op.specflag1 = int(src.signed) | (int(src.descending) << 1) | (int(bool(src.update)) << 2)

            if src.kind == Kind.REG:
                op.reg = src.value
            elif src.kind == Kind.MEM:
                op.reg, op.addr = src.base, src.value & ADDRESS_MASK
            elif src.kind == Kind.NEAR:
                op.addr = src.value
            else:
                op.value = src.value & ADDRESS_MASK

        return insn.size

    def ev_out_operand(self, ctx, op):
        if op.type == ida_ua.o_reg:
            ctx.out_register(_NAMES[op.reg])
        elif op.type == ida_ua.o_imm:
            ctx.out_value(op, _value_flags(op))
        elif op.type == ida_ua.o_near:

            if not ctx.out_name_expr(op, op.addr, BADADDR):
                ctx.out_value(op, ida_ua.OOF_ADDR | ida_ua.OOFW_32 | ida_ua.OOF_NUMBER)
        elif op.type == ida_ua.o_displ:
            name = _MNEMONICS[ctx.insn.itype]
            multi = name in ("ldwm", "stwm")

            if multi and op.specflag1 & 2:
                ctx.out_line("--")

            if not multi and name not in ("ldex", "ldsex", "stex", "stsex"):
                ctx.out_value(op, _value_flags(op))

            ctx.out_symbol("(")
            ctx.out_register(_NAMES[op.reg])
            ctx.out_symbol(")")

            if multi:
                if not op.specflag1 & 2:
                    ctx.out_line("++")
                if op.specflag1 & 4:
                    ctx.out_line(", writeback")
                if self._decode(ctx.insn.ea).flow == Flow.RETURN:
                    ctx.out_line(", ret")
        elif op.type == ida_ua.o_idpspec0:
            registers = range(31, -1, -1) if op.specflag1 & 2 else range(32)
            ctx.out_symbol("{")
            first = True

            for r in registers:
                if op.value & (1 << r):
                    if not first:
                        ctx.out_symbol(",")
                    ctx.out_register(_NAMES[r])
                    first = False
            ctx.out_symbol("}")
        else:
            return False
        return True

    def ev_out_insn(self, ctx):
        decoded = self._decode(ctx.insn.ea)
        alias = _alias(decoded)
        if alias:
            name, indices = alias
            ctx.out_custom_mnem(name, 10)
        else:
            indices = range(len(decoded.operands))
            ctx.out_mnem(10)

        for i, operand in enumerate(indices):
            if i:
                ctx.out_symbol(",")
                ctx.out_char(" ")
            ctx.out_one_operand(operand)

        ctx.set_gen_cmt()
        ctx.flush_outbuf()
        return 1

    def ev_is_call_insn(self, insn):
        return 1 if _MNEMONICS[insn.itype] in _CALLS else -1

    def ev_is_ret_insn(self, insn, flags):
        decoded = self._decode(insn.ea)
        return 1 if decoded and decoded.flow == Flow.RETURN else -1

    def ev_is_align_insn(self, ea):
        decoded = self._decode(ea)
        alias = _alias(decoded) if decoded else None
        return decoded.size if alias and alias[0] in ("nop", "nop.n") else 0

    def ev_can_have_type(self, op):
        return 1 if op.type in (ida_ua.o_imm, ida_ua.o_displ) else -1

    def ev_is_sp_based(self, mode, insn, op):
        if op.type != ida_ua.o_displ or op.reg not in (SP, FP):
            return 0

        from ida_pro import int_pointer

        int_pointer.frompointer(mode).assign(ida_idp.OP_SP_ADD | (ida_idp.OP_SP_BASED if op.reg == SP else ida_idp.OP_FP_BASED))
        return 1

    def ev_get_frame_retsize(self, retsize, pfn):
        from ida_pro import int_pointer

        int_pointer.frompointer(retsize).assign(0)
        return 1

    def ev_create_func_frame(self, pfn):
        ea = pfn.start_ea
        depth = 0
        fp_depth = None
        for _ in range(12):
            if ea >= pfn.end_ea:
                break

            decoded = self._decode(ea)
            if decoded is None or decoded.flow != Flow.NEXT:
                break

            delta = stack_change(decoded)
            if delta > 0:
                break

            depth -= delta
            copy = frame_copy(decoded)
            if copy is not None and decoded.operands[0].value == FP:
                fp_depth = depth - copy[1]
            elif writes_register(decoded, FP) and fp_depth is not None:
                break

            ea += decoded.size
        if not depth:
            return 0

        if not ida_frame.add_frame(pfn, depth, 0, 0):
            return 0

        if fp_depth is not None and 0 <= fp_depth <= depth:
            pfn.flags |= ida_funcs.FUNC_FRAME
            ida_funcs.update_func(pfn)
            ida_frame.update_fpd(pfn, fp_depth)

        return 1

    def _history(self, ea, func):
        chain = []
        seen = {ea}
        for _ in range(48):
            if func is not None and ea == func.start_ea:
                break
            refs = ida_xref.xrefblk_t().crefs_to(ea)
            previous = next(refs, BADADDR)
            if previous in seen or previous == BADADDR or next(refs, BADADDR) != BADADDR:
                break

            if not ida_bytes.is_code(ida_bytes.get_full_flags(previous)):
                break
            if func is not None and not ida_funcs.func_contains(func, previous):
                break

            decoded = self._decode(previous)
            if decoded is None:
                break

            # Keep the unique fallthrough or direct predecessor; never trace back through a call into its callee.
            linear = previous + decoded.size == ea and decoded.flow not in _STOP_FLOW
            direct = decoded.flow in (Flow.JUMP, Flow.BRANCH) and decoded.operands[-1].value == ea

            if not (linear or direct):
                break

            chain.append((previous, decoded))
            seen.add(previous)
            ea = previous
        chain.reverse()

        return chain

    def _gp(self, node, ea):
        metadata = node.altval(-1)
        if metadata:
            return metadata - 1
        start = ida_ida.inf_get_start_ea()
        if start == BADADDR:
            return None
        startup = []
        for _ in range(20):
            if start == ea:
                break
            decoded = self._decode(start)
            if decoded is None or decoded.flow is not Flow.NEXT:
                break
            startup.append((start, decoded))
            start += decoded.size
        return register_value(startup, GP)

    @staticmethod
    def _pointer(node, ea, allow_plt):
        value = node.altval(ea)
        if value:
            return value - 1 if value <= ADDRESS_MASK + 1 and (allow_plt or not node.altval(ea, ord("J"))) else None
        if ida_bytes.is_off(ida_bytes.get_full_flags(ea), 0) and all(ida_bytes.is_loaded(ea + i) for i in range(4)):
            info = ida_nalt.refinfo_t()
            if ida_nalt.get_refinfo(info, ea, 0):
                if info.target != BADADDR:
                    return info.target
                if info.base == 0:
                    return ida_bytes.get_dword(ea)
        return None

    def _code_target(self, ea):
        if ea is None:
            return False

        seg = ida_segment.getseg(ea)
        return seg is not None and seg.type == ida_segment.SEG_CODE and self._decode(ea) is not None

    def _switch(self, insn, decoded, history):
        pattern = switch_pattern(history, decoded.operands[0].value, insn.ea)
        if pattern is None or not self._code_target(pattern.default):
            return
        for i in range(pattern.count):
            entry = pattern.table + 4 * i
            if not all(ida_bytes.is_loaded(entry + b) for b in range(4)):
                return
            raw = ida_bytes.get_dword(entry)
            dest = raw if pattern.relative_base is None else (pattern.relative_base + signed(raw, 32)) & ADDRESS_MASK

            if not self._code_target(dest):
                return

        si = ida_nalt.switch_info_t()
        si.jumps = pattern.table
        si.ncases = pattern.count
        si.defjump = pattern.default
        si.startea = history[0][0]
        si.set_expr(pattern.index, ida_ua.dt_dword)
        si.set_jtable_element_size(4)
        if pattern.relative_base is not None:
            si.flags |= ida_nalt.SWI_SIGNED | ida_nalt.SWI_ELBASE
            si.elbase = pattern.relative_base
        if ida_xref.create_switch_table(insn.ea, si):
            ida_nalt.set_switch_info(insn.ea, si)
            ida_xref.create_switch_xrefs(insn.ea, si)

    def ev_emu_insn(self, insn):
        ea = insn.ea
        decoded = self._decode(ea)
        if decoded is None:
            return -1

        flow = decoded.flow
        func = ida_funcs.get_func(ea)
        flags = ida_bytes.get_full_flags(ea)
        end = ea + decoded.size

        node = None
        history = None
        gp = None

        def context():
            nonlocal history, gp, node
            if history is None:
                history = self._history(ea, func)
                node = ida_netnode.netnode(_METADATA, 0, False)
                gp = self._gp(node, ea)
            return history

        for i, operand in enumerate(decoded.operands):
            op = insn[i]
            if operand.kind == Kind.NEAR:
                if self._code_target(operand.value):
                    insn.add_cref(operand.value, op.offb, ida_xref.fl_CN if flow == Flow.CALL else ida_xref.fl_JN)
            elif operand.kind in (Kind.IMM, Kind.MEM):
                reftype = ida_xref.dr_O if operand.kind == Kind.IMM else ida_xref.dr_W if operand.write else ida_xref.dr_R
                if operand.kind == Kind.IMM:
                    ida_bytes.set_immd(ea)
                if ida_bytes.op_adds_xrefs(flags, i):
                    insn.add_off_drefs(op, reftype, _value_flags(op))
                elif operand.kind == Kind.MEM:
                    if operand.base in (SP, FP):
                        if (
                            not ida_bytes.is_defarg(flags, i) and func and ida_auto.may_create_stkvars()
                            and (operand.base == SP or func.flags & ida_funcs.FUNC_FRAME)
                            and not operand.update and decoded.mnemonic not in ("ldwm", "stwm")
                            and insn.create_stkvar(op, operand.value, ida_ua.STKVAR_VALID_SIZE)
                        ):
                            ida_bytes.op_stkvar(ea, i)
                    else:
                        predecessors = context() if operand.base != ZERO else ()
                        base = register_value(predecessors, operand.base, gp=gp)
                        if base is not None:
                            dest = (base + operand.value) & ADDRESS_MASK
                            if ida_bytes.is_mapped(dest):
                                insn.add_dref(dest, op.offb, reftype)
                                if operand.read or operand.write:
                                    insn.create_op_data(dest, op)

        if flow in (Flow.INDIRECT_CALL, Flow.INDIRECT_JUMP):
            predecessors = context()
            call = flow == Flow.INDIRECT_CALL
            dest = register_value(predecessors, decoded.operands[0].value, gp=gp, read_word=lambda addr: self._pointer(node, addr, call))
            if self._code_target(dest):
                insn.add_cref(dest, insn[0].offb, ida_xref.fl_CN if call else ida_xref.fl_JN)
            elif not call and not ida_nalt.get_switch_info(ida_nalt.switch_info_t(), ea):
                self._switch(insn, decoded, predecessors)

        if flow not in _STOP_FLOW and self._code_target(end):
            insn.add_cref(end, 0, ida_xref.fl_F)
        if func and ida_auto.may_trace_sp():
            if flow in _STOP_FLOW:
                ida_frame.recalc_spd(ea)
            elif ida_funcs.func_contains(func, end):
                delta = stack_change(decoded)
                copy = frame_copy(decoded)
                if copy is not None and decoded.operands[0].value == SP and func.flags & ida_funcs.FUNC_FRAME:
                    delta = copy[1] - func.fpd - ida_frame.get_spd(func, ea)
                if delta:
                    ida_frame.add_auto_stkpnt(func, end, delta)
        return 1

    def ev_get_autocmt(self, insn):
        decoded = self._decode(insn.ea)
        name = decoded.mnemonic
        if name == "custom":
            return f"FPGA custom instruction selector {decoded.operands[0].value}; operation is system-defined"
        if name == "wrctl":
            return f"Write control register {_NAMES[decoded.operands[0].value]}"
        if name == "rdctl":
            return f"Read control register {_NAMES[decoded.operands[1].value]}"
        return {
            "eret": "Restore estatus and return to ea", "bret": "Restore bstatus and return to ba",
            "nextpc": "Read address of the next instruction", "wrpie": "Write interrupt enable and return old status",
            "push.n": "Save registers and allocate stack space", "pop.n": "Restore registers and return via ra",
            "sync": "Wait for pending memory accesses to complete",
        }.get(name)


def PROCESSOR_ENTRY():
    return Nios2Processor()
