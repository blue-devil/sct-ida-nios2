"""Call check_r1() or check_r2() inside IDA after auto-analysis completes."""

import ida_bytes
import ida_funcs
import ida_ida
import ida_kernwin
import ida_lines
import ida_loader
import ida_name
import ida_segment
import ida_ua
import ida_xref


def _insn(ea, name, size):
    insn = ida_ua.insn_t()
    assert ida_ua.decode_insn(insn, ea) == size, hex(ea)
    assert insn.get_canon_mnem() == name, (hex(ea), insn.get_canon_mnem(), name)
    return insn


def _crefs(ea):
    return set(ida_xref.xrefblk_t().crefs_from(ea))


def _listing(ea):
    return ida_lines.tag_remove(ida_lines.generate_disasm_line(ea, 0))


def check_r1():
    assert ida_ida.inf_get_procname() == "sctn2r1"
    assert not ida_ida.inf_is_be()
    assert ida_ida.inf_get_start_ea() == 0x242C
    assert ida_funcs.get_func(0x2624).start_ea == 0x2624
    assert ida_name.get_ea_name(0x2624) == "main"
    assert ida_name.get_ea_name(0x39D8) == "got_puts"
    assert ida_name.get_ea_name(0x2408) == "puts"
    assert ida_segment.getseg(0x242C).perm == ida_segment.SEGPERM_READ | ida_segment.SEGPERM_EXEC
    assert ida_segment.getseg(0x39D8).perm == ida_segment.SEGPERM_READ | ida_segment.SEGPERM_WRITE
    assert ida_segment.getseg(0x3A04).type == ida_segment.SEG_BSS
    assert not ida_bytes.is_loaded(0x3A04)
    assert ida_loader.get_fileregion_offset(0x242C) == 0x42C
    assert _insn(0x242C, "orhi", 4).Op1.reg == 26
    assert _listing(0x2434).lstrip().startswith("mov")
    assert _insn(0x2438, "addi", 4).Op3.value & 0xFFFF == 0xFFF4
    mem = _insn(0x243C, "stw", 4).Op2
    assert (mem.type, mem.reg, mem.addr) == (ida_ua.o_displ, 27, 8)
    assert _crefs(0x23BC) == {0x23C8}
    assert 0x23E4 not in _crefs(0x23E0)
    assert 0x23E4 in _crefs(0x24A4)
    assert 0x39D8 in set(ida_xref.xrefblk_t().drefs_from(0x240C))
    assert set(ida_xref.xrefblk_t().drefs_from(0x39D8)) == {0x23BC}
    assert 0x2624 in set(ida_xref.xrefblk_t().drefs_from(0x39F4))
    assert ida_ua.decode_insn(ida_ua.insn_t(), 0x242E) == 0
    return ida_kernwin.get_kernel_version(), ida_ida.inf_get_procname()


def check_r2():
    assert ida_ida.inf_get_procname() == "sctn2r2"
    ea = ida_ida.inf_get_start_ea()
    assert ea == 0x1000
    for delta, name, size in ((0, "beqz.n", 2), (2, "ret.n", 2), (4, "push.n", 2), (6, "addi", 4), (10, "pop.n", 2)):
        _insn(ea + delta, name, size)
    assert _crefs(ea) == {ea + 2, ea + 4}
    assert not _crefs(ea + 2)
    assert _crefs(ea + 4) == {ea + 6}
    assert _crefs(ea + 6) == {ea + 10}
    assert not _crefs(ea + 10)
    assert ida_ua.decode_insn(ida_ua.insn_t(), ea + 1) == 0
    return ida_kernwin.get_kernel_version(), ida_ida.inf_get_procname()


def check_analysis():
    import ida_auto
    import ida_frame
    import ida_nalt
    import ida_offset
    import ida_typeinf

    assert ida_ida.inf_get_procname() == "sctn2r1"
    ida_auto.auto_wait()
    assert 0x3000 in set(ida_xref.xrefblk_t().drefs_from(0x1010))
    assert ida_frame.get_spd(ida_funcs.get_func(0x100C), 0x100C) == -16
    assert ida_bytes.is_stkvar(ida_bytes.get_full_flags(0x100C), 1)
    assert 0x1038 not in _crefs(0x1014)
    assert 0x1038 not in _crefs(0x101C)
    assert not set(ida_xref.xrefblk_t().drefs_from(0x3004))
    assert ida_offset.op_plain_offset(0x3000, 0, 0)
    assert ida_offset.op_plain_offset(0x1020, 2, 0x3000)
    assert ida_typeinf.parse_decls(None, "struct sct_case { int first; int second; };", None, 0) == 0
    tif = ida_typeinf.tinfo_t()
    assert tif.get_named_type("sct_case")
    insn = _insn(0x1024, "ldw", 4)
    assert ida_bytes.op_stroff(insn, 1, [tif.get_tid()], 0)
    ida_auto.plan_and_wait(0x1014, 0x1028)
    assert 0x1038 in _crefs(0x1014)
    assert 0x1038 not in _crefs(0x101C)
    assert 0x3004 in set(ida_xref.xrefblk_t().drefs_from(0x1020))
    assert tif.get_udm_tid(1) in set(ida_xref.xrefblk_t().drefs_from(0x1024))
    assert "sct_case.second" in _listing(0x1024)
    switch = ida_nalt.get_switch_info(0x1058)
    assert switch and switch.jumps == 0x3008 and switch.ncases == 2
    assert {0x105C, 0x1064} <= _crefs(0x1058)
    return ida_kernwin.get_kernel_version(), "GP, frame, pointer/offset/stroff, switch"
