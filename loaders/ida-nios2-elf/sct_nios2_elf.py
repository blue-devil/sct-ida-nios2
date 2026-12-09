"""IDA 9.5 loader for linked Nios II ELF32 images."""

import sys
from itertools import pairwise
from pathlib import Path

import ida_bytes
import ida_entry
import ida_ida
import ida_idp
import ida_kernwin
import ida_loader
import ida_name
import ida_netnode
import ida_offset
import ida_segment
import ida_xref

_ROOT = str(Path(__file__).resolve().parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sct_nios2_image import ElfError, parse_image, probe

_FORMAT = "Nios II ELF32 (SCT)"
_METADATA = "$ sct-nios2 elf"


def accept_file(li, filename):
    try:
        header = probe(li)
    except ElfError:
        return {"format": _FORMAT, "options": 1 | ida_loader.ACCEPT_FIRST}
    if header is None:
        return 0
    return {"format": _FORMAT, "processor": header.processor, "options": 1 | ida_loader.ACCEPT_FIRST}


def _regions(image):
    sections = sorted((s for s in image.sections if s.flags & 2 and s.size), key=lambda s: s.address)
    for index, segment in enumerate(image.segments):
        file_end = segment.address + segment.file_size
        names = [(s.address, s.address + s.size, s.name, s.flags, s.kind) for s in sections if segment.address <= s.address < segment.end]
        cuts = sorted({segment.address, file_end, segment.end, *(ea for row in names for ea in row[:2])})
        for part, (lo, hi) in enumerate(pairwise(cuts)):
            section = next((row for row in names if row[0] <= lo and hi <= row[1]), None)
            bss = lo >= file_end or (section is not None and section[4] == 8)
            code = bool(segment.permissions & 1) and (bool(section[3] & 4) if section else not names)
            kind = "BSS" if bss else "CODE" if code else "DATA"
            name = section[2] if section and section[0] == lo and section[2] else f"LOAD{index}_{part}"
            file_offset = None if bss else segment.offset + lo - segment.address
            yield lo, hi, name, kind, file_offset, segment.permissions


def _add_region(li, lo, hi, name, kind, file_offset, perms, mini):
    seg = ida_segment.segment_info_t()
    seg.start_ea, seg.end_ea = lo, hi
    seg.set_sel(ida_segment.setup_selector(0))
    seg.set_bitness(1)
    seg.set_align(ida_segment.saRelByte)
    seg.set_comb(ida_segment.scPub)
    seg.set_perm(perms)
    seg.set_name(name)
    seg.set_sclass(kind)
    if not ida_segment.add_segment_ex(seg, ida_segment.ADDSEG_NOSREG | ida_segment.ADDSEG_SPARSE):
        raise ElfError(f"could not create segment {name} at {lo:#x}")
    if not mini and file_offset is not None and not li.file2base(file_offset, lo, hi, True):
        raise ElfError(f"could not map segment {name} at {lo:#x}")


def _labels(image, neflags):
    node = ida_netnode.netnode(_METADATA, 0, True)
    if image.gp is not None:
        node.altset(-1, image.gp + 1)
    if neflags & ida_loader.NEF_MINI:
        return

    names = ida_name.SN_NOCHECK | ida_name.SN_NOWARN | ida_name.SN_FORCE
    for symbol in image.symbols:
        if symbol.kind == 2 and ida_segment.getseg(symbol.address).type == ida_segment.SEG_CODE:
            ida_entry.add_entry(symbol.address, symbol.address, symbol.name, True)
        elif not ida_name.get_name(symbol.address):
            ida_name.set_name(symbol.address, symbol.name, names)
    for slot in image.slots:
        ida_bytes.create_dword(slot.address, 4)
        ida_name.set_name(slot.address, f"got_{slot.name}", names)
        raw_value = ida_bytes.get_dword(slot.address)
        if raw_value and ida_segment.getseg(raw_value) is not None:
            ida_offset.op_plain_offset(slot.address, 0, 0)
        if slot.stub is not None:
            ida_entry.add_entry(slot.stub, slot.stub, slot.name, True)
            node.altset(slot.address, 1, ord("J"))
        dest = slot.stub if slot.stub is not None else slot.target
        if dest is not None:
            node.altset(slot.address, dest + 1)
        else:
            node.altset(slot.address, (1 << 32) + 1)
        if slot.target is not None and slot.target != raw_value:
            ida_xref.add_dref(slot.address, slot.target, ida_xref.dr_O | ida_xref.XREF_USER)
    _label_plt_pointers(image, node)
    for region in image.segments:
        if region.permissions & 1 and region.address <= image.header.entry < region.address + region.file_size:
            ea = image.header.entry
            ida_entry.add_entry(ea, ea, ida_name.get_name(ea) or "_start", True)
            break


def _label_plt_pointers(image, node):
    stubs = {slot.stub for slot in image.slots if slot.stub is not None}
    if not stubs:
        return
    for section in image.sections:
        if section.name not in (".got", ".got.plt") or not section.flags & 2:
            continue
        for ea in range(section.address, section.address + section.size - 3, 4):
            if not node.altval(ea) and ida_bytes.is_loaded(ea + 3):
                dest = ida_bytes.get_dword(ea)
                if dest in stubs:
                    ida_bytes.create_dword(ea, 4)
                    ida_offset.op_plain_offset(ea, 0, 0)
                    node.altset(ea, dest + 1)


def load_file(li, neflags, format):
    try:
        if neflags & ida_loader.NEF_RELOAD or not neflags & ida_loader.NEF_FIRST:
            raise ElfError("SCT Nios II ELF loader only supports fresh databases")
        image = parse_image(li)
        header = image.header
        if not ida_idp.set_processor_type(header.processor, ida_idp.SETPROC_LOADER):
            raise ElfError(f"processor {header.processor!r} is unavailable; install the SCT processor module")
        ida_ida.inf_set_be(header.byteorder == "big")
        ida_ida.inf_set_app_bitness(32)
        ida_ida.inf_set_filetype(ida_ida.f_ELF)
        ida_ida.inf_set_af(ida_ida.inf_get_af() & ~(ida_ida.AF_DATOFF | ida_ida.AF_DREFOFF | ida_ida.AF_IMMOFF))
        if neflags & ida_loader.NEF_SEGS:
            mini = bool(neflags & ida_loader.NEF_MINI)
            for region in _regions(image):
                _add_region(li, *region, mini)
            _labels(image, neflags)
        if any(s.permissions & 1 and s.address <= header.entry < s.address + s.file_size for s in image.segments):
            ida_ida.inf_set_start_cs(0)
            ida_ida.inf_set_start_ip(header.entry)
            ida_ida.inf_set_start_ea(header.entry)
        print(f"{_FORMAT}: {header.processor}, {header.byteorder}-endian")
        return 1
    except ElfError as error:
        ida_kernwin.msg(f"{_FORMAT}: {error}\n")
        return 0
