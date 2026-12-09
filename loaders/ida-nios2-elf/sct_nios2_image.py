"""Read linked Nios II ELF32 files without mutating the IDA database."""

from dataclasses import dataclass
from io import SEEK_END, SEEK_SET
from itertools import pairwise
from struct import Struct
from typing import BinaryIO, Literal


class ElfError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ElfHeader:
    processor: str
    byteorder: Literal["little", "big"]
    entry: int
    order: str
    phoff: int
    shoff: int
    phnum: int
    shnum: int
    shstrndx: int


@dataclass(frozen=True, slots=True)
class Segment:
    offset: int
    address: int
    file_size: int
    memory_size: int
    permissions: int

    @property
    def end(self) -> int:
        return self.address + self.memory_size


@dataclass(frozen=True, slots=True)
class Section:
    name: str
    kind: int
    flags: int
    address: int
    offset: int
    size: int
    link: int
    entsize: int


@dataclass(frozen=True, slots=True)
class Symbol:
    address: int
    name: str
    kind: int
    section: int


@dataclass(frozen=True, slots=True)
class Slot:
    address: int
    name: str
    stub: int | None
    target: int | None


@dataclass(frozen=True, slots=True)
class ElfImage:
    header: ElfHeader
    segments: tuple[Segment, ...]
    sections: tuple[Section, ...]
    symbols: tuple[Symbol, ...]
    slots: tuple[Slot, ...]
    gp: int | None


def probe(source: BinaryIO) -> ElfHeader | None:
    source.seek(0)
    head = source.read(52)
    if len(head) < 20 or head[:4] != b"\x7fELF" or head[5] not in (1, 2):
        return None
    byteorder = "little" if head[5] == 1 else "big"
    if int.from_bytes(head[18:20], byteorder) != 113:
        return None
    if len(head) != 52 or head[4] != 1 or head[6] != 1:
        raise ElfError("expected an ELF32 Nios II header")
    order = "<" if byteorder == "little" else ">"
    kind, _, version, entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, strings = Struct(order + "HHIIIIIHHHHHH").unpack_from(head, 16)
    if version != 1 or ehsize != 52:
        raise ElfError("invalid ELF header version or length")
    if kind not in (2, 3):
        raise ElfError("Nios II loader requires linked ELF32 (ET_EXEC or ET_DYN)")
    if flags not in (0, 1) or (flags == 1 and byteorder == "big"):
        raise ElfError(f"unsupported Nios II ISA flags {flags:#x} for {byteorder}-endian ELF")
    if not phnum or phnum == 65535 or phoff < 52 or phsize != 32:
        raise ElfError("invalid or extended ELF program header table")
    if shoff:
        if shoff < 52 or shsize != 40 or not shnum or strings >= shnum:
            raise ElfError("invalid or extended ELF section header table")
    elif shnum or strings:
        raise ElfError("ELF section count without a section table")
    if entry & (1 if flags else 3):
        raise ElfError("misaligned Nios II ELF entry point")
    return ElfHeader("sctn2r2" if flags else "sctn2r1", byteorder, entry, order, phoff, shoff, phnum, shnum, strings)


class _Reader:
    def __init__(self, source: BinaryIO, order: str):
        self.source = source
        source.seek(0, SEEK_END)
        self.length = source.tell()
        self.order = order
        source.seek(0, SEEK_SET)

    def check(self, offset: int, size: int) -> None:
        if not 0 <= offset <= self.length or not 0 <= size <= self.length - offset:
            raise ElfError("ELF file range exceeds input")

    def read(self, offset: int, size: int) -> bytes:
        self.check(offset, size)
        self.source.seek(offset)
        data = self.source.read(size)
        if len(data) != size:
            raise ElfError("truncated ELF data")
        return data

    def records(self, offset: int, size: int, fmt: str):
        layout = Struct(self.order + fmt)
        self.check(offset, size)
        if size % layout.size:
            raise ElfError("partial ELF table entry")
        batch = layout.size * 1024
        for p in range(0, size, batch):
            yield from layout.iter_unpack(self.read(offset + p, min(size - p, batch)))


def _mapped(segments: tuple[Segment, ...], address: int, size: int = 1) -> Segment | None:
    return next((s for s in segments if s.address <= address and address + size <= s.end), None)


def _file_offset(segments: tuple[Segment, ...], address: int, size: int) -> int:
    seg = _mapped(segments, address, size)
    if seg is None or address + size > seg.address + seg.file_size:
        raise ElfError("dynamic ELF table is not file-backed")
    return seg.offset + address - seg.address


def _string(strings: bytes, start: int) -> str:
    end = strings.find(b"\0", start)
    if end < 0:
        raise ElfError("invalid ELF string table offset")
    return strings[start:end].decode("utf-8", errors="replace")


def _symbols(reader: _Reader, offset: int, size: int, strings: bytes) -> tuple[Symbol, ...]:
    return tuple(
        Symbol(value, _string(strings, name), info & 15, section)
        for name, value, _, info, _, section in reader.records(offset, size, "IIIBBH")
    )


def _read_sections(reader: _Reader, header: ElfHeader, segments: tuple[Segment, ...]) -> tuple[Section, ...]:
    if not header.shoff:
        return ()
    entries = tuple(reader.records(header.shoff, 40 * header.shnum, "10I"))
    names = b""
    if header.shstrndx:
        table = entries[header.shstrndx]
        if table[1] != 3:
            raise ElfError("invalid ELF section name table")
        names = reader.read(table[4], table[5])
    sections = []
    for name, kind, flags, address, offset, size, link, _, _, entsize in entries:
        if kind and kind != 8:
            reader.check(offset, size)
        if flags & 2 and size:
            seg = _mapped(segments, address, size)
            if seg is None or (kind != 8 and _file_offset(segments, address, size) != offset):
                raise ElfError("allocated ELF section disagrees with load segments")
        sections.append(Section(_string(names, name) if names else "", kind, flags, address, offset, size, link, entsize))
    return tuple(sections)


def _gnu_symbol_count(reader: _Reader, segments: tuple[Segment, ...], address: int) -> int:
    start = _file_offset(segments, address, 16)
    buckets, first, bloom, _ = Struct(reader.order + "4I").unpack(reader.read(start, 16))
    address += 16 + 4 * bloom
    values = reader.records(_file_offset(segments, address, buckets * 4), buckets * 4, "I")
    last = max((n for (n,) in values), default=0)
    if not last:
        return first
    if last < first:
        raise ElfError("invalid ELF GNU hash bucket")
    address += 4 * (buckets + last - first)
    segment = _mapped(segments, address, 4)
    if segment is None:
        raise ElfError("invalid ELF GNU hash chain")
    size = segment.address + segment.file_size - address
    start = _file_offset(segments, address, 4)
    for index, (chain,) in enumerate(reader.records(start, size - size % 4, "I"), last + 1):
        if chain & 1:
            return index
    raise ElfError("unterminated ELF GNU hash chain")


def _dynamic_info(reader: _Reader, segments: tuple[Segment, ...], dynamic: Segment | None, dynsyms: tuple[Symbol, ...]):
    if dynamic is None:
        return (), dynsyms, None
    if _file_offset(segments, dynamic.address, dynamic.file_size) != dynamic.offset:
        raise ElfError("PT_DYNAMIC disagrees with load segments")
    tags = {}
    for kind, value in reader.records(dynamic.offset, dynamic.file_size, "II"):
        if not kind:
            break
        tags[kind] = value
    else:
        raise ElfError("unterminated ELF dynamic table")

    def records(tag: int, size_tag: int, fmt: str):
        size = tags.get(size_tag, 0)
        if size:
            yield from reader.records(_file_offset(segments, tags.get(tag, 0), size), size, fmt)

    relocs = []
    for tag, size_tag, reltype in ((23, 2, tags.get(20)), (7, 8, 7), (17, 18, 17)):
        if not tags.get(size_tag):
            continue
        if reltype not in (7, 17):
            raise ElfError("unsupported ELF relocation record format")
        layout_size = 12 if reltype == 7 else 8
        if tags.get(9 if reltype == 7 else 19, layout_size) != layout_size:
            raise ElfError("invalid ELF relocation entry size")
        for address, info, *_ in records(tag, size_tag, "IIi" if reltype == 7 else "II"):
            if info & 255 in (37, 38):  # GLOB_DAT and JUMP_SLOT
                relocs.append((address, info >> 8, (info & 255) == 38))

    if not dynsyms and 6 in tags:
        minimum = max((index + 1 for _, index, _ in relocs), default=1)
        if 4 in tags:
            count = Struct(reader.order + "II").unpack(reader.read(_file_offset(segments, tags[4], 8), 8))[1]
        elif 0x6FFFFEF5 in tags:
            count = max(minimum, _gnu_symbol_count(reader, segments, tags[0x6FFFFEF5]))
        else:
            count = minimum
        if count < minimum or tags.get(11) != 16 or 5 not in tags or 10 not in tags:
            raise ElfError("invalid ELF dynamic symbol table")
        strings = reader.read(_file_offset(segments, tags[5], tags[10]), tags[10])
        dynsyms = _symbols(reader, _file_offset(segments, tags[6], 16 * count), 16 * count, strings)

    slots = {}
    for address, index, jump in relocs:
        if index >= len(dynsyms) or address & 3 or _mapped(segments, address, 4) is None:
            raise ElfError("invalid Nios II dynamic relocation slot")
        symbol = dynsyms[index]
        if not symbol.name:
            continue
        seg = _mapped(segments, symbol.address)
        destination = symbol.address if seg is not None else None
        stub = destination if jump and not symbol.section and seg is not None and seg.permissions & 1 else None
        target = destination if symbol.section else None
        slots[address] = Slot(address, symbol.name, stub, target)
    return tuple(slots.values()), dynsyms, tags.get(0x70000002)


def parse_image(source: BinaryIO) -> ElfImage:
    header = probe(source)
    if header is None:
        raise ElfError("not a Nios II ELF32 file")
    reader = _Reader(source, header.order)
    segments, dynamic = [], None
    for kind, offset, address, _, filesz, memsz, permissions, align in reader.records(header.phoff, 32 * header.phnum, "8I"):
        if kind not in (1, 2):
            continue
        if filesz > memsz or address + memsz > 1 << 32:
            raise ElfError("invalid ELF segment extent")
        reader.check(offset, filesz)
        seg = Segment(offset, address, filesz, memsz, permissions & 7)
        if kind == 1 and memsz:
            if align > 1 and ((align & (align - 1)) or (address - offset) % align):
                raise ElfError("misaligned ELF load segment")
            segments.append(seg)
        elif kind == 2:
            if dynamic is not None:
                raise ElfError("multiple ELF dynamic tables")
            dynamic = seg

    mapped = tuple(sorted(segments, key=lambda s: s.address))
    if not mapped or any(a.end > b.address for a, b in pairwise(mapped)):
        raise ElfError("missing or overlapping ELF load segments")
    if header.entry or _mapped(mapped, 0) is not None:
        size = 2 if header.processor == "sctn2r2" else 4
        entry = _mapped(mapped, header.entry, size)
        if entry is None or not entry.permissions & 1 or header.entry + size > entry.address + entry.file_size:
            raise ElfError("ELF entry point is not file-backed executable code")

    sections = _read_sections(reader, header, mapped)
    dynsyms = ()
    symbols = {}
    gp = None
    for sec in sections:
        if sec.kind not in (2, 11):
            continue
        if sec.entsize != 16 or sec.link >= len(sections) or sections[sec.link].kind != 3:
            raise ElfError("invalid ELF symbol section")
        strsec = sections[sec.link]
        table = _symbols(reader, sec.offset, sec.size, reader.read(strsec.offset, strsec.size))
        if sec.kind == 11:
            dynsyms = table
        for sym in table:
            if sym.name == "_gp" and sym.section:
                gp = sym.address
            if sym.name and sym.kind in (0, 1, 2) and sym.section and _mapped(mapped, sym.address) is not None:
                symbols[sym.address, sym.name] = sym
    slots, dynsyms, dynamic_gp = _dynamic_info(reader, mapped, dynamic, dynsyms)
    for sym in dynsyms:
        if sym.name and sym.kind in (0, 1, 2) and sym.section and _mapped(mapped, sym.address) is not None:
            symbols[sym.address, sym.name] = sym
    return ElfImage(header, mapped, sections, tuple(symbols.values()), slots, dynamic_gp if dynamic_gp is not None else gp)
