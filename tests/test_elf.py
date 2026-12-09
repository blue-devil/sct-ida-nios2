import sys
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO
from pathlib import Path
from struct import pack, pack_into
from unittest import TestCase

PROJECT = Path(__file__).resolve().parents[1]
SPEC = spec_from_file_location("sct_nios2_image", PROJECT / "loaders/ida-nios2-elf/sct_nios2_image.py")
elf = module_from_spec(SPEC)
sys.modules[SPEC.name] = elf
SPEC.loader.exec_module(elf)


def image(*, order="<", arch=0, machine=113, memsz=8, filesz=4, offset=84):
    ident = b"\x7fELF" + bytes((1, 1 if order == "<" else 2, 1)) + bytes(9)
    return (
        ident
        + pack(order + "HHIIIIIHHHHHH", 2, machine, 1, 0x1000, 52, 0, arch, 52, 32, 1, 0, 0, 0)
        + pack(order + "IIIIIIII", 1, offset, 0x1000, 0x1000, filesz, memsz, 5, 1)
        + b"\x3a\x28\0\xf8"
    )


class ElfTests(TestCase):
    def test_r1_and_r2_selection(self):
        for arch, order, name, byteorder in (
            (0, "<", "sctn2r1", "little"),
            (0, ">", "sctn2r1", "big"),
            (1, "<", "sctn2r2", "little"),
        ):
            with self.subTest(arch=arch, order=order):
                header = elf.probe(BytesIO(image(order=order, arch=arch)))
                self.assertEqual((header.processor, header.byteorder), (name, byteorder))

    def test_wrong_machine_not_claimed(self):
        self.assertIsNone(elf.probe(BytesIO(image(machine=3))))
        self.assertIsNone(elf.probe(BytesIO(b"not ELF")))

    def test_reject_bad_image_before_mapping(self):
        for bad in (image(arch=2), image(arch=1, order=">"), image(memsz=3), image(offset=88), image()[:70]):
            with self.subTest(bad=bad), self.assertRaises(elf.ElfError):
                elf.parse_image(BytesIO(bad))

    def test_overlapping_and_wrapped_load_ranges(self):
        first = bytearray(image(offset=116)[:84])
        pack_into("<H", first, 44, 2)
        overlap = first + pack("<IIIIIIII", 1, 120, 0x1004, 0x1004, 0, 8, 6, 1) + bytes(4)
        wrapped = bytearray(image())
        pack_into("<II", wrapped, 60, 0xFFFFFFFC, 0xFFFFFFFC)
        for bad in (overlap, wrapped):
            with self.subTest(bad=bad), self.assertRaises(elf.ElfError):
                elf.parse_image(BytesIO(bad))

    def test_stripped_dynamic_segments(self):
        challenge = PROJECT.parent / "challenge"
        if not challenge.is_file():
            self.skipTest("local challenge fixture not present")
        stripped = bytearray(challenge.read_bytes())
        pack_into("<I", stripped, 32, 0)
        pack_into("<HHH", stripped, 46, 0, 0, 0)
        for source in (BytesIO(challenge.read_bytes()), BytesIO(stripped)):
            result = elf.parse_image(source)
            self.assertEqual((result.header.processor, result.header.entry, result.gp), ("sctn2r1", 0x242C, 0xB9B0))
            self.assertEqual(tuple((s.address, s.permissions) for s in result.segments), ((0x2000, 5), (0x38D8, 6)))
            self.assertEqual(result.segments[1].memory_size - result.segments[1].file_size, 8)
            self.assertIn((0x39D8, "puts", 0x2408), tuple((s.address, s.name, s.stub) for s in result.slots))
            self.assertIn((0x2624, "main"), tuple((s.address, s.name) for s in result.symbols))
