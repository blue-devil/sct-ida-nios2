# SCT Nios II processor module for IDA Pro 9.5

[![IDA Pro 9.5](https://img.shields.io/badge/IDA%20Pro-9.5-00599C?style=flat)][03]
![Nios II R1 + R2/CDX](https://img.shields.io/static/v1?label=Nios%20II&message=R1%20%2B%20R2%2FCDX&color=0071C5&style=flat)
![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat&logo=python&logoColor=white)
[![License AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-6f42c1?style=flat)](LICENSE)

<img src="assets/logo.png" width="480" alt="SCT — Nios II for IDA Pro, with an Ada Lovelace portrait inside a microprocessor">

Disassembles Altera Nios II R1 (little-endian and big-endian) and R2/CDX
(little-endian). A companion loader recognizes linked ELF32
executables and shared objects with machine 113. Both ISAs use the
same processor module; the loader selects the ISA from `e_flags`.

## Install

Extract `sct-ida-nios2.zip` into the IDA user directory (`$IDAUSR`, normally
`~/.idapro` on Linux). It installs `procs/ida-nios2/` and
`loaders/ida-nios2-elf/`. Restart IDA and open a fresh binary with
`Nios II ELF32 (SCT)`, not the generic IDA ELF loader. Existing IDBs keep
their original processor. For raw images, select `sctn2r1` or `sctn2r2`
and set the byte order manually. Remove both extension directories to
uninstall. Databases created with the module need it to reopen.

The Python source requires 3.12+. [IDA 9.5][03] itself supports IDAPython
3.11 through 3.15. No third-party Python packages are required. This is a
standalone loader/processor package, not an HCLI `ida-plugin.json` archive.

## Analysis

* Code and data references, conditional and indirect control flow,
  stack-pointer deltas and stack variables, and guarded jump tables.
* ELF load segments, section and symbol labels, BSS, and named GOT/PLT
  slots when linked metadata is available. The loader does not apply
  runtime relocations or link relocatable (`ET_REL`) files.
* `custom` uses the encoded register files and selector. FPH2 floating-point
  selectors depend on the synthesized FPGA configuration; the selector
  alone cannot identify the operation.
* Disassembly and IDB analysis only; no Hex-Rays Nios II pseudocode.

## Build and test

Run these commands with Python 3.12 or later and Ruff installed.

```sh
ruff check .
python -m unittest discover -s tests -p 'test_*.py'
python tools/package_release.py
```

The build writes `dist/sct-ida-nios2.zip` and refuses to overwrite it.
`tests/fixtures/r2-cdx.s` is a synthetic mixed-width test for GNU binutils
2.42 (`-march=r2 -EL -no-relax`). The ZIP excludes all IDBs.

## Resources

* [Altera Nios II processor reference][01]
* [Nios II on Wikipedia][02]
* [GNU binutils 2.42 Nios II assembler tests][04]

## Authors

Blue DeviL // SCT

## License

GNU Affero General Public License v3.0. See [LICENSE](LICENSE).

[01]: https://www.intel.com/content/www/us/en/docs/programmable/683836/current/nios-ii-processor-reference-guide.html
[02]: https://en.wikipedia.org/wiki/Nios_II
[03]: https://docs.hex-rays.com/release-notes/9_5
[04]: https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_42/gas/testsuite/gas/nios2/
