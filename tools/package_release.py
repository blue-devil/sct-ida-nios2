"""Build the self-contained IDA 9.5 extension archive."""

from argparse import ArgumentParser
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
PROC = "procs/ida-nios2"
LOADER = "loaders/ida-nios2-elf"
ISA = "sct_nios2_isa"
FILES = {
    "LICENSE": "LICENSE",
    "README.md": "README.md",
    "assets/logo.png": "assets/logo.png",
    f"{PROC}/ida-proc.json": "ida-proc.json",
    f"{PROC}/sct-nios2.py": "sct-nios2.py",
    **{f"{PROC}/{ISA}/{name}.py": f"{ISA}/{name}.py" for name in ("__init__", "model", "r1", "r2", "analysis")},
    **{f"{LOADER}/{name}": f"{LOADER}/{name}" for name in ("ida-loader.json", "sct_nios2_elf.py", "sct_nios2_image.py")},
}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist/sct-ida-nios2.zip")
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to(ROOT / "dist"):
        parser.error("output must be inside nios2-pm/dist")
    if output.exists():
        parser.error(f"refusing to overwrite {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "x") as archive:
        for name, source in sorted(FILES.items()):
            entry = ZipInfo(name)
            entry.compress_type = ZIP_DEFLATED
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, (ROOT / source).read_bytes())
    print(output)


if __name__ == "__main__":
    main()
