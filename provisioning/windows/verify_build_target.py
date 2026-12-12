"""Link and run a dependency-free Rust program with one selected MSVC target."""

import argparse
import struct
import subprocess
import tempfile
from pathlib import Path

TARGETS = {
    "aarch64-pc-windows-msvc": (0xAA64, b"aarch64"),
    "x86_64-pc-windows-msvc": (0x8664, b"x86_64"),
}


def pe_machine(path):
    with path.open("rb") as stream:
        header = stream.read(64)
        if len(header) == 64 and header[:2] == b"MZ":
            offset = struct.unpack_from("<I", header, 60)[0]
            if offset >= len(header):
                stream.seek(offset)
                signature = stream.read(6)
                if len(signature) == 6 and signature[:4] == b"PE\0\0":
                    return struct.unpack_from("<H", signature, 4)[0]
    raise ValueError("Rust build probe did not produce a PE executable")


def verify_build_target(rustc, linker, target, scratch):
    machine, architecture = TARGETS[target]
    with tempfile.TemporaryDirectory(prefix="rust-build-probe-", dir=scratch) as temporary:
        directory = Path(temporary)
        source = directory / "probe.rs"
        executable = directory / "probe.exe"
        source.write_text(
            'fn main() { println!("rust-build-probe:{}", std::env::consts::ARCH); }\n',
            encoding="ascii",
        )
        subprocess.run(
            [
                str(rustc),
                "--target",
                target,
                "-C",
                f"linker={linker}",
                "-C",
                "target-feature=+crt-static",
                "-o",
                str(executable),
                str(source),
            ],
            cwd=directory,
            check=True,
            timeout=180,
        )
        if pe_machine(executable) != machine:
            raise ValueError(f"Rust build probe produced the wrong PE machine for {target}")
        result = subprocess.run(
            [str(executable)],
            cwd=directory,
            check=True,
            stdout=subprocess.PIPE,
            timeout=30,
        )
        if result.stdout.splitlines() != [b"rust-build-probe:" + architecture]:
            raise ValueError(f"Rust build probe produced different runtime output for {target}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustc", type=Path, required=True)
    parser.add_argument("--linker", type=Path, required=True)
    parser.add_argument("--target", choices=TARGETS, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    args = parser.parse_args()
    verify_build_target(args.rustc, args.linker, args.target, args.scratch)


if __name__ == "__main__":
    main()
