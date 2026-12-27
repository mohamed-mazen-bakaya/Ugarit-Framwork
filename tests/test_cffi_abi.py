#!/usr/bin/env python3
"""Gate C1 Python cffi ABI verification for ugarit_abi.h."""

import argparse
import subprocess
import sys
from pathlib import Path
from cffi import FFI


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify C17 ABI header parses cleanly with Python cffi")
    parser.add_argument("--compiler", required=True, help="Path to C compiler (clang or gcc)")
    parser.add_argument("--header", required=True, help="Path to ugarit_abi.h")
    args = parser.parse_args()

    header_path = Path(args.header)
    if not header_path.is_file():
        print(f"Header not found: {header_path}", file=sys.stderr)
        return 1

    cmd = [args.compiler, "-std=c17", "-E", "-P", "-DUGARIT_CFFI_CDEF", str(header_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        print(f"Preprocessor failed ({proc.returncode}):\n{proc.stderr}", file=sys.stderr)
        return proc.returncode

    ffi = FFI()
    ffi.cdef(proc.stdout)

    expected = {
        "UGARIT_OK": 0,
        "UGARIT_ERR_INVALID_ARG": 1,
        "UGARIT_ERR_NOT_FOUND": 2,
        "UGARIT_ERR_ALREADY_EXISTS": 3,
        "UGARIT_ERR_IO": 4,
        "UGARIT_ERR_CORRUPTION": 5,
        "UGARIT_ERR_PERMISSION_DENIED": 6,
        "UGARIT_ERR_WRITE_BUSY": 7,
        "UGARIT_ERR_STALE_SNAPSHOT": 8,
        "UGARIT_ERR_POISONED": 9,
        "UGARIT_ERR_LIMIT_EXCEEDED": 10,
        "UGARIT_ERR_TLS": 11,
        "UGARIT_ERR_STALE_GENERATION": 12,
        "UGARIT_ERR_KEY_MISMATCH": 13,
        "UGARIT_ERR_READ_ONLY": 14,
    }

    status_enum = ffi.typeof("enum ugarit_status_code")
    for name, val in expected.items():
        got = status_enum.relements.get(name)
        if got != val:
            print(f"ABI constant mismatch for {name}: expected {val}, got {got}", file=sys.stderr)
            return 1

    if ffi.sizeof("ugarit_status_t") != 4:
        print(f"Unexpected sizeof(ugarit_status_t): {ffi.sizeof('ugarit_status_t')}", file=sys.stderr)
        return 1
    if ffi.sizeof("ugarit_uuid_t") != 16:
        print(f"Unexpected sizeof(ugarit_uuid_t): {ffi.sizeof('ugarit_uuid_t')}", file=sys.stderr)
        return 1

    print("c1_cffi_abi_gate: OK (14 contiguous status codes 0..13)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
