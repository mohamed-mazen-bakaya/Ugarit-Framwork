#!/usr/bin/env python3
"""Mechanical Gate C1 toolchain pin & OCI digest / MSYS2 package hash validator."""

import argparse
import json
import re
import sys
from pathlib import Path

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def validate_hash_value(label: str, val, strict: bool, errors: list[str]) -> None:
    if val is None:
        if strict:
            errors.append(f"Missing required hash/digest for {label}")
        return
    if not isinstance(val, str) or not SHA256_RE.match(val):
        errors.append(f"Invalid hash/digest format for {label}: {val!r} (expected sha256:<64-hex>)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Gate C1 toolchain pins")
    parser.add_argument("--pins", required=True, help="Path to cmake/toolchain_pins.json")
    parser.add_argument("--strict", action="store_true", help="Fail if any OCI digest or MSYS2 package SHA-256 is null")
    args = parser.parse_args()

    pins_path = Path(args.pins)
    data = json.loads(pins_path.read_text(encoding="utf-8"))

    if data.get("schema_version") != 1 or data.get("gate") != "C1":
        print("Invalid toolchain_pins.json schema_version or gate", file=sys.stderr)
        return 1

    errors: list[str] = []

    windows_msys2 = data.get("windows_msys2", {})
    for preset in ("windows-clang-23", "windows-gcc-16"):
        if preset not in windows_msys2:
            errors.append(f"Missing windows_msys2 entry: {preset}")
            continue
        pkgs = windows_msys2[preset].get("packages", [])
        if not pkgs:
            errors.append(f"Empty packages list for {preset}")
        for pkg in pkgs:
            validate_hash_value(
                f"windows_msys2.{preset}.{pkg.get('name', '?')}",
                pkg.get("pkg_sha256"),
                args.strict,
                errors,
            )

    linux_oci = data.get("linux_oci", {})
    for preset in ("linux-clang-floor", "linux-gcc-floor"):
        if preset not in linux_oci:
            errors.append(f"Missing linux_oci entry: {preset}")
            continue
        validate_hash_value(
            f"linux_oci.{preset}.image_digest",
            linux_oci[preset].get("image_digest"),
            args.strict,
            errors,
        )

    linux_oci_planned = data.get("linux_oci_planned", {})
    for preset, entry in linux_oci_planned.items():
        validate_hash_value(
            f"linux_oci_planned.{preset}.image_digest",
            entry.get("image_digest"),
            False,
            errors,
        )

    if errors:
        for err in errors:
            print(f"PIN CHECK FAILED: {err}", file=sys.stderr)
        return 1

    mode = "strict" if args.strict else "schema"
    print(f"c1_toolchain_pins_check: OK (mode={mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
