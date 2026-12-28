#!/usr/bin/env python3
"""Generate and validate SPDX 2.3 and CycloneDX 1.5 SBOMs for Ugarit-Framwork."""
import argparse
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPDX_PATH = os.path.join(ROOT, "sbom", "ugarit-framework.spdx.json")
CDX_PATH = os.path.join(ROOT, "sbom", "ugarit-framework.cdx.json")
PINS_PATH = os.path.join(ROOT, "cmake", "toolchain_pins.json")
CMAKE_PATH = os.path.join(ROOT, "CMakeLists.txt")
LICENSE_PATH = os.path.join(ROOT, "LICENSE")


def detect_project_version() -> str:
    with open(CMAKE_PATH, "r", encoding="utf-8") as f:
        txt = f.read()
    m = re.search(r"project\(UgaritFramwork\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)", txt)
    if not m:
        raise RuntimeError("Could not parse UgaritFramwork VERSION from CMakeLists.txt")
    return m.group(1)


def get_pinned_openssl_version() -> str:
    with open(PINS_PATH, "r", encoding="utf-8") as f:
        pins = json.load(f)
    return str(pins["windows_msys2"]["windows-clang-23"]["openssl"])


def get_dependencies() -> list[dict]:
    return [
        {
            "id": "openssl",
            "name": "OpenSSL",
            "version": get_pinned_openssl_version(),
            "license": "Apache-2.0",
            "scope": "required",
            "description": "TLS 1.3, EVP SHA-256, HMAC-SHA-256, HKDF-SHA-256, PBKDF2-HMAC-SHA-256, AES-256-GCM, CSPRNG (Windows primary 4.1.1; Linux floor 3.5.10 / 3.0+)",
        },
        {
            "id": "zstandard",
            "name": "Zstandard",
            "version": "1.6.0",
            "license": "BSD-3-Clause",
            "scope": "required",
            "description": "Compression of backups, source in third_party/zstd",
        },
        {
            "id": "oasis-pkcs11-v3",
            "name": "OASIS PKCS#11 v3.0 C Headers",
            "version": "3.0",
            "license": "Apache-2.0",
            "scope": "optional",
            "description": "Direct CK_FUNCTION_LIST header definitions for PKCS#11 KEK wrap/unwrap",
        },
        {
            "id": "softhsm2",
            "name": "SoftHSM2",
            "version": "2.6.1",
            "license": "BSD-2-Clause",
            "scope": "test-only",
            "description": "Software HSM used in linux-clang-pkcs11 CI verification",
        },
        {
            "id": "python-cffi",
            "name": "Python cffi",
            "version": "1.17.1",
            "license": "MIT",
            "scope": "test-only",
            "description": "C17 public ABI header verification in Gate C1",
        },
        {
            "id": "liburing",
            "name": "liburing",
            "version": "2.9",
            "license": "MIT",
            "scope": "optional",
            "description": "Optional Linux io_uring async I/O backend (Gate C9)",
        },
    ]


def list_library_sources() -> list[str]:
    files = []
    for base in ("include", "src"):
        full_base = os.path.join(ROOT, base)
        for dp, _, fns in os.walk(full_base):
            for fn in sorted(fns):
                if fn.endswith((".h", ".hpp", ".c", ".cpp")):
                    rel = os.path.relpath(os.path.join(dp, fn), ROOT).replace("\\", "/")
                    files.append(rel)
    return sorted(files)


def list_sbom_files() -> list[str]:
    files = list_library_sources()
    if os.path.isfile(LICENSE_PATH):
        files.append("LICENSE")
    return sorted(files)


def sha256_lf(rel_path: str) -> str:
    with open(os.path.join(ROOT, rel_path), "rb") as f:
        data = f.read().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def build_spdx(files: list[str], deps: list[dict], proj_ver: str) -> dict:
    packages = [
        {
            "SPDXID": "SPDXRef-Package-Ugarit-Framwork",
            "name": "Ugarit-Framwork",
            "versionInfo": proj_ver,
            "downloadLocation": "https://github.com/mohamed-mazen-bakaya/Ugarit-Framwork-.git",
            "filesAnalyzed": True,
            "licenseConcluded": "Apache-2.0",
            "licenseDeclared": "Apache-2.0",
            "copyrightText": "Copyright (c) 2026 Ugarit Project",
        }
    ]
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Package-Ugarit-Framwork",
        }
    ]
    for dep in deps:
        spdx_id = f"SPDXRef-Dep-{dep['id']}"
        packages.append({
            "SPDXID": spdx_id,
            "name": dep["name"],
            "versionInfo": dep["version"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": dep["license"],
            "licenseDeclared": dep["license"],
            "copyrightText": "NOASSERTION",
            "comment": f"scope={dep['scope']}: {dep['description']}",
        })
        relationships.append({
            "spdxElementId": "SPDXRef-Package-Ugarit-Framwork",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": spdx_id,
        })

    spdx_files = []
    for rel in files:
        fid = "SPDXRef-File-" + hashlib.sha256(rel.encode("utf-8")).hexdigest()[:16]
        spdx_files.append({
            "SPDXID": fid,
            "fileName": rel,
            "checksums": [{"algorithm": "SHA256", "checksumValue": sha256_lf(rel)}],
            "licenseConcluded": "Apache-2.0",
            "copyrightText": "Copyright (c) 2026 Ugarit Project",
        })
        relationships.append({
            "spdxElementId": "SPDXRef-Package-Ugarit-Framwork",
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": fid,
        })

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"Ugarit-Framwork-{proj_ver}-SBOM",
        "documentNamespace": f"https://ugarit-db.org/spdx/ugarit-framework-{proj_ver}",
        "creationInfo": {
            "created": "2026-12-12T10:00:00Z",
            "creators": ["Tool: scripts/generate_sbom.py"],
            "licenseListVersion": "3.24",
        },
        "packages": packages,
        "files": spdx_files,
        "relationships": relationships,
    }


def build_cdx(files: list[str], deps: list[dict], proj_ver: str) -> dict:
    components = []
    for dep in deps:
        components.append({
            "type": "library",
            "bom-ref": f"pkg:ugarit/{dep['id']}",
            "name": dep["name"],
            "version": dep["version"],
            "scope": "required" if dep["scope"] == "required" else "optional",
            "description": dep["description"],
            "licenses": [{"license": {"id": dep["license"]}}],
        })
    for rel in files:
        components.append({
            "type": "file",
            "bom-ref": f"file:{rel}",
            "name": rel,
            "version": proj_ver,
            "hashes": [{"alg": "SHA-256", "content": sha256_lf(rel)}],
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:7b4e1e20-6f9c-4c3b-9b85-100000000003",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-12T10:00:00Z",
            "component": {
                "type": "library",
                "bom-ref": f"pkg:ugarit/ugarit-framework@{proj_ver}",
                "name": "Ugarit-Framwork",
                "version": proj_ver,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
        },
        "components": components,
    }


def first_dict_diff(actual, expected, path: str = "") -> str | None:
    if type(actual) is not type(expected):
        return f"{path or '<root>'}: type {type(actual).__name__} != {type(expected).__name__}"
    if isinstance(actual, dict):
        if set(actual.keys()) != set(expected.keys()):
            missing = sorted(set(expected.keys()) - set(actual.keys()))
            extra = sorted(set(actual.keys()) - set(expected.keys()))
            return f"{path or '<root>'}: keys mismatch (missing={missing}, extra={extra})"
        for k in expected:
            d = first_dict_diff(actual[k], expected[k], f"{path}.{k}" if path else str(k))
            if d:
                return d
        return None
    if isinstance(actual, list):
        if len(actual) != len(expected):
            return f"{path}: list length {len(actual)} != {len(expected)}"
        for idx, (a, e) in enumerate(zip(actual, expected)):
            d = first_dict_diff(a, e, f"{path}[{idx}]")
            if d:
                return d
        return None
    if actual != expected:
        return f"{path}: {actual!r} != {expected!r}"
    return None


def verify() -> int:
    if not os.path.isfile(LICENSE_PATH):
        print("Missing LICENSE file at repository root", file=sys.stderr)
        return 1
    with open(LICENSE_PATH, "r", encoding="utf-8") as f:
        lic_txt = f.read()
    if "Apache License" not in lic_txt or "Version 2.0" not in lic_txt:
        print("LICENSE must contain Apache License Version 2.0 text", file=sys.stderr)
        return 1

    if not os.path.isfile(SPDX_PATH) or not os.path.isfile(CDX_PATH):
        print("SBOM files missing; run scripts/generate_sbom.py", file=sys.stderr)
        return 1

    with open(SPDX_PATH, "r", encoding="utf-8") as f:
        spdx = json.load(f)
    with open(CDX_PATH, "r", encoding="utf-8") as f:
        cdx = json.load(f)

    if spdx.get("spdxVersion") != "SPDX-2.3" or spdx.get("dataLicense") != "CC0-1.0":
        print("Invalid SPDX header", file=sys.stderr)
        return 1
    for pkg in spdx.get("packages", []):
        lic = pkg.get("licenseConcluded", "")
        if not lic or lic in ("NOASSERTION", "NONE", "UNKNOWN"):
            print(f"SPDX package missing license: {pkg.get('name')}", file=sys.stderr)
            return 1

    if cdx.get("bomFormat") != "CycloneDX" or cdx.get("specVersion") != "1.5":
        print("Invalid CycloneDX header", file=sys.stderr)
        return 1
    for comp in cdx.get("components", []):
        lics = comp.get("licenses", [])
        if not lics or not lics[0].get("license", {}).get("id"):
            print(f"CycloneDX component missing license: {comp.get('name')}", file=sys.stderr)
            return 1

    files = list_sbom_files()
    deps = get_dependencies()
    proj_ver = detect_project_version()
    expected_spdx = build_spdx(files, deps, proj_ver)
    expected_cdx = build_cdx(files, deps, proj_ver)

    spdx_diff = first_dict_diff(spdx, expected_spdx)
    if spdx_diff:
        print(f"SPDX full-document verification failed: {spdx_diff}", file=sys.stderr)
        return 1

    cdx_diff = first_dict_diff(cdx, expected_cdx)
    if cdx_diff:
        print(f"CycloneDX full-document verification failed: {cdx_diff}", file=sys.stderr)
        return 1

    print(f"[SBOM GATE OK] SPDX-2.3 & CycloneDX-1.5 exact-match verified ({len(files)} file hashes, v{proj_ver}).")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    if args.verify:
        return verify()

    os.makedirs(os.path.join(ROOT, "sbom"), exist_ok=True)
    files = list_sbom_files()
    deps = get_dependencies()
    proj_ver = detect_project_version()
    with open(SPDX_PATH, "w", encoding="utf-8", newline="\n") as f:
        json.dump(build_spdx(files, deps, proj_ver), f, indent=2)
        f.write("\n")
    with open(CDX_PATH, "w", encoding="utf-8", newline="\n") as f:
        json.dump(build_cdx(files, deps, proj_ver), f, indent=2)
        f.write("\n")
    print(f"Generated {SPDX_PATH} and {CDX_PATH} ({len(files)} files, v{proj_ver}).")
    return verify()


if __name__ == "__main__":
    sys.exit(main())
