#!/usr/bin/env python3
"""Generate and validate SPDX 2.3 and CycloneDX 1.5 SBOMs for Ugarit-Framwork."""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPDX_PATH = os.path.join(ROOT, "sbom", "ugarit-framework.spdx.json")
CDX_PATH = os.path.join(ROOT, "sbom", "ugarit-framework.cdx.json")

def detect_openssl_version() -> str:
    for exe in (shutil.which("openssl"), r"C:\msys64\clang64\bin\openssl.exe", "/usr/bin/openssl"):
        if exe and os.path.isfile(exe):
            try:
                out = subprocess.check_output([exe, "version"], text=True, stderr=subprocess.DEVNULL).strip()
                m = re.search(r"OpenSSL\s+([0-9]+\.[0-9]+\.[0-9]+[a-z]?)", out)
                if m:
                    return m.group(1)
            except Exception:
                pass
    return "4.1.1"

def get_dependencies() -> list[dict]:
    return [
        {
            "id": "openssl",
            "name": "OpenSSL",
            "version": detect_openssl_version(),
            "license": "Apache-2.0",
            "scope": "required",
            "description": "TLS 1.3, EVP SHA-256, HMAC-SHA-256, HKDF-SHA-256, PBKDF2-HMAC-SHA-256, AES-256-GCM, CSPRNG",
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

def sha256_lf(rel_path: str) -> str:
    data = open(os.path.join(ROOT, rel_path), "rb").read().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()

def build_spdx(sources: list[str], deps: list[dict]) -> dict:
    packages = [
        {
            "SPDXID": "SPDXRef-Package-Ugarit-Framwork",
            "name": "Ugarit-Framwork",
            "versionInfo": "1.0.2",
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
    for rel in sources:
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
        "name": "Ugarit-Framwork-1.0.2-SBOM",
        "documentNamespace": "https://ugarit-db.org/spdx/ugarit-framework-1.0.2",
        "creationInfo": {
            "created": "2026-12-11T10:30:00Z",
            "creators": ["Tool: scripts/generate_sbom.py"],
            "licenseListVersion": "3.24",
        },
        "packages": packages,
        "files": spdx_files,
        "relationships": relationships,
    }

def build_cdx(sources: list[str], deps: list[dict]) -> dict:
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
    for rel in sources:
        components.append({
            "type": "file",
            "bom-ref": f"file:{rel}",
            "name": rel,
            "version": "1.0.2",
            "hashes": [{"alg": "SHA-256", "content": sha256_lf(rel)}],
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:7b4e1e20-6f9c-4c3b-9b85-100000000003",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-11T10:30:00Z",
            "component": {
                "type": "library",
                "bom-ref": "pkg:ugarit/ugarit-framework@1.0.2",
                "name": "Ugarit-Framwork",
                "version": "1.0.2",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
        },
        "components": components,
    }

def verify() -> int:
    sources = list_library_sources()
    if not os.path.isfile(SPDX_PATH) or not os.path.isfile(CDX_PATH):
        print("SBOM files missing; run scripts/generate_sbom.py", file=sys.stderr)
        return 1

    spdx = json.load(open(SPDX_PATH, "r", encoding="utf-8"))
    cdx = json.load(open(CDX_PATH, "r", encoding="utf-8"))

    if spdx.get("spdxVersion") != "SPDX-2.3" or spdx.get("dataLicense") != "CC0-1.0":
        print("Invalid SPDX header", file=sys.stderr)
        return 1
    for pkg in spdx.get("packages", []):
        lic = pkg.get("licenseConcluded", "")
        if not lic or lic in ("NOASSERTION", "NONE", "UNKNOWN"):
            print(f"SPDX package missing license: {pkg.get('name')}", file=sys.stderr)
            return 1

    expected_hashes = {rel: sha256_lf(rel) for rel in sources}

    spdx_file_hashes = {}
    for f in spdx.get("files", []):
        fn = f.get("fileName", "")
        cks = f.get("checksums", [])
        sha = next((c.get("checksumValue") for c in cks if c.get("algorithm") == "SHA256"), "")
        spdx_file_hashes[fn] = sha

    if set(spdx_file_hashes.keys()) != set(expected_hashes.keys()):
        print("SPDX file list mismatch against working tree", file=sys.stderr)
        return 1
    for rel, exp_sha in expected_hashes.items():
        if spdx_file_hashes.get(rel) != exp_sha:
            print(f"SPDX SHA-256 mismatch for {rel}: expected {exp_sha}, got {spdx_file_hashes.get(rel)}", file=sys.stderr)
            return 1

    if cdx.get("bomFormat") != "CycloneDX" or cdx.get("specVersion") != "1.5":
        print("Invalid CycloneDX header", file=sys.stderr)
        return 1
    cdx_file_hashes = {}
    for comp in cdx.get("components", []):
        lics = comp.get("licenses", [])
        if not lics or not lics[0].get("license", {}).get("id"):
            print(f"CycloneDX component missing license: {comp.get('name')}", file=sys.stderr)
            return 1
        if comp.get("type") == "file":
            hashes = comp.get("hashes", [])
            sha = next((h.get("content") for h in hashes if h.get("alg") == "SHA-256"), "")
            cdx_file_hashes[comp.get("name", "")] = sha

    if set(cdx_file_hashes.keys()) != set(expected_hashes.keys()):
        print("CycloneDX file list mismatch against working tree", file=sys.stderr)
        return 1
    for rel, exp_sha in expected_hashes.items():
        if cdx_file_hashes.get(rel) != exp_sha:
            print(f"CycloneDX SHA-256 mismatch for {rel}: expected {exp_sha}, got {cdx_file_hashes.get(rel)}", file=sys.stderr)
            return 1

    print(f"[SBOM GATE OK] SPDX-2.3 & CycloneDX-1.5 verified ({len(sources)} source hashes matched).")
    return 0

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    if args.verify:
        return verify()

    os.makedirs(os.path.join(ROOT, "sbom"), exist_ok=True)
    sources = list_library_sources()
    deps = get_dependencies()
    with open(SPDX_PATH, "w", encoding="utf-8", newline="\n") as f:
        json.dump(build_spdx(sources, deps), f, indent=2)
        f.write("\n")
    with open(CDX_PATH, "w", encoding="utf-8", newline="\n") as f:
        json.dump(build_cdx(sources, deps), f, indent=2)
        f.write("\n")
    print(f"Generated {SPDX_PATH} and {CDX_PATH} ({len(sources)} source files).")
    return verify()

if __name__ == "__main__":
    sys.exit(main())
