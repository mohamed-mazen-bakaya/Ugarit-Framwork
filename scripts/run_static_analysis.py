#!/usr/bin/env python3
"""Run open-source static analysis (Clang Static Analyzer, clang-tidy, and cppcheck)."""
import argparse
import glob
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INCLUDE_DIR = os.path.join(ROOT, "include")

def find_compiler(names, fallback_paths):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    for p in fallback_paths:
        if os.path.isfile(p):
            return p
    return None

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--require-all-tools", action="store_true",
                    help="Fail if clang-tidy or cppcheck is missing")
    args = ap.parse_args()

    clang = find_compiler(
        ["clang", "clang-19", "clang-18"],
        [r"C:\msys64\clang64\bin\clang.exe", "/usr/bin/clang", "/usr/bin/clang-19", "/usr/bin/clang-18"],
    )
    clangxx = find_compiler(
        ["clang++", "clang++-19", "clang++-18"],
        [r"C:\msys64\clang64\bin\clang++.exe", "/usr/bin/clang++", "/usr/bin/clang++-19", "/usr/bin/clang++-18"],
    )
    if not clang or not clangxx:
        print("ERROR: clang / clang++ not found for Clang Static Analyzer", file=sys.stderr)
        return 1

    c_files = sorted(glob.glob(os.path.join(ROOT, "src", "c", "*.c")))
    cpp_files = sorted(glob.glob(os.path.join(ROOT, "src", "cpp", "*.cpp")))

    total_findings = 0
    for f in c_files:
        cmd = [
            clang, "--analyze", "-Xanalyzer", "-analyzer-output=text",
            "-std=c23", "-DUGARIT_EDITION_ENTERPRISE=1",
            "-I", INCLUDE_DIR,
            "-Wall", "-Wextra", "-Wpedantic", f,
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        out = (r.stdout + r.stderr).strip()
        if r.returncode != 0 or "warning:" in out or "error:" in out:
            print(f"[ANALYZER FAIL] {os.path.relpath(f, ROOT)}:\n{out}")
            total_findings += 1
        else:
            print(f"[ANALYZER OK] {os.path.relpath(f, ROOT)}")

    for f in cpp_files:
        cmd = [
            clangxx, "--analyze", "-Xanalyzer", "-analyzer-output=text",
            "-std=c++20", "-DUGARIT_EDITION_ENTERPRISE=1",
            "-I", INCLUDE_DIR,
            "-Wall", "-Wextra", "-Wpedantic", f,
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        out = (r.stdout + r.stderr).strip()
        if r.returncode != 0 or "warning:" in out or "error:" in out:
            print(f"[ANALYZER FAIL] {os.path.relpath(f, ROOT)}:\n{out}")
            total_findings += 1
        else:
            print(f"[ANALYZER OK] {os.path.relpath(f, ROOT)}")

    for p in glob.glob(os.path.join(ROOT, "*.plist")):
        os.remove(p)

    clang_tidy = shutil.which("clang-tidy")
    if clang_tidy:
        tidy_failures = 0
        for f in cpp_files:
            cmd = [
                clang_tidy, f, "--",
                "-std=c++20", "-DUGARIT_EDITION_ENTERPRISE=1", "-I", INCLUDE_DIR,
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode != 0:
                print(f"[CLANG-TIDY FAIL] {os.path.relpath(f, ROOT)}:\n{r.stdout}\n{r.stderr}")
                total_findings += 1
                tidy_failures += 1
        if tidy_failures == 0:
            print(f"[CLANG-TIDY OK] checked {len(cpp_files)} C++ files")
    elif args.require_all_tools:
        print("ERROR: clang-tidy missing under --require-all-tools", file=sys.stderr)
        return 1
    else:
        print("[OPTIONAL] clang-tidy not installed on this host (CI Linux job runs it)")

    cppcheck = shutil.which("cppcheck")
    if cppcheck:
        c_cmd = [
            cppcheck, "--std=c23", "-D__STDC_VERSION__=202311L",
            "--max-configs=1", "--enable=warning,performance,portability",
            "--suppress=autoVariables", "--suppress=normalCheckLevelMaxBranches",
            "--suppress=toomanyconfigs", "-j4", "--error-exitcode=1",
            "-I", INCLUDE_DIR, *c_files,
        ]
        rc = subprocess.run(c_cmd, capture_output=True, text=True)
        if rc.returncode != 0:
            print(f"[CPPCHECK C FAIL]\n{rc.stdout}\n{rc.stderr}")
            total_findings += 1

        cpp_cmd = [
            cppcheck, "--std=c++20", "--max-configs=1",
            "--enable=warning,performance,portability",
            "--suppress=autoVariables", "--suppress=normalCheckLevelMaxBranches",
            "--suppress=toomanyconfigs", "-j4", "--error-exitcode=1",
            "-I", INCLUDE_DIR, *cpp_files,
        ]
        rcpp = subprocess.run(cpp_cmd, capture_output=True, text=True)
        if rcpp.returncode != 0:
            print(f"[CPPCHECK C++ FAIL]\n{rcpp.stdout}\n{rcpp.stderr}")
            total_findings += 1

        if rc.returncode == 0 and rcpp.returncode == 0:
            print("[CPPCHECK OK] 0 findings")
    elif args.require_all_tools:
        print("ERROR: cppcheck missing under --require-all-tools", file=sys.stderr)
        return 1
    else:
        print("[OPTIONAL] cppcheck not installed on this host (CI Linux job runs it)")

    if total_findings > 0:
        print(f"Static analysis failed with {total_findings} file/tool error(s).", file=sys.stderr)
        return 1
    print(f"Static analysis passed cleanly across {len(c_files) + len(cpp_files)} files (0 findings).")
    return 0

if __name__ == "__main__":
    sys.exit(main())
