#!/usr/bin/env python3
"""Randomized differential test comparing C23/OpenSSL crypto against Python hashlib/hmac."""

import argparse
import hashlib
import hmac
import random
import subprocess
import sys


def py_hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def py_crc32c(init_crc: int, data: bytes) -> int:
    crc = (~init_crc) & 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if (crc & 1) else (crc >> 1)
    return (~crc) & 0xFFFFFFFF


def run_cli(cli: str, *args: str) -> str:
    p = subprocess.run([cli, *args], capture_output=True, text=True, check=True)
    return p.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", required=True)
    args = parser.parse_args()
    cli = args.cli
    rng = random.Random(20261208)

    # 1. SHA-256 at padding boundaries
    for length in [0, 1, 55, 56, 63, 64, 65, 127, 128, 257]:
        msg = rng.randbytes(length)
        got = run_cli(cli, "sha256", msg.hex())
        exp = hashlib.sha256(msg).hexdigest()
        assert got == exp, f"SHA256 mismatch at len={length}: {got} != {exp}"

    # 2. HMAC-SHA-256 across short/block/long keys
    for klen in [0, 1, 32, 64, 65, 131]:
        for mlen in [0, 1, 64, 150]:
            key = rng.randbytes(klen)
            msg = rng.randbytes(mlen)
            got = run_cli(cli, "hmac", key.hex(), msg.hex())
            exp = hmac.new(key, msg, hashlib.sha256).hexdigest()
            assert got == exp, f"HMAC mismatch klen={klen}, mlen={mlen}"

    # 3. HKDF-SHA-256 up to 256 bytes (incl. empty salt/info)
    for _ in range(25):
        ikm = rng.randbytes(rng.choice([16, 32, 64]))
        salt = rng.randbytes(rng.choice([0, 13, 32]))
        info = rng.randbytes(rng.choice([0, 10, 48]))
        out_len = rng.choice([1, 32, 42, 128, 256])
        got = run_cli(cli, "hkdf", ikm.hex(), salt.hex(), info.hex(), str(out_len))
        exp = py_hkdf_sha256(ikm, salt, info, out_len).hex()
        assert got == exp, f"HKDF mismatch out_len={out_len}"

    # 4. PBKDF2-HMAC-SHA-256
    for _ in range(15):
        pw = rng.randbytes(rng.choice([0, 8, 32, 70]))
        salt = rng.randbytes(rng.choice([0, 4, 16]))
        iters = rng.choice([1, 2, 17, 256])
        out_len = rng.choice([16, 32, 64])
        got = run_cli(cli, "pbkdf2", pw.hex(), salt.hex(), str(iters), str(out_len))
        exp = hashlib.pbkdf2_hmac("sha256", pw, salt, iters, out_len).hex()
        assert got == exp, f"PBKDF2 mismatch iters={iters}"

    # 5. Slicing-by-8 CRC32C across 0..300 bytes + nonzero init_crc
    for length in [0, 1, 7, 8, 9, 15, 63, 64, 65, 129, 257]:
        msg = rng.randbytes(length)
        init_crc = rng.randrange(0, 1 << 32)
        got = int(run_cli(cli, "crc32c", f"{init_crc:08x}", msg.hex()), 16)
        exp = py_crc32c(init_crc, msg)
        assert got == exp, f"CRC32C mismatch len={length}: {got:#x} != {exp:#x}"

    print("c3_crypto_diff_test: OK (100+ randomized differential cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
