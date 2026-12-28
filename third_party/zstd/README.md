# Zstandard 1.6.0

The folders `common`, `compress` and `decompress` of the library, without changes, from
https://github.com/meta/zstd/releases/download/v1.6.0/zstd-1.6.0.tar.gz
(SHA-256 `2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8`).

Left out: `huf_decompress_amd64.S` (the build sets `ZSTD_DISABLE_ASM`) and the parts for old formats, dictionaries and DLLs.
The licence is BSD, see `LICENSE`.
