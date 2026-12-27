#!/bin/sh
# Runs the test of the key devices with SoftHSM2 instead of the mock module.
# Usage: test_softhsm.sh <c3_pkcs11_test> <libsofthsm2.so>
set -eu
folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
mkdir "$folder/tokens"
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$folder/tokens" > "$folder/softhsm2.conf"
export SOFTHSM2_CONF="$folder/softhsm2.conf"
softhsm2-util --init-token --free --label ugarit-hsm --so-pin 12345678 --pin 123456
key() { # Label and id
    head -c 32 /dev/urandom > "$folder/key"
    softhsm2-util --import "$folder/key" --aes --token ugarit-hsm --label "$1" --id "$2" --pin 123456
}
key ugarit-kek 0102
key dup-kek 0201
key dup-kek 0202
"$1" "$2"
