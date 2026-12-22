#!/bin/sh
# Builds native/pdq.c into src/scan/pdqBinary.ts. Needs clang and wasm-ld (LLVM 18).
set -eu
cd "$(dirname "$0")/.."
wasm=$(mktemp)
trap 'rm -f "$wasm"' EXIT
clang --target=wasm32 -O3 -msimd128 -ffp-contract=off -nostdlib -fno-builtin \
  -Wall -Wextra -Werror -Wl,--no-entry -Wl,--strip-all -o "$wasm" native/pdq.c
source=$(sha256sum native/pdq.c | cut -d' ' -f1)
{
  echo "// Written by scripts/build-pdq.sh from native/pdq.c. Do not edit."
  echo "export const PDQ_SOURCE_SHA256 ="
  echo "  \"$source\";"
  echo "export const PDQ_WASM ="
  echo "  \"$(base64 -w0 "$wasm")\";"
} > src/scan/pdqBinary.ts
