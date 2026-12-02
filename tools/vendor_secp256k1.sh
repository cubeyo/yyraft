#!/bin/bash
# Vendor the secp256k1 subset used by src/encryption.h into src/thirdparty/secp256k1.
#
# Provenance of the current copy:
#   upstream : bitcoin-core/secp256k1, tag v0.8.0
#   local    : $HOME/workspace/secp256k1 (a plain clone, no patches applied)
#   file set : the exact #include closure of src/secp256k1.c, computed with
#                gcc -M -I. -DENABLE_MODULE_RECOVERY=1 -DSECP256K1_WIDEMUL_INT128=1 src/secp256k1.c
#              plus the two precomputed table .c files and COPYING.
#   config   : only ENABLE_MODULE_RECOVERY has to be defined by the build; src/util.h
#              picks the field/scalar/int128 implementation itself from __SIZEOF_INT128__,
#              so there is no generated config header to keep in sync.
#
# What is deliberately NOT copied: tests.c, testrand*, testutil, unit_test.*, bench*,
# ctime_tests, examples, doc, sage, tools, asm/ (the optional x86_64/arm32 assembly),
# src/wycheproof/, and the modules we do not use (ecdh, extrakeys, schnorrsig, musig,
# ellswift, silentpayments). Also left out are the alternative backends that the chosen
# configuration never includes: field_10x26*, scalar_8x32*, scalar_low*, modinv32*,
# int128_struct*. Bringing those back is what making the copy portable to targets
# without __int128 would require.
#
# Size note: precomputed_ecmult.c alone is 2.4M of source and adds about 1.05M of object
# data. That is ECMULT_WINDOW_SIZE=15 (the upstream default); lowering it shrinks both.
#
# To re-run after checking out a different upstream tag: point SRC at the new clone, run
# the gcc -M line above again, update FILES below if the closure moved, then rebuild and
# run the encryption unit test, which is what proves the curve maths survived the copy
# (it derives the generator, cross verifies signatures against openssl, and exercises
# recovery).
set -euo pipefail

SRC="${SRC:-$HOME/workspace/secp256k1}"
DST="${DST:-$(cd "$(dirname "$0")/.." && pwd)/src/thirdparty/secp256k1}"

FILES="
include/secp256k1.h
include/secp256k1_recovery.h
include/secp256k1_preallocated.h
src/assumptions.h
src/checkmem.h
src/ecdsa.h
src/ecdsa_impl.h
src/eckey.h
src/eckey_impl.h
src/ecmult.h
src/ecmult_const.h
src/ecmult_const_impl.h
src/ecmult_gen.h
src/ecmult_gen_impl.h
src/ecmult_impl.h
src/field.h
src/field_5x52.h
src/field_5x52_impl.h
src/field_5x52_int128_impl.h
src/field_impl.h
src/group.h
src/group_impl.h
src/hash.h
src/hash_impl.h
src/hsort.h
src/hsort_impl.h
src/int128.h
src/int128_impl.h
src/int128_native.h
src/int128_native_impl.h
src/modinv64.h
src/modinv64_impl.h
src/precomputed_ecmult.h
src/precomputed_ecmult_gen.h
src/scalar.h
src/scalar_4x64.h
src/scalar_4x64_impl.h
src/scalar_impl.h
src/scratch.h
src/scratch_impl.h
src/selftest.h
src/util.h
src/util_local_visibility.h
src/modules/recovery/main_impl.h
src/secp256k1.c
src/precomputed_ecmult.c
src/precomputed_ecmult_gen.c
COPYING
"

if [ ! -d "$SRC" ]; then
    echo "upstream clone not found at $SRC (override with SRC=/path/to/secp256k1)" >&2
    exit 1
fi

cd "$SRC"
missing=0
for f in $FILES; do
    [ -f "$f" ] || { echo "MISSING in upstream: $f"; missing=1; }
done
[ "$missing" -eq 0 ] || { echo "adjust FILES for this upstream version and re-run" >&2; exit 1; }

for f in $FILES; do
    mkdir -p "$DST/$(dirname "$f")"
    cp -p "$f" "$DST/$f"
done

echo "vendored $(echo "$FILES" | wc -w) files into $DST ($(du -sh "$DST" | cut -f1))"
