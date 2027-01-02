#!/bin/bash
# Build Mod Loader v2 core.bin (and optionally shim/req) on macOS (Homebrew llvm@22 clang + lld@22).
# Usage: bash tools/native_camera/mlv2/build_macos.sh OUT_DIR [--target ilce_6400|ilce_6400a|a6100|a7c|a7c_203] [--core-only]
set -euo pipefail
cd "$(dirname "$0")/../../.."

usage() {
    echo "Usage: $0 OUT_DIR [--target ilce_6400|ilce_6400a|a6100|a7c|a7c_203] [--core-only] [--with-tests]"
}
if [[ ${1:-} == --help || ${1:-} == -h ]]; then usage; exit 0; fi
if [[ $# -eq 0 ]]; then usage >&2; exit 2; fi

OUT=$1
shift
TARGET="${MLV2_TARGET:-ilce_6400}"
CORE_ONLY=0
WITH_TESTS=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target) TARGET="${2:?missing value for --target}"; shift 2 ;;
        --target=*) TARGET="${1#*=}"; shift ;;
        --core-only) CORE_ONLY=1; shift ;;
        --with-tests) WITH_TESTS=1; shift ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

if [[ "$TARGET" == "a6400" ]]; then
    TARGET="ilce_6400"
elif [[ "$TARGET" == "ilce_6100" ]]; then
    TARGET="a6100"
elif [[ "$TARGET" == "ilce_7c" ]]; then
    TARGET="a7c"
elif [[ "$TARGET" == "ilce_7c_203" ]]; then
    TARGET="a7c_203"
fi

LLVM=/opt/homebrew/opt/llvm@22/bin
LLD=/opt/homebrew/opt/lld@22/bin
CC="$LLVM/clang"
LD="$LLD/ld.lld"
READELF="$LLVM/llvm-readelf"
OBJDUMP="$LLVM/llvm-objdump"
for tool in "$CC" "$LD" "$READELF" "$OBJDUMP"; do
    [[ -x "$tool" ]] || { echo "$tool not found (brew install llvm@22 lld@22)" >&2; exit 1; }
done
command -v python3 >/dev/null || { echo "python3 not found" >&2; exit 1; }

D=tools/native_camera/mlv2
mkdir -p "$OUT"

common=(
    --target=thumbv7-linux-gnueabi
    -mthumb -mcpu=cortex-a5 -mfpu=vfpv4-d16 -mfloat-abi=softfp -mno-movt
    -Os -ffreestanding -fno-builtin -nostdlib
    -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-stack-protector
    -fomit-frame-pointer -Wall -Wextra -Werror -Wno-unused-parameter
)
target_defs=()
RELOC_EXTRA=()
if [[ "$TARGET" == "ilce_6400a" ]]; then
    target_defs=(-DMLV2_TARGET_ILCE6400A=1)
    SHIM_LD="$OUT/shim-target.ld"
    sed -e 's/0x05662800/0x05d76800/' -e 's/0x05663000/0x05d77000/' "$D/shim.ld" > "$SHIM_LD"
    sed -e 's/0x05662800/0x05d77800/' -e 's/0x05663000/0x05d78000/' "$D/shim.ld" > "$OUT/shim-reloc.ld"
    RELOC_SHIM=0x05d77800u
    RELOC_VIEW=0x12f56000u
elif [[ "$TARGET" == "a6100" ]]; then
    target_defs=(-DMLV2_TARGET_A6100=1)
    SHIM_LD="$D/shim.ld"
    sed -e 's/0x05662800/0x05663800/' -e 's/0x05663000/0x05664000/' "$D/shim.ld" > "$OUT/shim-reloc.ld"
    RELOC_SHIM=0x05663800u
    RELOC_VIEW=0x155f6000u
elif [[ "$TARGET" == "a7c" ]]; then
    target_defs=(-DMLV2_TARGET_A7C=1)
    SHIM_LD="$D/shim.ld"
    sed -e 's/0x05662800/0x05663800/' -e 's/0x05663000/0x05664000/' "$D/shim.ld" > "$OUT/shim-reloc.ld"
    RELOC_SHIM=0x05663800u
    RELOC_VIEW=0x155f6000u
elif [[ "$TARGET" == "a7c_203" ]]; then
    # ILCE-7C FW 2.03 (E0828): same body, shim cave and reference bases as a7c; only the
    # viewUnified2.so offsets moved (MLV2_TARGET_A7C_203).
    target_defs=(-DMLV2_TARGET_A7C_203=1)
    SHIM_LD="$D/shim.ld"
    sed -e 's/0x05662800/0x05663800/' -e 's/0x05663000/0x05664000/' "$D/shim.ld" > "$OUT/shim-reloc.ld"
    RELOC_SHIM=0x05663800u
    RELOC_VIEW=0x155f6000u
    RELOC_EXTRA=(-DMLV2_LIBOBJ_BASE=0x05e18000u)
elif [[ "$TARGET" == "ilce_7m3" ]]; then
    target_defs=(-DMLV2_TARGET_ILCE7M3=1 -mfpu=vfpv3-d16)
    SHIM_LD="$D/shim.ld"
    sed -e 's/0x05662800/0x05663800/' -e 's/0x05663000/0x05664000/' "$D/shim.ld" > "$OUT/shim-reloc.ld"
    RELOC_SHIM=0x05663800u
    RELOC_VIEW=0x155f6000u
elif [[ "$TARGET" == "ilce_6400" ]]; then
    SHIM_LD="$D/shim.ld"
    sed -e 's/0x05662800/0x05663800/' -e 's/0x05663000/0x05664000/' "$D/shim.ld" > "$OUT/shim-reloc.ld"
    RELOC_SHIM=0x05663800u
    RELOC_VIEW=0x155f6000u
else
    echo "Unsupported target: $TARGET" >&2
    exit 2
fi

"$CC" "${common[@]}" ${target_defs[@]+"${target_defs[@]}"} -fpie -fvisibility=hidden -c "$D/core.c" -o "$OUT/core.o"
if "$READELF" -rW "$OUT/core.o" | grep -E "R_ARM_(ABS32|GOT|TARGET1|PLT32|JUMP_SLOT|GLOB_DAT)"; then
    echo "core.o has absolute or GOT relocations; it would not be position-independent" >&2
    exit 1
fi
"$LD" --build-id=none -T "$D/core.ld" "$OUT/core.o" -o "$OUT/core.elf"
if "$OBJDUMP" -d "$OUT/core.elf" | grep -qE "<(memcpy|memset|__aeabi_[a-z]*div[a-z]*)>"; then
    echo "Unexpected runtime helper in $OUT/core.elf" >&2
    exit 1
fi

if [[ "$CORE_ONLY" -eq 1 ]]; then
    python3 - "$OUT/core.elf" "$OUT/core.bin" <<'PY'
import hashlib, json, struct, sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
from tools.research.pack_mod import extract_elf_text, fnv1a_32

core_elf = Path(sys.argv[1]).read_bytes()
_, core, syms = extract_elf_text(core_elf, expected_code_addr=0)
init = syms.get("core_init", 0)
if init != 1 or len(core) > 64 * 1024:
    raise SystemExit(f"core_init must be Thumb entry at offset 0 (got {init:#x}); size {len(core)}")
core_bin = struct.pack("<5I", 0x52434C4D, 2, len(core), fnv1a_32(core), init) + core
Path(sys.argv[2]).write_bytes(core_bin)
print(json.dumps({
    "core": {
        "bytes": len(core),
        "file_bytes": len(core_bin),
        "fnv1a_32": hex(fnv1a_32(core)),
        "sha256": hashlib.sha256(core_bin).hexdigest(),
    }
}, indent=2))
PY
    exit 0
fi

"$CC" "${common[@]}" ${target_defs[@]+"${target_defs[@]}"} -fno-pic -c "$D/shim.c" -o "$OUT/shim.o"
"$CC" "${common[@]}" ${target_defs[@]+"${target_defs[@]}"} -fno-pic -c "$D/mlv2_trampoline.S" -o "$OUT/tramp.o"
"$LD" --build-id=none -T "$SHIM_LD" "$OUT/shim.o" "$OUT/tramp.o" -o "$OUT/shim.elf"

"$CC" "${common[@]}" ${target_defs[@]+"${target_defs[@]}"} -fno-pic -DMLV2_SHIM_ADDR="$RELOC_SHIM" -DMLV2_VIEW_BASE="$RELOC_VIEW" \
    ${RELOC_EXTRA[@]+"${RELOC_EXTRA[@]}"} -c "$D/shim.c" -o "$OUT/shim-reloc.o"
"$CC" "${common[@]}" ${target_defs[@]+"${target_defs[@]}"} -fno-pic -DMLV2_SHIM_ADDR="$RELOC_SHIM" -DMLV2_VIEW_BASE="$RELOC_VIEW" \
    ${RELOC_EXTRA[@]+"${RELOC_EXTRA[@]}"} -c "$D/mlv2_trampoline.S" -o "$OUT/tramp-reloc.o"
"$LD" --build-id=none -T "$OUT/shim-reloc.ld" "$OUT/shim-reloc.o" "$OUT/tramp-reloc.o" -o "$OUT/shim-reloc.elf"

if "$OBJDUMP" -d "$OUT/shim.elf" | grep -qE "<(memcpy|memset|__aeabi_[a-z]*div[a-z]*)>"; then
    echo "Unexpected runtime helper in $OUT/shim.elf" >&2
    exit 1
fi
PY=python3
if [[ -x "./venv/bin/python" ]]; then
    PY="./venv/bin/python"
fi
"$PY" tools/native_camera/mlv2/package.py "$OUT" --target "$TARGET"

if [[ "$TARGET" == "ilce_7m3" ]]; then
    "$CC" "${common[@]}" ${target_defs[@]+"${target_defs[@]}"} -fpie -fvisibility=hidden -c "$D/hello_mod.c" -o "$OUT/hello_mod.o"
    "$LD" --build-id=none -T "$D/mod_v2.ld" "$OUT/hello_mod.o" -o "$OUT/hello_mod.elf"
    "$PY" -m tools.research.pack_mod_v2 --elf "$OUT/hello_mod.elf" --name "Hello A7M3" \
        --on hello_life --off hello_life --out "$OUT/HelloA7M3.mod" > /dev/null
    "$PY" -m tools.research.pack_mod_v2 --elf "$OUT/hello_mod.elf" --name "Hello Action" --action \
        --on hello_action --off hello_action --out "$OUT/HelloAction.mod" > /dev/null
    "$PY" -m tools.research.pack_mod_v2 --elf "$OUT/hello_mod.elf" --name "Hello Options" \
        --on hello_opts --off hello_opts --bss 8 --submenu-bss-off 0 --submenu-cfg hello_opts_cfg \
        --submenu-item "Greeting:0:Hi|Hello|Hey" --submenu-item "Repeat:1:1x|2x|3x" \
        --out "$OUT/HelloOptions.mod" > /dev/null
    # No address column: offsets such as "d18:" would otherwise read as register d18.
    for f in "$OUT/shim.elf" "$OUT/core.elf" "$OUT/hello_mod.elf"; do
        dis=$("$OBJDUMP" -d --no-addresses --no-show-raw-insn "$f")
        if grep -E $'\t(vld[1-4]|vst[1-4]|vdup|vmov\\.i|vorr|veor|vadd\\.i)|[[:space:],{]q[0-9]+|[[:space:],{]d(1[6-9]|2[0-9]|3[01])\\b' <<< "$dis"; then
            echo "NEON instruction in $f" >&2
            exit 1
        fi
    done
fi

if [[ "$WITH_TESTS" -eq 1 ]]; then
    ZIG="${ZIG_CC:-/opt/homebrew/bin/zig}"
    if [[ ! -x "$ZIG" ]]; then
        ZIG="$(command -v zig || true)"
    fi
    if [[ -n "$ZIG" && -x "$ZIG" ]]; then
        "$ZIG" cc -target arm-linux-musleabi -mcpu=cortex_a5 -Os -static -Wall -Wextra -Werror \
            ${target_defs[@]+"${target_defs[@]}"} "$D/mlv2_guard.c" -o "$OUT/mlv2_guard_arm"
    else
        echo "Warning: zig not found; skipping mlv2_guard_arm build" >&2
    fi
    "$CC" "${common[@]}" -fpie -fvisibility=hidden -c "$D/test_mod.c" -o "$OUT/test_mod.o"
    "$LD" --build-id=none -T "$D/mod_v2.ld" "$OUT/test_mod.o" -o "$OUT/test_mod.elf"
    "$PY" -m tools.research.pack_mod_v2 --elf "$OUT/test_mod.elf" --name "Test Mod" --on t_life --off t_life \
        --hook 0x33000100:2de9f04788b04ff014080122:t_hook --out "$OUT/TestMod.mod" > /dev/null
    "$PY" -m tools.research.pack_mod_v2 --elf "$OUT/test_mod.elf" --name "USB Streaming Test" --on t_life --off t_life \
        --action --out "$OUT/ActionTest.mod" > /dev/null
    "$PY" -m tools.research.pack_mod_v2 --elf "$OUT/test_mod.elf" --name "Submenu Test" --on t_life --off t_life \
        --bss 16 --submenu-bss-off 4 --submenu-cfg t_cfg \
        --hook 0x33000100:2de9f04788b04ff014080122:t_hook \
        --submenu-item "Binning Mode:0:2x2 Bayer|2x2 Mono|Sensor Only" \
        --submenu-item "Photon Gain:0:+2 EV (4x)|+1 EV (2x)|+0 EV (1x)" \
        --submenu-item "Spatial Kernel:1:Binomial|Box Sum" \
        --submenu-item "ARW Output:0:16-bit Uncomp|14-bit cRAW" \
        --submenu-item "FD Conv Gain:0:Force HCG|Stock Auto|Force LCG" \
        --out "$OUT/SubmenuTest.mod" > /dev/null
fi
