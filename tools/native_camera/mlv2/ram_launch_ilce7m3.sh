#!/bin/sh
# ILCE-7M3 4.04 one-shot volatile launcher for Mod Loader v2 (camera: reaches READY; the Slot 1 card is
# /dev/mmcb1 on a real body, /dev/mmca1 in QEMU, and the reader tries both).
#
# Same runtime contract as sd_boot_ilce7m3.sh (E0806, E0807) minus every persistent part: there is no
# /etc/ld.so.preload hook and nothing under /setting. This script and the card reader live in a
# RAM-backed kit directory; the script refuses to run from anywhere else. On a camera the kit comes
# from ram_kit_ilce7m3.c: the libJit.so constructor mounts a tmpfs on /tmp_bt, writes both files to
# /tmp_bt/kit and runs this script (the 4.04 /tmp/jiritsu/ramdsk exists only inside SET_FIRM and
# cannot hold a kit, E0808). It mounts its own tmpfs at /tmp_bt if none is there, reads MLV2.TAR
# from the SD card with the kit's mlv2_card_read.elf, checks the pinned SHA-256, runs "guard check"
# (must report a stock im.elf), "guard install", and "guard check" again (must report the v2 hooks
# and the shim). The loader then exists only in im.elf's memory and in tmpfs; a cold restart returns
# the body to stock.
#
# Read-only verification: before anything is staged the script records the SHA-256 of
# /etc/ld.so.preload and a manifest of /setting (names, sizes, SHA-256), and refuses to continue if
# either already carries a Mod Loader install. After the install it records both again; a mismatch
# is reported as A7M3_RAM_PERSISTENT_CHANGED (the script itself never opens either for writing).
# Lock: on a mismatch the script creates sd-disabled and stops watching the card, so the core switches
# every mod OFF and the menu returns to the stock six tabs. On a camera the seventh "Mods" tab is
# therefore shown only when the install succeeded and the recorded persistent state did not change;
# the script writes no result file anywhere (no card, nflasha or /tmp write).
# Rollback: a failed install leaves the hooks stock (the guard verifies before it writes); after a
# successful install, card removal switches mods OFF and restores the stock menu, and a cold restart
# clears everything.
#
# The package builder pins the archive digest with "set -- <sha256>" right after this header
# (tools/research/package_mlv2_sd.py convention).
set -eu
[ "$#" -eq 1 ] || exit 2
digest=$1
bb=/bin/busybox
stage=/tmp_bt/mlv2
mods=/tmp_bt/mods
case "$0" in
    /*) self=$0 ;;
    *) exit 2 ;;
esac
kit=${self%/*}
reader=$kit/mlv2_card_read.elf
run_tmo() { "$bb" timeout 8 "$@"; }

# Filesystem type of the longest /proc/mounts entry that contains $1.
fs_type_of() {
    best=""
    best_type=""
    while read -r _dev mnt typ _rest; do
        case "$mnt" in
            /) prefix=/ ;;
            *) prefix=$mnt/ ;;
        esac
        case "$1/" in
            "$prefix"*)
                if [ "${#mnt}" -ge "${#best}" ]; then best=$mnt; best_type=$typ; fi ;;
        esac
    done < /proc/mounts
    printf '%s\n' "$best_type"
}

persistent_state() {
    if [ -f /etc/ld.so.preload ]; then
        set -- $("$bb" sha256sum /etc/ld.so.preload)
        printf 'preload=%s ' "$1"
    else
        printf 'preload=absent '
    fi
    set -- $(for f in /setting/* /setting/.[!.]*; do
        [ -f "$f" ] || continue
        set -- $("$bb" sha256sum "$f")
        printf '%s %s %s\n' "$f" "$("$bb" wc -c < "$f")" "$1"
    done | "$bb" sort | "$bb" sha256sum)
    printf 'setting_manifest=%s\n' "$1"
}

[ "$(fs_type_of "$kit")" = tmpfs ] || exit 3
[ -x "$reader" ] || exit 3
if ! "$bb" grep -q ' /tmp_bt tmpfs rw[, ]' /proc/mounts; then
    "$bb" mount -t tmpfs -o size=4096k,mode=0700 tmpfs /tmp_bt 2>/dev/null || exit 0
fi
"$bb" grep -q ' /tmp_bt tmpfs rw[, ]' /proc/mounts || exit 0
umask 077
"$bb" mkdir "$stage" || exit 0
owns_mods=0
guard_started=0
cleanup() {
    if [ "$guard_started" -eq 1 ]; then
        : > "$stage/sd-disabled"
    else
        if [ "$owns_mods" -eq 1 ]; then
            "$bb" rm -f "$mods"/*.mod
            "$bb" rm -rf "$mods/Color"
            "$bb" rmdir "$mods" 2>/dev/null || true
        fi
        "$bb" rm -f "$stage/core.bin" "$stage/sd-managed"
    fi
    "$bb" rm -f "$stage/card.tar" "$stage/guard" "$stage/mlv2.req" "$stage/check.log" "$stage"/*.mod
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
exec > "$stage/receipt" 2>&1
echo "A7M3_RAM_LAUNCH_START pid=$$ kit=$kit"

pre=$(persistent_state)
echo "A7M3_RAM_PRE $pre"
if [ -f /etc/ld.so.preload ] && "$bb" grep -q mlv2 /etc/ld.so.preload; then
    echo "A7M3_RAM_REFUSED persistent preload hook present"
    exit 1
fi
for f in /setting/mlv2_sd_boot_hook.so /setting/mlv2_sd_boot.sh /setting/mlv2_card_read.elf; do
    if [ -e "$f" ]; then echo "A7M3_RAM_REFUSED persistent file $f"; exit 1; fi
done

find_im_pid() {
    found=""
    for c in /proc/[0-9]*/comm; do
        name=$("$bb" cat "$c" 2>/dev/null) || continue
        [ "$name" = "im.elf" ] || continue
        p="${c#/proc/}"
        p="${p%/comm}"
        if [ -n "$found" ]; then return 1; fi
        found="$p"
    done
    [ -n "$found" ] || return 1
    printf '%s\n' "$found"
}

remaining=300
im_pid=""
while :; do
    if { [ -b /dev/mmca1 ] || [ -b /dev/mmcb1 ]; } && im_pid=$(find_im_pid) &&
        "$bb" grep -q '/libtestcmd\.so$' "/proc/$im_pid/maps" &&
        "$bb" grep -q '/viewUnified2\.so$' "/proc/$im_pid/maps"; then
        break
    fi
    if [ "$remaining" -eq 0 ]; then echo A7M3_RAM_NOT_READY; exit 0; fi
    remaining=$((remaining - 1))
    "$bb" sleep 1
done
echo "A7M3_RAM_READY im_pid=$im_pid"

card_tries=120
card_wait_logged=0
while :; do
    rc=0
    run_tmo "$reader" || rc=$?
    if [ "$rc" -eq 0 ]; then break; fi
    if [ "$card_tries" -le 0 ] || { [ "$rc" -ne 1 ] && [ "$rc" -ne 3 ] && [ "$rc" -ne 124 ]; }; then
        echo "A7M3_RAM_PACKAGE_UNAVAILABLE rc=$rc"
        echo "A7M3_RAM_CARD_WHY_LAST"
        run_tmo "$reader" --why 2>&1 || true
        echo "A7M3_RAM_CARD_MOUNTS"
        "$bb" grep -E 'mmc|/mnt|vfat|exfat|texfat|fuse' /proc/mounts 2>&1 || true
        "$bb" ls -la /dev/mmc* 2>&1 || true
        "$bb" cat /proc/partitions 2>&1 || true
        exit 0
    fi
    if [ "$card_wait_logged" -eq 0 ]; then
        echo "A7M3_RAM_CARD_WAIT rc=$rc"
        run_tmo "$reader" --why 2>&1 || true
        card_wait_logged=1
    fi
    card_tries=$((card_tries - 1))
    "$bb" sleep 1
done
cd "$stage"
printf '%s  card.tar\n' "$digest" | "$bb" sha256sum -c -
for member in $("$bb" tar -tf card.tar); do
    case "$member" in
        guard|mlv2.req|core.bin) ;;
        *.mod)
            case "$member" in */*|.*) echo "A7M3_RAM_BAD_MEMBER $member"; exit 1 ;; esac ;;
        *) echo "A7M3_RAM_BAD_MEMBER $member"; exit 1 ;;
    esac
done
"$bb" tar -xf card.tar
"$bb" rm -f card.tar
"$bb" chmod 700 guard
rc=0
./guard check mlv2.req > check.log || rc=$?
"$bb" cat check.log
if [ "$rc" -ne 0 ] || ! "$bb" grep -q '^STATE hooks=stock v1_build=-1 shim=zero$' check.log; then
    echo "A7M3_RAM_GUARD_REFUSED rc=$rc"
    exit 1
fi
if [ ! -d "$mods" ]; then
    "$bb" mkdir "$mods"
    owns_mods=1
fi
# Colour mods change the same colour pipeline: they go to the "Color" folder, where core.bin keeps at most
# one of them ON (enabling one switches the others OFF).
for item in *.mod; do
    [ -f "$item" ] || continue
    d=$mods
    case "$item" in Arrivederci.mod|FilmSims3D.mod|RecipeLab.mod) d=$mods/Color; "$bb" mkdir -p "$d" ;; esac
    "$bb" mv -f "$item" "$d/$item"
done
run_tmo "$reader" --present
: > sd-managed
guard_started=1
./guard install mlv2.req
rc=0
./guard check mlv2.req > check.log || rc=$?
"$bb" cat check.log
if [ "$rc" -ne 0 ] || ! "$bb" grep -q '^STATE hooks=v2 v1_build=-1 shim=shim$' check.log; then
    echo "A7M3_RAM_VERIFY_FAILED rc=$rc"
    exit 1
fi
"$bb" rm -f guard mlv2.req check.log
echo A7M3_RAM_INSTALLED
post=$(persistent_state)
echo "A7M3_RAM_POST $post"
if [ "$post" = "$pre" ]; then
    echo A7M3_RAM_PERSISTENT_UNCHANGED
else
    echo A7M3_RAM_PERSISTENT_CHANGED
    : > sd-disabled
    echo A7M3_RAM_LOCKED
    exit 1
fi

validate_returned_card() {
    "$bb" rm -f card.tar
    if run_tmo "$reader" &&
        printf '%s  card.tar\n' "$digest" | "$bb" sha256sum -c -; then
        "$bb" rm -f card.tar
        return 0
    fi
    "$bb" rm -f card.tar
    return 1
}

while [ "$("$bb" cat "/proc/$im_pid/comm" 2>/dev/null || true)" = im.elf ]; do
    if [ -e sd-disabled ]; then
        if [ -e sd-stopped ] && validate_returned_card; then
            "$bb" rm -f sd-stopped sd-disabled
            echo A7M3_RAM_REACTIVATED
        fi
    elif ! run_tmo "$reader" --present; then
        "$bb" rm -f sd-stopped
        : > sd-disabled
        echo A7M3_RAM_PACKAGE_UNAVAILABLE
    fi
    "$bb" sleep 2
done
echo A7M3_RAM_LAUNCH_END
