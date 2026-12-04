#!/bin/sh
# ILCE-7RM4A 1.13 SD worker, started by mlv2_sd_boot_hook.so (built with MLV2_TARGET_ILCE7RM4A, which
# matches /usr/bin/im.elf) through /etc/ld.so.preload. The package builder pins the archive digest
# with "set -- <sha256>" right after this header (tools/research/package_mlv2_sd.py convention).
#
# The ILCE-7M3 worker (sd_boot_ilce7m3.sh, E0806, E0807) with this body's markers (E0828): on 1.13 too
# /tmp_bt is a read-only rootfs directory, so the worker mounts its own RAM-only tmpfs there; slot 1's
# card is the static node /dev/mmca1 (250:11); BusyBox 1.34.1 has every applet used here. It reads
# MLV2.TAR with mlv2_card_read.elf, checks the pinned SHA-256, refuses member names that are not plain
# file names, runs "guard check" (must report a stock im.elf) and then "guard install" for the
# ILCE-7RM4A Mod Loader v2 (shim + core.bin + .mod files under /tmp_bt). Card removal sets sd-disabled
# (the core switches mods OFF and restores the stock menu); a validated card brings it back. Nothing is
# written outside /tmp_bt and im.elf's memory; the card is only read.
set -eu
[ "$#" -eq 1 ] || exit 2
digest=$1
bb=/bin/busybox
stage=/tmp_bt/mlv2
mods=/tmp_bt/mods
reader=/setting/mlv2_card_read.elf
run_tmo() { "$bb" timeout 8 "$@"; }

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
            "$bb" rmdir "$mods" 2>/dev/null || true
        fi
        "$bb" rm -f "$stage/core.bin" "$stage/sd-managed"
    fi
    "$bb" rm -f "$stage/card.tar" "$stage/guard" "$stage/mlv2.req" "$stage/check.log" "$stage"/*.mod
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
exec > "$stage/receipt" 2>&1
echo "A7RM4A_SD_WORKER_START pid=$$"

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
    if [ -b /dev/mmca1 ] && im_pid=$(find_im_pid) &&
        "$bb" grep -q '/libtestcmd\.so$' "/proc/$im_pid/maps" &&
        "$bb" grep -q '/viewUnified2\.so$' "/proc/$im_pid/maps"; then
        break
    fi
    if [ "$remaining" -eq 0 ]; then echo A7RM4A_SD_NOT_READY; exit 0; fi
    remaining=$((remaining - 1))
    "$bb" sleep 1
done
echo "A7RM4A_SD_READY im_pid=$im_pid"

# /dev/mmca1 is a static node: it exists before the card and open() fails (ENXIO, reader rc=3) until
# the firmware has brought the card up, which can take tens of seconds after im.elf starts (E0807).
card_tries=120
while :; do
    rc=0
    run_tmo "$reader" || rc=$?
    if [ "$rc" -eq 0 ]; then break; fi
    if [ "$rc" -ne 3 ] || [ "$card_tries" -le 0 ]; then
        echo "A7RM4A_SD_PACKAGE_UNAVAILABLE rc=$rc"
        exit 0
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
            case "$member" in */*|.*) echo "A7RM4A_SD_BAD_MEMBER $member"; exit 1 ;; esac ;;
        *) echo "A7RM4A_SD_BAD_MEMBER $member"; exit 1 ;;
    esac
done
"$bb" tar -xf card.tar
"$bb" rm -f card.tar
"$bb" chmod 700 guard
rc=0
./guard check mlv2.req > check.log || rc=$?
"$bb" cat check.log
if [ "$rc" -ne 0 ] || ! "$bb" grep -q '^STATE hooks=stock v1_build=-1 shim=zero$' check.log; then
    echo "A7RM4A_SD_GUARD_REFUSED rc=$rc"
    exit 1
fi
"$bb" rm -f check.log
if [ ! -d "$mods" ]; then
    "$bb" mkdir "$mods"
    owns_mods=1
fi
for item in *.mod; do
    [ -f "$item" ] || continue
    "$bb" mv -f "$item" "$mods/$item"
done
run_tmo "$reader" --present
: > sd-managed
guard_started=1
./guard install mlv2.req
"$bb" rm -f guard mlv2.req
echo A7RM4A_SD_INSTALLED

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
        # Wait for the core to finish OFF and retire the Mods root; a quick reinsertion must not
        # cancel a pending disable.
        if [ -e sd-stopped ] && validate_returned_card; then
            "$bb" rm -f sd-stopped sd-disabled
            echo A7RM4A_SD_REACTIVATED
        fi
    elif ! run_tmo "$reader" --present; then
        "$bb" rm -f sd-stopped
        : > sd-disabled
        echo A7RM4A_SD_PACKAGE_UNAVAILABLE
    fi
    "$bb" sleep 2
done
echo A7RM4A_SD_WORKER_END
