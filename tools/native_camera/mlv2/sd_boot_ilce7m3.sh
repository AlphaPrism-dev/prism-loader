#!/bin/sh
# ILCE-7M3 4.04 SD worker, started by mlv2_sd_boot_hook.so (built with MLV2_TARGET_ILCE6400A, which
# matches /usr/bin/im.elf) through /etc/ld.so.preload. The package builder pins the archive digest
# with "set -- <sha256>" right after this header (tools/research/package_mlv2_sd.py convention).
#
# Same contract as sd_boot_ilce6400a.sh up to the archive check: RAM-only stage on a tmpfs mounted
# at /tmp_bt (the a7 III rootfs directory is read-only and nothing else mounts it), wait for the card
# block device (/dev/mmca1, 250:11) and the im.elf menu libraries, mlv2_card_read.elf, SHA-256 check,
# card presence watch. Mod Loader v2's guard is not ported to 4.04 (E0805/E0806), so the archive
# carries one read-only diagnostic, "diag", which runs once under a timeout instead of
# "guard install". Nothing is written outside /tmp_bt; the card is only read.
set -eu
[ "$#" -eq 1 ] || exit 2
digest=$1
bb=/bin/busybox
stage=/tmp_bt/mlv2
reader=/setting/mlv2_card_read.elf
run_tmo() { "$bb" timeout 8 "$@"; }

if ! "$bb" grep -q ' /tmp_bt tmpfs rw[, ]' /proc/mounts; then
    "$bb" mount -t tmpfs -o size=4096k,mode=0700 tmpfs /tmp_bt 2>/dev/null || exit 0
fi
"$bb" grep -q ' /tmp_bt tmpfs rw[, ]' /proc/mounts || exit 0
umask 077
"$bb" mkdir "$stage" || exit 0
cleanup() {
    "$bb" rm -f "$stage/card.tar" "$stage/diag"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
exec > "$stage/receipt" 2>&1
echo "A7M3_SD_WORKER_START pid=$$"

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
    if [ "$remaining" -eq 0 ]; then echo A7M3_SD_NOT_READY; exit 0; fi
    remaining=$((remaining - 1))
    "$bb" sleep 1
done
echo "A7M3_SD_READY im_pid=$im_pid"

card_tries=20
while :; do
    rc=0
    run_tmo "$reader" || rc=$?
    if [ "$rc" -eq 0 ]; then break; fi
    if [ "$rc" -ne 3 ] || [ "$card_tries" -le 0 ]; then
        echo "A7M3_SD_PACKAGE_UNAVAILABLE rc=$rc"
        exit 0
    fi
    card_tries=$((card_tries - 1))
    "$bb" sleep 1
done
cd "$stage"
printf '%s  card.tar\n' "$digest" | "$bb" sha256sum -c -
"$bb" tar -xf card.tar diag
"$bb" rm -f card.tar
"$bb" chmod 700 diag
rc=0
run_tmo ./diag || rc=$?
"$bb" rm -f diag
echo "A7M3_SD_DIAG_RC=$rc"

present=1
while [ "$("$bb" cat "/proc/$im_pid/comm" 2>/dev/null || true)" = im.elf ]; do
    if run_tmo "$reader" --present; then
        if [ "$present" -eq 0 ]; then echo A7M3_SD_PACKAGE_BACK; present=1; fi
    elif [ "$present" -eq 1 ]; then
        echo A7M3_SD_PACKAGE_UNAVAILABLE
        present=0
    fi
    "$bb" sleep 2
done
echo A7M3_SD_WORKER_END
