#!/bin/sh
# ILCE-7M3 4.04 USB-to-RAM one-shot launcher for Mod Loader v2.
#
# Same volatile RAM-only contract as ram_launch_ilce7m3.sh, but receives MLV2.TAR
# chunks (p000..pNNN + usb_ready) directly in /tmp_bt/mlv2 over Jiritsu SET_FILE2
# instead of reading an SD block device. Zero SD reads, zero extra NAND writes.
#
# The package builder pins the archive digest with "set -- <sha256>" right after
# this header comment block.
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
    "$bb" rm -f "$stage/card.tar" "$stage/usb_ready" "$stage"/p[0-9][0-9][0-9] \
        "$stage/guard" "$stage/mlv2.req" "$stage/check.log" "$stage"/*.mod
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
    if im_pid=$(find_im_pid) &&
        "$bb" grep -q '/libtestcmd\.so$' "/proc/$im_pid/maps" &&
        "$bb" grep -q '/viewUnified2\.so$' "/proc/$im_pid/maps"; then
        break
    fi
    if [ "$remaining" -eq 0 ]; then echo A7M3_RAM_NOT_READY; exit 0; fi
    remaining=$((remaining - 1))
    "$bb" sleep 1
done
echo "A7M3_RAM_READY im_pid=$im_pid"

echo "A7M3_RAM_USB_WAIT"
usb_tries=60
while [ ! -f "$stage/usb_ready" ]; do
    if [ "$usb_tries" -le 0 ]; then
        echo "A7M3_RAM_USB_TIMEOUT"
        exit 0
    fi
    usb_tries=$((usb_tries - 1))
    "$bb" sleep 1
done

cd "$stage"
"$bb" cat p[0-9][0-9][0-9] > card.tar
"$bb" rm -f p[0-9][0-9][0-9] usb_ready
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
    echo A7M3_RAM_USB_DONE
else
    echo A7M3_RAM_PERSISTENT_CHANGED
    : > sd-disabled
    echo A7M3_RAM_LOCKED
    exit 1
fi
trap - EXIT
