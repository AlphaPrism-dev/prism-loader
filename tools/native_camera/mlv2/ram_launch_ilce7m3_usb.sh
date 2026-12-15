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
    set -- $(
        set --
        for f in /setting/* /setting/.[!.]*; do
            [ -f "$f" ] && set -- "$@" "$f"
        done
        if [ "$#" -gt 0 ]; then
            "$bb" sha256sum "$@" | "$bb" sort | "$bb" sha256sum
        else
            "$bb" sha256sum < /dev/null
        fi
    )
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
        echo "A7M3_RAM_VERIFY_FAILED cleanup"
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
usb_tries=180
while [ ! -f "$stage/usb_ready" ]; do
    if [ "$usb_tries" -le 0 ]; then
        echo "A7M3_RAM_USB_TIMEOUT"
        exit 0
    fi
    usb_tries=$((usb_tries - 1))
    "$bb" sleep 1
done

# ready_mode: optional archive encoding signalled in the usb_ready sentinel. The host writes "ok" for a
# plain tar (jiritsu_ram_install.py), so default to plain tar; only "tar.gz" selects the gunzip path.
# Without this assignment, `set -u` aborts at the card.tar.gz check below (E0901, physical 7RM4A).
ready_mode=$("$bb" cat "$stage/usb_ready" 2>/dev/null || true)
case "$ready_mode" in tar.gz) ;; *) ready_mode=tar ;; esac

mem_free_kib=""
buffers_kib=0
cached_kib=0
while read -r key val _rest; do
    case "$key" in
        MemFree:) mem_free_kib="$val" ;;
        Buffers:) buffers_kib="$val" ;;
        Cached:)  cached_kib="$val" ;;
    esac
done < /proc/meminfo
case "$mem_free_kib" in ""|*[!0-9]*) echo "A7M3_RAM_LOW_MEM memfree_kib=unknown"; exit 1 ;; esac
case "$buffers_kib" in ""|*[!0-9]*) buffers_kib=0 ;; esac
case "$cached_kib" in ""|*[!0-9]*) cached_kib=0 ;; esac
avail_kib=$((mem_free_kib + buffers_kib + cached_kib))
if [ "$avail_kib" -lt 8192 ]; then
    echo "A7M3_RAM_LOW_MEM free=$mem_free_kib buffers=$buffers_kib cached=$cached_kib avail=$avail_kib"
    exit 1
fi
echo "A7M3_RAM_MEMFREE free=$mem_free_kib buffers=$buffers_kib cached=$cached_kib avail=$avail_kib"
# Collapse the applet list to one line without relying on the `tr` applet (absent on the 7RM4A
# busybox; E0901): unquoted $() word-splitting turns the newlines into spaces.
bb_applets=$("$bb" --list 2>/dev/null || true)
echo "A7M3_RAM_BUSYBOX" $bb_applets

cd "$stage"
: > card.tar
for chunk in p[0-9][0-9][0-9]; do
    [ -f "$chunk" ] || continue
    "$bb" cat "$chunk" >> card.tar
    "$bb" rm -f "$chunk"
done
"$bb" rm -f usb_ready
if [ "$ready_mode" = "tar.gz" ] || [ -f card.tar.gz ]; then
    "$bb" gunzip -c card.tar > card.raw && "$bb" mv -f card.raw card.tar
fi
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
    case "$item" in Arrivederci.mod|FilmSims3D.mod|RecipeLab.mod|FilmSimulations.mod) d=$mods/Color; "$bb" mkdir -p "$d" ;; esac
    "$bb" mv -f "$item" "$d/$item"
done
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
    echo A7M3_RAM_USB_DONE
else
    echo A7M3_RAM_PERSISTENT_CHANGED
    : > sd-disabled
    echo A7M3_RAM_LOCKED
    exit 1
fi
trap - EXIT
echo "A7M3_RAM_WATCH_READY gzip=1"
install_mod_payload() {
    target=$1
    src_mode=$2
    src_file=${3:-}
    case "$target" in
        ""|*/*|.*|*[!A-Za-z0-9._-]*)
            echo "PUSH_ERR bad_name" > "$stage/push_res"
            return 1
            ;;
        *.mod.gz)
            out_name=${target%.gz}
            gz_ok=0
            if [ "$src_mode" = "chunks" ]; then
                if "$bb" cat "$stage"/u[0-9][0-9][0-9] | "$bb" gunzip -c > "$mods/.$out_name.part" 2>/dev/null; then
                    gz_ok=1
                fi
            else
                if "$bb" gunzip -c < "$src_file" > "$mods/.$out_name.part" 2>/dev/null; then
                    gz_ok=1
                fi
            fi
            if [ "$gz_ok" -eq 1 ] && [ -s "$mods/.$out_name.part" ]; then
                "$bb" mv -f "$mods/.$out_name.part" "$mods/$out_name"
                printf '%s\n' "$out_name" > "$stage/reload.tmp"
                "$bb" mv -f "$stage/reload.tmp" "$stage/reload"
                echo "PUSH_OK $out_name" > "$stage/push_res"
                return 0
            fi
            "$bb" rm -f "$mods/.$out_name.part"
            echo "PUSH_ERR empty" > "$stage/push_res"
            return 1
            ;;
        *.mod)
            if [ "$src_mode" = "chunks" ]; then
                "$bb" cat "$stage"/u[0-9][0-9][0-9] > "$mods/.$target.part" 2>/dev/null
            else
                "$bb" cp -f "$src_file" "$mods/.$target.part" 2>/dev/null
            fi
            if [ -s "$mods/.$target.part" ]; then
                "$bb" mv -f "$mods/.$target.part" "$mods/$target"
                printf '%s\n' "$target" > "$stage/reload.tmp"
                "$bb" mv -f "$stage/reload.tmp" "$stage/reload"
                echo "PUSH_OK $target" > "$stage/push_res"
                return 0
            fi
            "$bb" rm -f "$mods/.$target.part"
            echo "PUSH_ERR empty" > "$stage/push_res"
            return 1
            ;;
        core.bin)
            if [ "$src_mode" = "chunks" ]; then
                "$bb" cat "$stage"/u[0-9][0-9][0-9] > "$stage/.core.bin.part" 2>/dev/null
            else
                "$bb" cp -f "$src_file" "$stage/.core.bin.part" 2>/dev/null
            fi
            if [ -s "$stage/.core.bin.part" ]; then
                "$bb" mv -f "$stage/.core.bin.part" "$stage/core.bin"
                echo "PUSH_OK core.bin" > "$stage/push_res"
                return 0
            fi
            "$bb" rm -f "$stage/.core.bin.part"
            echo "PUSH_ERR empty" > "$stage/push_res"
            return 1
            ;;
        *)
            echo "PUSH_ERR not_mod" > "$stage/push_res"
            return 1
            ;;
    esac
}

wifi_pid=""
start_wifi_listener() {
    wport=$("$bb" cat "$stage/wifi_enable" 2>/dev/null)
    case "$wport" in ''|*[!0-9]*) wport=49152 ;; esac
    [ -n "$wport" ] || wport=49152
    (
        while [ -f "$stage/wifi_enable" ]; do
            "$bb" rm -f "$stage/wifi_rx"
            "$bb" nc -l -p "$wport" > "$stage/wifi_rx" 2>/dev/null || { "$bb" sleep 1; continue; }
            [ -s "$stage/wifi_rx" ] || continue
            {
                IFS= read -r wtarget || wtarget=""
                wtarget=${wtarget%$(printf '\r')}
                "$bb" cat > "$stage/wifi_body"
            } < "$stage/wifi_rx"
            case "$wtarget" in
                LCC_BANK)
                    "$bb" head -c 4096 "$stage/wifi_body" > "$stage/lcc_bank.bin" 2>/dev/null || true
                    [ -x "$stage/liro_cc_ctl" ] && "$stage/liro_cc_ctl" write-bank "$stage/lcc_bank.bin" > "$stage/lcc_last_reply" 2>&1 || true
                    ;;
                LCC_BYPASS)
                    [ -x "$stage/liro_cc_ctl" ] && "$stage/liro_cc_ctl" bypass > "$stage/lcc_last_reply" 2>&1 || true
                    ;;
                LCC_STAT*)
                    [ -x "$stage/liro_cc_ctl" ] && "$stage/liro_cc_ctl" read-telemetry > "$stage/lcc_last_reply" 2>&1 || true
                    set -- $wtarget
                    if [ -n "${2:-}" ] && [ -n "${3:-}" ]; then
                        "$bb" nc "$2" "$3" < "$stage/lcc_last_reply" >/dev/null 2>&1 || true
                    fi
                    ;;
                *)
                    install_mod_payload "$wtarget" file "$stage/wifi_body" >/dev/null 2>&1 || true
                    ;;
            esac
            "$bb" rm -f "$stage/wifi_rx" "$stage/wifi_body"
        done
    ) &
    wifi_pid=$!
}

run_usb_switch() {
    if ! "$bb" mkdir "$stage/usb_switch.lock" 2>/dev/null; then
        echo "USB_SWITCH_ERR busy" >> "$stage/usb_switch.log"
        return 1
    fi
    spec=$1
    set -- $spec
    mode=${1:-}
    delay=${2:-1}
    case "$mode" in
        a1|a2) ;;
        *) echo "USB_SWITCH_ERR bad_mode" > "$stage/usb_switch.log"; "$bb" rmdir "$stage/usb_switch.lock" 2>/dev/null || true; return 1 ;;
    esac
    case "$delay" in ''|*[!0-9]*) delay=1 ;; esac
    [ "$delay" -le 15 ] || delay=15
    if [ -f "$stage/usb_pc_remote_bin.new" ]; then
        "$bb" mv -f "$stage/usb_pc_remote_bin.new" "$stage/usb_pc_remote_bin" 2>/dev/null || true
    fi
    [ -x "$stage/usb_pc_remote_bin" ] || "$bb" chmod 700 "$stage/usb_pc_remote_bin" 2>/dev/null || true
    if [ ! -x "$stage/usb_pc_remote_bin" ]; then
        echo "USB_SWITCH_ERR missing_bin" > "$stage/usb_switch.log"
        "$bb" rmdir "$stage/usb_switch.lock" 2>/dev/null || true
        return 1
    fi
    sw_rc=1
    if "$stage/usb_pc_remote_bin" "install-$mode" > "$stage/usb_switch.log" 2>&1; then
        : > "$stage/usb_pc_remote"
        if [ "$mode" = "a2" ]; then
            [ "$delay" -gt 0 ] && "$bb" sleep "$delay"
            : > "$stage/usb_pc_remote_discon"
            "$bb" sleep 2
            : > "$stage/usb_pc_remote_go"
            "$bb" sleep 1
            : > "$stage/auto_boot"
            : > "$stage/usb_pc_remote_reconn"
            "$bb" sleep 3
            "$bb" rm -f "$stage/usb_pc_remote_discon" "$stage/usb_pc_remote_go" "$stage/usb_pc_remote_reconn" "$stage/auto_boot"
            "$stage/usb_pc_remote_bin" restore-ev >> "$stage/usb_switch.log" 2>&1 || true
        fi
        sw_rc=0
    fi
    "$bb" rmdir "$stage/usb_switch.lock" 2>/dev/null || true
    return "$sw_rc"
}

set +e
while :; do
    if [ -f "$stage/wifi_enable" ] && { [ -z "$wifi_pid" ] || ! kill -0 "$wifi_pid" 2>/dev/null; }; then
        start_wifi_listener
    fi
    if [ -f "$stage/push_go" ]; then
        target=$("$bb" cat "$stage/push_go" 2>/dev/null)
        "$bb" rm -f "$stage/push_go"
        install_mod_payload "$target" chunks || true
        "$bb" rm -f "$stage"/u[0-9][0-9][0-9]
    fi
    if [ -f "$stage/usb_switch_req" ]; then
        sw_spec=$("$bb" cat "$stage/usb_switch_req" 2>/dev/null)
        "$bb" rm -f "$stage/usb_switch_req"
        run_usb_switch "$sw_spec" &
    fi
    "$bb" sleep 1
done
