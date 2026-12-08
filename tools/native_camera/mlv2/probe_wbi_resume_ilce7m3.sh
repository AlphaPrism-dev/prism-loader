# probe_wbi_resume_ilce7m3.sh: ILCE-7M3 4.04 read-only check of the boot kind and the persistent loader after a restart (MIT).
# Runs from memory (sh -c) through the E0811 Jiritsu RAM route; see docs/evidence/0866 (E0866).
# Question: did ld.so preload /setting/mlv2/lib/hook.so into im.elf, and did boot.sh start?
# Reads only /proc, /etc, /setting listings, dmesg. Writes nothing persistent: report in /tmp_bt/persist (tmpfs).
exec </dev/null >/dev/null 2>&1
trap '' HUP INT TERM PIPE
umask 077
main() {
bb=/bin/busybox
B=/tmp_bt
R=$B/persist
pre=no
"$bb" grep -q ' /tmp_bt tmpfs ' /proc/mounts && pre=yes
if [ $pre = no ]; then
 "$bb" mount -t tmpfs -o nosuid,nodev,noexec,size=1024k,mode=0700 tmpfs $B || exit 22
fi
"$bb" rm -rf $R
"$bb" mkdir $R || exit 23
exec >$R/report.txt.part 2>&1
echo "HK_START uptime=$("$bb" cat /proc/uptime) tmp_bt_was_mounted=$pre"
echo "== /etc"
"$bb" ls -la /etc/ld.so.preload /etc/mlv2_fails /etc/mlv2_fails.new
echo "preload=[$("$bb" cat /etc/ld.so.preload)] fails=[$("$bb" cat /etc/mlv2_fails)]"
echo "== /setting/mlv2"
"$bb" ls -laR /setting/mlv2
echo "== /tmp_bt before this probe"
"$bb" ls -la $B $B/mlv2 $B/mods
[ -f $B/mlv2/receipt ] && { echo "-- receipt"; "$bb" cat $B/mlv2/receipt; }
echo "== /proc/mounts"
"$bb" cat /proc/mounts
echo "== processes: pid comm starttime(jiffies) ppid exe"
for d in /proc/[0-9]*; do
 p=${d#/proc/}
 set -- $("$bb" cat $d/stat 2>/dev/null)
 echo "$p $("$bb" cat $d/comm 2>/dev/null) start=${22} ppid=$4 exe=$("$bb" readlink $d/exe 2>/dev/null)"
done
echo "== sh processes (cmdline)"
for d in /proc/[0-9]*; do
 c=$("$bb" sed 's/\x0/ /g' $d/cmdline 2>/dev/null)
 case "$c" in *sh*|*boot*|*mlv2*|*guard*|*reader*) echo "${d#/proc/} [$c]";; esac
done
echo "== im.elf"
for d in /proc/[0-9]*; do
 [ "$("$bb" cat $d/comm 2>/dev/null)" = im.elf ] || continue
 echo "-- pid ${d#/proc/} exe=[$("$bb" readlink $d/exe)] uid=$("$bb" sed -n 's/^Uid:\t*//p' $d/status)"
 echo "maps lines=$("$bb" wc -l < $d/maps)"
 "$bb" grep -E 'hook|/setting|mlv2|ld-' $d/maps
 echo "fd0-2: $("$bb" readlink $d/fd/0) | $("$bb" readlink $d/fd/1) | $("$bb" readlink $d/fd/2)"
 echo "environ: $("$bb" sed 's/\x0/ | /g' $d/environ)"
done
echo "== maps of every process mentioning hook.so"
for d in /proc/[0-9]*; do "$bb" grep -q hook.so $d/maps 2>/dev/null && echo "${d#/proc/} $("$bb" cat $d/comm)"; done
echo "== dmesg (full tail 120)"
"$bb" dmesg | "$bb" tail -n 120
echo "HK_END uptime=$("$bb" cat /proc/uptime)"
"$bb" mv $R/report.txt.part $R/report.txt
}
( trap '' HUP INT TERM PIPE; main ) &
exit 0
