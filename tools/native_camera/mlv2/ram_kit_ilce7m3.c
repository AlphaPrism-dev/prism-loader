/* ILCE-7M3 4.04 self-contained volatile RAM kit: the DT_INIT constructor of a libJit.so (QEMU-verified only;
 * no camera run).
 *
 * The 4.04 libJiritsu.so has no tmpfs that a host can fill: /tmp/jiritsu/ramdsk exists only inside SET_FIRM
 * (E0808 section 2), and /tmp is the NAND partition nflasha10. So this library carries the whole kit itself:
 * the one-shot launcher script (tools/native_camera/mlv2/ram_launch_ilce7m3.sh, archive digest pinned) and the
 * read-only card reader (card_read.c), embedded by make_ram_kit.py as ram_kit_blobs.h.
 *
 * On load (dlopen by libJiritsu's SET_FILE2 on a camera; LD_PRELOAD as a stand-in in QEMU) the constructor
 * forks twice so the loading process continues at once, and the detached grandchild:
 *   1. refuses to run unless uid is 0 and /tmp_bt is not already a mount point (a previous launch or a
 *      persistent install owns it);
 *   2. mounts its own tmpfs on the stock read-only directory /tmp_bt (nosuid, nodev, 4 MiB, mode 0700);
 *   3. writes the launcher and the reader into /tmp_bt/kit (new files, mode 0700);
 *   4. executes "/bin/sh /tmp_bt/kit/mlv2_ram_launch.sh" with a fixed environment.
 * It makes no other system call: no /setting, /etc, /tmp, /tmp/jiritsu, nflasha or card write. Everything it
 * creates lives in RAM and is gone after a cold restart.
 */
#include "ram_kit_blobs.h"

#define KIT_DIR      "/tmp_bt/kit"
#define KIT_LAUNCHER KIT_DIR "/mlv2_ram_launch.sh"
#define KIT_READER   KIT_DIR "/mlv2_card_read.elf"

#define O_RDONLY   00000000
#define O_WRONLY   00000001
#define O_CREAT    00000100
#define O_EXCL     00000200
#define O_NOFOLLOW 00400000
#define MS_NOSUID  2
#define MS_NODEV   4

static inline long sc0(long n) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = 0;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7) : "memory", "cc");
    return r0;
}
static inline long sc1(long n, long a) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7) : "memory", "cc");
    return r0;
}
static inline long sc2(long n, long a, long b) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1) : "memory", "cc");
    return r0;
}
static inline long sc3(long n, long a, long b, long c) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2) : "memory", "cc");
    return r0;
}
static inline long sc4(long n, long a, long b, long c, long d) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c, r3 __asm__("r3") = d;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3) : "memory", "cc");
    return r0;
}
static inline long sc5(long n, long a, long b, long c, long d, long e) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c, r3 __asm__("r3") = d, r4 __asm__("r4") = e;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4) : "memory", "cc");
    return r0;
}

#define SYS_exit     1
#define SYS_fork     2
#define SYS_read     3
#define SYS_write    4
#define SYS_open     5
#define SYS_close    6
#define SYS_execve  11
#define SYS_mount   21
#define SYS_mkdir   39
#define SYS_dup2    63
#define SYS_setsid  66
#define SYS_wait4  114
#define SYS_getuid 199

#define MOUNTS_MAX 16384

/* " /tmp_bt " as a whole mount-point field of /proc/mounts. */
static int mounts_name_tmp_bt(const char *buf, long n) {
    static const char key[] = " /tmp_bt ";
    const long k = (long)sizeof(key) - 1;
    for (long i = 0; i + k <= n; i++) {
        long j = 0;
        while (j < k && buf[i + j] == key[j]) j++;
        if (j == k) return 1;
    }
    return 0;
}

/* 0: /tmp_bt is not a mount point; 1: it is; -1: /proc/mounts unreadable or larger than the buffer. */
static int tmp_bt_mounted(void) {
    char buf[MOUNTS_MAX];
    long fd = sc3(SYS_open, (long)"/proc/mounts", O_RDONLY, 0);
    if (fd < 0) return -1;
    long n = 0;
    for (;;) {
        if (n >= MOUNTS_MAX) { sc1(SYS_close, fd); return -1; }
        long r = sc3(SYS_read, fd, (long)(buf + n), MOUNTS_MAX - n);
        if (r < 0) { sc1(SYS_close, fd); return -1; }
        if (r == 0) break;
        n += r;
    }
    sc1(SYS_close, fd);
    return mounts_name_tmp_bt(buf, n);
}

static int write_new_file(const char *path, const unsigned char *data, unsigned long len) {
    long fd = sc3(SYS_open, (long)path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0700);
    if (fd < 0) return -1;
    unsigned long off = 0;
    while (off < len) {
        long w = sc3(SYS_write, fd, (long)(data + off), (long)(len - off));
        if (w <= 0) { sc1(SYS_close, fd); return -1; }
        off += (unsigned long)w;
    }
    return sc1(SYS_close, fd) == 0 ? 0 : -1;
}

__attribute__((constructor)) static void ram_kit_launch(void) {
    if (sc0(SYS_getuid) != 0) return;
    long child = sc0(SYS_fork);
    if (child < 0) return;
    if (child > 0) {
        while (sc4(SYS_wait4, child, 0, 0, 0) == -4 /* -EINTR */) {}
        return;
    }
    if (sc0(SYS_fork) != 0) sc1(SYS_exit, 0);
    if (sc0(SYS_setsid) < 0) sc1(SYS_exit, 1);
    for (long fd = 0; fd < 256; fd++) sc1(SYS_close, fd);
    if (sc3(SYS_open, (long)"/dev/null", O_RDONLY, 0) != 0 ||
        sc3(SYS_open, (long)"/dev/null", O_WRONLY, 0) != 1 ||
        sc2(SYS_dup2, 1, 2) != 2)
        sc1(SYS_exit, 1);

    if (tmp_bt_mounted() != 0) sc1(SYS_exit, 2);
    if (sc5(SYS_mount, (long)"tmpfs", (long)"/tmp_bt", (long)"tmpfs", MS_NOSUID | MS_NODEV,
            (long)"size=4096k,mode=0700") != 0)
        sc1(SYS_exit, 3);
    if (sc2(SYS_mkdir, (long)KIT_DIR, 0700) != 0) sc1(SYS_exit, 4);
    if (write_new_file(KIT_READER, RAM_KIT_READER, sizeof(RAM_KIT_READER)) ||
        write_new_file(KIT_LAUNCHER, RAM_KIT_LAUNCHER, sizeof(RAM_KIT_LAUNCHER)))
        sc1(SYS_exit, 5);

    const char *argv[3];
    argv[0] = "sh";
    argv[1] = KIT_LAUNCHER;
    argv[2] = 0;
    const char *envp[2];
    envp[0] = "PATH=/bin:/sbin:/usr/bin:/usr/sbin";
    envp[1] = 0;
    sc3(SYS_execve, (long)"/bin/sh", (long)argv, (long)envp);
    sc1(SYS_exit, 127);
}
