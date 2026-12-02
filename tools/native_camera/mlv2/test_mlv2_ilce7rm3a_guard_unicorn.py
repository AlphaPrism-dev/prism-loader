"""Offline Unicorn test of the ILCE-7RM3A Mod Loader v2 guard (E2768): the real ARM mlv2_guard_arm against a
model im.elf process. Same scenarios as test_mlv2_ilce7m3_guard_unicorn.py (E0807), with the 7RM3A layout.

The model maps the real 7RM3A viewUnified2.so (RX image) and libtestcmd.so at chosen bases; the guard's
syscalls (open/openat/read/pread64 on /proc, getdents64, ptrace, wait4, write) are emulated. The guard is the
build_wsl.sh one, a glibc static executable: every PT_LOAD is mapped, the stack carries an auxiliary vector,
the ARM kernel user helpers (TLS, cmpxchg) and glibc's start-up syscalls are answered, and VFP is enabled.
Read-only on host files. Usage:
python tools/native_camera/mlv2/test_mlv2_ilce7rm3a_guard_unicorn.py BUILD_DIR LIB_DIR [OTHER_BUILD_DIR...]
(BUILD_DIR from build_wsl.sh --target ilce_7rm3a; LIB_DIR = the 7RM3A /usr/lib files, never committed;
each OTHER_BUILD_DIR is a build for another body, whose guard must refuse these libraries).
"""
import hashlib
import struct
import sys
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as A

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from tools.native_camera.mlv2 import ilce7rm3a_layout as L  # noqa: E402

B = Path(sys.argv[1])
LIB = Path(sys.argv[2])
OTHERS = [Path(p) for p in sys.argv[3:]]
GUARD = (B / 'mlv2_guard_arm').read_bytes()
REQ = (B / 'mlv2.req').read_bytes()
VIEW = (LIB / 'viewUnified2.so').read_bytes()
TESTCMD = (LIB / 'libtestcmd.so').read_bytes()
assert hashlib.sha256(VIEW).hexdigest() == L.VIEWUNIFIED2_SHA256, 'LIB_DIR is not the ILCE-7RM3A build'
REF_VIEW, REF_TC = 0x155E6000, 0x05660000
HOOKS = {k: v['a7rm3a'] for k, v in L.HOOKS.items()}
RECTS = tuple(v['a7rm3a'] for v in L.RECT_TABLES.values())
RX_FILESZ = L.VIEW_RX_FILESZ
PID = 158
fails = []


def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond:
        fails.append(msg)


class Proc:
    """The target: a sparse byte model of two library mappings."""
    def __init__(self, view_base, tc_base, view_bytes=VIEW):
        self.vb, self.tb = view_base, tc_base
        self.view = bytearray(view_bytes[:RX_FILESZ])            # RX LOAD filesz
        self.view += b'\0' * (-len(self.view) % 0x1000)
        self.tc = bytearray(TESTCMD[:0x203C]) + bytearray(TESTCMD[0x203C:])
        self.tc += b'\0' * (0x3000 - len(self.tc))            # last RX page (beyond EOF reads as zero)
        self.tids = [PID, PID + 2, PID + 3]

    def maps(self):
        return (f'{self.tb:08x}-{self.tb + 0x3000:08x} r-xp 00000000 fc:0f 2201       /usr/lib/libtestcmd.so\n'
                f'{self.tb + 0x3000:08x}-{self.tb + 0xa000:08x} ---p 00003000 fc:0f 2201       /usr/lib/libtestcmd.so\n'
                f'{self.vb:08x}-{self.vb + len(self.view):08x} r-xp 00000000 fc:0f 2255       /usr/lib/viewUnified2.so\n'
                f'{self.vb + len(self.view):08x}-{self.vb + len(self.view) + 0x8000:08x} ---p {len(self.view) - 0x1000:08x} fc:0f 2255       /usr/lib/viewUnified2.so\n').encode()

    def region(self, a, n):
        for base, buf in ((self.vb, self.view), (self.tb, self.tc)):
            if base <= a and a + n <= base + len(buf):
                return buf, a - base
        return None, None

    def read(self, a, n):
        buf, off = self.region(a, n)
        return None if buf is None else bytes(buf[off:off + n])

    def write(self, a, data):
        buf, off = self.region(a, len(data))
        if buf is None:
            return False
        buf[off:off + len(data)] = data
        return True


def run_guard(proc, args, req=REQ, guard=GUARD):
    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    m.reg_write(A.UC_ARM_REG_C1_C0_2, m.reg_read(A.UC_ARM_REG_C1_C0_2) | (0xF << 20))   # CPACR: cp10/cp11 access
    m.reg_write(A.UC_ARM_REG_FPEXC, 0x40000000)                                           # VFP on (glibc setjmp saves d8-d15)
    eh = struct.unpack_from('<16sHHIIIIIHHHHHH', guard)
    entry, phoff, phnum = eh[4], eh[5], eh[9]
    # Every PT_LOAD (the build_wsl.sh guard is a glibc static executable: text, then data + bss + TLS image).
    pages, top = set(), 0
    loads = [struct.unpack_from('<8I', guard, phoff + 32 * i) for i in range(phnum)]
    for ph in loads:
        if ph[0] == 1:
            pages.update(range(ph[2] & ~0xFFF, (ph[2] + ph[5] + 0xFFF) & ~0xFFF, 0x1000))
            top = max(top, (ph[2] + ph[5] + 0xFFF) & ~0xFFF)
    for pg in sorted(pages):
        m.mem_map(pg, 0x1000)
    for ph in loads:
        if ph[0] == 1:
            m.mem_write(ph[2], guard[ph[1]:ph[1] + ph[4]])
    first = min(ph[2] for ph in loads if ph[0] == 1)
    # ARM kernel user helpers (glibc for ARMv5 EABI calls __kuser_get_tls / __kuser_cmpxchg / the barrier).
    KUSER = 0xFFFF0000
    m.mem_map(KUSER, 0x1000)
    m.mem_write(KUSER, struct.pack('<I', 0xE12FFF1E) * 0x400)          # bx lr everywhere
    m.mem_write(KUSER + 0xFFC, struct.pack('<I', 3))                      # __kuser_helper_version
    STACK = 0x7F000000
    m.mem_map(STACK - 0x100000, 0x100000)
    argv = ['/tmp_bt/mlv2/guard'] + args
    strp = STACK - 0x800
    def put(b):
        nonlocal strp
        a = strp
        m.mem_write(a, b)
        strp += (len(b) + 3) & ~3
        return a
    ptrs = [put(x.encode() + b'\0') for x in argv]
    rnd, plat = put(bytes(range(16))), put(b'v7l\0')
    auxv = [3, first + phoff, 4, 32, 5, phnum, 6, 0x1000, 9, entry, 11, 0, 12, 0, 13, 0, 14, 0,
            16, 0xE0D7, 17, 100, 23, 0, 25, rnd, 15, plat, 26, 0, 0, 0]
    sp = STACK - 0x1000
    m.mem_write(sp, struct.pack(f'<{len(argv) + 3 + len(auxv)}I', len(argv), *ptrs, 0, 0, *auxv))
    m.reg_write(A.UC_ARM_REG_SP, sp)
    heap = {'brk': top, 'mmap': 0x60000000, 'tls': 0}
    files = {'/proc/1/comm': b'init\n', f'/proc/{PID}/comm': b'im.elf\n', f'/proc/{PID}/maps': proc.maps(),
             '/tmp_bt/mlv2/mlv2.req': req}
    dirs = {'/proc': ['1', str(PID), 'self', 'meminfo'], f'/proc/{PID}/task': [str(t) for t in proc.tids]}
    fds, out, state = {}, bytearray(), {'next': 3, 'exit': None, 'attached': set()}

    def cstr(a):
        s = bytearray()
        while True:
            c = m.mem_read(a, 1)[0]
            if not c:
                return s.decode()
            s.append(c)
            a += 1

    def ret(v):
        m.reg_write(A.UC_ARM_REG_R0, v & 0xFFFFFFFF)

    def hook_intr(mu, intno, _):
        r = [m.reg_read(getattr(A, f'UC_ARM_REG_R{i}')) for i in range(8)]
        n = r[7]
        if n in (1, 248):
            state['exit'] = r[0]
            m.emu_stop()
        elif n == 45:                                          # brk
            want = r[0]
            if want > heap['brk']:
                end = (want + 0xFFF) & ~0xFFF
                m.mem_map(heap['brk'], end - heap['brk'])
                heap['brk'] = end
            ret(want or heap['brk'])
        elif n == 192:                                         # mmap2 (anonymous)
            size = (r[1] + 0xFFF) & ~0xFFF
            a = heap['mmap']
            m.mem_map(a, size)
            heap['mmap'] += size + 0x1000
            ret(a)
        elif n == 0xF0005:                                     # ARM set_tls
            heap['tls'] = r[0]
            ret(0)
        elif n == 122:                                         # uname
            m.mem_write(r[0], b''.join(x.ljust(65, b'\0') for x in (b'Linux', b'cam', b'3.0.27', b'#1', b'armv7l', b'')))
            ret(0)
        elif n in (197, 327, 397):                             # fstat64, fstatat64, statx: a regular file, or the console
            fd = r[0]
            buf = r[1] if n == 197 else (r[2] if n == 327 else r[4])
            is_dir = fds.get(fd, {}).get('path') in dirs
            mode = 0o20620 if fd in (0, 1, 2) else (0o40755 if is_dir else 0o100644)
            if n == 397:
                m.mem_write(buf, struct.pack('<IIQIIIH', 0x7FF, 4096, 0, 1, 0, 0, mode) + b'\0' * 226)
            else:
                st = bytearray(104)
                struct.pack_into('<I', st, 16, mode)
                struct.pack_into('<I', st, 56, 4096)
                m.mem_write(buf, bytes(st))
            ret(0)
        elif n == 54:                                          # ioctl: not a terminal
            ret(-25)
        elif n == 146:                                         # writev
            total = 0
            for i in range(r[2]):
                base, ln = struct.unpack('<2I', m.mem_read(r[1] + 8 * i, 8))
                if r[0] in (1, 2):
                    out.extend(m.mem_read(base, ln))
                total += ln
            ret(total)
        elif n == 384:                                         # getrandom
            m.mem_write(r[0], bytes(r[1]))
            ret(r[1])
        elif n in (20, 224, 256):                              # getpid, gettid, set_tid_address
            ret(4242)
        elif n == 191:                                         # ugetrlimit
            m.mem_write(r[1], struct.pack('<2I', 0x800000, 0xFFFFFFFF))
            ret(0)
        elif n in (332, 398):                                  # readlinkat, rseq: not available
            ret(-38 if n == 398 else -2)
        elif n in (91, 125, 174, 175, 338, 199, 200, 201, 202, 24, 47, 49, 50):
            ret(0)                                             # munmap, mprotect, signals, robust list, ids
        elif n == 4:
            if r[0] in (1, 2):
                out.extend(m.mem_read(r[1], r[2]))
            ret(r[2])
        elif n in (5, 322):
            if n == 322:                                       # openat(AT_FDCWD, path, flags)
                r = r[1:] + [0]
            path = cstr(r[0])
            if path in files or path in dirs:
                fd = state['next']; state['next'] += 1
                fds[fd] = {'path': path, 'pos': 0}
                ret(fd)
            elif path == f'/proc/{PID}/mem':
                fd = state['next']; state['next'] += 1
                fds[fd] = {'path': path, 'pos': 0}
                ret(fd)
            else:
                ret(-2)
        elif n == 3:
            f = fds.get(r[0])
            if not f or f['path'] not in files:
                ret(-9)
                return
            data = files[f['path']][f['pos']:f['pos'] + r[2]]
            m.mem_write(r[1], data)
            f['pos'] += len(data)
            ret(len(data))
        elif n == 6:
            fds.pop(r[0], None)
            ret(0)
        elif n == 180:
            f = fds.get(r[0])
            off = r[4] | (r[5] << 32)
            data = proc.read(off, r[2]) if f and f['path'].endswith('/mem') else None
            if data is None:
                ret(-5)
            else:
                m.mem_write(r[1], data)
                ret(len(data))
        elif n == 217:
            f = fds.get(r[0])
            if not f or f['path'] not in dirs or f['pos']:
                ret(0)
                return
            blob = bytearray()
            for i, name in enumerate(['.', '..'] + dirs[f['path']]):
                nm = name.encode() + b'\0'
                rl = (19 + len(nm) + 7) & ~7
                blob += struct.pack('<QqHB', i + 1, i + 1, rl, 4) + nm + b'\0' * (rl - 19 - len(nm))
            m.mem_write(r[1], bytes(blob))
            f['pos'] = 1
            ret(len(blob))
        elif n == 26:
            req, tid, addr, data = r[0], r[1], r[2], r[3]
            if tid not in proc.tids:
                ret(-3)
            elif req == 16:
                state['attached'].add(tid)
                ret(0)
            elif req == 17:
                state['attached'].discard(tid)
                ret(0)
            elif req == 12:
                regs = [0] * 18
                regs[15] = proc.vb + 0x15FBB8 + 0x40          # parked somewhere in .text, outside the hooks
                m.mem_write(data, struct.pack('<18I', *regs))
                ret(0)
            elif req == 4:
                ok = tid in state['attached'] and proc.write(addr, struct.pack('<I', data & 0xFFFFFFFF))
                ret(0 if ok else -5)
            else:
                ret(-22)
        elif n == 114:
            if r[1]:
                m.mem_write(r[1], struct.pack('<I', 0x137F))      # stopped by SIGSTOP
            ret(r[0])
        else:
            print('unhandled syscall', n)
            ret(-38)

    def hook_kuser(mu, pc, size, _):
        lr = m.reg_read(A.UC_ARM_REG_LR)
        if pc == KUSER + 0xFE0:                                # __kuser_get_tls
            ret(heap['tls'])
        elif pc == KUSER + 0xFC0:                              # __kuser_cmpxchg(old, new, ptr): r0 = 0 on success
            ptr = m.reg_read(A.UC_ARM_REG_R2)
            cur = struct.unpack('<I', m.mem_read(ptr, 4))[0]
            cpsr = m.reg_read(A.UC_ARM_REG_CPSR)
            if cur == m.reg_read(A.UC_ARM_REG_R0):
                m.mem_write(ptr, struct.pack('<I', m.reg_read(A.UC_ARM_REG_R1)))
                ret(0)
                m.reg_write(A.UC_ARM_REG_CPSR, cpsr | 0x20000000)
            else:
                ret(1)
                m.reg_write(A.UC_ARM_REG_CPSR, cpsr & ~0x20000000)
        m.reg_write(A.UC_ARM_REG_PC, lr)

    m.hook_add(uc.UC_HOOK_CODE, hook_kuser, None, KUSER, KUSER + 0xFFF)
    m.hook_add(uc.UC_HOOK_INTR, hook_intr)
    try:
        m.emu_start(entry, 0xFFFFFFFF, count=200_000_000)
    except uc.UcError as e:
        pc = m.reg_read(A.UC_ARM_REG_PC)
        print(f'EMU ERROR {e} pc={pc:#x} lr={m.reg_read(A.UC_ARM_REG_LR):#x} cpsr={m.reg_read(A.UC_ARM_REG_CPSR):#x} '
              f'insn={bytes(m.mem_read(pc & ~1, 4)).hex()}')
        raise
    return state['exit'], out.decode(errors='replace'), state['attached']


VB, TB = 0x15F00000, 0x05800000          # runtime bases different from the reference (exercise relocation)
proc = Proc(VB, TB)
before = {k: proc.read(VB + v, 16) for k, v in HOOKS.items()}

rc, out, att = run_guard(proc, ['check', '/tmp_bt/mlv2/mlv2.req'])
print(out)
check(rc == 0 and 'STATE hooks=stock v1_build=-1 shim=zero' in out and 'MLV2_RESULT=0 changed=0' in out, 'check on stock 7RM3A: stock/zero, no change')
check(f'view_bias={(VB - REF_VIEW) & 0xffffffff:08x} testcmd_bias={(TB - REF_TC) & 0xffffffff:08x}' in out, 'biases from /proc/<pid>/maps')

rc, out, att = run_guard(proc, ['install', '/tmp_bt/mlv2/mlv2.req'])
print(out)
check(rc == 0 and 'INSTALLED' in out and 'MLV2_RESULT=0 changed=1' in out and not att, 'install: INSTALLED, all threads detached')
hdr = struct.unpack_from('<9I', REQ)
shim_len = hdr[3]
entries = [e + (TB - REF_TC) for e in hdr[4:7]]
sr = proc.read(VB + HOOKS['set_root'], 16)
check(sr == b'\x00\xbf' + bytes.fromhex('dff800f0') + struct.pack('<I', entries[0]) + b'\x00\xbf' * 3,
      f'set_root site: nop + ldr.w pc + aligned literal ({sr.hex()})')
check((VB + HOOKS['set_root'] + 6) % 4 == 0, 'set_root literal word is 4-byte aligned')
rf = proc.read(VB + HOOKS['refresh'], 16)
check(rf == bytes.fromhex('dff800f0') + struct.pack('<I', entries[1]) + b'\x00\xbf' * 3 + b'\x4f\xf0', f'refresh site ({rf.hex()})')
oi = proc.read(VB + HOOKS['open_item'], 12)
check(oi == bytes.fromhex('dff800f0') + struct.pack('<I', entries[2]) + bytes.fromhex('044600af'), f'open_item site ({oi.hex()})')
for r in RECTS:
    check(proc.read(VB + r, 8) == bytes.fromhex('150200005b004200'), f'tab rectangle slot 6 at +{r:#x}')
cave = proc.read(TB + 0x2800, shim_len)
check(cave[4:8] == struct.pack('<I', (VB - REF_VIEW) & 0xffffffff) and cave[8:12] == struct.pack('<I', (TB - REF_TC) & 0xffffffff),
      'shim bias words relocated for the live layout')
nrel = struct.unpack_from('<I', REQ, 36 + 12 * hdr[8] + shim_len)[0]
check(nrel > 0, f'{nrel} shim relocations applied')
rest = bytearray(proc.view)
for k, v in HOOKS.items():
    rest[v:v + len(L.HOOKS[k]['original'])] = L.HOOKS[k]['original']
for r in RECTS:
    rest[r:r + 8] = b'\0' * 8
check(bytes(rest[:RX_FILESZ]) == VIEW[:RX_FILESZ], 'nothing else in viewUnified2.so changed')

rc, out, _ = run_guard(proc, ['check', '/tmp_bt/mlv2/mlv2.req'])
check('STATE hooks=v2 v1_build=-1 shim=shim' in out, 'check after install: v2/shim')
rc, out, _ = run_guard(proc, ['install', '/tmp_bt/mlv2/mlv2.req'])
check('ALREADY_INSTALLED' in out and 'changed=0' in out, 'second install is a no-op')

for site in ('set_root', 'refresh', 'open_item'):
    other = bytearray(VIEW)
    other[HOOKS[site] + 4] ^= 1                          # a different library build
    p2 = Proc(VB, TB, bytes(other))
    rc, out, _ = run_guard(p2, ['install', '/tmp_bt/mlv2/mlv2.req'])
    check(rc != 0 and 'STATE hooks=unknown' in out and 'changed=0' in out and
          all(p2.read(VB + v, 16) == bytes(other[v:v + 16]) for v in HOOKS.values()),
          f'one changed byte at {site}: refused, nothing written')

full = bytearray(VIEW)
full[RECTS[1]:RECTS[1] + 8] = b'\x01' * 8
p4 = Proc(VB, TB, bytes(full))
rc, out, _ = run_guard(p4, ['install', '/tmp_bt/mlv2/mlv2.req'])
check(rc != 0 and 'MLV2_RESULT=-14' in out and 'changed=0' in out and p4.read(VB + HOOKS['set_root'], 16) == before['set_root'],
      'a non-zero rectangle slot 6 is refused (-14), nothing written')

bad = bytearray(REQ)
bad[36 + 12 * hdr[8] + 0x40] ^= 0xFF          # a shim byte (covered by the request fnv)
rc, out, _ = run_guard(Proc(VB, TB), ['install', '/tmp_bt/mlv2/mlv2.req'], bytes(bad))
check(rc == 3 and 'request invalid' in out, 'corrupted request refused')

for ob in OTHERS:
    p5 = Proc(VB, TB)
    rc, out, _ = run_guard(p5, ['install', '/tmp_bt/mlv2/mlv2.req'], (ob / 'mlv2.req').read_bytes(), (ob / 'mlv2_guard_arm').read_bytes())
    check(rc != 0 and 'changed=1' not in out and p5.view == Proc(VB, TB).view and p5.tc == Proc(VB, TB).tc,
          f'guard built for {ob.name} refuses the ILCE-7RM3A libraries, nothing written '
          f'({out.strip().splitlines()[-1] if out.strip() else rc})')

print('RESULT', 'FAIL' if fails else 'PASS', len(fails))
sys.exit(1 if fails else 0)
