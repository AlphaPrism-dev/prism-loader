"""Offline Unicorn test of the ILCE-7M3 4.04 Mod Loader v2 guard (E0807): the real ARM mlv2_guard_arm
against a model im.elf process.

The model maps the real 4.04 viewUnified2.so (RX image) and libtestcmd.so at chosen bases; the guard's
syscalls (open/read/pread64 on /proc, getdents64, ptrace, wait4, write) are emulated. Read-only on host
files. Usage: python tools/native_camera/mlv2/test_mlv2_ilce7m3_guard_unicorn.py BUILD_DIR LIB_DIR
(BUILD_DIR from build_wsl.sh --target ilce_7m3; LIB_DIR = extracted 4.04 nflasha15 lib/, never committed).
"""
import struct
import sys
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as A

B = Path(sys.argv[1])
LIB = Path(sys.argv[2])
GUARD = (B / 'mlv2_guard_arm').read_bytes()
REQ = (B / 'mlv2.req').read_bytes()
VIEW = (LIB / 'viewUnified2.so').read_bytes()
TESTCMD = (LIB / 'libtestcmd.so').read_bytes()
REF_VIEW, REF_TC = 0x155E6000, 0x05660000
HOOKS = {'set_root': 0x5828CA, 'refresh': 0x582A20, 'open_item': 0x582FD0}
RECTS = (0x790DE4, 0x790E64)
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
        self.view = bytearray(view_bytes[:0x849A30])            # RX LOAD filesz
        self.view += b'\0' * (-len(self.view) % 0x1000)
        self.tc = bytearray(TESTCMD[:0x203C]) + bytearray(TESTCMD[0x203C:])
        self.tc += b'\0' * (0x3000 - len(self.tc))            # last RX page (beyond EOF reads as zero)
        self.tids = [PID, PID + 2, PID + 3]

    def maps(self):
        return (f'{self.tb:08x}-{self.tb + 0x3000:08x} r-xp 00000000 fc:0f 2201       /usr/lib/libtestcmd.so\n'
                f'{self.tb + 0x3000:08x}-{self.tb + 0xa000:08x} ---p 00003000 fc:0f 2201       /usr/lib/libtestcmd.so\n'
                f'{self.vb:08x}-{self.vb + len(self.view):08x} r-xp 00000000 fc:0f 2255       /usr/lib/viewUnified2.so\n'
                f'{self.vb + len(self.view):08x}-{self.vb + len(self.view) + 0x8000:08x} ---p 00849000 fc:0f 2255       /usr/lib/viewUnified2.so\n').encode()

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


def run_guard(proc, args, req=REQ):
    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    eh = struct.unpack_from('<16sHHIIIIIHHHHHH', GUARD)
    entry = eh[4]
    ph = struct.unpack_from('<8I', GUARD, eh[5])
    vaddr, filesz, memsz = ph[2], ph[4], ph[5]
    m.mem_map(vaddr & ~0xFFF, ((vaddr + memsz + 0xFFF) & ~0xFFF) - (vaddr & ~0xFFF))
    m.mem_write(vaddr, GUARD[:filesz])
    STACK = 0x7F000000
    m.mem_map(STACK - 0x100000, 0x100000)
    argv = ['/tmp_bt/mlv2/guard'] + args
    sp = STACK - 0x1000
    ptrs = []
    strp = STACK - 0x800
    for s in argv:
        b = s.encode() + b'\0'
        m.mem_write(strp, b)
        ptrs.append(strp)
        strp += len(b)
    m.mem_write(sp, struct.pack(f'<{2 + len(ptrs)}I', len(argv), *ptrs, 0))
    m.reg_write(A.UC_ARM_REG_SP, sp)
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
        if n == 1:
            state['exit'] = r[0]
            m.emu_stop()
        elif n == 4:
            if r[0] in (1, 2):
                out.extend(m.mem_read(r[1], r[2]))
            ret(r[2])
        elif n == 5:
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

    m.hook_add(uc.UC_HOOK_INTR, hook_intr)
    m.emu_start(entry, 0xFFFFFFFF, count=200_000_000)
    return state['exit'], out.decode(errors='replace'), state['attached']


VB, TB = 0x15F00000, 0x05800000          # runtime bases different from the reference (exercise relocation)
proc = Proc(VB, TB)
before = {k: proc.read(VB + v, 16) for k, v in HOOKS.items()}

rc, out, att = run_guard(proc, ['check', '/tmp_bt/mlv2/mlv2.req'])
print(out)
check(rc == 0 and 'STATE hooks=stock v1_build=-1 shim=zero' in out and 'MLV2_RESULT=0 changed=0' in out, 'check on stock 4.04: stock/zero, no change')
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

rc, out, _ = run_guard(proc, ['check', '/tmp_bt/mlv2/mlv2.req'])
check('STATE hooks=v2 v1_build=-1 shim=shim' in out, 'check after install: v2/shim')
rc, out, _ = run_guard(proc, ['install', '/tmp_bt/mlv2/mlv2.req'])
check('ALREADY_INSTALLED' in out and 'changed=0' in out, 'second install is a no-op')

other = bytearray(VIEW)
other[HOOKS['open_item'] + 4] ^= 1                      # a different library build
p2 = Proc(VB, TB, bytes(other))
rc, out, _ = run_guard(p2, ['install', '/tmp_bt/mlv2/mlv2.req'])
check(rc != 0 and 'STATE hooks=unknown' in out and 'changed=0' in out and
      p2.read(VB + HOOKS['set_root'], 16) == before['set_root'], 'different build refused, nothing written')

bad = bytearray(REQ)
bad[36 + 12 * hdr[8] + 0x40] ^= 0xFF          # a shim byte (covered by the request fnv)
rc, out, _ = run_guard(Proc(VB, TB), ['install', '/tmp_bt/mlv2/mlv2.req'], bytes(bad))
check(rc == 3 and 'request invalid' in out, 'corrupted request refused')

print('RESULT', 'FAIL' if fails else 'PASS', len(fails))
sys.exit(1 if fails else 0)
