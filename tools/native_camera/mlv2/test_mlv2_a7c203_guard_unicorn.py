"""Offline Unicorn test of the ILCE-7C FW 2.03 Mod Loader v2 guard: the real ARM mlv2_guard_arm
against a model im.elf process.

The model maps the real 2.03 viewUnified2.so (RX image) and libtestcmd.so at chosen bases; the guard's
syscalls (open/read/pread64 on /proc, getdents64, ptrace, wait4, write) are emulated. Read-only on host
files. Usage: python tools/native_camera/mlv2/test_mlv2_a7c203_guard_unicorn.py BUILD_DIR LIB_DIR [OTHER_BUILD_DIR...]
(BUILD_DIR from build_wsl.sh/build_macos.sh --target a7c_203; LIB_DIR = the 2.03 /usr/lib files, never committed;
each OTHER_BUILD_DIR is a build for another body or firmware, whose guard must refuse these libraries).
"""
import hashlib
import struct
import sys
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as A

root = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(root))
from tools.native_camera.mlv2 import a7c_layout as L  # noqa: E402

B = Path(sys.argv[1])
LIB = Path(sys.argv[2])
OTHERS = [Path(p) for p in sys.argv[3:]]
GUARD = (B / 'mlv2_guard_arm').read_bytes()
REQ = (B / 'mlv2.req').read_bytes()
VIEW = (LIB / 'viewUnified2.so').read_bytes()
TESTCMD = (LIB / 'libtestcmd.so').read_bytes()
if hashlib.sha256(VIEW).hexdigest() != L.FW203_VIEWUNIFIED2_SHA256 or hashlib.sha256(TESTCMD).hexdigest() != L.FW203_TESTCMD_SHA256:
    sys.exit('LIB_DIR is not the ILCE-7C FW 2.03 build')
REF_VIEW, REF_TC, REF_LIBOBJ = 0x155E6000, 0x05660000, 0x05D18000
HOOKS = {k: v['a7c_203'] for k, v in L.FW203_HOOKS.items()}
RECTS = tuple(v['a7c_203'] for v in L.FW203_RECT_TABLES.values())
EV_PUSH_OFF = L.FW203_LIBOBJ_EVENTS['event_push']['a7c_203'] & ~1
ORIG_EV_PUSH = bytes.fromhex('2de9f04184b0044602af08460d461646')
RX_FILESZ = 0xAE52D0
RX = (RX_FILESZ + 0xFFF) & ~0xFFF
PID = 162
fails = []


def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond:
        fails.append(msg)


class Proc:
    """The target: a sparse byte model of two (or three, with libObj.so) library mappings."""
    def __init__(self, view_base, tc_base, view_bytes=VIEW, libobj_base=None, ev_bytes=ORIG_EV_PUSH):
        self.vb, self.tb, self.ob = view_base, tc_base, libobj_base
        self.view = bytearray(view_bytes[:RX_FILESZ])
        self.view += b'\0' * (RX - len(self.view))
        self.tc = bytearray(TESTCMD) + b'\0' * (0x3000 - len(TESTCMD))
        self.ev_page_off = EV_PUSH_OFF & ~0xFFF
        self.ev_page = bytearray(0x2000)
        if ev_bytes is not None:
            off = EV_PUSH_OFF - self.ev_page_off
            self.ev_page[off:off + len(ev_bytes)] = ev_bytes
        self.tids = [PID, PID + 2, PID + 3]

    def maps(self):
        lines = (f'{self.tb:08x}-{self.tb + 0x3000:08x} r-xp 00000000 fc:0f 2201       /usr/lib/libtestcmd.so\n'
                 f'{self.tb + 0x3000:08x}-{self.tb + 0xa000:08x} ---p 00003000 fc:0f 2201       /usr/lib/libtestcmd.so\n'
                 f'{self.vb:08x}-{self.vb + RX:08x} r-xp 00000000 fc:0f 2255       /usr/lib/viewUnified2.so\n'
                 f'{self.vb + RX:08x}-{self.vb + RX + 0x7000:08x} ---p 00ae6000 fc:0f 2255       /usr/lib/viewUnified2.so\n')
        if self.ob is not None:
            lines += f'{self.ob:08x}-{self.ob + 0x1494000:08x} r-xp 00000000 fc:0f 2111       /usr/lib/libObj.so\n'
        return lines.encode()

    def region(self, a, n):
        for base, buf in ((self.vb, self.view), (self.tb, self.tc)):
            if base <= a and a + n <= base + len(buf):
                return buf, a - base
        if self.ob is not None:
            ev_base = self.ob + self.ev_page_off
            if ev_base <= a and a + n <= ev_base + len(self.ev_page):
                return self.ev_page, a - ev_base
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
    m.reg_write(A.UC_ARM_REG_C1_C0_2, m.reg_read(A.UC_ARM_REG_C1_C0_2) | (0xF << 20))
    m.reg_write(A.UC_ARM_REG_FPEXC, 0x40000000)
    eh = struct.unpack_from('<16sHHIIIIIHHHHHH', guard)
    entry = eh[4]
    for i in range(eh[10]):
        ph = struct.unpack_from('<8I', guard, eh[5] + i * eh[9])
        if ph[0] != 1:
            continue
        vaddr, off, filesz, memsz = ph[2], ph[1], ph[4], ph[5]
        lo, hi = vaddr & ~0xFFF, (vaddr + memsz + 0xFFF) & ~0xFFF
        m.mem_map(lo, hi - lo)
        m.mem_write(vaddr, guard[off:off + filesz])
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
    rnd = STACK - 0x100
    m.mem_write(rnd, bytes(range(16)))
    first = min(struct.unpack_from('<8I', guard, eh[5] + i * eh[9])[2] for i in range(eh[10])
                if struct.unpack_from('<8I', guard, eh[5] + i * eh[9])[0] == 1)
    auxv = (3, first + eh[5], 4, eh[9], 5, eh[10], 6, 0x1000, 9, entry, 16, 0x1FB0D7, 25, rnd, 0, 0)
    m.mem_write(sp, struct.pack(f'<{3 + len(ptrs) + len(auxv)}I', len(argv), *ptrs, 0, 0, *auxv))
    m.reg_write(A.UC_ARM_REG_SP, sp)
    files = {'/proc/1/comm': b'init\n', f'/proc/{PID}/comm': b'im.elf\n', f'/proc/{PID}/maps': proc.maps(),
             '/tmp_bt/mlv2/mlv2.req': req}
    dirs = {'/proc': ['1', str(PID), 'self', 'meminfo'], f'/proc/{PID}/task': [str(t) for t in proc.tids]}
    fds, out, state = {}, bytearray(), {'next': 3, 'exit': None, 'attached': set(), 'brk': 0x7E000000, 'mm': 0x70000000}
    m.mem_map(state['brk'], 0x200000)
    m.mem_map(0xFFFF0000, 0x1000)
    m.mem_write(0xFFFF0FA0, bytes.fromhex('1eff2fe1'))
    m.mem_write(0xFFFF0FC0, bytes.fromhex('003092e5003053e000108205000073e21eff2fe1'))
    m.mem_write(0xFFFF0FE0, bytes.fromhex('08009fe51eff2fe1'))
    m.mem_write(0xFFFF0FFC, struct.pack('<I', 2))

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
        elif n == 4:
            if r[0] in (1, 2):
                out.extend(m.mem_read(r[1], r[2]))
            ret(r[2])
        elif n == 145:
            f = fds.get(r[0])
            if not f or f['path'] not in files:
                ret(-9)
                return
            total = 0
            for i in range(r[2]):
                base, ln = struct.unpack('<II', m.mem_read(r[1] + 8 * i, 8))
                data = files[f['path']][f['pos']:f['pos'] + ln]
                m.mem_write(base, data)
                f['pos'] += len(data)
                total += len(data)
                if len(data) < ln:
                    break
            ret(total)
        elif n == 146:
            total = 0
            for i in range(r[2]):
                base, ln = struct.unpack('<II', m.mem_read(r[1] + 8 * i, 8))
                if r[0] in (1, 2):
                    out.extend(m.mem_read(base, ln))
                total += ln
            ret(total)
        elif n in (5, 322):
            path = cstr(r[0] if n == 5 else r[1])
            if path in files or path in dirs or path == f'/proc/{PID}/mem':
                fd = state['next']
                state['next'] += 1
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
            req_op, tid, addr, data = r[0], r[1], r[2], r[3]
            if tid not in proc.tids:
                ret(-3)
            elif req_op == 16:
                state['attached'].add(tid)
                ret(0)
            elif req_op == 17:
                state['attached'].discard(tid)
                ret(0)
            elif req_op == 12:
                regs = [0] * 18
                regs[15] = proc.vb + 0x15FBB8 + 0x40
                m.mem_write(data, struct.pack('<18I', *regs))
                ret(0)
            elif req_op == 4:
                ok = tid in state['attached'] and proc.write(addr, struct.pack('<I', data & 0xFFFFFFFF))
                ret(0 if ok else -5)
            else:
                ret(-22)
        elif n == 114:
            if r[1]:
                m.mem_write(r[1], struct.pack('<I', 0x137F))
            ret(r[0])
        elif n == 45:
            if r[0]:
                state['brk'] = r[0]
            ret(state['brk'])
        elif n == 192:
            size = (r[1] + 0xFFF) & ~0xFFF
            a = state['mm']
            m.mem_map(a, size)
            state['mm'] += size + 0x1000
            ret(a)
        elif n == 397:
            f = fds.get(r[0])
            if not f:
                ret(-9)
                return
            is_dir = f['path'] in dirs
            size = len(files.get(f['path'], b''))
            m.mem_write(r[4], b'\0' * 0x100)
            m.mem_write(r[4], struct.pack('<I', 0x7FF))
            m.mem_write(r[4] + 0x1C, struct.pack('<H', 0o40555 if is_dir else 0o100444))
            m.mem_write(r[4] + 0x28, struct.pack('<Q', size))
            ret(0)
        elif n == 983045:
            m.mem_write(0xFFFF0FF0, struct.pack('<I', r[0]))
            m.reg_write(A.UC_ARM_REG_C13_C0_3, r[0])
            ret(0)
        elif n == 242:
            m.mem_write(r[2], struct.pack('<I', 1))
            ret(4)
        elif n in (54, 175, 20, 224, 256, 338, 140, 108, 197, 195, 91, 125, 398, 221):
            ret(0)
        elif n in (191, 263, 327, 332, 384, 403):
            ret(-38)
        else:
            print('unhandled syscall', n)
            ret(-38)

    m.hook_add(uc.UC_HOOK_INTR, hook_intr)
    m.emu_start(entry, 0xFFFFFFFF, count=200_000_000)
    return state['exit'], out.decode(errors='replace'), state['attached']


VB, TB = 0x15F00000, 0x05800000
proc = Proc(VB, TB)
before = {k: proc.read(VB + v, 16) for k, v in HOOKS.items()}

rc, out, att = run_guard(proc, ['check', '/tmp_bt/mlv2/mlv2.req'])
print(out)
check(rc == 0 and 'STATE hooks=stock v1_build=-1 shim=zero' in out and 'MLV2_RESULT=0 changed=0' in out,
      'check on stock 2.03: stock/zero, no change')
check(f'view_bias={(VB - REF_VIEW) & 0xffffffff:08x} testcmd_bias={(TB - REF_TC) & 0xffffffff:08x}' in out,
      'biases from /proc/<pid>/maps')

rc, out, att = run_guard(proc, ['install', '/tmp_bt/mlv2/mlv2.req'])
print(out)
check(rc == 0 and 'INSTALLED' in out and 'MLV2_RESULT=0 changed=1' in out and not att,
      'install: INSTALLED, all threads detached')
hdr = struct.unpack_from('<9I', REQ)
shim_len = hdr[3]
entries = [e + (TB - REF_TC) for e in hdr[4:7]]
sr = proc.read(VB + HOOKS['set_root'], 16)
check(sr == bytes.fromhex('dff800f0') + struct.pack('<I', entries[0]) + b'\x00\xbf' * 4,
      f'set_root site: ldr.w pc + aligned literal, no pad ({sr.hex()})')
check(all((VB + HOOKS[k] + 4) % 4 == 0 for k in HOOKS), 'all three literal words are 4-byte aligned')
rf = proc.read(VB + HOOKS['refresh'], 16)
check(rf == bytes.fromhex('dff800f0') + struct.pack('<I', entries[1]) + b'\x00\xbf' * 3 + b'\x4f\xf0',
      f'refresh site keeps the first half of mov.w r3, #-1 at +0xe ({rf.hex()})')
oi = proc.read(VB + HOOKS['open_item'], 12)
check(oi == bytes.fromhex('dff800f0') + struct.pack('<I', entries[2]) + L.FW203_HOOKS['open_item']['original'][8:12],
      f'open_item site ({oi.hex()})')
for r in RECTS:
    check(proc.read(VB + r, 8) == bytes.fromhex('150200005b004200'), f'tab rectangle slot 6 at +{r:#x}')
cave = proc.read(TB + 0x2800, shim_len)
check(cave[4:8] == struct.pack('<I', (VB - REF_VIEW) & 0xffffffff) and cave[8:12] == struct.pack('<I', (TB - REF_TC) & 0xffffffff),
      'shim bias words relocated for the live layout')
nrel = struct.unpack_from('<I', REQ, 36 + 12 * hdr[8] + shim_len)[0]
check(nrel > 0, f'{nrel} shim relocations applied')
rest = bytearray(proc.view)
for k, v in HOOKS.items():
    rest[v:v + len(L.FW203_HOOKS[k]['original'])] = L.FW203_HOOKS[k]['original']
for r in RECTS:
    rest[r:r + 8] = b'\0' * 8
check(bytes(rest[:RX_FILESZ]) == VIEW[:RX_FILESZ], 'nothing else in viewUnified2.so changed')

rc, out, _ = run_guard(proc, ['check', '/tmp_bt/mlv2/mlv2.req'])
check('STATE hooks=v2 v1_build=-1 shim=shim' in out, 'check after install: v2/shim')
rc, out, _ = run_guard(proc, ['install', '/tmp_bt/mlv2/mlv2.req'])
check('ALREADY_INSTALLED' in out and 'changed=0' in out, 'second install is a no-op')

for site in ('set_root', 'refresh', 'open_item'):
    other = bytearray(VIEW)
    other[HOOKS[site] + 4] ^= 1
    p2 = Proc(VB, TB, bytes(other))
    rc, out, _ = run_guard(p2, ['install', '/tmp_bt/mlv2/mlv2.req'])
    check(rc != 0 and 'STATE hooks=unknown' in out and 'changed=0' in out and
          all(p2.read(VB + v, 16) == bytes(other[v:v + 16]) for v in HOOKS.values()),
          f'one changed byte at {site}: refused, nothing written')

zve10_like = bytearray(VIEW)
zve10_like[HOOKS['refresh']:HOOKS['refresh'] + 16] = bytes.fromhex('2de9f04f9fb006af044607f120004ff0')
p3 = Proc(VB, TB, bytes(zve10_like))
rc, out, _ = run_guard(p3, ['install', '/tmp_bt/mlv2/mlv2.req'])
check(rc != 0 and 'STATE hooks=unknown' in out and 'changed=0' in out,
      'the ZV-E10 refresh prologue at the 2.03 site is refused')

full = bytearray(VIEW)
full[RECTS[1]:RECTS[1] + 8] = b'\x01' * 8
p4 = Proc(VB, TB, bytes(full))
rc, out, _ = run_guard(p4, ['install', '/tmp_bt/mlv2/mlv2.req'])
check(rc != 0 and 'MLV2_RESULT=-14' in out and 'changed=0' in out and p4.read(VB + HOOKS['set_root'], 16) == before['set_root'],
      'a non-zero rectangle slot 6 is refused (-14), nothing written')

bad = bytearray(REQ)
bad[36 + 12 * hdr[8] + 0x40] ^= 0xFF
rc, out, _ = run_guard(Proc(VB, TB), ['install', '/tmp_bt/mlv2/mlv2.req'], bytes(bad))
check(rc == 3 and 'request invalid' in out, 'corrupted request refused')

for ob in OTHERS:
    p5 = Proc(VB, TB)
    rc, out, _ = run_guard(p5, ['install', '/tmp_bt/mlv2/mlv2.req'], (ob / 'mlv2.req').read_bytes(), (ob / 'mlv2_guard_arm').read_bytes())
    check(rc != 0 and 'changed=1' not in out and p5.view == Proc(VB, TB).view and p5.tc == Proc(VB, TB).tc,
          f'guard built for {ob.name} refuses the ILCE-7C FW 2.03 libraries, nothing written ({out.strip().splitlines()[-1] if out.strip() else rc})')

# ---- Zero-touch auto-boot EventManager::push arming (libObj.so mapped) ----
OB = 0x05D00000
p_ab = Proc(VB, TB, libobj_base=OB)
rc, out, att = run_guard(p_ab, ['install', '/tmp_bt/mlv2/mlv2.req'])
check(rc == 0 and 'INSTALLED' in out and 'AUTO_BOOT armed' in out and not att,
      'auto-boot with libObj.so: EventManager::push armed')
ab_entry = struct.unpack_from('<I', p_ab.read(TB + 0x2800 + 12, 4))[0]
ev_patched = p_ab.read(OB + EV_PUSH_OFF, 16)
check(ev_patched == bytes.fromhex('dff800f0') + struct.pack('<I', ab_entry) + b'\x00\xbf' * 4,
      f'EventManager::push patched to ml_hook_auto_boot {ab_entry:#x}')
rc, out, _ = run_guard(p_ab, ['check', '/tmp_bt/mlv2/mlv2.req'])
check('STATE hooks=v2 v1_build=-1 shim=shim' in out, 'check with libObj.so after auto-boot install: v2/shim')

# Mismatched EventManager::push bytes: fail-closed (no libObj.so write, Menu hooks still install)
bad_ev = bytearray(ORIG_EV_PUSH)
bad_ev[0] ^= 0xFF
p_bad_ev = Proc(VB, TB, libobj_base=OB, ev_bytes=bytes(bad_ev))
rc, out, _ = run_guard(p_bad_ev, ['install', '/tmp_bt/mlv2/mlv2.req'])
check(rc == 0 and 'INSTALLED' in out and 'AUTO_BOOT skipped=ev_mismatch' in out and
      p_bad_ev.read(OB + EV_PUSH_OFF, 16) == bytes(bad_ev),
      'auto-boot mismatch: skipped fail-closed, libObj.so untouched, Menu hooks installed')

# --no-auto-boot escape hatch
p_no_ab = Proc(VB, TB, libobj_base=OB)
rc, out, _ = run_guard(p_no_ab, ['install', '/tmp_bt/mlv2/mlv2.req', '--no-auto-boot'])
check(rc == 0 and 'INSTALLED' in out and 'AUTO_BOOT armed' not in out and
      p_no_ab.read(OB + EV_PUSH_OFF, 16) == ORIG_EV_PUSH,
      '--no-auto-boot leaves EventManager::push untouched')

print('RESULT', 'FAIL' if fails else 'PASS', len(fails))
sys.exit(1 if fails else 0)
