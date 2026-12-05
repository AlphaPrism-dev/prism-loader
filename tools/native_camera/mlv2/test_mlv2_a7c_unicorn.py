"""Offline Unicorn test of the ILCE-7C 2.00 Mod Loader v2 shim + core (E2770) against the real 2.00 hook sites.

viewUnified2.so (2.00 RX image) is mapped at a non-reference base and patched exactly as the guard
does (test_mlv2_a7c_guard_unicorn.py checks those bytes); libtestcmd.so carries the relocated shim in
its cave. Firmware entry points are called with a menu object laid out with the ILCE-6400
PAS_MenuListTab offsets (the 2.00 ones, zve10_layout.MENU_FIELDS). When a trampoline resumes the
original function, the harness checks the registers and stack at the resume point and then leaves
through that function's own epilogue. The native menu refresh (0x7fada8) runs its real code; only
its other callees are stubbed, so it reaches the patched row draw itself. Syscalls are emulated.

Usage: python tools/native_camera/mlv2/test_mlv2_a7c_unicorn.py BUILD_DIR LIB_DIR [WIFISYNC_MOD]
BUILD_DIR: build_wsl.sh --target a7c (mlv2.req, core.bin, TestMod.mod, ActionTest.mod,
SubmenuTest.mod, test_mod.elf). LIB_DIR: the 2.00 /usr/lib files (never committed). WIFISYNC_MOD: a
WiFiSync package (SMOD v2 + RLC1 + SMNU); its on()/off() entries are reached but not run.
"""
import hashlib
import re
import struct
import sys
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as A

# core_init logs the context version it was built with (core.c CTX_VERSION).
CTX_VERSION = int(re.search(r'#define CTX_VERSION\s+(\d+)u', Path(__file__).with_name('core.c').read_text()).group(1))

root = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(root))
from tools.native_camera.mlv2 import a7c_layout as L  # noqa: E402
from tools.research.pack_mod import extract_elf_text  # noqa: E402

B = Path(sys.argv[1])
LIB = Path(sys.argv[2])
WIFISYNC = Path(sys.argv[3]).read_bytes() if len(sys.argv) > 3 else None
VIEW_FILE = (LIB / 'viewUnified2.so').read_bytes()
TC_FILE = (LIB / 'libtestcmd.so').read_bytes()
if hashlib.sha256(VIEW_FILE).hexdigest() != L.VIEWUNIFIED2_SHA256 or hashlib.sha256(TC_FILE).hexdigest() != L.TESTCMD_SHA256:
    sys.exit('LIB_DIR is not the ILCE-7C 2.00 build')
REQ = (B / 'mlv2.req').read_bytes()
CORE = (B / 'core.bin').read_bytes()
TESTMOD = (B / 'TestMod.mod').read_bytes()
ACTION = (B / 'ActionTest.mod').read_bytes()
SUBMENU = (B / 'SubmenuTest.mod').read_bytes()
_, _, TSYMS = extract_elf_text((B / 'test_mod.elf').read_bytes(), expected_code_addr=0)

REF_VIEW, REF_TC, REF_MPR = 0x155E6000, 0x05660000, 0x07144000
VB, TB, OB, MPR = 0x15F00000, 0x05800000, 0x05D00000, 0x07000000   # live bases, all moved
SR, RF, OI = (L.HOOKS[k]['a7c'] for k in ('set_root', 'refresh', 'open_item'))
SR_FN = SR - 2                                     # push {r3, r4, r7, lr}
SET_TEXT, SET_MODE = L.CONSTANTS['SET_TEXT']['a7c'], L.CONSTANTS['SET_MODE']['a7c']
MR = 0x7FADA8
MR_CALLEES = (0x7F9FB4, 0x7FA02C, 0x7F9268, 0x7F9610, 0x7F947C, 0x7F9A60, 0x7FA970, 0x7FAC18)
EV_NEW, EV_CTOR, EV_PUSH, EV_MGR = (L.LIBOBJ_EVENTS[k]['a7c'] & ~1 for k in ('event_new', 'event_ctor', 'event_push', 'event_mgr'))
F = {'tab': 0x1F0, 'page': 0x1F4, 'row': 0x1F8, 'root': 0x186AC, 'title': 0x5470, 'rows': 0x9350, 'row_stride': 0x1118, 'row_label': 0x7C8, 'row_value': 0xB60, 'tabbar_icon': 0x97C}
TAB, TITLE, ROWS, STRIDE, LABEL, VALUE, TABBAR = (F[k] for k in ('tab', 'title', 'rows', 'row_stride', 'row_label', 'row_value', 'tabbar_icon'))
MENU, NODES, STUBS, TARGETS, STOP, MMAP0, STACK = 0x30000000, 0x31000000, 0x32000000, 0x33000000, 0x3F000000, 0x40000000, 0x50000000
ORIG12 = bytes.fromhex('2de9f04788b04ff014080122')                # TestMod's hook target bytes (harness only)
CON_PUT = 0x89D740                                                 # ZV-E10 libmpr.so ConPutWriteStill (WiFiSync profile)
fails = []


def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond:
        fails.append(msg)


hdr = struct.unpack_from('<9I', REQ)
shim_len = hdr[3]
shim_off = 36 + 12 * hdr[8]
shim = bytearray(REQ[shim_off:shim_off + shim_len])
nrel = struct.unpack_from('<I', REQ, shim_off + shim_len)[0]
for r in struct.unpack_from(f'<{nrel}I', REQ, shim_off + shim_len + 4):
    off = r & 0x3FFFFFFF
    w = struct.unpack_from('<I', shim, off)[0] + ((VB - REF_VIEW) if r >> 30 else (TB - REF_TC))
    struct.pack_into('<I', shim, off, w & 0xFFFFFFFF)
entries = [e + (TB - REF_TC) for e in hdr[4:7]]
JUMP = bytes.fromhex('dff800f0')                                    # ldr.w pc, [pc, #0]
PATCH = {'set_root': JUMP + struct.pack('<I', entries[0]) + b'\x00\xbf' * 4,
         'refresh': JUMP + struct.pack('<I', entries[1]) + b'\x00\xbf' * 3 + b'\x4f\xf0',
         'open_item': JUMP + struct.pack('<I', entries[2]) + L.HOOKS['open_item']['original'][8:]}


def maps_text(libmpr=True):
    lines = [f'{OB:08x}-{OB + 0x1490000:08x} r-xp 00000000 fc:0f 2111       /usr/lib/libObj.so']
    if libmpr:
        lines.append(f'{MPR:08x}-{MPR + 0xCC0000:08x} r-xp 00000000 fc:0f 2140       /usr/lib/libmpr.so')
    lines.append(f'{VB:08x}-{VB + 0xAE5000:08x} r-xp 00000000 fc:0f 2255       /usr/lib/viewUnified2.so')
    return ('\n'.join(lines) + '\n').encode()


class Cam:
    def __init__(self, files, core=CORE, libmpr_in_maps=True):
        self.files = {'/tmp_bt/mlv2/core.bin': core, '/tmp_bt/mlv2/sd-managed': b'',
                      '/proc/self/maps': maps_text(libmpr_in_maps)}
        self.files.update(files)
        self.events, self.native_refresh, self.stubbed = [], 0, []
        self.fds, self.nfd, self.mm, self.maps = {}, 3, MMAP0, []
        self.texts, self.modes, self.entries_hit = [], [], []
        self.mod_entries = {}                  # mapping size -> (on, off) entry offsets to intercept
        m = self.m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        view = bytearray(VIEW_FILE[:0xAE40A4])
        for name, at in (('set_root', SR), ('refresh', RF), ('open_item', OI)):
            assert view[at:at + len(PATCH[name])] == L.HOOKS[name]['original'][:len(PATCH[name])]
            view[at:at + len(PATCH[name])] = PATCH[name]
        m.mem_map(VB, (0xAE40A4 + 0xFFF) & ~0xFFF, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        m.mem_write(VB, bytes(view))
        m.mem_map(VB + 0xAEC000, 0xDA0000 - 0xAEC000)                      # RW + .bss (v1 anchor at +0xd9e550)
        tc = bytearray(TC_FILE) + b'\0' * (0x3000 - len(TC_FILE))
        tc[0x2800:0x2800 + shim_len] = shim
        m.mem_map(TB, 0x3000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        m.mem_write(TB, bytes(tc))
        for base, size in ((MENU, 0x20000), (NODES, 0x10000), (STUBS, 0x1000), (TARGETS, 0x1000), (STOP, 0x1000),
                           (STACK - 0x20000, 0x20000), (0x3E000000, 0x1000)):
            m.mem_map(base, size)
        m.mem_write(TARGETS + 0x100, ORIG12)
        m.mem_write(STUBS, b'\x00\x20\x70\x47' * 0x100)                     # movs r0, #0; bx lr
        for page in sorted({(OB + a) & ~0xFFF for a in (EV_NEW, EV_CTOR, EV_PUSH, EV_MGR)}):
            m.mem_map(page, 0x1000)
        m.mem_write(OB + EV_MGR, struct.pack('<I', 0x3E000100))
        self.mpr_site = bytes(range(12))                                    # stands for the 12 capture-site bytes
        m.mem_map(MPR + (CON_PUT & ~0xFFF), 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        m.mem_write(MPR + CON_PUT, self.mpr_site)
        vt = NODES + 0x1000
        m.mem_write(vt, struct.pack('<72I', *[(STUBS + 4 * i) | 1 for i in range(72)]))
        self.tabs = [NODES + 0x3000 + 0x40 * i for i in range(6)]
        for t in self.tabs:
            m.mem_write(t, struct.pack('<10I', vt, 0, 0, 0, NODES, 2, 1, 0, 0, 0))
        m.mem_write(NODES + 0x2000, struct.pack('<6I', *self.tabs))
        self.root = NODES
        m.mem_write(NODES, struct.pack('<10I', vt, NODES + 0x2000, 6, 0, 0, 1, 1, 0, 0, 0))
        m.hook_add(uc.UC_HOOK_INTR, self.syscall)
        m.hook_add(uc.UC_HOOK_CODE, self.code)
        self.resume = {}

    # ---- helpers ----
    def u32(self, a):
        return struct.unpack('<I', self.m.mem_read(a, 4))[0]

    def cstr(self, a):
        s = bytearray()
        while (c := self.m.mem_read(a, 1)[0]):
            s.append(c)
            a += 1
        return s.decode(errors='replace')

    def ret(self, v=0):
        self.m.reg_write(A.UC_ARM_REG_R0, v & 0xFFFFFFFF)
        self.m.reg_write(A.UC_ARM_REG_PC, self.m.reg_read(A.UC_ARM_REG_LR))

    def regs(self):
        return {n: self.m.reg_read(getattr(A, f'UC_ARM_REG_{n.upper()}')) for n in
                ('r0', 'r1', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'sp', 'lr')}

    def code(self, m, pc, size, _):
        if pc == VB + SET_TEXT:
            self.texts.append((m.reg_read(A.UC_ARM_REG_R0) - MENU, self.cstr(m.reg_read(A.UC_ARM_REG_R1))))
            self.ret(0)
        elif pc == VB + SET_MODE:
            self.modes.append((m.reg_read(A.UC_ARM_REG_R0) - MENU, m.reg_read(A.UC_ARM_REG_R1)))
            self.ret(0)
        elif pc == VB + MR:
            self.native_refresh += 1
        elif pc - VB in MR_CALLEES:
            self.stubbed.append(pc - VB)          # binding, tab bar, page dots...: not emulated
            self.ret(0)
        elif pc == OB + EV_NEW:
            self.events.append(('new', m.reg_read(A.UC_ARM_REG_R0)))
            self.ret(0x3E000200)
        elif pc == OB + EV_CTOR:
            self.events.append(('ctor', m.reg_read(A.UC_ARM_REG_R0), m.reg_read(A.UC_ARM_REG_R1),
                                m.reg_read(A.UC_ARM_REG_R2), m.reg_read(A.UC_ARM_REG_R3)))
            self.ret(m.reg_read(A.UC_ARM_REG_R0))
        elif pc == OB + EV_PUSH:
            self.events.append(('push', m.reg_read(A.UC_ARM_REG_R0), m.reg_read(A.UC_ARM_REG_R1), m.reg_read(A.UC_ARM_REG_R2)))
            self.ret(1)
        elif pc in self.resume:
            self.resume[pc](self.regs())
        else:
            for base, size in self.maps:
                ent = self.mod_entries.get(size)
                if ent and pc in (base + (ent[0] & ~1), base + (ent[1] & ~1)):
                    self.entries_hit.append((pc - base, m.reg_read(A.UC_ARM_REG_R0), base))
                    self.ret(0)
                    break

    def syscall(self, m, intno, _):
        r = [m.reg_read(getattr(A, f'UC_ARM_REG_R{i}')) for i in range(8)]
        n = r[7]

        def out(v):
            m.reg_write(A.UC_ARM_REG_R0, v & 0xFFFFFFFF)
        if n == 5:
            path, flags = self.cstr(r[0]), r[1]
            is_dir = path in ('/tmp_bt/mods', '/tmp_bt/mods/')
            if path in self.files or is_dir or (flags & 0x40):
                if flags & 0x40 and path not in self.files:
                    self.files[path] = b''
                if flags & 0x200:
                    self.files[path] = b''
                fd = self.nfd
                self.nfd += 1
                self.fds[fd] = [path, 0]
                out(fd)
            else:
                out(-2)
        elif n == 3:
            f = self.fds.get(r[0])
            data = self.files.get(f[0], b'')[f[1]:f[1] + r[2]] if f else b''
            m.mem_write(r[1], data)
            if f:
                f[1] += len(data)
            out(len(data))
        elif n == 4:
            f = self.fds.get(r[0])
            if f:
                self.files[f[0]] = self.files.get(f[0], b'') + bytes(m.mem_read(r[1], r[2]))
            out(r[2])
        elif n == 6:
            self.fds.pop(r[0], None)
            out(0)
        elif n == 19:
            f = self.fds.get(r[0])
            if f:
                f[1] = r[1]
            out(r[1])
        elif n == 10:
            out(0 if self.files.pop(self.cstr(r[0]), None) is not None else -2)
        elif n == 217:
            f = self.fds.get(r[0])
            if not f or f[1]:
                out(0)
                return
            names = ['.', '..'] + sorted(k.split('/')[-1] for k in self.files if k.startswith('/tmp_bt/mods/') and k.endswith('.mod'))
            blob = bytearray()
            for i, nm in enumerate(names):
                b = nm.encode() + b'\0'
                rl = (19 + len(b) + 7) & ~7
                blob += struct.pack('<QqHB', i + 1, i + 1, rl, 8) + b + b'\0' * (rl - 19 - len(b))
            m.mem_write(r[1], bytes(blob))
            f[1] = 1
            out(len(blob))
        elif n == 192:
            size = (r[1] + 0xFFF) & ~0xFFF
            a = self.mm
            m.mem_map(a, size)
            self.maps.append((a, size))
            self.mm += size + 0x1000
            out(a)
        elif n == 125:
            m.mem_protect(r[0] & ~0xFFF, ((r[0] + r[1] + 0xFFF) & ~0xFFF) - (r[0] & ~0xFFF), uc.UC_PROT_ALL)
            out(0)
        elif n in (0xF0002, 241):
            out(0)
        elif n == 242:
            m.mem_write(r[2], struct.pack('<I', 1))
            out(0)
        else:
            print('unhandled syscall', n)
            out(-38)

    def call(self, fn, *args):
        m = self.m
        for i, v in enumerate(args):
            m.reg_write(getattr(A, f'UC_ARM_REG_R{i}'), v)
        for i, v in zip(range(4, 12), (0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888, 0x99999999,
                                        0xAAAAAAAA, 0xBBBBBBBB)):
            m.reg_write(getattr(A, f'UC_ARM_REG_R{i}'), v)
        m.reg_write(A.UC_ARM_REG_SP, STACK - 0x100)
        m.reg_write(A.UC_ARM_REG_LR, STOP | 1)
        try:
            m.emu_start(fn | 1, STOP, count=50_000_000)
        except uc.UcError as e:
            pc = m.reg_read(A.UC_ARM_REG_PC)
            print(f'EMU ERROR {e} pc={pc:#x} lr={m.reg_read(A.UC_ARM_REG_LR):#x} sp={m.reg_read(A.UC_ARM_REG_SP):#x} '
                  f'bytes={bytes(m.mem_read(pc & ~1, 8)).hex()}')
            raise
        return m.reg_read(A.UC_ARM_REG_R0)

    def callee_saved(self):
        return [self.m.reg_read(getattr(A, f'UC_ARM_REG_R{i}')) for i in range(4, 12)]

    def log(self):
        return self.files.get('/tmp_bt/mods/mod_loader.log', b'').decode()

    def row_texts(self):
        return [(o, t) for o, t in self.texts if o != TITLE]

    def leaf(self, k=0):
        tab = self.u32(self.root + 4)
        tab7 = self.u32(tab + 6 * 4)
        page = self.u32(self.u32(tab7 + 4))
        return self.u32(self.u32(page + 4) + 4 * k)

    def open_mods(self, page=1, row=0):
        set_root_resume(self)
        self.call(VB + SR_FN, MENU, self.root)
        self.m.mem_write(MENU + TAB, struct.pack('<3I', 7, page, row))

    def refresh(self, arg=0):
        refresh_resume(self)
        self.texts.clear()
        self.call(VB + RF, MENU, arg)

    def mod_base(self, hook_target=TARGETS + 0x100):
        return self.u32(hook_target + 8) - TSYMS['t_hook']


ENTRY_SP = STACK - 0x100
SAVED = [0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888, 0x99999999, 0xAAAAAAAA, 0xBBBBBBBB]


def set_root_resume(cam):
    seen = {}

    def at(regs):
        seen.update(regs)
        seen['stored'] = cam.u32(MENU + F['root'])
        cam.m.reg_write(A.UC_ARM_REG_PC, (VB + (SR + 0x10) + 4) | 1)   # skip bl binding; own epilogue
    cam.resume[VB + (SR + 0x10)] = at
    return seen


def refresh_resume(cam):
    seen = {}

    def at(regs):
        seen.update(regs)
        cam.m.reg_write(A.UC_ARM_REG_PC, (VB + 0x7FA93E) | 1)              # row draw's own epilogue
    cam.resume[VB + (RF + 0xE)] = at
    return seen


def open_item_resume(cam):
    seen = {}

    def at(regs):
        seen.update(regs)                                                   # original openLevel2Popup continues

    def later(regs):
        seen['after'] = dict(regs, leaf_stored=cam.u32(MENU + 0x186B0))
        cam.m.reg_write(A.UC_ARM_REG_R8, 0x1234)
        cam.m.reg_write(A.UC_ARM_REG_PC, (VB + 0x7FAD9C) | 1)              # mov r0, r8; own epilogue
    cam.resume[VB + (OI + 0x8)] = at
    cam.resume[VB + 0x7FACF4] = later                                       # its first bl (0x861f90)
    return seen


# ---- 1. menu opens: set_root through the patched 2.00 site ----
cam = Cam({'/tmp_bt/mods/TestMod.mod': TESTMOD})
seen = set_root_resume(cam)
r0 = cam.call(VB + SR_FN, MENU, cam.root)
check(seen.get('stored') == cam.root and seen.get('r4') == MENU and seen.get('r7') == seen.get('sp') == ENTRY_SP - 16,
      'set_root replay: menu+0x186ac = root, r4 = menu, r7 = sp after push {r3,r4,r7,lr}')
check(r0 == 1 and cam.m.reg_read(A.UC_ARM_REG_SP) == ENTRY_SP and cam.m.reg_read(A.UC_ARM_REG_R4) == 0x44444444,
      'set_root returns through its own epilogue with callee-saved registers restored')
check(cam.u32(cam.root + 8) == 7 and cam.u32(cam.u32(cam.root + 4) + 24) != 0, 'root has 7 children; tab 7 is the Mods node')
log = cam.log()
check('core_load' in log and f'core_init {CTX_VERSION:08x}' in log,
      f'shim loaded core.bin and core_init ran (CTX {CTX_VERSION})')
check('tab_icon_tab6' in log, 'no ModsTabLook on 2.00: tab uses the 6th tab icon')
check(cam.u32(VB + L.V1_ANCHOR['offset']) == 0x444F4D53 and cam.u32(VB + L.V1_ANCHOR['offset'] + 4) != 0,
      'fresh install wrote the anchor block at the end of .bss (+0xd9e550)')

# ---- 2. refresh on tab 7 draws the Mods rows with the ILCE-6400 widget offsets ----
cam.m.mem_write(MENU + TAB, struct.pack('<3I', 7, 1, 0))
seen = refresh_resume(cam)
cam.texts.clear()
cam.call(VB + RF, MENU, 0x5A5A)
check(seen.get('r4') == MENU and seen.get('r7') == seen.get('sp') + 0x18 and seen.get('r0') == seen.get('r7') + 0x20 and
      seen.get('r1') == 0x5A5A and seen.get('sp') == ENTRY_SP - 8 - 36 - 0x6C,
      'refresh replay: frame 0x6c/0x18, menu in r4, r0 = r7 + 0x20, r1 kept, at 0x7fa726')
check(cam.m.reg_read(A.UC_ARM_REG_SP) == ENTRY_SP and cam.callee_saved() == SAVED,
      'row draw leaves through its own epilogue (add.w r7, #0x54) into the shim, r4-fp restored')
check((TABBAR, 3) in cam.modes, 'shim sets mode 3 on the tab-bar icon at menu+0x97c')
check((TITLE, 'Mods') in cam.texts, 'title GEN_Label menu+0x5470 = "Mods"')
check(cam.row_texts()[:2] == [(ROWS + LABEL, 'Test Mod'), (ROWS + VALUE, 'OFF')],
      f'row 0 label/value at menu+0x9350+0x7c8/+0xb60: {cam.row_texts()[:2]}')

# ---- 3. OK on the mod: openLevel2Popup hook consumes it and switches ON (hook fixup, on()) ----
leaf = cam.leaf(0)
cam.texts.clear()
r0 = cam.call(VB + OI, MENU, leaf)
base = cam.mod_base()
hook = bytes(cam.m.mem_read(TARGETS + 0x100, 12))
check(r0 == 0 and 'mod_on' in cam.log() and hook[:8] == bytes.fromhex('dff804f000bf00bf') and base % 0x1000 == 0,
      f'OK -> mod ON, hook jumps to t_hook at load base {base:#x}')
check(cam.u32(base + TSYMS['t_counter']) == 1 and (ROWS + VALUE, 'ON') in cam.texts, 'on() ran once; row value redrawn as ON')
check(cam.m.reg_read(A.UC_ARM_REG_SP) == ENTRY_SP and cam.callee_saved() == SAVED,
      'consumed enter returns straight to the caller, stack balanced')
cam.texts.clear()
cam.call(VB + OI, MENU, leaf)
check(bytes(cam.m.mem_read(TARGETS + 0x100, 12)) == ORIG12 and cam.u32(base + TSYMS['t_counter']) == 0x101 and
      'mod_off' in cam.log() and (ROWS + VALUE, 'OFF') in cam.texts, 'second OK -> off() ran, hook bytes restored, mod OFF')

# ---- 4. a native leaf goes to the original openLevel2Popup ----
seen = open_item_resume(cam)
native = cam.tabs[0]
r0 = cam.call(VB + OI, MENU, native)
after = seen.get('after', {})
check(seen.get('r3') == MENU + 0x186B0 and seen.get('r0') == MENU and seen.get('r1') == native and seen.get('sp') == ENTRY_SP,
      'native leaf: replay add.w r3, r0, #0x18400; add.w r3, #0x2b0, resume at +8 (push.w)')
check(after.get('leaf_stored') == native and after.get('r4') == MENU and after.get('r5') == native and
      after.get('r7') == after.get('sp') == ENTRY_SP - 28 - 44, 'original prologue runs: str leaf at menu+0x186b0, frame 0x2c')
check(r0 == 0x1234 and cam.m.reg_read(A.UC_ARM_REG_SP) == ENTRY_SP and cam.callee_saved() == SAVED,
      'original epilogue returns its own r0 and restores r4-fp')

# ---- 5. other tab: no Mods text ----
cam.m.mem_write(MENU + TAB, struct.pack('<I', 2))
cam.refresh()
check(not cam.texts, 'refresh on tab 2 writes no Mods text')

# ---- 6. mod ON, then SD disabled: OFF and the stock menu comes back ----
cam.m.mem_write(MENU + TAB, struct.pack('<I', 7))
cam.call(VB + OI, MENU, leaf)
base6 = cam.mod_base()
check(cam.u32(base6 + TSYMS['t_counter']) == 1, 'mod ON again')
cam.files['/tmp_bt/mlv2/sd-disabled'] = b''
cam.modes.clear()
cam.refresh()
check(not cam.modes, 'sd-disabled: shim leaves the tab-bar icon alone')
set_root_resume(cam)
cam.call(VB + SR_FN, MENU, cam.root)
check(bytes(cam.m.mem_read(TARGETS + 0x100, 12)) == ORIG12 and cam.u32(base6 + TSYMS['t_counter']) == 0x101,
      'sd-disabled switched the running mod OFF and restored its hook')
check(cam.u32(cam.root + 8) == 6 and cam.u32(cam.root + 4) == NODES + 0x2000, 'stock root restored (6 children)')
check('/tmp_bt/mlv2/sd-stopped' in cam.files, 'core acknowledged the stop (sd-stopped)')

# ---- 7. a corrupted core.bin is refused; the menu stays stock ----
bad = bytearray(CORE)
bad[100] ^= 0xFF
cam2 = Cam({'/tmp_bt/mods/TestMod.mod': TESTMOD}, core=bytes(bad))
set_root_resume(cam2)
cam2.call(VB + SR_FN, MENU, cam2.root)
check('core_bad' in cam2.log() and 'core_load' not in cam2.log() and cam2.u32(cam2.root + 8) == 6,
      'bad core hash: core_bad, no Mods tab')

# ---- 8. a corrupted .mod is listed as ERR and never runs ----
badmod = bytearray(TESTMOD)
badmod[-4] ^= 0xFF
cam3 = Cam({'/tmp_bt/mods/TestMod.mod': bytes(badmod)})
cam3.open_mods()
cam3.refresh()
cam3.call(VB + OI, MENU, cam3.leaf(0))
check((ROWS + VALUE, 'ERR') in cam3.texts and bytes(cam3.m.mem_read(TARGETS + 0x100, 12)) == ORIG12,
      f'bad mod hash: ERR row, hook never written ({cam3.row_texts()[:2]})')

# ---- 9. action item and SMNU submenu; the submenu opens through the real native menu refresh ----
cam4 = Cam({'/tmp_bt/mods/ActionTest.mod': ACTION, '/tmp_bt/mods/SubmenuTest.mod': SUBMENU})
cam4.open_mods()
cam4.refresh()
rows = [t for o, t in cam4.texts if o in (ROWS + LABEL, ROWS + STRIDE + LABEL)]
vals = [t for o, t in cam4.texts if o in (ROWS + VALUE, ROWS + STRIDE + VALUE)]
check(rows == ['Submenu Test', 'USB Streaming Test'] and vals == ['OFF >', ''],
      f'two rows: submenu "OFF >", idle action (empty value) ({rows}, {vals})')
cam4.texts.clear()
r0 = cam4.call(VB + OI, MENU, cam4.leaf(1))
check(r0 == 0 and 'action_close' in cam4.log() and 'action_close_unavailable' not in cam4.log(),
      'action press: on() and the MENU key is posted')
check(cam4.events == [('new', 16), ('ctor', 0x3E000200, 0x15010102, 4, 1), ('push', 0x3E000100, 0x3E000200, 1)],
      f'MENU event through the 2.00 libObj: operator new(16), Event(0x15010102, 4, 1), push(g_pEvtMgr, ev, 1) ({cam4.events})')
check((ROWS + STRIDE + VALUE, 'Active') in cam4.texts, 'running action shows "Active"')
cam4.call(VB + OI, MENU, cam4.leaf(1))
check(len(cam4.events) == 3 and 'mod_off' in cam4.log(), 'second press stops it; no second MENU key')
cam4.texts.clear()
seen = refresh_resume(cam4)
cam4.call(VB + OI, MENU, cam4.leaf(0))
sub = [t for o, t in cam4.texts]
check(cam4.native_refresh == 1 and cam4.stubbed == list(MR_CALLEES[1:]) and
      seen.get('r4') == MENU and seen.get('r1') == 0,
      f'entering the submenu runs the native refresh 0x7fada8, which calls the patched row draw with r1 = 0 ({[hex(x) for x in cam4.stubbed]})')
check(cam4.u32(MENU + F['page']) == 1 and cam4.u32(MENU + F['row']) == 1, 'page 1, row 1 (Mod Status) set before the refresh')
check(sub[:1] == ['Submenu Test'] and '< Back' in sub and 'Mod Status' in sub and 'Binning Mode' in sub and '2x2 Bayer' in sub,
      f'submenu rows ({sub[:8]})')
cam4.texts.clear()
cam4.call(VB + OI, MENU, cam4.leaf(2))                                     # Binning Mode: next option (mod OFF)
check((ROWS + 2 * STRIDE + VALUE, '2x2 Mono') in cam4.texts, 'option cycles while OFF')
cam4.call(VB + OI, MENU, cam4.leaf(1))                                     # Mod Status -> ON
sbase = cam4.mod_base()
check(cam4.u32(sbase + TSYMS['t_counter']) == 1, 'Mod Status -> ON: on() ran')
cam4.call(VB + OI, MENU, cam4.leaf(3))                                     # Photon Gain while ON -> cfg(2)
check(cam4.u32(sbase + TSYMS['t_counter']) == 0x1001 and 'mod_cfg' in cam4.log(), 'live edit calls cfg(2)')
cam4.call(VB + OI, MENU, cam4.leaf(1))                                     # Mod Status -> OFF
check(cam4.u32(sbase + TSYMS['t_counter']) == 0x1101 and bytes(cam4.m.mem_read(TARGETS + 0x100, 12)) == ORIG12,
      'OFF from Mod Status: off() ran, hook restored')
cam4.texts.clear()
cam4.call(VB + OI, MENU, cam4.leaf(0))                                     # < Back
check(any(t == 'Mods' for o, t in cam4.texts if o == TITLE) and cam4.native_refresh == 2, 'Back returns to the Mods list')

# ---- 10. WiFiSync package (SMOD v2 + RLC1 libmpr.so + SMNU, no hook record) ----
if WIFISYNC:
    magic, ver, flags, name, code_size, fnv, bss, on, off, nh = struct.unpack_from('<III32sIIIIII', WIFISYNC, 0)
    p = 68 + 40 * nh + code_size
    rmagic, cnt = struct.unpack_from('<II', WIFISYNC, p)
    nlib, nrel_ws = cnt & 0xFFFF, cnt >> 16
    libs = [struct.unpack_from('<II24s', WIFISYNC, p + 8 + 32 * i) for i in range(nlib)]
    words = struct.unpack_from(f'<{nrel_ws}I', WIFISYNC, p + 8 + 32 * nlib)
    cfg_off = struct.unpack_from('<IBB', WIFISYNC, p + 8 + 32 * nlib + 4 * nrel_ws + 4)[2]      # SMNU bss_cfg_off
    file_word = {w: struct.unpack_from('<I', WIFISYNC, 68 + 40 * nh + w)[0] for w in words}
    check(magic == 0x444F4D53 and ver == 2 and flags == 0x24 and nh == 0 and rmagic == 0x31434C52 and
          [(lo, n.split(b'\0')[0]) for lo, hi, n in libs] == [(REF_MPR, b'libmpr.so')],
          f'WiFiSync: SMOD v2, RLC1 + SMNU, no hook record, one library libmpr.so ({len(WIFISYNC)} B, {nrel_ws} words)')
    need = (code_size + bss + 0xFFF) & ~0xFFF
    cam5 = Cam({'/tmp_bt/mods/WiFiSync.mod': WIFISYNC})
    cam5.mod_entries[need] = (on, off)
    cam5.open_mods()
    cam5.refresh()
    check(cam5.row_texts()[:2] == [(ROWS + LABEL, 'WiFiSync'), (ROWS + VALUE, 'OFF >')] and 'mod_on' not in cam5.log(),
          f'WiFiSync listed with its submenu, not switched on by itself ({cam5.row_texts()[:2]})')
    cam5.texts.clear()
    cam5.call(VB + OI, MENU, cam5.leaf(0))                                 # open its submenu
    sub = [t for o, t in cam5.texts]
    check('Standby Mode' in sub and 'AP Width' in sub and 'AP Channel' in sub, f'SMNU parsed: {sub[:9]}')
    cam5.texts.clear()
    cam5.call(VB + OI, MENU, cam5.leaf(3))                                 # AP Width: 80 -> 40 MHz (OFF)
    check((ROWS + 3 * STRIDE + VALUE, '40 MHz') in cam5.texts, 'AP Width cycles to 40 MHz while OFF')
    mpr_before = bytes(cam5.m.mem_read(MPR + CON_PUT, 12))
    cam5.call(VB + OI, MENU, cam5.leaf(1))                                 # Mod Status -> ON
    hit = cam5.entries_hit[:1]
    wbase = hit[0][2] if hit else 0
    check(hit and hit[0][:2] == (on & ~1, 1) and 'mod_on' in cam5.log() and 'tgl_err' not in cam5.log(),
          f'ON: code hash ok, on(1) reached at base {wbase:#x} + {on:#x} (not run here)')
    moved = [cam5.u32(wbase + w) for w in words]
    want = [(file_word[w] + MPR - REF_MPR) & 0xFFFFFFFF for w in words]
    check(moved == want, f'all {nrel_ws} RLC1 words moved by the live libmpr.so base ({MPR:#x} - {REF_MPR:#x})')
    zp = {file_word[w] - REF_MPR: cam5.u32(wbase + w) for w in words}
    check(zp.get(CON_PUT + 0x10C) == MPR + CON_PUT + 0x10C and zp.get(CON_PUT + 0x0D) == MPR + CON_PUT + 0x0D,
          'ZV-E10 profile pair: literal word = libmpr + 0x89d84c, resume = libmpr + 0x89d74d (Thumb)')
    cfg = bytes(cam5.m.mem_read(wbase + code_size + cfg_off, 3))
    check(cfg == b'\0\1\0' and bytes(cam5.m.mem_read(wbase + code_size + cfg_off + 4, 64)) == b'\0' * 64,
          f'bss zeroed; submenu choices written at bss+{cfg_off} before on() ({cfg.hex()})')
    check(bytes(cam5.m.mem_read(MPR + CON_PUT, 12)) == mpr_before,
          'loader wrote nothing in libmpr.so: the capture hook is the mod\'s own job at ON')
    loader = [('set_root', VB + SR, 16), ('refresh', VB + RF, 16), ('open_item', VB + OI, 12),
              ('rect1', VB + L.RECT_TABLES['rect_tbl1_slot6']['zve10'], 8), ('rect2', VB + L.RECT_TABLES['rect_tbl2_slot6']['zve10'], 8),
              ('cave', TB + 0x2800, 2048), ('anchor', VB + L.V1_ANCHOR['offset'], 8)]
    mpr_map = (MPR, MPR + 0xCC0000)
    check(all(a + n <= mpr_map[0] or a >= mpr_map[1] for _, a, n in loader) and mpr_map[0] <= MPR + CON_PUT < mpr_map[1],
          'capture site (libmpr.so + 0x89d740, 12 B) overlaps no loader write: 3 view hooks, 2 rect slots, cave, anchor '
          'all lie outside libmpr.so')
    cam5.call(VB + OI, MENU, cam5.leaf(1))                                 # Mod Status -> OFF
    check(len(cam5.entries_hit) == 2 and cam5.entries_hit[1][:2] == (off & ~1, 0) and 'mod_off' in cam5.log(),
          'OFF: off(0) reached, mod OFF')
    cam6 = Cam({'/tmp_bt/mods/WiFiSync.mod': WIFISYNC}, libmpr_in_maps=False)
    cam6.mod_entries[need] = (on, off)
    cam6.open_mods()
    cam6.refresh()
    erow = cam6.row_texts()[:2]
    cam6.call(VB + OI, MENU, cam6.leaf(0))
    check(erow == [(ROWS + LABEL, 'WiFiSync'), (ROWS + VALUE, 'ERR')] and 'reloc_nolib' in cam6.log() and
          not cam6.entries_hit, f'libmpr.so not mapped: listed as ERR (reloc_nolib), OK never reaches on() ({erow})')

print('core log:', cam.log().replace('\n', ' | '))
print('RESULT', 'FAIL' if fails else 'PASS', len(fails))
sys.exit(1 if fails else 0)
