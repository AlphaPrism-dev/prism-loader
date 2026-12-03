"""Offline Unicorn test of the ILCE-7M3 4.04 Mod Loader v2 shim + core (E0807) against the real 4.04 hook sites.

viewUnified2.so (4.04 RX image) is mapped at a non-reference base and patched exactly as the guard
does (emu_guard.py checks those bytes); libtestcmd.so carries the relocated shim in its cave.
Firmware entry points are called with a menu object laid out with the 4.04 PAS_MenuListTab offsets;
when a trampoline resumes the original function, the harness checks the registers and stack at the
resume point and then leaves through that function's own epilogue. Syscalls are emulated.
Usage: python tools/native_camera/mlv2/test_mlv2_ilce7m3_unicorn.py BUILD_DIR LIB_DIR
(BUILD_DIR needs mlv2.req, core.bin and HelloA7M3.mod; HelloAction.mod and HelloOptions.mod from
 hello_mod.c enable the action/submenu scenario; LIB_DIR = extracted 4.04 lib/).
"""
import re
import struct
import sys
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as A

# core_init logs the context version it was built with (core.c CTX_VERSION).
CTX_VERSION = int(re.search(r'#define CTX_VERSION\s+(\d+)u', Path(__file__).with_name('core.c').read_text()).group(1))

B = Path(sys.argv[1])
LIB = Path(sys.argv[2])
VIEW_FILE = (LIB / 'viewUnified2.so').read_bytes()
TC_FILE = (LIB / 'libtestcmd.so').read_bytes()
REQ = (B / 'mlv2.req').read_bytes()
CORE = (B / 'core.bin').read_bytes()
HELLO = (B / 'HelloA7M3.mod').read_bytes()
ACTION = (B / 'HelloAction.mod').read_bytes() if (B / 'HelloAction.mod').is_file() else None
OPTIONS = (B / 'HelloOptions.mod').read_bytes() if (B / 'HelloOptions.mod').is_file() else None
OB = 0x05D00000                                   # live libObj.so base (reference 0x05D18000)
EV_NEW, EV_CTOR, EV_PUSH, EV_MGR = 0x100A54, 0x8629DC, 0x863F88, 0x13288B8   # 4.04 libObj (ilce7m3_layout)
REF_VIEW, REF_TC = 0x155E6000, 0x05660000
VB, TB = 0x15F00000, 0x05800000
SR, RF, OI = 0x5828CA, 0x582A20, 0x582FD0
SET_TEXT, SET_MODE = 0x158B48, 0x15EFF8
MENU, NODES, STUBS, STOP, MMAP0, STACK = 0x30000000, 0x31000000, 0x32000000, 0x3F000000, 0x40000000, 0x50000000
TITLE, ROWS, STRIDE, LABEL, VALUE, TABBAR = 0x542C, 0x9298, 0x10A8, 0x7A8, 0xB18, 0x960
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


class Cam:
    def __init__(self, files, core=CORE, libobj=False):
        self.files = {'/tmp_bt/mlv2/core.bin': core, '/tmp_bt/mlv2/sd-managed': b''}
        self.events = []
        self.native_refresh = 0
        self.files.update(files)
        self.fds, self.nfd, self.mm = {}, 3, MMAP0
        self.texts, self.modes = [], []
        m = self.m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        view = bytearray(VIEW_FILE[:0x849A30])
        view[SR:SR + 16] = b'\x00\xbf' + bytes.fromhex('dff800f0') + struct.pack('<I', entries[0]) + b'\x00\xbf' * 3
        view[RF:RF + 16] = bytes.fromhex('dff800f0') + struct.pack('<I', entries[1]) + b'\x00\xbf' * 3 + b'\x4f\xf0'
        view[OI:OI + 12] = bytes.fromhex('dff800f0') + struct.pack('<I', entries[2]) + bytes.fromhex('044600af')
        m.mem_map(VB, 0x84A000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        m.mem_write(VB, bytes(view))
        m.mem_map(VB + 0x851000, 0xA8E000 - 0x851000)                     # RW + .bss (v1 anchor at +0xa8df9c)
        tc = bytearray(TC_FILE) + b'\0' * (0x3000 - len(TC_FILE))
        tc[0x2800:0x2800 + shim_len] = shim
        m.mem_map(TB, 0x3000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        m.mem_write(TB, bytes(tc))
        for base, size in ((MENU, 0x20000), (NODES, 0x10000), (STUBS, 0x1000), (STOP, 0x1000), (STACK - 0x20000, 0x20000)):
            m.mem_map(base, size)
        m.mem_write(STUBS, b'\x00\x20\x70\x47' * 0x100)                     # movs r0, #0; bx lr
        vt = NODES + 0x1000
        m.mem_write(vt, struct.pack('<72I', *[(STUBS + 4 * i) | 1 for i in range(72)]))
        self.tabs = [NODES + 0x3000 + 0x40 * i for i in range(6)]
        for t in self.tabs:
            m.mem_write(t, struct.pack('<10I', vt, 0, 0, 0, NODES, 2, 1, 0, 0, 0))
        m.mem_write(NODES + 0x2000, struct.pack('<6I', *self.tabs))
        self.root = NODES
        m.mem_write(NODES, struct.pack('<10I', vt, NODES + 0x2000, 6, 0, 0, 1, 1, 0, 0, 0))
        if libobj:   # /proc/self/maps names libObj.so; the four MENU-key entries are trapped below
            self.files['/proc/self/maps'] = (f'{OB:08x}-{OB + 0x11F6000:08x} r-xp 00000000 fc:0f 2111       /usr/lib/libObj.so\n'
                                             f'{OB + 0x11FD000:08x}-{OB + 0x12F0000:08x} rw-p 011f5000 fc:0f 2111       /usr/lib/libObj.so\n').encode()
            for page in sorted({(OB + a) & ~0xFFF for a in (EV_NEW, EV_CTOR, EV_PUSH, EV_MGR)}):
                m.mem_map(page, 0x1000)
            m.mem_write(OB + EV_MGR, struct.pack('<I', 0x3E000100))
            m.mem_map(0x3E000000, 0x1000)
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
                ('r0', 'r1', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'sp', 'lr')}

    def code(self, m, pc, size, _):
        if pc == VB + SET_TEXT:
            self.texts.append((m.reg_read(A.UC_ARM_REG_R0) - MENU, self.cstr(m.reg_read(A.UC_ARM_REG_R1))))
            self.ret(0)
        elif pc == VB + SET_MODE:
            self.modes.append((m.reg_read(A.UC_ARM_REG_R0) - MENU, m.reg_read(A.UC_ARM_REG_R1)))
            self.ret(0)
        elif pc == VB + 0x58308C:
            # Native PAS_MenuListTab refresh(menu): binding and widget redraws are not emulated; the harness
            # forwards to the patched row draw (refresh hook) so after_refresh runs as on the camera.
            self.native_refresh += 1
            m.reg_write(A.UC_ARM_REG_R1, 0)
            m.reg_write(A.UC_ARM_REG_PC, (VB + RF) | 1)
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

    def syscall(self, m, intno, _):
        r = [m.reg_read(getattr(A, f'UC_ARM_REG_R{i}')) for i in range(8)]
        n = r[7]
        def out(v):
            m.reg_write(A.UC_ARM_REG_R0, v & 0xFFFFFFFF)
        if n == 5:
            path, flags = self.cstr(r[0]), r[1]
            is_dir = path == '/tmp_bt/mods' or path == '/tmp_bt/mods/'
            if path in self.files or is_dir or (flags & 0x40):
                if flags & 0x40 and path not in self.files:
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
            path = self.cstr(r[0])
            out(0 if self.files.pop(path, None) is not None else -2)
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
            self.mm += size + 0x1000
            out(a)
        elif n == 125:
            m.mem_protect(r[0], r[1], uc.UC_PROT_ALL)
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
        for i, v in zip(range(4, 10), (0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888, 0x99999999)):
            m.reg_write(getattr(A, f'UC_ARM_REG_R{i}'), v)
        m.reg_write(A.UC_ARM_REG_SP, STACK - 0x100)
        m.reg_write(A.UC_ARM_REG_LR, STOP | 1)
        try:
            m.emu_start(fn | 1, STOP, count=50_000_000)
        except uc.UcError as e:
            pc = m.reg_read(A.UC_ARM_REG_PC)
            print(f'EMU ERROR {e} pc={pc:#x} lr={m.reg_read(A.UC_ARM_REG_LR):#x} sp={m.reg_read(A.UC_ARM_REG_SP):#x} '
                  f'cpsr={m.reg_read(A.UC_ARM_REG_CPSR):#x} bytes={bytes(m.mem_read(pc & ~1, 8)).hex()}')
            raise
        return m.reg_read(A.UC_ARM_REG_R0)

    def log(self):
        return self.files.get('/tmp_bt/mods/mod_loader.log', b'').decode()

    def row_texts(self):
        return [(o, t) for o, t in self.texts if o != TITLE]

    def leaf(self, k=0):
        tab = self.u32(self.root + 4)
        tab7 = self.u32(tab + 6 * 4)
        page = self.u32(self.u32(tab7 + 4))
        return self.u32(self.u32(page + 4) + 4 * k)


def set_root_resume(cam):
    seen = {}
    def at(regs):
        seen.update(regs)
        seen['stored'] = cam.u32(MENU + 0x181AC)
        cam.m.reg_write(A.UC_ARM_REG_PC, (VB + 0x5828DE) | 1)       # skip bl 0x582660; own epilogue
    cam.resume[VB + 0x5828DA] = at
    return seen


def refresh_resume(cam):
    seen = {}
    def at(regs):
        seen.update(regs)
        cam.m.reg_write(A.UC_ARM_REG_PC, (VB + 0x582C5E) | 1)       # refresh's own epilogue
    cam.resume[VB + 0x582A2E] = at
    return seen


def open_item_resume(cam):
    seen = {}
    def at(regs):
        seen.update(regs)
        cam.m.reg_write(A.UC_ARM_REG_R7, regs['sp'])                  # as 0x582fda add r7, sp, #0
        cam.m.reg_write(A.UC_ARM_REG_R8, 0x1234)
        cam.m.reg_write(A.UC_ARM_REG_PC, (VB + 0x583080) | 1)       # mov r0, r8; own epilogue
    cam.resume[VB + 0x582FD8] = at
    return seen


# ---- 1. menu opens: set_root through the patched 4.04 site ----
cam = Cam({'/tmp_bt/mods/HelloA7M3.mod': HELLO})
seen = set_root_resume(cam)
entry_sp = STACK - 0x100
r0 = cam.call(VB + 0x5828C8, MENU, cam.root)
check(seen.get('stored') == cam.root and seen.get('r4') == MENU and seen.get('r7') == seen.get('sp') == entry_sp - 16,
      f'set_root replay: menu+0x181ac = root, r4 = menu, r7 = sp after push {{r3,r4,r7,lr}}')
check(r0 == 1 and cam.m.reg_read(A.UC_ARM_REG_SP) == entry_sp and cam.m.reg_read(A.UC_ARM_REG_R4) == 0x44444444,
      'set_root returns through its own epilogue with callee-saved registers restored')
check(cam.u32(cam.root + 8) == 7 and cam.u32(cam.u32(cam.root + 4) + 24) != 0, 'root has 7 children; tab 7 is the Mods node')
log = cam.log()
check('core_load' in log and f'core_init {CTX_VERSION:08x}' in log,
      f'shim loaded core.bin and core_init ran (CTX {CTX_VERSION})')
check('tab_icon_tab6' in log, 'no ModsTabLook on 4.04: tab uses the 6th tab icon')

# ---- 2. refresh on tab 7 draws the Mods rows with the 4.04 widget offsets ----
cam.m.mem_write(MENU + 0x1D4, struct.pack('<3I', 7, 1, 0))
seen = refresh_resume(cam)
cam.call(VB + RF, MENU, 0)
check(seen.get('r4') == MENU and seen.get('r7') == seen.get('sp') + 0x10 and seen.get('r0') == seen.get('r7') + 0x18 and
      seen.get('sp') == entry_sp - 8 - 36 - 0x5C, 'refresh replay: frame 0x5c/0x10, r0 = r7 + 0x18 at 0x582a2e')
check((TABBAR, 3) in cam.modes, 'shim sets mode 3 on the tab-bar icon at menu+0x960')
check((TITLE, 'Mods') in cam.texts, 'title GEN_Label menu+0x542c = "Mods"')
check(cam.row_texts()[:2] == [(ROWS + LABEL, 'Hello A7M3'), (ROWS + VALUE, 'OFF')],
      f'row 0 label/value at menu+0x9298+0x7a8/+0xb18: {cam.row_texts()[:2]}')

# ---- 3. OK on the mod: openLevel2Popup hook consumes it and switches ON ----
leaf = cam.leaf(0)
cam.texts.clear()
r0 = cam.call(VB + OI, MENU, leaf)
hl = cam.files.get('/tmp_bt/mods/hello_a7m3.log', b'').decode()
check(r0 == 0 and 'mod_on' in cam.log() and hl == 'HELLO_A7M3 on\n', f'OK -> mod ON, on() ran (r0={r0}, log={hl!r})')
check((ROWS + VALUE, 'ON') in cam.texts, 'row value redrawn as ON')
check(cam.m.reg_read(A.UC_ARM_REG_SP) == entry_sp and cam.m.reg_read(A.UC_ARM_REG_R4) == 0x44444444,
      'consumed enter returns straight to the caller, stack balanced')
cam.texts.clear()
cam.call(VB + OI, MENU, leaf)
hl = cam.files.get('/tmp_bt/mods/hello_a7m3.log', b'').decode()
check(hl == 'HELLO_A7M3 on\nHELLO_A7M3 off\n' and 'mod_off' in cam.log() and (ROWS + VALUE, 'OFF') in cam.texts,
      'second OK -> off() ran, mod OFF')

# ---- 4. a native leaf goes to the original openLevel2Popup ----
seen = open_item_resume(cam)
native = cam.tabs[0]
r0 = cam.call(VB + OI, MENU, native)
check(seen.get('r5') == native and seen.get('r0') == MENU and seen.get('sp') == entry_sp - 28 - 44,
      'native leaf: replay push.w {r4-r9,lr}; mov r5,r1; sub sp,#0x2c, resume at +8')
check(r0 == 0x1234 and cam.m.reg_read(A.UC_ARM_REG_SP) == entry_sp and
      [cam.m.reg_read(getattr(A, f'UC_ARM_REG_R{i}')) for i in range(4, 10)] ==
      [0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888, 0x99999999],
      'original epilogue returns its own r0 and restores r4-r9')

# ---- 5. other tab: no Mods text ----
cam.m.mem_write(MENU + 0x1D4, struct.pack('<I', 2))
cam.texts.clear()
refresh_resume(cam)
cam.call(VB + RF, MENU, 0)
check(not cam.texts, 'refresh on tab 2 writes no Mods text')

# ---- 6. mod ON, then SD disabled: OFF and the stock menu comes back ----
cam.m.mem_write(MENU + 0x1D4, struct.pack('<I', 7))
cam.call(VB + OI, MENU, leaf)
cam.files['/tmp_bt/mlv2/sd-disabled'] = b''
cam.modes.clear()
refresh_resume(cam)
cam.call(VB + RF, MENU, 0)
check(not cam.modes, 'sd-disabled: shim leaves the tab-bar icon alone')
set_root_resume(cam)
cam.call(VB + 0x5828C8, MENU, cam.root)
hl = cam.files.get('/tmp_bt/mods/hello_a7m3.log', b'').decode()
check(hl.endswith('HELLO_A7M3 on\nHELLO_A7M3 off\n') and hl.count('on\n') == 2, 'sd-disabled switched the running mod OFF')
check(cam.u32(cam.root + 8) == 6 and cam.u32(cam.root + 4) == NODES + 0x2000, 'stock root restored (6 children)')
check('/tmp_bt/mlv2/sd-stopped' in cam.files, 'core acknowledged the stop (sd-stopped)')

# ---- 7. a corrupted core.bin is refused; the menu stays stock ----
bad = bytearray(CORE)
bad[100] ^= 0xFF
cam2 = Cam({'/tmp_bt/mods/HelloA7M3.mod': HELLO}, core=bytes(bad))
set_root_resume(cam2)
cam2.call(VB + 0x5828C8, MENU, cam2.root)
check('core_bad' in cam2.log() and 'core_load' not in cam2.log() and cam2.u32(cam2.root + 8) == 6,
      'bad core hash: core_bad, no Mods tab')

# ---- 8. a corrupted .mod is listed as ERR and never runs ----
badmod = bytearray(HELLO)
badmod[-4] ^= 0xFF
cam3 = Cam({'/tmp_bt/mods/HelloA7M3.mod': bytes(badmod)})
set_root_resume(cam3)
cam3.call(VB + 0x5828C8, MENU, cam3.root)
cam3.m.mem_write(MENU + 0x1D4, struct.pack('<3I', 7, 1, 0))
refresh_resume(cam3)
cam3.texts.clear()
cam3.call(VB + RF, MENU, 0)
cam3.call(VB + OI, MENU, cam3.leaf(0))
check((ROWS + VALUE, 'ERR') in cam3.texts and '/tmp_bt/mods/hello_a7m3.log' not in cam3.files,
      f'bad mod hash: ERR row, code never runs ({cam3.row_texts()[:2]})')

# ---- 9. action item and SMNU submenu (HelloAction.mod, HelloOptions.mod) ----
if ACTION and OPTIONS:
    cam4 = Cam({'/tmp_bt/mods/HelloA7M3.mod': HELLO, '/tmp_bt/mods/HelloAction.mod': ACTION,
                '/tmp_bt/mods/HelloOptions.mod': OPTIONS}, libobj=True)
    set_root_resume(cam4)
    cam4.call(VB + 0x5828C8, MENU, cam4.root)
    cam4.m.mem_write(MENU + 0x1D4, struct.pack('<3I', 7, 1, 0))
    refresh_resume(cam4)
    cam4.texts.clear()
    cam4.call(VB + RF, MENU, 0)
    rows = [t for o, t in cam4.texts if o in (ROWS + LABEL, ROWS + STRIDE + LABEL, ROWS + 2 * STRIDE + LABEL)]
    vals = [t for o, t in cam4.texts if o in (ROWS + VALUE, ROWS + STRIDE + VALUE, ROWS + 2 * STRIDE + VALUE)]
    check(rows == ['Hello A7M3', 'Hello Action', 'Hello Options'] and vals == ['OFF', '', 'OFF >'],
          f'three rows: switch, idle action (empty value), submenu "OFF >" ({rows}, {vals})')
    hlog = lambda: cam4.files.get('/tmp_bt/mods/hello_a7m3.log', b'').decode()
    cam4.texts.clear()
    r0 = cam4.call(VB + OI, MENU, cam4.leaf(1))
    check(r0 == 0 and hlog() == 'HELLO_ACTION run\n' and 'action_close' in cam4.log() and
          'action_close_unavailable' not in cam4.log(), 'action press: run() and the MENU key is posted')
    check(cam4.events == [('new', 16), ('ctor', 0x3E000200, 0x15010102, 4, 1), ('push', 0x3E000100, 0x3E000200, 1)],
          f'MENU event: operator new(16), Event(0x15010102, 4, 1), push(g_pEvtMgr, ev, 1) ({cam4.events})')
    check((ROWS + STRIDE + VALUE, 'Active') in cam4.texts, 'running action shows "Active"')
    cam4.call(VB + OI, MENU, cam4.leaf(1))
    check(hlog().endswith('HELLO_ACTION stop\n') and len(cam4.events) == 3, 'second press stops it; no second MENU key')
    # submenu: open, change an option while OFF, Mod Status ON, change while ON (cfg), OFF, back
    cam4.texts.clear()
    cam4.call(VB + OI, MENU, cam4.leaf(2))
    sub = [t for o, t in cam4.texts]
    check(cam4.native_refresh == 1, 'entering the submenu calls the native 4.04 refresh 0x58308c once')
    check(cam4.u32(MENU + 0x1D8) == 1 and cam4.u32(MENU + 0x1DC) == 1, 'page 1, row 1 (Mod Status) set before the refresh')
    check(sub[:1] == ['Hello Options'] and '< Back' in sub and 'Mod Status' in sub and 'Greeting' in sub and
          'Hi' in sub and 'Repeat' in sub and '2x' in sub, f'submenu rows ({sub})')
    cam4.texts.clear()
    cam4.call(VB + OI, MENU, cam4.leaf(2))                       # Greeting: Hi -> Hello (mod OFF: no cfg call)
    check((ROWS + 2 * STRIDE + VALUE, 'Hello') in cam4.texts and 'HELLO_OPTS' not in hlog(), 'option cycles while OFF')
    cam4.call(VB + OI, MENU, cam4.leaf(1))                       # Mod Status -> ON
    check(hlog().endswith('HELLO_OPTS on 1,1\n'), f'ON sees the selected indices in bss ({hlog()!r})')
    cam4.call(VB + OI, MENU, cam4.leaf(3))                       # Repeat: 2x -> 3x while ON
    check(hlog().endswith('HELLO_OPTS cfg 1,2\n') and 'mod_cfg' in cam4.log(), 'live edit calls cfg(2) with new indices')
    cam4.call(VB + OI, MENU, cam4.leaf(1))                       # Mod Status -> OFF
    check(hlog().endswith('HELLO_OPTS off 1,2\n'), 'OFF from Mod Status')
    cam4.texts.clear()
    cam4.call(VB + OI, MENU, cam4.leaf(0))                       # < Back
    check(any(t == 'Mods' for o, t in cam4.texts if o == TITLE), 'Back returns to the Mods list')
    print('loader log (9):', cam4.log().replace('\n', ' | '))

print('core log:', cam.log().replace('\n', ' | '))
print('RESULT', 'FAIL' if fails else 'PASS', len(fails))
sys.exit(1 if fails else 0)
