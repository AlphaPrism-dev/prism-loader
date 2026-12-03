"""Offline Unicorn test of the ILCE-7RM3A Mod Loader v2 shim + core (E2768) against the real 7RM3A hook sites.

The scenarios of test_mlv2_ilce7m3_unicorn.py (E0807) with the 7RM3A addresses from ilce7rm3a_layout.py:
viewUnified2.so (RX image) is mapped at a non-reference base and patched exactly as the guard does;
libtestcmd.so carries the relocated shim in its cave. Firmware entry points are called with a menu object
laid out with the PAS_MenuListTab offsets of this build; when a trampoline resumes the original function, the
harness checks the registers and stack at the resume point and then leaves through that function's own
epilogue. Syscalls are emulated. With libmpr.so in LIB_DIR a tenth scenario loads WiFiSync.mod: the core
lists it with its submenu, relocates its RLC1 words for the live libmpr.so base, reaches on()/off() (trapped:
the mod's own code is tested by mods/wifisync/test_wifisync_unicorn.py), and writes nothing into libmpr.so.
Usage: python tools/native_camera/mlv2/test_mlv2_ilce7rm3a_unicorn.py BUILD_DIR LIB_DIR [WIFISYNC_MOD]
(BUILD_DIR from build_wsl.sh --target ilce_7rm3a: mlv2.req, core.bin, HelloA7M3.mod, HelloAction.mod,
 HelloOptions.mod; LIB_DIR = the 7RM3A /usr/lib files, never committed; WIFISYNC_MOD defaults to
 mods/wifisync/WiFiSync.mod).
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

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from tools.native_camera.mlv2 import ilce7rm3a_layout as L  # noqa: E402

B = Path(sys.argv[1])
LIB = Path(sys.argv[2])
WS_MOD = Path(sys.argv[3]) if len(sys.argv) > 3 else ROOT / 'mods/wifisync/WiFiSync.mod'
VIEW_FILE = (LIB / 'viewUnified2.so').read_bytes()
TC_FILE = (LIB / 'libtestcmd.so').read_bytes()
MPR_FILE = (LIB / 'libmpr.so').read_bytes() if (LIB / 'libmpr.so').is_file() else None
REQ = (B / 'mlv2.req').read_bytes()
CORE = (B / 'core.bin').read_bytes()
HELLO = (B / 'HelloA7M3.mod').read_bytes()
ACTION = (B / 'HelloAction.mod').read_bytes() if (B / 'HelloAction.mod').is_file() else None
OPTIONS = (B / 'HelloOptions.mod').read_bytes() if (B / 'HelloOptions.mod').is_file() else None
assert hashlib.sha256(VIEW_FILE).hexdigest() == L.VIEWUNIFIED2_SHA256, 'LIB_DIR is not the ILCE-7RM3A build'
assert hashlib.sha256(TC_FILE).hexdigest() == L.TESTCMD_SHA256

OB = 0x05D00000                                   # live libObj.so base (reference 0x05D18000)
EV = L.LIBOBJ_EVENTS
EV_NEW, EV_CTOR, EV_PUSH, EV_MGR = (EV['event_new']['a7rm3a'], EV['event_ctor']['a7rm3a'] & ~1,
                                    EV['event_push']['a7rm3a'] & ~1, EV['event_mgr']['a7rm3a'])
MB = 0x07200000                                   # live libmpr.so base (WiFiSync's reference is 0x07144000)
MPR_RX_FILESZ = 0xBB9D34                          # libmpr.so RX PT_LOAD
MPR_SITE = 0x84AA04                               # its ConPutWriteStill (WiFiSync profile ilce7rm3a-fwunk-8260)
REF_VIEW, REF_TC = 0x155E6000, 0x05660000
VB, TB = 0x15F00000, 0x05800000
SR, RF, OI = (L.HOOKS[k]['a7rm3a'] for k in ('set_root', 'refresh', 'open_item'))
SR_ENTRY = L.SET_ROOT_ENTRY
SET_TEXT, SET_MODE = L.CONSTANTS['SET_TEXT']['a7rm3a'], L.CONSTANTS['SET_MODE']['a7rm3a']
F = {k: v['a7rm3a'] for k, v in L.MENU_FIELDS.items()}
TITLE, ROWS, STRIDE, LABEL, VALUE, TABBAR = (F['title'], F['rows'], F['row_stride'], F['row_label'],
                                             F['row_value'], F['tabbar_icon'])
RX_END = (L.VIEW_RX_FILESZ + 0xFFF) & ~0xFFF
RW_START = 0x83A000                               # page of the RW LOAD (vaddr 0x83a670)
ANCHOR_END = (L.V1_ANCHOR['offset'] + 0xFFF) & ~0xFFF
MENU, NODES, STUBS, STOP, MMAP0, STACK = 0x30000000, 0x31000000, 0x32000000, 0x3F000000, 0x40000000, 0x50000000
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


def maps_text(libobj, libmpr):
    lines = []
    if libobj:
        lines += [f'{OB:08x}-{OB + 0x11A6000:08x} r-xp 00000000 fc:0f 2111       /usr/lib/libObj.so',
                  f'{OB + 0x11AD000:08x}-{OB + 0x12DB000:08x} rw-p 011a5000 fc:0f 2111       /usr/lib/libObj.so']
    if libmpr:
        lines += [f'{MB:08x}-{MB + ((MPR_RX_FILESZ + 0xFFF) & ~0xFFF):08x} r-xp 00000000 fc:0f 2139       /usr/lib/libmpr.so']
    return ('\n'.join(lines) + '\n').encode() if lines else None


class Cam:
    def __init__(self, files, core=CORE, libobj=False, libmpr=False):
        self.files = {'/tmp_bt/mlv2/core.bin': core, '/tmp_bt/mlv2/sd-managed': b''}
        self.events = []
        self.native_refresh = 0
        self.files.update(files)
        self.fds, self.nfd, self.mm = {}, 3, MMAP0
        self.maps = {}
        self.texts, self.modes = [], []
        self.entry_traps = {}
        m = self.m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        view = bytearray(VIEW_FILE[:L.VIEW_RX_FILESZ])
        view[SR:SR + 16] = b'\x00\xbf' + bytes.fromhex('dff800f0') + struct.pack('<I', entries[0]) + b'\x00\xbf' * 3
        view[RF:RF + 16] = bytes.fromhex('dff800f0') + struct.pack('<I', entries[1]) + b'\x00\xbf' * 3 + b'\x4f\xf0'
        view[OI:OI + 12] = bytes.fromhex('dff800f0') + struct.pack('<I', entries[2]) + bytes.fromhex('044600af')
        m.mem_map(VB, RX_END, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        m.mem_write(VB, bytes(view))
        m.mem_map(VB + RW_START, ANCHOR_END - RW_START)                  # RW + .bss (v1 anchor at its end)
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
        maps = maps_text(libobj, libmpr)
        if maps:
            self.files['/proc/self/maps'] = maps
        if libobj:   # the four MENU-key entries are trapped below
            for page in sorted({(OB + a) & ~0xFFF for a in (EV_NEW, EV_CTOR, EV_PUSH, EV_MGR)}):
                m.mem_map(page, 0x1000)
            m.mem_write(OB + EV_MGR, struct.pack('<I', 0x3E000100))
            m.mem_map(0x3E000000, 0x1000)
        if libmpr:   # the real 7RM3A libmpr.so RX image at its live base
            m.mem_map(MB, (MPR_RX_FILESZ + 0xFFF) & ~0xFFF, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
            m.mem_write(MB, MPR_FILE[:MPR_RX_FILESZ])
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
        elif pc == VB + L.MENU_REFRESH:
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
        else:
            for base in self.maps:
                if pc - base in self.entry_traps:
                    self.entry_traps[pc - base](base, m.reg_read(A.UC_ARM_REG_R0))
                    self.ret(0)
                    break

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
            self.maps[a] = size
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
            m.emu_start(fn | 1, STOP, count=200_000_000)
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
        seen['stored'] = cam.u32(MENU + F['root'])
        cam.m.reg_write(A.UC_ARM_REG_PC, (VB + L.EPILOGUES['set_root']) | 1)          # skip bl binding
    cam.resume[VB + L.HOOKS['set_root']['resume'][0]] = at
    return seen


def refresh_resume(cam):
    seen = {}
    def at(regs):
        seen.update(regs)
        cam.m.reg_write(A.UC_ARM_REG_PC, (VB + L.EPILOGUES['refresh']) | 1)              # row draw's own epilogue
    cam.resume[VB + L.HOOKS['refresh']['resume'][0]] = at
    return seen


def open_item_resume(cam):
    seen = {}
    def at(regs):
        seen.update(regs)
        cam.m.reg_write(A.UC_ARM_REG_R7, regs['sp'])                  # as +8: add r7, sp, #0 (after mov r4, r0)
        cam.m.reg_write(A.UC_ARM_REG_R8, 0x1234)
        cam.m.reg_write(A.UC_ARM_REG_PC, (VB + L.EPILOGUES['open_item']) | 1)            # mov r0, r8; own epilogue
    cam.resume[VB + L.HOOKS['open_item']['resume'][0]] = at
    return seen


def open_menu(cam, tab=7):
    set_root_resume(cam)
    cam.call(VB + SR_ENTRY, MENU, cam.root)
    cam.m.mem_write(MENU + F['tab'], struct.pack('<3I', tab, 1, 0))
    refresh_resume(cam)
    cam.texts.clear()
    cam.call(VB + RF, MENU, 0)


# ---- 1. menu opens: set_root through the patched 7RM3A site ----
cam = Cam({'/tmp_bt/mods/HelloA7M3.mod': HELLO})
seen = set_root_resume(cam)
entry_sp = STACK - 0x100
r0 = cam.call(VB + SR_ENTRY, MENU, cam.root)
check(seen.get('stored') == cam.root and seen.get('r4') == MENU and seen.get('r7') == seen.get('sp') == entry_sp - 16,
      f'set_root replay: menu+{F["root"]:#x} = root, r4 = menu, r7 = sp after push {{r3,r4,r7,lr}}')
check(r0 == 1 and cam.m.reg_read(A.UC_ARM_REG_SP) == entry_sp and cam.m.reg_read(A.UC_ARM_REG_R4) == 0x44444444,
      'set_root returns through its own epilogue with callee-saved registers restored')
check(cam.u32(cam.root + 8) == 7 and cam.u32(cam.u32(cam.root + 4) + 24) != 0, 'root has 7 children; tab 7 is the Mods node')
log = cam.log()
check('core_load' in log and f'core_init {CTX_VERSION:08x}' in log,
      f'shim loaded core.bin and core_init ran (CTX {CTX_VERSION})')
check('tab_icon_tab6' in log, 'no ModsTabLook on the 7RM3A: tab uses the 6th tab icon')

# ---- 2. refresh on tab 7 draws the Mods rows with the 7RM3A widget offsets ----
cam.m.mem_write(MENU + F['tab'], struct.pack('<3I', 7, 1, 0))
seen = refresh_resume(cam)
cam.call(VB + RF, MENU, 0)
check(seen.get('r4') == MENU and seen.get('r7') == seen.get('sp') + 0x10 and seen.get('r0') == seen.get('r7') + 0x18 and
      seen.get('sp') == entry_sp - 8 - 36 - 0x5C, f'refresh replay: frame 0x5c/0x10, r0 = r7 + 0x18 at {RF + 0xE:#x}')
check((TABBAR, 3) in cam.modes, f'shim sets mode 3 on the tab-bar icon at menu+{TABBAR:#x}')
check((TITLE, 'Mods') in cam.texts, f'title GEN_Label menu+{TITLE:#x} = "Mods"')
check(cam.row_texts()[:2] == [(ROWS + LABEL, 'Hello A7M3'), (ROWS + VALUE, 'OFF')],
      f'Mods menu row 0 label/value at menu+{ROWS:#x}+{LABEL:#x}/+{VALUE:#x}: {cam.row_texts()[:2]}')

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
cam.m.mem_write(MENU + F['tab'], struct.pack('<I', 2))
cam.texts.clear()
refresh_resume(cam)
cam.call(VB + RF, MENU, 0)
check(not cam.texts, 'refresh on tab 2 writes no Mods text')

# ---- 6. mod ON, then SD disabled: OFF and the stock menu comes back ----
cam.m.mem_write(MENU + F['tab'], struct.pack('<I', 7))
cam.call(VB + OI, MENU, leaf)
cam.files['/tmp_bt/mlv2/sd-disabled'] = b''
cam.modes.clear()
refresh_resume(cam)
cam.call(VB + RF, MENU, 0)
check(not cam.modes, 'sd-disabled: shim leaves the tab-bar icon alone')
set_root_resume(cam)
cam.call(VB + SR_ENTRY, MENU, cam.root)
hl = cam.files.get('/tmp_bt/mods/hello_a7m3.log', b'').decode()
check(hl.endswith('HELLO_A7M3 on\nHELLO_A7M3 off\n') and hl.count('on\n') == 2, 'sd-disabled switched the running mod OFF')
check(cam.u32(cam.root + 8) == 6 and cam.u32(cam.root + 4) == NODES + 0x2000, 'stock root restored (6 children)')
check('/tmp_bt/mlv2/sd-stopped' in cam.files, 'core acknowledged the stop (sd-stopped)')

# ---- 7. a corrupted core.bin is refused; the menu stays stock ----
bad = bytearray(CORE)
bad[100] ^= 0xFF
cam2 = Cam({'/tmp_bt/mods/HelloA7M3.mod': HELLO}, core=bytes(bad))
set_root_resume(cam2)
cam2.call(VB + SR_ENTRY, MENU, cam2.root)
check('core_bad' in cam2.log() and 'core_load' not in cam2.log() and cam2.u32(cam2.root + 8) == 6,
      'bad core hash: core_bad, no Mods tab')

# ---- 8. a corrupted .mod is listed as ERR and never runs ----
badmod = bytearray(HELLO)
badmod[-4] ^= 0xFF
cam3 = Cam({'/tmp_bt/mods/HelloA7M3.mod': bytes(badmod)})
open_menu(cam3)
cam3.call(VB + OI, MENU, cam3.leaf(0))
check((ROWS + VALUE, 'ERR') in cam3.texts and '/tmp_bt/mods/hello_a7m3.log' not in cam3.files,
      f'bad mod hash: ERR row, code never runs ({cam3.row_texts()[:2]})')

# ---- 9. action item and SMNU submenu (HelloAction.mod, HelloOptions.mod) ----
if ACTION and OPTIONS:
    cam4 = Cam({'/tmp_bt/mods/HelloA7M3.mod': HELLO, '/tmp_bt/mods/HelloAction.mod': ACTION,
                '/tmp_bt/mods/HelloOptions.mod': OPTIONS}, libobj=True)
    open_menu(cam4)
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
          f'MENU event: operator new(16), Event(0x15010102, 4, 1), push(g_pEvtMgr, ev, 1) at the 7RM3A libObj entries ({cam4.events})')
    check((ROWS + STRIDE + VALUE, 'Active') in cam4.texts, 'running action shows "Active"')
    cam4.call(VB + OI, MENU, cam4.leaf(1))
    check(hlog().endswith('HELLO_ACTION stop\n') and len(cam4.events) == 3, 'second press stops it; no second MENU key')
    cam4.texts.clear()
    cam4.call(VB + OI, MENU, cam4.leaf(2))
    sub = [t for o, t in cam4.texts]
    check(cam4.native_refresh == 1, f'entering the submenu calls the native refresh {L.MENU_REFRESH:#x} once')
    check(cam4.u32(MENU + F['page']) == 1 and cam4.u32(MENU + F['row']) == 1, 'page 1, row 1 (Mod Status) set before the refresh')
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
else:
    check(False, 'HelloAction.mod and HelloOptions.mod are in BUILD_DIR (scenario 9)')

# ---- 10. WiFiSync.mod: SMOD v2 parse, submenu, RLC1 relocation for the live libmpr.so, no loader write there ----
if MPR_FILE is not None and WS_MOD.is_file():
    ws = WS_MOD.read_bytes()
    magic, ver, flags = struct.unpack_from('<3I', ws, 0)
    code_size, ws_fnv, bss, on_off, off_off, nhooks = struct.unpack_from('<6I', ws, 44)
    rp = 68 + 40 * nhooks + code_size
    rmagic, counts = struct.unpack_from('<2I', ws, rp)
    nlib, nrl = counts & 0xFFFF, counts >> 16
    libs = [(*struct.unpack_from('<2I', ws, rp + 8 + 32 * i), ws[rp + 16 + 32 * i:rp + 40 + 32 * i].split(b'\0')[0])
            for i in range(nlib)]
    rel = struct.unpack_from(f'<{nrl}I', ws, rp + 8 + 32 * nlib)
    code = ws[68 + 40 * nhooks:68 + 40 * nhooks + code_size]
    check(magic == 0x444F4D53 and ver == 2 and nhooks == 0 and flags & 4 and flags & 32 and rmagic == 0x31434C52 and
          [n for _, _, n in libs] == [b'libmpr.so'],
          f'WiFiSync.mod: SMOD v2, no hook record (the loader writes nothing for it), RLC1 for libmpr.so only, SMNU '
          f'({len(ws)} B, sha256 {hashlib.sha256(ws).hexdigest()[:16]}...)')
    ref_lo = libs[0][0]
    site = MPR_SITE
    want = {site + 0x10C: 'literal', site + 0x0D: 'resume'}
    rel_offs = [w & 0xFFFFFF for w in rel]
    ours = {struct.unpack_from('<I', code, off)[0] - ref_lo: off for off in rel_offs}
    check(all(k in ours for k in want), 'the package carries the 7RM3A capture trampoline words (site + 0x10C, site + 0x0D) in RLC1')
    mpr_before = hashlib.sha256(MPR_FILE[:MPR_RX_FILESZ]).hexdigest()

    # (a) libmpr.so not mapped: listed as ERR, never runs
    cam5 = Cam({'/tmp_bt/mods/WiFiSync.mod': ws}, libobj=True, libmpr=False)
    calls = []
    cam5.entry_traps[on_off & ~1] = lambda base, a: calls.append(a)
    open_menu(cam5)
    check((ROWS + LABEL, 'WiFiSync') in cam5.texts and (ROWS + VALUE, 'ERR') in cam5.texts and 'reloc_nolib' in cam5.log(),
          f'libmpr.so absent from /proc/self/maps: row "WiFiSync" shows ERR ({cam5.row_texts()[:2]})')
    cam5.call(VB + OI, MENU, cam5.leaf(0))
    check(not calls, 'ERR row: on() never runs')

    # (b) libmpr.so mapped at a non-reference base
    cam6 = Cam({'/tmp_bt/mods/WiFiSync.mod': ws, '/tmp_bt/mods/HelloA7M3.mod': HELLO}, libobj=True, libmpr=True)
    seen_on, seen_off = [], []
    def on_trap(base, arg):
        words = {off: cam6.u32(base + off) for off in rel_offs}
        seen_on.append((base, arg, words))

    def lifecycle_trap(base, arg):                               # on_off == off_off: one entry, arg 1 = ON, 0 = OFF
        if arg == 1:
            on_trap(base, arg)
        else:
            seen_off.append((base, arg))
    cam6.entry_traps[on_off & ~1] = lifecycle_trap
    open_menu(cam6)
    labels = [t for o, t in cam6.texts if o in (ROWS + LABEL, ROWS + STRIDE + LABEL)]
    values = [t for o, t in cam6.texts if o in (ROWS + VALUE, ROWS + STRIDE + VALUE)]
    check(labels == ['Hello A7M3', 'WiFiSync'] and values == ['OFF', 'OFF >'] and 'scan_bad' not in cam6.log(),
          f'Mods rows: "Hello A7M3 OFF", "WiFiSync OFF >" (parsed, submenu) ({labels}, {values})')
    cam6.texts.clear()
    cam6.call(VB + OI, MENU, cam6.leaf(1))                        # open the WiFiSync submenu
    sub = [t for o, t in cam6.texts]
    check(sub[:1] == ['WiFiSync'] and '< Back' in sub and 'Mod Status' in sub and len([o for o, t in cam6.texts
          if o != TITLE and (o - ROWS) % STRIDE == LABEL]) == 5, f'WiFiSync submenu: Back, Mod Status and 3 options ({sub})')
    cam6.call(VB + OI, MENU, cam6.leaf(1))                        # Mod Status -> ON
    if seen_on:
        base, arg, words = seen_on[0]
        bias = MB - ref_lo
        moved = all(words[off] == (struct.unpack_from('<I', code, off)[0] + bias) & 0xFFFFFFFF for off in rel_offs)
        lit_at, res_at = words[ours[site + 0x10C]], words[ours[site + 0x0D]]
        lit = cam6.u32(lit_at)
        site_bytes = bytes(cam6.m.mem_read(MB + site, 12))
        h = 2166136261
        for x in site_bytes:
            h = ((h ^ x) * 16777619) & 0xFFFFFFFF
        check(arg == 1 and moved, f'ON: code hash checked, all {len(rel_offs)} RLC1 words moved by the live libmpr.so bias '
              f'{bias & 0xFFFFFFFF:#x}, on(1) reached at base + {on_off:#x}')
        check(lit_at == MB + site + 0x10C and lit == 0x00AEBA90 and res_at == (MB + site + 0x0D) and h == 0x955CB16F,
              f'7RM3A trampoline words point into the live libmpr.so: literal {lit:#x} at site + 0x10C, resume site + 0x0D (Thumb), '
              f'site bytes FNV {h:#x} = the profile\'s')
    else:
        check(False, 'ON reached WiFiSync on()')
    check('mod_on' in cam6.log() and 'tgl_err' not in cam6.log(), 'core logged mod_on, no toggle error')
    cam6.call(VB + OI, MENU, cam6.leaf(1))                        # Mod Status -> OFF
    check(seen_off and seen_off[0][1] == 0 and 'mod_off' in cam6.log(), 'OFF: off(0) reached, core logged mod_off')
    after = hashlib.sha256(bytes(cam6.m.mem_read(MB, MPR_RX_FILESZ))).hexdigest()
    check(after == mpr_before, 'the loader wrote nothing into libmpr.so (whole RX image unchanged)')
    print('loader log (10):', cam6.log().replace('\n', ' | '))
else:
    print('SKIP 10: libmpr.so not in LIB_DIR or WiFiSync.mod missing')

print('core log:', cam.log().replace('\n', ' | '))
print('RESULT', 'FAIL' if fails else 'PASS', len(fails))
sys.exit(1 if fails else 0)
