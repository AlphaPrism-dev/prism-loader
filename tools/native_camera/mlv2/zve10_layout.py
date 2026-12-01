"""ZV-E10 firmware 2.02 (Sony CE Linux 8.2.7.6) Mod Loader v2 layout and binary identity checks (E2770).

The ZV-E10 2.02 menu is the PAS_MenuListTab code of the ILCE-7C 2.00 build: every PAS_MenuListTab
function from cast() to the menu refresh is instruction-identical to the ILCE-7C one (branch targets
and literal pools aside) except the row draw that the refresh hook patches. That function was rebuilt
with a larger frame (0x74/0x18 instead of 0x6c/0x18) and keeps the menu in r5, so its first 14 bytes
differ and the trampoline replays the ZV-E10 bytes. The menu and row members are the ILCE-6400 ones.

Everything here is read from the 2.02 files (hashes below; firmware is never committed); evidence tags:
[C] confirmed in the 2.02 binaries; [H] structural match to the ILCE-6400 layout.
"""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from tools.research.elf32_lite import Elf32Image

VIEWUNIFIED2_SHA256 = 'bdf0690fbeef898bba1114c5804e88fdb437b5e31598eac32df05925504f6e1a'
LIBOBJ_SHA256 = 'bc0deb2f0e94218752e42ce6f5a3576d7456971eb63fbde705ffbd9b3a7fdeea'
TESTCMD_SHA256 = '50279d6d80d4744ca241b6184e7e2bbadd41f662214afc32c6e8dd3fa68301a1'
IM_ELF_SHA256 = '3fd399b62b468c0302b370362378a3719df6b7d68ff9f6e1c09312a84beeabbf'
CAUTIONCONFIG_SHA256 = '5ad8746a229da259fe00b297e8f897d682f7ae9a13393025b3d1c95a808e68d7'
SYSTEM_VERSION = '30110_05.2025031501'   # first line of /version.txt; body code 30110

PLT_STUB_PREFIX = bytes.fromhex('7847c046')   # bx pc; nop (Thumb -> ARM veneer)
VIEW_RX_FILESZ = 0xB789F0                     # first PT_LOAD (R+X) of viewUnified2.so

# Hook sites in viewUnified2.so. 'original' is what the guard expects and replaces; 'replay' is what the
# trampoline re-executes; 'signal' must occur exactly once and contain the site; 'resume' are the
# addresses the trampolines jump back to. All three sites are word-aligned (no nop pad).
HOOKS = {
    'set_root': {   # initMenuDataForList body after push {r3, r4, r7, lr} at 0x861ee6 [C]
        'zve10': 0x861EE8, 'a7c': 0x7FA2E0, 'a6400': 0x5AB654,
        'original': bytes.fromhex('044600af51b100f5c23303f52b731960'),
        'replay': bytes.fromhex('044600af00f5c23303f52b731960'),
        'signal': bytes.fromhex('98b5044600af51b100f5c23303f52b731960fff7'),
        'resume': (0x861EF8, 0x861F04),
    },
    'refresh': {    # PAS_MenuListTab row draw, frame 0x74/0x18, menu in r5 (ILCE-7C 0x6c/0x18, r4) [C]
        'zve10': 0x862320, 'a7c': 0x7FA718, 'a6400': 0x5ABA80,
        'original': bytes.fromhex('2de9f04f9db006af054607f124004ff0'),
        'replay': bytes.fromhex('2de9f04f9db006af054607f12400'),
        'signal': bytes.fromhex('2de9f04f9db006af054607f124004ff0ff3339603b65fb6426f5'),
        'resume': (0x86232E,),
    },
    'open_item': {  # PAS_MenuListTab::openLevel2Popup(CmnViewSettingNode*), exported at 0x86292d [C]
        'zve10': 0x86292C, 'a7c': 0x7FACDC, 'a6400': 0x5AC044,
        'original': bytes.fromhex('00f5c23303f52c732de9f043'),
        'replay': bytes.fromhex('00f5c23303f52c73'),
        'signal': bytes.fromhex('00f5c23303f52c732de9'),
        'resume': (0x862934,),
    },
}
OPEN_ITEM_SYMBOL = '_ZN15PAS_MenuListTab15openLevel2PopupEP18CmnViewSettingNode'

CONSTANTS = {   # PLT veneers, resolved by symbol through .rel.plt [C]
    'SET_TEXT': {'zve10': 0x1871D0, 'a7c': 0x181C84, 'a6400': 0x14F6D0, 'symbol': '_ZN9GEN_Label13setTextDirectEPKc'},
    'SET_MODE': {'zve10': 0x18E248, 'a7c': 0x188B7C, 'a6400': 0x155A68,
                 'symbol': '_ZN2ux6wgtsys6Widget7setModeENS1_10WidgetModeE'},
}

# PAS_MenuListTab refresh(menu) [C]: optional binding 0x861bbc, then 0x861c34, tab bar, page dots, the
# row draw 0x862320 (the refresh hook, its only caller), then 0x862868. Instruction-identical to the
# ILCE-6400A 0x5b0360 and ILCE-7C 0x7fada8 (call targets aside). Its address is slot 108 of the
# PAS_MenuListTab vtable (RTTI "15PAS_MenuListTab", address point 0xc09e28): the word at VA 0xc09fd8.
MENU_REFRESH = 0x8629F8
MENU_REFRESH_VTABLE_WORD = 0xC09FD8
MENU_REFRESH_ROW_DRAW_CALL = 0x862A3C      # bl 0x862320, the 8th call

# PAS_MenuListTab and PAS_BtnPopup members used by core.c and shim.c: the ILCE-6400 values (mlv2.h
# default block). Each one is carried by instructions that align one to one with the ILCE-6400 8.2.6.0
# code (E2770 section 3).
MENU_FIELDS = {
    'tab':          {'zve10': 0x1F0, 'a6400': 0x1F0, 'evidence': 'C: getter 0x860c3e ldr.w r0, [r0, #0x1f0]'},
    'page':         {'zve10': 0x1F4, 'a6400': 0x1F4, 'evidence': 'C: getter 0x860c48'},
    'row':          {'zve10': 0x1F8, 'a6400': 0x1F8, 'evidence': 'C: getter 0x860c52'},
    'root':         {'zve10': 0x186AC, 'a6400': 0x186AC, 'evidence': 'C: set_root store 0x861eee'},
    'title':        {'zve10': 0x5470, 'a6400': 0x5470, 'evidence': 'C: add.w #0x5400; adds #0x70 at 0x861356'},
    'rows':         {'zve10': 0x9350, 'a6400': 0x9350, 'evidence': 'C: add.w #0x9200; add.w #0x150 at 0x8610f6'},
    'row_stride':   {'zve10': 0x1118, 'a6400': 0x1118, 'evidence': 'C: movw #0x1118 (13 sites, as on the ILCE-6400)'},
    'row_label':    {'zve10': 0x7C8, 'a6400': 0x7C8, 'evidence': 'C: PAS_BtnPopup add.w #0x7c8 at 0x85ca1a'},
    'row_value':    {'zve10': 0xB60, 'a6400': 0xB60, 'evidence': 'C: PAS_BtnPopup add.w #0xb60 at 0x85ca1e'},
    'tabbar_icon':  {'zve10': 0x97C, 'a6400': 0x97C, 'evidence': 'C: GEN_Icon at sub-array +0x644 + 0x338 (0x86025c)'},
}

# libObj.so entries for the MENU key event (action mods), by .dynsym / .rel.plt [C].
LIBOBJ_EVENTS = {
    'event_new':  {'zve10': 0x00108E0C, 'symbol': '_Znwj', 'kind': 'plt_arm'},
    'event_ctor': {'zve10': 0x008A01E9, 'symbol': '_ZN5EventC1Emhh', 'kind': 'thumb'},
    'event_push': {'zve10': 0x008A1795, 'symbol': '_ZN12EventManager4pushEP5Eventb', 'kind': 'thumb'},
    'event_mgr':  {'zve10': 0x01492098, 'symbol': 'g_pEvtMgr', 'kind': 'bss_direct'},
}
KEY_MENU_EVENT = 0x15010102

RECT_PREFIX = bytes.fromhex(
    '110000005b004200670000005b004200bd0000005b004200'
    '130100005b004200690100005b004200bf0100005b004200')
# Both tables are read by the tab layout loop (0x861314..0x86134e) at table + tab index * 8, as on the
# ILCE-6400 and ILCE-7C; 'ref' is the 'add r2, pc' that forms each table's address.
RECT_TABLES = {'rect_tbl1_slot6': {'zve10': 0xA8B278, 'prefix_off': 0xA8B248, 'ref': 0x861322},
               'rect_tbl2_slot6': {'zve10': 0xA8B2F8, 'prefix_off': 0xA8B2C8, 'ref': 0x86133C}}
V1_ANCHOR = {'offset': 0xE4FB10, 'bss_vaddr': 0xDA7230, 'bss_size': 0xA88E0}
CAVE = {'file': 'libtestcmd.so', 'file_size': 0x2790, 'rx_filesz': 0x203C, 'shim_offset': 0x2800, 'shim_cap': 2048}


class LayoutMismatch(ValueError):
    """Raised when a ZV-E10 binary does not match the expected layout."""


def _occurrences(image: bytes, needle: bytes) -> list[int]:
    hits, pos = [], 0
    while (i := image.find(needle, pos)) >= 0:
        hits.append(i)
        pos = i + 1
    return hits


def _pc_relative_address(image: bytes, add_pc: int) -> int | None:
    """The address 'ldr rX, [pc, #i]; ... add rX, pc' forms at add_pc (16-bit encodings only)."""
    hw = struct.unpack_from('<H', image, add_pc)[0]
    if (hw & 0xFF78) != 0x4478:
        return None
    rd = (hw & 7) | ((hw >> 4) & 8)
    for back in range(2, 26, 2):
        h2 = struct.unpack_from('<H', image, add_pc - back)[0]
        if (h2 & 0xF800) == 0x4800 and ((h2 >> 8) & 7) == rd:
            lit = ((add_pc - back + 4) & ~3) + (h2 & 0xFF) * 4
            return (struct.unpack_from('<I', image, lit)[0] + add_pc + 4) & 0xFFFFFFFF
    return None


def verify(image: bytes, expect_sha256: str | None = VIEWUNIFIED2_SHA256) -> dict:
    """Check viewUnified2.so: identity, hook bytes, unique signals, PLT imports, menu refresh, rectangle slots."""
    if expect_sha256 is not None and hashlib.sha256(image).hexdigest() != expect_sha256:
        raise LayoutMismatch('viewUnified2.so is not the ZV-E10 2.02 build')
    elf = Elf32Image(image)
    out = {}
    for name, row in HOOKS.items():
        off = row['zve10']
        if image[off:off + len(row['original'])] != row['original']:
            raise LayoutMismatch(f'{name}: bytes at +{off:#x} differ from the 2.02 original')
        if not row['original'].startswith(row['replay']) and row['replay'] != row['original'][:4] + row['original'][6:]:
            raise LayoutMismatch(f'{name}: replay is not taken from the original bytes')
        sig_at = image.find(row['signal'])
        if _occurrences(image, row['signal']) != [sig_at] or not sig_at <= off < sig_at + len(row['signal']):
            raise LayoutMismatch(f'{name}: signal is not unique around +{off:#x}')
        out[name] = {'offset': off, 'original': row['original'], 'replay': row['replay'], 'aligned': off % 4 == 0}
    exported = {s.name: s.address for s in elf.symbols()}
    if exported.get(OPEN_ITEM_SYMBOL) != HOOKS['open_item']['zve10'] | 1:
        raise LayoutMismatch('open_item is not PAS_MenuListTab::openLevel2Popup')
    plt = elf.plt_map()
    for name, row in CONSTANTS.items():
        if image[row['zve10']:row['zve10'] + 4] != PLT_STUB_PREFIX:
            raise LayoutMismatch(f'{name}: +{row["zve10"]:#x} is not a PLT veneer')
        if plt.get(row['zve10']) != row['symbol']:
            raise LayoutMismatch(f'{name}: the PLT entry at +{row["zve10"]:#x} imports {plt.get(row["zve10"])}')
        out[name] = {'offset': row['zve10'], 'symbol': row['symbol']}
    word_off = elf.va_to_offset(MENU_REFRESH_VTABLE_WORD)
    if word_off is None or image[word_off:word_off + 4] != (MENU_REFRESH | 1).to_bytes(4, 'little'):
        raise LayoutMismatch('menu refresh is not the PAS_MenuListTab vtable entry')
    call = image[MENU_REFRESH_ROW_DRAW_CALL:MENU_REFRESH_ROW_DRAW_CALL + 4]
    if len(call) != 4 or _thumb_bl_target(call, MENU_REFRESH_ROW_DRAW_CALL) != HOOKS['refresh']['zve10']:
        raise LayoutMismatch('menu refresh does not call the row draw (refresh hook)')
    out['MENU_REFRESH'] = {'offset': MENU_REFRESH}
    prefixes = [row['prefix_off'] for row in RECT_TABLES.values()]
    if _occurrences(image, RECT_PREFIX) != prefixes:
        raise LayoutMismatch('tab rectangle prefix moved or duplicated')
    for name, row in RECT_TABLES.items():
        if row['zve10'] != row['prefix_off'] + len(RECT_PREFIX) or image[row['zve10']:row['zve10'] + 8] != b'\0' * 8:
            raise LayoutMismatch(f'{name}: slot 6 is not 8 zero bytes after the prefix')
        if _pc_relative_address(image, row['ref']) != row['prefix_off']:
            raise LayoutMismatch(f'{name}: the tab layout loop does not read this table')
        out[name] = {'offset': row['zve10']}
    bss = elf.section('.bss')
    if bss is None or (bss.sh_addr, bss.sh_size) != (V1_ANCHOR['bss_vaddr'], V1_ANCHOR['bss_size']):
        raise LayoutMismatch('.bss moved: the v1 anchor is no longer its end')
    if image.count(KEY_MENU_EVENT.to_bytes(4, 'little')) < 1:   # the view layer's key tables use it
        raise LayoutMismatch('MENU key event id not present')
    return out


def _thumb_bl_target(insn: bytes, at: int) -> int | None:
    """Target of a 32-bit Thumb BL at 'at' (BLX targets are word-aligned ARM code, not accepted)."""
    h1, h2 = struct.unpack('<HH', insn)
    if (h1 & 0xF800) != 0xF000 or (h2 & 0xD000) != 0xD000:
        return None
    s = (h1 >> 10) & 1
    j1, j2 = (h2 >> 13) & 1, (h2 >> 11) & 1
    i1, i2 = 1 - (j1 ^ s), 1 - (j2 ^ s)
    off = (s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
    if s:
        off -= 1 << 25
    return at + 4 + off


def verify_testcmd(image: bytes) -> dict:
    if hashlib.sha256(image).hexdigest() != TESTCMD_SHA256 or len(image) != CAVE['file_size']:
        raise LayoutMismatch('libtestcmd.so is not the ZV-E10 2.02 build')
    rx = [s for s in Elf32Image(image).load_segments() if s.p_type == 1 and s.p_flags & 1]
    if len(rx) != 1 or rx[0].p_vaddr or rx[0].p_filesz != CAVE['rx_filesz']:
        raise LayoutMismatch('libtestcmd.so RX segment changed')
    if not CAVE['file_size'] <= CAVE['shim_offset'] or CAVE['shim_offset'] + CAVE['shim_cap'] != 0x3000:
        raise LayoutMismatch('shim cave is not past EOF inside the last RX page')
    return dict(CAVE)


def verify_libobj(image: bytes) -> dict:
    if hashlib.sha256(image).hexdigest() != LIBOBJ_SHA256:
        raise LayoutMismatch('libObj.so is not the ZV-E10 2.02 build')
    elf = Elf32Image(image)
    syms = {}
    for s in elf.symbols():
        syms.setdefault(s.name, s)
    plt = elf.plt_map()
    for name, row in LIBOBJ_EVENTS.items():
        if row['kind'] == 'plt_arm':
            entry = row['zve10'] - 4
            if plt.get(entry) != row['symbol'] or image[entry:entry + 4] != PLT_STUB_PREFIX:
                raise LayoutMismatch(f'{name}: +{row["zve10"]:#x} is not the ARM half of the {row["symbol"]} PLT entry')
        else:
            s = syms.get(row['symbol'])
            if s is None or s.address != row['zve10']:
                raise LayoutMismatch(f'{name}: {row["symbol"]} is not at {row["zve10"]:#x}')
            if row['kind'] == 'bss_direct':
                bss = elf.section('.bss')
                if not bss.sh_addr <= s.address < bss.sh_addr + bss.sh_size:
                    raise LayoutMismatch(f'{name}: {row["symbol"]} is not in .bss')
    return dict(LIBOBJ_EVENTS)


def from_dir(lib_dir: Path) -> dict:
    lib_dir = Path(lib_dir)
    out = verify((lib_dir / 'viewUnified2.so').read_bytes())
    out['cave'] = verify_testcmd((lib_dir / 'libtestcmd.so').read_bytes())
    out['libobj'] = verify_libobj((lib_dir / 'libObj.so').read_bytes())
    return out
