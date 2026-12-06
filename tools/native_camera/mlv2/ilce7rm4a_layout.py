"""ILCE-7RM4A firmware 1.13 (build 39103_07.2026013101) Mod Loader v2 layout and binary identity checks (E0828).

The ILCE-7RM4A 1.13 menu is the ILCE-6400 PAS_MenuListTab code. The four functions the loader hooks or
calls (initMenuDataForList, the row draw, openLevel2Popup and the menu refresh) are instruction-identical
to the ILCE-6400 2.00 ones, immediates included, apart from call targets; openLevel2Popup reaches two
imports with blx where the ILCE-6400 uses bl. The PAS_MenuListTab and PAS_BtnPopup members are therefore
the ILCE-6400 ones, and the 73 CmnViewSettingNode base methods in CautionConfig.so are identical too.
Every ILCE-6400 hook signal occurs exactly once. The hooked functions sit 0x136C90 (initMenuDataForList)
and 0x136CA8 (row draw, openLevel2Popup, menu refresh) above their ILCE-6400 2.00 addresses.

Everything here is read from the 1.13 files of the public updater (hashes below; firmware is never
committed); evidence tags: [C] confirmed in the 1.13 binaries; [H] structural match to the ILCE-6400 layout.
"""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from tools.research.elf32_lite import Elf32Image, thumb_bl_target

VIEWUNIFIED2_SHA256 = 'd838dd8da94afcd2ebb7c547ce76652b1f1bf86e0d7eef744dd4d4de77a2ad4d'
LIBOBJ_SHA256 = 'a73444c617095d93c23c048b0f25fc0a1adce6a771480dbe0cdbb973c7984dc4'
TESTCMD_SHA256 = '338f7ad0cbc58d6fffeff741b1d010a5bd0a2acd0033ddc1dfb02be158e3e73c'
IM_ELF_SHA256 = '428ba1739ef05112ffc498c0a65e83fcc8aebe4ae650de71726435ab94aa56fb'
CAUTIONCONFIG_SHA256 = '9951548adf5417b2ac86f6d069f003b2f7c6ec14d58ad917047056596dad9df0'
SYSTEM_VERSION = '39103_07.2026013101'   # /version.txt of the 1.13 rootfs; body code 39103

PLT_STUB_PREFIX = bytes.fromhex('7847c046')   # bx pc; nop (Thumb -> ARM veneer)
VIEW_RX_FILESZ = 0x9D06FC                     # first PT_LOAD (R+X) of viewUnified2.so: p_filesz

# Hook sites in viewUnified2.so. 'original' is what the guard expects and replaces; 'replay' is what the
# trampoline re-executes; 'signal' must occur exactly once and contain the site; 'resume' are the
# addresses the trampolines jump back to. All three sites are word-aligned (no nop pad). The bytes are
# the ILCE-6400 2.00 ones.
HOOKS = {
    'set_root': {   # initMenuDataForList body after push {r3, r4, r7, lr} at 0x6e22e2 [C]
        'a7rm4a': 0x6E22E4, 'a6400': 0x5AB654,
        'original': bytes.fromhex('044600af51b100f5c23303f52b731960'),
        'replay': bytes.fromhex('044600af00f5c23303f52b731960'),
        'signal': bytes.fromhex('98b5044600af51b100f5c23303f52b731960fff7'),
        'resume': (0x6E22F4, 0x6E2300),
    },
    'refresh': {    # PAS_MenuListTab row draw, frame 0x6c/0x18, menu in r4 (as on the ILCE-6400) [C]
        'a7rm4a': 0x6E2728, 'a6400': 0x5ABA80,
        'original': bytes.fromhex('2de9f04f9bb006af044607f120004ff0'),
        'replay': bytes.fromhex('2de9f04f9bb006af044607f12000'),
        'signal': bytes.fromhex('2de9f04f9bb006af044607f120004ff0ff337960'),
        'resume': (0x6E2736,),
    },
    'open_item': {  # PAS_MenuListTab::openLevel2Popup(CmnViewSettingNode*), exported at 0x6e2ced [C]
        'a7rm4a': 0x6E2CEC, 'a6400': 0x5AC044,
        'original': bytes.fromhex('00f5c23303f52c732de9f043'),
        'replay': bytes.fromhex('00f5c23303f52c73'),
        'signal': bytes.fromhex('00f5c23303f52c732de9'),
        'resume': (0x6E2CF4,),
    },
}
OPEN_ITEM_SYMBOL = '_ZN15PAS_MenuListTab15openLevel2PopupEP18CmnViewSettingNode'

CONSTANTS = {   # PLT veneers, resolved by symbol through .rel.plt [C]
    'SET_TEXT': {'a7rm4a': 0x175E30, 'a6400': 0x14F6D0, 'symbol': '_ZN9GEN_Label13setTextDirectEPKc'},
    'SET_MODE': {'a7rm4a': 0x17CB0C, 'a6400': 0x155A68,
                 'symbol': '_ZN2ux6wgtsys6Widget7setModeENS1_10WidgetModeE'},
}

# PAS_MenuListTab refresh(menu) [C]: optional binding 0x6e1fb8, then 0x6e2030, tab bar, page dots, 0x6e2980,
# the row draw 0x6e2728 (the refresh hook, its only caller), then a tail branch to 0x6e2c28. It is
# open_item + 0xcc, as on the ILCE-6400 (0x5ac044 / 0x5ac110), and instruction-identical to 0x5ac110.
MENU_REFRESH = 0x6E2DB8
MENU_REFRESH_ROW_DRAW_CALL = 0x6E2DFC      # bl 0x6e2728, the 8th call
MENU_REFRESH_CALLEES = (0x6E1FB8, 0x6E2030, 0x6E126C, 0x6E1614, 0x6E1480, 0x6E1A64, 0x6E2980, 0x6E2C28)

# PAS_MenuListTab and PAS_BtnPopup members used by core.c and shim.c: the ILCE-6400 values (mlv2.h
# default block). The hooked functions carry them with the ILCE-6400 immediates; the counts of each
# member immediate in the class code agree with the ILCE-6400 2.00 class (E0828 section 2).
MENU_FIELDS = {
    'tab':          {'a7rm4a': 0x1F0, 'a6400': 0x1F0, 'evidence': 'C: getter 0x6e0d9c ldr.w [r0, #0x1f0]'},
    'page':         {'a7rm4a': 0x1F4, 'a6400': 0x1F4, 'evidence': 'C: getter 0x6e0da0'},
    'row':          {'a7rm4a': 0x1F8, 'a6400': 0x1F8, 'evidence': 'C: getter 0x6e0da4'},
    'root':         {'a7rm4a': 0x186AC, 'a6400': 0x186AC, 'evidence': 'C: set_root store 0x6e22ea..0x6e22f2'},
    'title':        {'a7rm4a': 0x5470, 'a6400': 0x5470, 'evidence': 'H: add.w #0x5400 sites as on the ILCE-6400'},
    'rows':         {'a7rm4a': 0x9350, 'a6400': 0x9350, 'evidence': 'C: row draw identical to the ILCE-6400 one'},
    'row_stride':   {'a7rm4a': 0x1118, 'a6400': 0x1118, 'evidence': 'C: movw #0x1118 (13 sites, as on the ILCE-6400)'},
    'row_label':    {'a7rm4a': 0x7C8, 'a6400': 0x7C8, 'evidence': 'C: PAS_BtnPopup methods identical to the ILCE-6400 ones'},
    'row_value':    {'a7rm4a': 0xB60, 'a6400': 0xB60, 'evidence': 'C: PAS_BtnPopup methods identical to the ILCE-6400 ones'},
    'tabbar_icon':  {'a7rm4a': 0x97C, 'a6400': 0x97C, 'evidence': 'H: ILCE-6400 class layout'},
}

# libObj.so entries for the MENU key event (action mods), by .dynsym / .rel.plt [C].
LIBOBJ_EVENTS = {
    'event_new':  {'a7rm4a': 0x00109CB0, 'symbol': '_Znwj', 'kind': 'plt_arm'},
    'event_ctor': {'a7rm4a': 0x008ACC2D, 'symbol': '_ZN5EventC1Emhh', 'kind': 'thumb'},
    'event_push': {'a7rm4a': 0x008AE1D9, 'symbol': '_ZN12EventManager4pushEP5Eventb', 'kind': 'thumb'},
    'event_mgr':  {'a7rm4a': 0x01471148, 'symbol': 'g_pEvtMgr', 'kind': 'bss_direct'},
}
KEY_MENU_EVENT = 0x15010102

# ModsTabLook (E0522) alcor index lookup in libObj.so [C]: the ILCE-6400 2.00 (8.2.5.7) code at +0x79d526,
# byte-identical from -0x30 to +0x60, sits at +0x85fbde; 'original' is what the SMOD v2 hook replaces, its bl
# reaches 'call', the trampoline resumes at 'resume' (E0829).
MODS_TAB_LOOK = {'lookup': 0x85FBDE, 'call': 0x85FBAE, 'resume': 0x85FBEA, 'a6400_8257': 0x79D526,
                 'original': bytes.fromhex('f8b500af0d460446fff7e2ff')}

RECT_PREFIX = bytes.fromhex(
    '110000005b004200670000005b004200bd0000005b004200'
    '130100005b004200690100005b004200bf0100005b004200')
RECT_TABLES = {'rect_tbl1_slot6': {'a7rm4a': 0x8DFB84, 'prefix_off': 0x8DFB54},
               'rect_tbl2_slot6': {'a7rm4a': 0x8DFC04, 'prefix_off': 0x8DFBD4}}
V1_ANCHOR = {'offset': 0xC3691C, 'bss_vaddr': 0xBAE308, 'bss_size': 0x88614}
CAVE = {'file': 'libtestcmd.so', 'file_size': 0x2790, 'rx_filesz': 0x203C, 'shim_offset': 0x2800, 'shim_cap': 2048}


class LayoutMismatch(ValueError):
    """Raised when a ILCE-7RM4A binary does not match the expected layout."""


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
        raise LayoutMismatch('viewUnified2.so is not the ILCE-7RM4A 1.13 build')
    elf = Elf32Image(image)
    rx = [s for s in elf.load_segments() if s.p_type == 1 and s.p_flags & 1]
    if len(rx) != 1 or rx[0].p_offset or rx[0].p_vaddr or rx[0].p_filesz != VIEW_RX_FILESZ:
        raise LayoutMismatch('viewUnified2.so RX segment is not the expected one')
    out = {}
    for name, row in HOOKS.items():
        off = row['a7rm4a']
        if image[off:off + len(row['original'])] != row['original']:
            raise LayoutMismatch(f'{name}: bytes at +{off:#x} differ from the 1.13 original')
        if not row['original'].startswith(row['replay']) and row['replay'] != row['original'][:4] + row['original'][6:]:
            raise LayoutMismatch(f'{name}: replay is not taken from the original bytes')
        sig_at = image.find(row['signal'])
        if _occurrences(image, row['signal']) != [sig_at] or not sig_at <= off < sig_at + len(row['signal']):
            raise LayoutMismatch(f'{name}: signal is not unique around +{off:#x}')
        out[name] = {'offset': off, 'original': row['original'], 'replay': row['replay'], 'aligned': off % 4 == 0}
    exported = {s.name: s.address for s in elf.symbols()}
    if exported.get(OPEN_ITEM_SYMBOL) != HOOKS['open_item']['a7rm4a'] | 1:
        raise LayoutMismatch('open_item is not PAS_MenuListTab::openLevel2Popup')
    plt = elf.plt_map()
    for name, row in CONSTANTS.items():
        if image[row['a7rm4a']:row['a7rm4a'] + 4] != PLT_STUB_PREFIX:
            raise LayoutMismatch(f'{name}: +{row["a7rm4a"]:#x} is not a PLT veneer')
        if plt.get(row['a7rm4a']) != row['symbol']:
            raise LayoutMismatch(f'{name}: the PLT entry at +{row["a7rm4a"]:#x} imports {plt.get(row["a7rm4a"])}')
        out[name] = {'offset': row['a7rm4a'], 'symbol': row['symbol']}
    if thumb_bl_target(image, MENU_REFRESH_ROW_DRAW_CALL, 0) != HOOKS['refresh']['a7rm4a'] | 1:
        raise LayoutMismatch('menu refresh does not call the row draw (refresh hook)')
    out['MENU_REFRESH'] = {'offset': MENU_REFRESH}
    prefixes = [row['prefix_off'] for row in RECT_TABLES.values()]
    if _occurrences(image, RECT_PREFIX) != prefixes:
        raise LayoutMismatch('tab rectangle prefix moved or duplicated')
    for name, row in RECT_TABLES.items():
        if row['a7rm4a'] != row['prefix_off'] + len(RECT_PREFIX) or image[row['a7rm4a']:row['a7rm4a'] + 8] != b'\0' * 8:
            raise LayoutMismatch(f'{name}: slot 6 is not 8 zero bytes after the prefix')
        out[name] = {'offset': row['a7rm4a']}
    bss = elf.section('.bss')
    if bss is None or (bss.sh_addr, bss.sh_size) != (V1_ANCHOR['bss_vaddr'], V1_ANCHOR['bss_size']):
        raise LayoutMismatch('.bss moved: the v1 anchor is no longer its end')
    if image.count(KEY_MENU_EVENT.to_bytes(4, 'little')) < 1:   # the view layer's key tables use it
        raise LayoutMismatch('MENU key event id not present')
    return out


def verify_testcmd(image: bytes) -> dict:
    if hashlib.sha256(image).hexdigest() != TESTCMD_SHA256 or len(image) != CAVE['file_size']:
        raise LayoutMismatch('libtestcmd.so is not the ILCE-7RM4A 1.13 build')
    rx = [s for s in Elf32Image(image).load_segments() if s.p_type == 1 and s.p_flags & 1]
    if len(rx) != 1 or rx[0].p_vaddr or rx[0].p_filesz != CAVE['rx_filesz']:
        raise LayoutMismatch('libtestcmd.so RX segment changed')
    if not CAVE['file_size'] <= CAVE['shim_offset'] or CAVE['shim_offset'] + CAVE['shim_cap'] != 0x3000:
        raise LayoutMismatch('shim cave is not past EOF inside the last RX page')
    return dict(CAVE)


def verify_libobj(image: bytes) -> dict:
    if hashlib.sha256(image).hexdigest() != LIBOBJ_SHA256:
        raise LayoutMismatch('libObj.so is not the ILCE-7RM4A 1.13 build')
    elf = Elf32Image(image)
    syms = {}
    for s in elf.symbols():
        syms.setdefault(s.name, s)
    plt = elf.plt_map()
    for name, row in LIBOBJ_EVENTS.items():
        if row['kind'] == 'plt_arm':
            entry = row['a7rm4a'] - 4
            if plt.get(entry) != row['symbol'] or image[entry:entry + 4] != PLT_STUB_PREFIX:
                raise LayoutMismatch(f'{name}: +{row["a7rm4a"]:#x} is not the ARM half of the {row["symbol"]} PLT entry')
        else:
            s = syms.get(row['symbol'])
            if s is None or s.address != row['a7rm4a']:
                raise LayoutMismatch(f'{name}: {row["symbol"]} is not at {row["a7rm4a"]:#x}')
            if row['kind'] == 'bss_direct':
                bss = elf.section('.bss')
                if not bss.sh_addr <= s.address < bss.sh_addr + bss.sh_size:
                    raise LayoutMismatch(f'{name}: {row["symbol"]} is not in .bss')
    mtl = MODS_TAB_LOOK
    at = mtl['lookup']
    if image[at:at + 12] != mtl['original'] or image.count(mtl['original']) != 1:
        raise LayoutMismatch('ModsTabLook lookup bytes are not unique at +0x85fbde')
    if thumb_bl_target(image, at + 8, 0) != mtl['call'] | 1:
        raise LayoutMismatch('ModsTabLook lookup does not call +0x85fbae')
    return dict(LIBOBJ_EVENTS)


def from_dir(lib_dir: Path) -> dict:
    lib_dir = Path(lib_dir)
    out = verify((lib_dir / 'viewUnified2.so').read_bytes())
    out['cave'] = verify_testcmd((lib_dir / 'libtestcmd.so').read_bytes())
    out['libobj'] = verify_libobj((lib_dir / 'libObj.so').read_bytes())
    return out
