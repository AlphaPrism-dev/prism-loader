"""ILCE-7RM4 firmware 1.20 (build 39110_04.2020071501) Mod Loader v2 layout and binary identity checks (E2600001).

The original ILCE-7RM4 1.20 menu is the ILCE-6400 PAS_MenuListTab code (Sony CE Linux 8.2.6.0, Jul 2020),
distinct from the ILCE-7RM4A 1.13 build (39103_07.2026013101, 8.2.7.6, E0828). All four functions the loader
hooks or calls (initMenuDataForList, the row draw, openLevel2Popup and the menu refresh) are instruction-
identical to the ILCE-6400 2.00 / ILCE-7RM4A 1.13 ones apart from call targets, and every ILCE-6400 hook
signal occurs exactly once.

Everything here is read directly from the unpacked 1.20 files of Update_ILCE7RM4V120.exe (SHA-256 hashes
below; firmware is never committed); evidence tags: [S] confirmed statically in the 1.20 binaries.
"""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from tools.research.elf32_lite import Elf32Image, thumb_bl_target

VIEWUNIFIED2_SHA256 = '62a1c21941e54c40e6840a5866d05df1b534f54b9af4e8eb416505b09a7c2e9e'
LIBOBJ_SHA256 = '5b3a17ca22a959e369f65884690b115584b69921859278303b700aee22919999'
TESTCMD_SHA256 = 'ec48b60a6714d669001678913d9f23f17caa7154d56c67de8c5a08461fa5a49c'
IM_ELF_SHA256 = '47fdf4754f65c8c0cf4302889d03bfdeba16b9a8f73a90d9a701cf95329df6ed'
CAUTIONCONFIG_SHA256 = 'c4c4990b840446be19c2c2c3887c8c4bf8d6865ba3c250609fdff3e0a78b9774'
SYSTEM_VERSION = '39110_04.2020071501'   # /version.txt of the 1.20 rootfs; body code 39110

PLT_STUB_PREFIX = bytes.fromhex('7847c046')   # bx pc; nop (Thumb -> ARM veneer)
VIEW_RX_FILESZ = 0x9C98F4                     # first PT_LOAD (R+X) of viewUnified2.so: p_filesz

# Hook sites in viewUnified2.so. All three sites are word-aligned (no nop pad) and carry the exact
# ILCE-6400 2.00 original bytes.
HOOKS = {
    'set_root': {   # initMenuDataForList body after push {r3, r4, r7, lr} at 0x6d7ab2 [S]
        'a7rm4': 0x6D7AB4, 'a6400': 0x5AB654,
        'original': bytes.fromhex('044600af51b100f5c23303f52b731960'),
        'replay': bytes.fromhex('044600af00f5c23303f52b731960'),
        'signal': bytes.fromhex('98b5044600af51b100f5c23303f52b731960fff7'),
        'resume': (0x6D7AC4, 0x6D7AD0),
    },
    'refresh': {    # PAS_MenuListTab row draw, frame 0x6c/0x18, menu in r4 (as on ILCE-6400) [S]
        'a7rm4': 0x6D7EF8, 'a6400': 0x5ABA80,
        'original': bytes.fromhex('2de9f04f9bb006af044607f120004ff0'),
        'replay': bytes.fromhex('2de9f04f9bb006af044607f12000'),
        'signal': bytes.fromhex('2de9f04f9bb006af044607f120004ff0ff337960'),
        'resume': (0x6D7F06,),
    },
    'open_item': {  # PAS_MenuListTab::openLevel2Popup(CmnViewSettingNode*), exported at 0x6d84bd [S]
        'a7rm4': 0x6D84BC, 'a6400': 0x5AC044,
        'original': bytes.fromhex('00f5c23303f52c732de9f043'),
        'replay': bytes.fromhex('00f5c23303f52c73'),
        'signal': bytes.fromhex('00f5c23303f52c732de9'),
        'resume': (0x6D84C4,),
    },
}
OPEN_ITEM_SYMBOL = '_ZN15PAS_MenuListTab15openLevel2PopupEP18CmnViewSettingNode'

CONSTANTS = {   # PLT veneers, resolved by symbol through .rel.plt [S]
    'SET_TEXT': {'a7rm4': 0x1751A8, 'a6400': 0x14F6D0, 'symbol': '_ZN9GEN_Label13setTextDirectEPKc'},
    'SET_MODE': {'a7rm4': 0x17BE2C, 'a6400': 0x155A68,
                 'symbol': '_ZN2ux6wgtsys6Widget7setModeENS1_10WidgetModeE'},
}

# PAS_MenuListTab refresh(menu) [S]: open_item + 0xcc, calls the row draw 0x6d7ef8 as its 8th call
# (at 0x6d85cc), then tail-branches to 0x6d83f8.
MENU_REFRESH = 0x6D8588
MENU_REFRESH_ROW_DRAW_CALL = 0x6D85CC
MENU_REFRESH_CALLEES = (0x6D7788, 0x6D7800, 0x6D6A3C, 0x6D6DE4, 0x6D6C50, 0x6D7234, 0x6D8150, 0x6D83F8)

# PAS_MenuListTab and PAS_BtnPopup members: identical to the ILCE-6400 / ILCE-7RM4A layout.
MENU_FIELDS = {
    'tab':          {'a7rm4': 0x1F0, 'a6400': 0x1F0, 'evidence': 'S: init store 0x6d656c str.w r3, [r0, #0x1f0]'},
    'page':         {'a7rm4': 0x1F4, 'a6400': 0x1F4, 'evidence': 'S: init store 0x6d6570 str.w r3, [r0, #0x1f4]'},
    'row':          {'a7rm4': 0x1F8, 'a6400': 0x1F8, 'evidence': 'S: init store 0x6d6574 str.w r3, [r0, #0x1f8]'},
    'root':         {'a7rm4': 0x186AC, 'a6400': 0x186AC, 'evidence': 'S: set_root store 0x6d7aba..0x6d7ac2'},
    'title':        {'a7rm4': 0x5470, 'a6400': 0x5470, 'evidence': 'S: PAS_MenuListTab class layout'},
    'rows':         {'a7rm4': 0x9350, 'a6400': 0x9350, 'evidence': 'S: row draw identical to ILCE-6400'},
    'row_stride':   {'a7rm4': 0x1118, 'a6400': 0x1118, 'evidence': 'S: PAS_BtnPopup array stride 0x1118'},
    'row_label':    {'a7rm4': 0x7C8, 'a6400': 0x7C8, 'evidence': 'S: PAS_BtnPopup layout identical to ILCE-6400'},
    'row_value':    {'a7rm4': 0xB60, 'a6400': 0xB60, 'evidence': 'S: PAS_BtnPopup layout identical to ILCE-6400'},
    'tabbar_icon':  {'a7rm4': 0x97C, 'a6400': 0x97C, 'evidence': 'S: ILCE-6400 class layout'},
}

# libObj.so entries for the MENU key event (action mods), by .dynsym / .rel.plt [S].
LIBOBJ_EVENTS = {
    'event_new':  {'a7rm4': 0x00108D58, 'symbol': '_Znwj', 'kind': 'plt_arm'},
    'event_ctor': {'a7rm4': 0x0089B145, 'symbol': '_ZN5EventC1Emhh', 'kind': 'thumb'},
    'event_push': {'a7rm4': 0x0089C6F1, 'symbol': '_ZN12EventManager4pushEP5Eventb', 'kind': 'thumb'},
    'event_mgr':  {'a7rm4': 0x0145ED18, 'symbol': 'g_pEvtMgr', 'kind': 'bss_direct'},
}
KEY_MENU_EVENT = 0x15010102

# ModsTabLook alcor index lookup in libObj.so [S]: unique match of the 12-byte ILCE-6400 8.2.5.7 /
# ILCE-7RM4A 1.13 sequence at +0x7f2d86, calling +0x7f2d56 and resuming at +0x7f2d92.
MODS_TAB_LOOK = {'lookup': 0x7F2D86, 'call': 0x7F2D56, 'resume': 0x7F2D92, 'a6400_8257': 0x79D526,
                 'original': bytes.fromhex('f8b500af0d460446fff7e2ff')}

RECT_PREFIX = bytes.fromhex(
    '110000005b004200670000005b004200bd0000005b004200'
    '130100005b004200690100005b004200bf0100005b004200')
RECT_TABLES = {'rect_tbl1_slot6': {'a7rm4': 0x8D93E4, 'prefix_off': 0x8D93B4},
               'rect_tbl2_slot6': {'a7rm4': 0x8D9464, 'prefix_off': 0x8D9434}}
V1_ANCHOR = {'offset': 0xC2FDC8, 'bss_vaddr': 0xBA7820, 'bss_size': 0x885A8}
CAVE = {'file': 'libtestcmd.so', 'file_size': 0x2760, 'rx_filesz': 0x203C, 'shim_offset': 0x2800, 'shim_cap': 2048}


class LayoutMismatch(ValueError):
    """Raised when an ILCE-7RM4 1.20 binary does not match the expected layout."""


def _occurrences(image: bytes, needle: bytes) -> list[int]:
    hits, pos = [], 0
    while (i := image.find(needle, pos)) >= 0:
        hits.append(i)
        pos = i + 1
    return hits


def verify(image: bytes, expect_sha256: str | None = VIEWUNIFIED2_SHA256) -> dict:
    """Check viewUnified2.so: identity, hook bytes, unique signals, PLT imports, menu refresh, rectangle slots."""
    if expect_sha256 is not None and hashlib.sha256(image).hexdigest() != expect_sha256:
        raise LayoutMismatch('viewUnified2.so is not the ILCE-7RM4 1.20 build')
    elf = Elf32Image(image)
    rx = [s for s in elf.load_segments() if s.p_type == 1 and s.p_flags & 1]
    if len(rx) != 1 or rx[0].p_offset or rx[0].p_vaddr or rx[0].p_filesz != VIEW_RX_FILESZ:
        raise LayoutMismatch('viewUnified2.so RX segment is not the expected one')
    out = {}
    for name, row in HOOKS.items():
        off = row['a7rm4']
        if image[off:off + len(row['original'])] != row['original']:
            raise LayoutMismatch(f'{name}: bytes at +{off:#x} differ from the 1.20 original')
        if not row['original'].startswith(row['replay']) and row['replay'] != row['original'][:4] + row['original'][6:]:
            raise LayoutMismatch(f'{name}: replay is not taken from the original bytes')
        sig_at = image.find(row['signal'])
        if _occurrences(image, row['signal']) != [sig_at] or not sig_at <= off < sig_at + len(row['signal']):
            raise LayoutMismatch(f'{name}: signal is not unique around +{off:#x}')
        out[name] = {'offset': off, 'original': row['original'], 'replay': row['replay'], 'aligned': off % 4 == 0}
    exported = {s.name: s.address for s in elf.symbols()}
    if exported.get(OPEN_ITEM_SYMBOL) != HOOKS['open_item']['a7rm4'] | 1:
        raise LayoutMismatch('open_item is not PAS_MenuListTab::openLevel2Popup')
    plt = elf.plt_map()
    for name, row in CONSTANTS.items():
        if image[row['a7rm4']:row['a7rm4'] + 4] != PLT_STUB_PREFIX:
            raise LayoutMismatch(f'{name}: +{row["a7rm4"]:#x} is not a PLT veneer')
        if plt.get(row['a7rm4']) != row['symbol']:
            raise LayoutMismatch(f'{name}: the PLT entry at +{row["a7rm4"]:#x} imports {plt.get(row["a7rm4"])}')
        out[name] = {'offset': row['a7rm4'], 'symbol': row['symbol']}
    if thumb_bl_target(image, MENU_REFRESH_ROW_DRAW_CALL, 0) != HOOKS['refresh']['a7rm4'] | 1:
        raise LayoutMismatch('menu refresh does not call the row draw (refresh hook)')
    out['MENU_REFRESH'] = {'offset': MENU_REFRESH}
    prefixes = [row['prefix_off'] for row in RECT_TABLES.values()]
    if _occurrences(image, RECT_PREFIX) != prefixes:
        raise LayoutMismatch('tab rectangle prefix moved or duplicated')
    for name, row in RECT_TABLES.items():
        if row['a7rm4'] != row['prefix_off'] + len(RECT_PREFIX) or image[row['a7rm4']:row['a7rm4'] + 8] != b'\0' * 8:
            raise LayoutMismatch(f'{name}: slot 6 is not 8 zero bytes after the prefix')
        out[name] = {'offset': row['a7rm4']}
    bss = elf.section('.bss')
    if bss is None or (bss.sh_addr, bss.sh_size) != (V1_ANCHOR['bss_vaddr'], V1_ANCHOR['bss_size']):
        raise LayoutMismatch('.bss moved: the v1 anchor is no longer its end')
    if image.count(KEY_MENU_EVENT.to_bytes(4, 'little')) < 1:
        raise LayoutMismatch('MENU key event id not present')
    return out


def verify_testcmd(image: bytes) -> dict:
    if hashlib.sha256(image).hexdigest() != TESTCMD_SHA256 or len(image) != CAVE['file_size']:
        raise LayoutMismatch('libtestcmd.so is not the ILCE-7RM4 1.20 build')
    rx = [s for s in Elf32Image(image).load_segments() if s.p_type == 1 and s.p_flags & 1]
    if len(rx) != 1 or rx[0].p_vaddr or rx[0].p_filesz != CAVE['rx_filesz']:
        raise LayoutMismatch('libtestcmd.so RX segment changed')
    if not CAVE['file_size'] <= CAVE['shim_offset'] or CAVE['shim_offset'] + CAVE['shim_cap'] != 0x3000:
        raise LayoutMismatch('shim cave is not past EOF inside the last RX page')
    return dict(CAVE)


def verify_libobj(image: bytes) -> dict:
    if hashlib.sha256(image).hexdigest() != LIBOBJ_SHA256:
        raise LayoutMismatch('libObj.so is not the ILCE-7RM4 1.20 build')
    elf = Elf32Image(image)
    syms = {}
    for s in elf.symbols():
        syms.setdefault(s.name, s)
    plt = elf.plt_map()
    for name, row in LIBOBJ_EVENTS.items():
        if row['kind'] == 'plt_arm':
            entry = row['a7rm4'] - 4
            if plt.get(entry) != row['symbol'] or image[entry:entry + 4] != PLT_STUB_PREFIX:
                raise LayoutMismatch(f'{name}: +{row["a7rm4"]:#x} is not the ARM half of the {row["symbol"]} PLT entry')
        else:
            s = syms.get(row['symbol'])
            if s is None or s.address != row['a7rm4']:
                raise LayoutMismatch(f'{name}: {row["symbol"]} is not at {row["a7rm4"]:#x}')
            if row['kind'] == 'bss_direct':
                bss = elf.section('.bss')
                if not bss.sh_addr <= s.address < bss.sh_addr + bss.sh_size:
                    raise LayoutMismatch(f'{name}: {row["symbol"]} is not in .bss')
    mtl = MODS_TAB_LOOK
    at = mtl['lookup']
    if image[at:at + 12] != mtl['original'] or image.count(mtl['original']) != 1:
        raise LayoutMismatch('ModsTabLook lookup bytes are not unique at +0x7f2d86')
    if thumb_bl_target(image, at + 8, 0) != mtl['call'] | 1:
        raise LayoutMismatch('ModsTabLook lookup does not call +0x7f2d56')
    return dict(LIBOBJ_EVENTS)


def from_dir(lib_dir: Path) -> dict:
    lib_dir = Path(lib_dir)
    out = verify((lib_dir / 'viewUnified2.so').read_bytes())
    out['cave'] = verify_testcmd((lib_dir / 'libtestcmd.so').read_bytes())
    out['libobj'] = verify_libobj((lib_dir / 'libObj.so').read_bytes())
    return out
