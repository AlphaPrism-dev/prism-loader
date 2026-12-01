"""ILCE-7RM3A (a7R IIIA, Sony CE Linux 8.2.6.0) Mod Loader v2 layout and binary identity checks (E2768).

The 7RM3A viewUnified2.so carries the ILCE-7M3 4.04 PAS_MenuListTab code (ilce7m3_layout.py, E0807), not the
ILCE-6400 one: the root pointer is at menu + 0x181ac, there is no enterSelectedItem, and the exported
PAS_MenuListTab::openLevel2Popup(CmnViewSettingNode*) is what the ViewSettingMenu enter action calls. The
hook sites hold the 4.04 original bytes, and every address the loader uses inside PAS_MenuListTab
(0x56cb2c..0x56f0ba) is 0x14020 higher on 4.04. Not the whole class: five small helpers at 0x56e494..0x56e556
are in another order than on 4.04, and openLevel2Popup calls PAS_MenuListPopup::setScrollMode directly where 4.04
goes through the PLT; the loader uses none of them. The object members are the 4.04 ones.

Everything here is read from the owner's dump (hashes below); tags as in E0807:
[C] confirmed in the 7RM3A binaries (disassembly, symbol, call graph or RTTI), compared with the ILCE-6400 2.00
files and with the ILCE-7M3 values the repository records.
"""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from tools.research.elf32_lite import Elf32Image

VIEWUNIFIED2_SHA256 = 'e2ebab963acb6da26de7d4c2a59acc9004b6f9a4dcd776650b372f8a273ee011'
LIBOBJ_SHA256 = 'f1351204d2dd1c4033d427e09e7848fbbff0dd577abb205e00ef97bb4e6b81ed'
TESTCMD_SHA256 = 'e3f6c7c4b573639bfe16a625173febfb1ed2d8c107eca2838858bd8a2b8864e4'
IM_ELF_SHA256 = 'ab7eed01e7ac204f555298bdfd13c0ffa89b34d1f1cd399bd74ad734ede8d93e'   # the ILCE-6400 8.2.6.0 file
CAUTIONCONFIG_SHA256 = '588d50a8844f3b49978f36f15fb466812bfca1e101c0960f294ae4ef2aa935fd'
SYSTEM_VERSION = '37161_01.2021032401'

PLT_STUB_PREFIX = bytes.fromhex('7847c046')   # bx pc; nop (Thumb -> ARM veneer)

# Hook sites in viewUnified2.so, with the ILCE-7M3 4.04 and ILCE-6400 2.00 offsets of the same function.
# 'original' is what the guard expects and replaces (the 4.04 bytes); 'replay' is what the trampoline
# re-executes; 'signal' (the 4.04 one) must occur exactly once. set_root sits at 2 mod 4, as on 4.04.
HOOKS = {
    'set_root': {   # body after push {r3, r4, r7, lr} at 0x56e8a8; stores root at menu + 0x181ac [C]
        'a7rm3a': 0x56E8AA, 'a7m3': 0x5828CA, 'a6400': 0x5AB654,
        'original': bytes.fromhex('044600af51b100f5c03303f5d6731960'),
        'replay': bytes.fromhex('044600af00f5c03303f5d6731960'),
        'signal': bytes.fromhex('98b5044600af51b100f5c03303f5d6731960fff7'),
        'resume': (0x56E8BA, 0x56E8C6),
    },
    'refresh': {    # PAS_MenuListTab row draw, frame 0x5c/0x10 (ILCE-6400 0x6c/0x18) [C]
        'a7rm3a': 0x56EA00, 'a7m3': 0x582A20, 'a6400': 0x5ABA80,
        'original': bytes.fromhex('2de9f04f97b004af044607f118004ff0'),
        'replay': bytes.fromhex('2de9f04f97b004af044607f11800'),
        'signal': bytes.fromhex('2de9f04f97b004af044607f118004ff0ff333b64'),
        'resume': (0x56EA0E,),
    },
    'open_item': {  # PAS_MenuListTab::openLevel2Popup(CmnViewSettingNode*), exported [C]
        'a7rm3a': 0x56EFB0, 'a7m3': 0x582FD0, 'a6400': 0x5AC044,
        'original': bytes.fromhex('2de9f0430d468bb0044600af'),
        'replay': bytes.fromhex('2de9f0430d468bb0'),
        'signal': bytes.fromhex('2de9f0430d468bb0044600affff700f9'),
        'resume': (0x56EFB8,),
        'symbol': '_ZN15PAS_MenuListTab15openLevel2PopupEP18CmnViewSettingNode',
    },
}
# Used by the Unicorn harness: set_root's function entry, and where each resumed function is sent to leave
# through its own epilogue (set_root: right after its binding call).
SET_ROOT_ENTRY = 0x56E8A8
EPILOGUES = {'set_root': 0x56E8BE, 'refresh': 0x56EC3E, 'open_item': 0x56F060}

CONSTANTS = {   # PLT entries, resolved by symbol through .rel.plt [C]
    'SET_TEXT': {'a7rm3a': 0x153F44, 'a7m3': 0x158B48, 'a6400': 0x14F6D0, 'symbol': '_ZN9GEN_Label13setTextDirectEPKc'},
    'SET_MODE': {'a7rm3a': 0x15A2B8, 'a7m3': 0x15EFF8, 'a6400': 0x155A68,
                 'symbol': '_ZN2ux6wgtsys6Widget7setModeENS1_10WidgetModeE'},
}

# PAS_MenuListTab members used by core.c and shim.c (mlv2.h MLV2_MENU_*): the ILCE-7M3 4.04 values.
MENU_FIELDS = {
    'tab':         {'a7rm3a': 0x1D4, 'a7m3': 0x1D4, 'a6400': 0x1F0, 'evidence': 'C: getter 0x56d69a, first call of the row draw'},
    'page':        {'a7rm3a': 0x1D8, 'a7m3': 0x1D8, 'a6400': 0x1F4, 'evidence': 'C: getter 0x56d6a4'},
    'row':         {'a7rm3a': 0x1DC, 'a7m3': 0x1DC, 'a6400': 0x1F8, 'evidence': 'C: getter 0x56d6ae (highlight)'},
    'root':        {'a7rm3a': 0x181AC, 'a7m3': 0x181AC, 'a6400': 0x186AC, 'evidence': 'C: set_root store, row draw load'},
    'title':       {'a7rm3a': 0x542C, 'a7m3': 0x542C, 'a6400': 0x5470, 'evidence': 'C: GEN_Label setSize/setMode in the tab draw 0x56dd5e'},
    'rows':        {'a7rm3a': 0x9298, 'a7m3': 0x9298, 'a6400': 0x9350, 'evidence': 'C: row draw 0x56e958 (0x9200 + 0x98)'},
    'row_stride':  {'a7rm3a': 0x10A8, 'a7m3': 0x10A8, 'a6400': 0x1118, 'evidence': 'C: movw 0x10a8 in the row draw'},
    'row_label':   {'a7rm3a': 0x7A8, 'a7m3': 0x7A8, 'a6400': 0x7C8, 'evidence': 'C: first GEN_Label of the PAS_BtnPopup ctor 0x59e1c4'},
    'row_value':   {'a7rm3a': 0xB18, 'a7m3': 0xB18, 'a6400': 0xB60, 'evidence': 'C: second GEN_Label; setTextDirect(+0xb18) at 0x59dffa'},
    'tabbar_icon': {'a7rm3a': 0x960, 'a7m3': 0x960, 'a6400': 0x97C, 'evidence': 'C: third registered widget (0x56cb48); GEN_Icon whose image the tab draw picks by tab count'},
    'tab_boxes':   {'a7rm3a': 0xB80, 'a7m3': 0xB80, 'a6400': 0xB9C, 'evidence': 'C: 7 x 0x220 tab boxes, icons at +0x1a60 (0x56cb50 loop)'},
}

# libObj.so entries for the MENU key event (action mods), by .dynsym / .rel.plt [C].
LIBOBJ_EVENTS = {
    'event_new':  {'a7rm3a': 0x000FD25C, 'symbol': '_Znwj', 'kind': 'plt_arm'},   # entry 0xfd258 + Thumb veneer
    'event_ctor': {'a7rm3a': 0x0082D09D, 'symbol': '_ZN5EventC1Emhh', 'kind': 'thumb',
                   'signal': bytes.fromhex('0446416000af0272')},
    'event_push': {'a7rm3a': 0x0082E649, 'symbol': '_ZN12EventManager4pushEP5Eventb', 'kind': 'thumb',
                   'signal': bytes.fromhex('e9f04184b0044602af08460d461646ff')},
    'event_mgr':  {'a7rm3a': 0x012D4BE0, 'symbol': 'g_pEvtMgr', 'kind': 'bss_direct'},
}
KEY_MENU_EVENT = 0x15010102

# PAS_MenuListTab refresh(menu) [C]: binding 0x56e640, four widget groups, tab bar 0x56ec70, rows 0x56ea00
# (the refresh hook), then page dots 0x56ef10. Its only reference is the vtable word at 0x8bccc4: slot 107
# (byte 0x1ac) of the vtable whose typeinfo names 15PAS_MenuListTab, the slot holding 0x5ac110 on the ILCE-6400.
MENU_REFRESH = 0x56F06C
MENU_REFRESH_VTABLE_SLOT = 0x8BCCC4
MENU_LIST_TAB_VTABLE = 0x8BCB10
MENU_LIST_TAB_TYPE_NAME = b'15PAS_MenuListTab\0'

RECT_PREFIX = bytes.fromhex(
    '110000005b004200670000005b004200bd0000005b004200'
    '130100005b004200690100005b004200bf0100005b004200')
# Both tables are loaded by the tab draw 0x56dc28 (0x56dd2c, 0x56dd46) and indexed by tab * 8 for each tab
# of the root; the word after slot 6 is another object (its own reference at 0x56e916 / 0x56e276).
RECT_TABLES = {'rect_tbl1_slot6': {'a7rm3a': 0x77C6FC, 'prefix_off': 0x77C6CC, 'a6400': 0x802A04},
               'rect_tbl2_slot6': {'a7rm3a': 0x77C77C, 'prefix_off': 0x77C74C, 'a6400': 0x802A84}}
V1_ANCHOR = {'offset': 0xAB7A2C, 'bss_vaddr': 0xA48C58, 'bss_size': 0x6EDD4}
VIEW_RX_FILESZ = 0x832670
CAVE = {'file': 'libtestcmd.so', 'file_size': 0x2760, 'rx_filesz': 0x203C, 'shim_offset': 0x2800, 'shim_cap': 2048}

# CmnViewSettingNode members (CautionConfig.so): its accessors are byte-identical to the ILCE-6400 ones.
NODE_FIELDS = {'children': 4, 'count': 8, 'props': 0xC, 'parent': 0x10, 'depth': 0x14, 'selected': 0x18,
               'sr': 0x1C, 'index': 0x20, 'state': 0x24, 'size': 0x28}


class LayoutMismatch(ValueError):
    """Raised when a 7RM3A binary does not match the expected layout."""


def _occurrences(image: bytes, needle: bytes) -> list[int]:
    hits, pos = [], 0
    while (i := image.find(needle, pos)) >= 0:
        hits.append(i)
        pos = i + 1
    return hits


def _u32(image: bytes, off: int) -> int:
    return struct.unpack_from('<I', image, off)[0]


def verify(image: bytes, expect_sha256: str | None = VIEWUNIFIED2_SHA256) -> dict:
    """Check viewUnified2.so: identity, hook bytes and symbols, unique signals, PLT imports, the menu
    refresh vtable slot, rectangle slots, anchor room."""
    if expect_sha256 is not None and hashlib.sha256(image).hexdigest() != expect_sha256:
        raise LayoutMismatch('viewUnified2.so is not the ILCE-7RM3A 8.2.6.0 build')
    elf = Elf32Image(image)
    rx = [s for s in elf.load_segments() if s.p_flags & 1]
    if len(rx) != 1 or rx[0].p_offset or rx[0].p_vaddr or rx[0].p_filesz != VIEW_RX_FILESZ:
        raise LayoutMismatch('viewUnified2.so RX segment is not the expected one')
    dynsym = {s.name: s.address for s in elf.symbols() if s.source == 'dynsym'}
    out = {}
    for name, row in HOOKS.items():
        off = row['a7rm3a']
        if image[off:off + len(row['original'])] != row['original']:
            raise LayoutMismatch(f'{name}: bytes at +{off:#x} differ from the expected original')
        if not row['original'].startswith(row['replay']) and row['replay'] != row['original'][:4] + row['original'][6:]:
            raise LayoutMismatch(f'{name}: replay is not taken from the original bytes')
        sig_at = image.find(row['signal'])
        if _occurrences(image, row['signal']) != [sig_at] or not sig_at <= off < sig_at + len(row['signal']):
            raise LayoutMismatch(f'{name}: signal is not unique around +{off:#x}')
        if 'symbol' in row and dynsym.get(row['symbol']) != off | 1:
            raise LayoutMismatch(f'{name}: .dynsym {row["symbol"]} is not +{off:#x}')
        out[name] = {'offset': off, 'original': row['original'], 'replay': row['replay'], 'aligned': off % 4 == 0}
    # Every Thumb-veneered PLT entry starts with the same 4 bytes: the entry must also import the symbol.
    plt = elf.plt_map()
    for name, row in CONSTANTS.items():
        if image[row['a7rm3a']:row['a7rm3a'] + 4] != PLT_STUB_PREFIX:
            raise LayoutMismatch(f'{name}: +{row["a7rm3a"]:#x} is not a PLT veneer')
        if plt.get(row['a7rm3a']) != row['symbol']:
            raise LayoutMismatch(f'{name}: the PLT entry at +{row["a7rm3a"]:#x} imports {plt.get(row["a7rm3a"])}')
        out[name] = {'offset': row['a7rm3a'], 'symbol': row['symbol']}
    # The vtable and its typeinfo are in the RW segment: read them through their file offsets.
    def word(va: int) -> int:
        off = elf.va_to_offset(va)
        if off is None:
            raise LayoutMismatch(f'{va:#x} is not in a loaded segment')
        return _u32(image, off)

    if word(MENU_REFRESH_VTABLE_SLOT) != MENU_REFRESH | 1 or \
            _occurrences(image, struct.pack('<I', MENU_REFRESH | 1)) != [elf.va_to_offset(MENU_REFRESH_VTABLE_SLOT)]:
        raise LayoutMismatch('menu refresh is not referenced once, by the vtable slot')
    vt = MENU_LIST_TAB_VTABLE
    typeinfo = word(vt + 4)
    name_at = elf.va_to_offset(word(typeinfo + 4))
    if word(vt) != 0 or name_at is None or \
            image[name_at:name_at + len(MENU_LIST_TAB_TYPE_NAME)] != MENU_LIST_TAB_TYPE_NAME or \
            MENU_REFRESH_VTABLE_SLOT != vt + 8 + 107 * 4:
        raise LayoutMismatch('menu refresh slot is not slot 107 of the PAS_MenuListTab vtable')
    out['MENU_REFRESH'] = {'offset': MENU_REFRESH, 'vtable_slot': 107}
    prefixes = [row['prefix_off'] for row in RECT_TABLES.values()]
    if _occurrences(image, RECT_PREFIX) != prefixes:
        raise LayoutMismatch('tab rectangle prefix moved or duplicated')
    for name, row in RECT_TABLES.items():
        if row['a7rm3a'] != row['prefix_off'] + len(RECT_PREFIX) or image[row['a7rm3a']:row['a7rm3a'] + 8] != b'\0' * 8:
            raise LayoutMismatch(f'{name}: slot 6 is not 8 zero bytes after the prefix')
        out[name] = {'offset': row['a7rm3a']}
    bss = elf.section('.bss')
    a = V1_ANCHOR
    if bss is None or (bss.sh_addr, bss.sh_size) != (a['bss_vaddr'], a['bss_size']) or \
            a['offset'] != a['bss_vaddr'] + a['bss_size'] or a['offset'] + 8 > ((a['offset'] + 0xFFF) & ~0xFFF):
        raise LayoutMismatch('v1 anchor is not the end of .bss with 8 bytes before the page end')
    out['v1_anchor'] = dict(V1_ANCHOR)
    return out


def verify_testcmd(image: bytes) -> dict:
    if hashlib.sha256(image).hexdigest() != TESTCMD_SHA256 or len(image) != CAVE['file_size']:
        raise LayoutMismatch('libtestcmd.so is not the ILCE-7RM3A build')
    rx = [s for s in Elf32Image(image).load_segments() if s.p_flags & 1]
    if len(rx) != 1 or rx[0].p_filesz != CAVE['rx_filesz'] or \
            not CAVE['file_size'] <= CAVE['shim_offset'] or CAVE['shim_offset'] + CAVE['shim_cap'] != 0x3000:
        raise LayoutMismatch('shim cave is not past EOF inside the last RX page')
    return dict(CAVE)


def verify_libobj(image: bytes) -> dict:
    if hashlib.sha256(image).hexdigest() != LIBOBJ_SHA256:
        raise LayoutMismatch('libObj.so is not the ILCE-7RM3A build')
    elf = Elf32Image(image)
    syms = {s.name: s.address for s in elf.symbols() if s.source == 'dynsym'}
    plt = elf.plt_map()
    for name, row in LIBOBJ_EVENTS.items():
        if row['kind'] == 'plt_arm':
            ok = plt.get(row['a7rm3a'] - 4) == row['symbol'] and image[row['a7rm3a'] - 4:row['a7rm3a']] == PLT_STUB_PREFIX
        else:
            ok = syms.get(row['symbol']) == row['a7rm3a']
        if ok and 'signal' in row:
            start = elf.va_to_offset(row['a7rm3a'] & ~1)
            ok = image.count(row['signal']) == 1 and row['signal'] in image[start:start + 24]
        if not ok:
            raise LayoutMismatch(f'{name}: {row["symbol"]} is not at +{row["a7rm3a"]:#x}')
    if image.count(KEY_MENU_EVENT.to_bytes(4, 'little')) < 1:
        raise LayoutMismatch('MENU key event id not present')
    return dict(LIBOBJ_EVENTS)


def from_dir(lib_dir: Path) -> dict:
    lib_dir = Path(lib_dir)
    out = verify((lib_dir / 'viewUnified2.so').read_bytes())
    out['cave'] = verify_testcmd((lib_dir / 'libtestcmd.so').read_bytes())
    out['libobj'] = verify_libobj((lib_dir / 'libObj.so').read_bytes())
    return out
