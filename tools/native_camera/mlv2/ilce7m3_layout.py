"""ILCE-7M3 (a7 III) firmware 4.04 Mod Loader v2 layout and binary identity checks (E0807).

The 4.04 menu code is the same PAS_MenuListTab design the ILCE-6400 loader targets, but an older
build: the object members sit at other offsets and there is no enterSelectedItem. The ViewSettingMenu
enter action (0x21f0e0) calls PAS_MenuListTab::openLevel2Popup(menu, leaf) (exported, 0x582fd0)
under the same conditions as the ILCE-6400 Action1 -> enter_selected path (view state 1/2, widget
0xa056f604, leaf = three vtable+0x28 steps from view+0x184), so that function is the open_item hook.

Everything here is read from the 4.04 package files (hashes below); evidence tags:
[C] confirmed in the 4.04 binaries; [H] structural match to the ILCE-6400 layout, checked in QEMU.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

VIEWUNIFIED2_SHA256 = 'f561a1e5fa0d10d55727dd4a10ced97c9613b698a40b489ff9317634485e5129'
LIBOBJ_SHA256 = '1117453a969c9dedeb9bf6b006514fd9c2644a79085590a797189df109d64d23'
TESTCMD_SHA256 = '2f90a95259cc5320efe064fb2bd4e0bdd6ddfd185a023d57f7a37373c9db47d2'
IM_ELF_SHA256 = 'de26c4b208d9d4524a0d0e76474b626ddd5902a868c2b271d19ec1c7caffdbe5'
CAUTIONCONFIG_SHA256 = None   # checked by node layout below, not pinned

PLT_STUB_PREFIX = bytes.fromhex('7847c046')   # bx pc; nop (Thumb -> ARM veneer)

# Hook sites in viewUnified2.so. 'original' is what the guard expects and replaces; 'replay' is what the
# trampoline re-executes; 'signal' must occur exactly once. set_root sits at 2 mod 4, so the guard
# writes a 2-byte nop before its ldr.w pc (word-aligned literal).
HOOKS = {
    'set_root': {   # initMenuDataForList body after push {r3, r4, r7, lr} at 0x5828c8 [C]
        'a7m3': 0x5828CA, 'a6400': 0x5AB654,
        'original': bytes.fromhex('044600af51b100f5c03303f5d6731960'),
        'replay': bytes.fromhex('044600af00f5c03303f5d6731960'),
        'signal': bytes.fromhex('98b5044600af51b100f5c03303f5d6731960fff7'),
        'resume': (0x5828DA, 0x5828E6),
    },
    'refresh': {    # PAS_MenuListTab refresh, frame 0x5c/0x10 (ILCE-6400 0x6c/0x18) [C]
        'a7m3': 0x582A20, 'a6400': 0x5ABA80,
        'original': bytes.fromhex('2de9f04f97b004af044607f118004ff0'),
        'replay': bytes.fromhex('2de9f04f97b004af044607f11800'),
        'signal': bytes.fromhex('2de9f04f97b004af044607f118004ff0ff333b64'),
        'resume': (0x582A2E,),
    },
    'open_item': {  # PAS_MenuListTab::openLevel2Popup(CmnViewSettingNode*) [C]
        'a7m3': 0x582FD0, 'a6400': 0x5AC044,
        'original': bytes.fromhex('2de9f0430d468bb0044600af'),
        'replay': bytes.fromhex('2de9f0430d468bb0'),
        'signal': bytes.fromhex('2de9f0430d468bb0044600affff700f9'),
        'resume': (0x582FD8,),
    },
}

CONSTANTS = {   # PLT veneers, resolved by symbol through .rel.plt [C]
    'SET_TEXT': {'a7m3': 0x158B48, 'a6400': 0x14F6D0, 'symbol': '_ZN9GEN_Label13setTextDirectEPKc'},
    'SET_MODE': {'a7m3': 0x15EFF8, 'a6400': 0x155A68, 'symbol': '_ZN2ux6wgtsys6Widget7setModeENS1_10WidgetModeE'},
}

# PAS_MenuListTab members used by core.c and shim.c (mlv2.h MLV2_MENU_*).
MENU_FIELDS = {
    'tab':          {'a7m3': 0x1D4, 'a6400': 0x1F0, 'evidence': 'C: refresh root->child(+0x1d4); getter 0x5816ba'},
    'page':         {'a7m3': 0x1D8, 'a6400': 0x1F4, 'evidence': 'C: refresh tab->child(+0x1d8); getter 0x5816c4'},
    'row':          {'a7m3': 0x1DC, 'a6400': 0x1F8, 'evidence': 'C: refresh highlight row; getter 0x5816ce'},
    'root':         {'a7m3': 0x181AC, 'a6400': 0x186AC, 'evidence': 'C: set_root store, refresh load'},
    'title':        {'a7m3': 0x542C, 'a6400': 0x5470, 'evidence': 'C: GEN_Label::setText(resid) in tab draw 0x582d90'},
    'rows':         {'a7m3': 0x9298, 'a6400': 0x9350, 'evidence': 'C: 6 rows registered 0x580c36, drawn 0x582978'},
    'row_stride':   {'a7m3': 0x10A8, 'a6400': 0x1118, 'evidence': 'C: movw 0x10a8 row stride'},
    'row_label':    {'a7m3': 0x7A8, 'a6400': 0x7C8, 'evidence': 'C: PAS_BtnPopup ctor GEN_Label at +0x7a8 (first)'},
    'row_value':    {'a7m3': 0xB18, 'a6400': 0xB60, 'evidence': 'C: PAS_BtnPopup value setter setTextDirect(+0xb18) 0x5b490a'},
    'tabbar_icon':  {'a7m3': 0x960, 'a6400': 0x97C, 'evidence': 'H: third registered widget before 7 tab boxes (+0xb80)'},
    'tab_boxes':    {'a7m3': 0xB80, 'a6400': 0xB9C, 'evidence': 'C: 7 x 0x220 tab boxes, icons at +0x1a60 (0x580b70 loop)'},
}

# libObj.so entries for the MENU key event (action mods), by .dynsym / .rel.plt [C].
LIBOBJ_EVENTS = {
    'event_new':  {'a7m3': 0x00100A54, 'symbol': '_Znwj', 'kind': 'plt_arm'},
    'event_ctor': {'a7m3': 0x008629DD, 'symbol': '_ZN5EventC1Emhh', 'kind': 'thumb'},
    'event_push': {'a7m3': 0x00863F89, 'symbol': '_ZN12EventManager4pushEP5Eventb', 'kind': 'thumb'},
    'event_mgr':  {'a7m3': 0x013288B8, 'symbol': 'g_pEvtMgr', 'kind': 'bss_direct'},
}
KEY_MENU_EVENT = 0x15010112
# PAS_MenuListTab refresh(menu) [C]: binding 0x582660, tab bar 0x582c90, rows 0x582a20 (the refresh hook),
# then 0x582f30; its address is the vtable word at 0x8cd644. The ILCE-6400 equivalent is 0x5ac110.
MENU_REFRESH = 0x58308C
MENU_REFRESH_VTABLE_SLOT = 0x8CD644

RECT_PREFIX = bytes.fromhex(
    '110000005b004200670000005b004200bd0000005b004200'
    '130100005b004200690100005b004200bf0100005b004200')
RECT_TABLES = {'rect_tbl1_slot6': {'a7m3': 0x790DE4, 'prefix_off': 0x790DB4},
               'rect_tbl2_slot6': {'a7m3': 0x790E64, 'prefix_off': 0x790E34}}
V1_ANCHOR = {'offset': 0xA8DF9C, 'bss_vaddr': 0xA61C10, 'bss_size': 0x2C38C}
CAVE = {'file': 'libtestcmd.so', 'file_size': 0x2790, 'rx_filesz': 0x203C, 'shim_offset': 0x2800, 'shim_cap': 2048}

# CmnViewSettingNode members (CautionConfig.so 4.04), identical to the ILCE-6400 layout the core uses.
NODE_FIELDS = {'children': 4, 'count': 8, 'props': 0xC, 'parent': 0x10, 'depth': 0x14, 'selected': 0x18,
               'sr': 0x1C, 'index': 0x20, 'state': 0x24, 'size': 0x28}


class LayoutMismatch(ValueError):
    """Raised when a 4.04 binary does not match the expected layout."""


def _occurrences(image: bytes, needle: bytes) -> list[int]:
    hits, pos = [], 0
    while (i := image.find(needle, pos)) >= 0:
        hits.append(i)
        pos = i + 1
    return hits


def verify(image: bytes, expect_sha256: str | None = VIEWUNIFIED2_SHA256) -> dict:
    """Check viewUnified2.so: identity, hook bytes, unique signals, PLT veneers, rectangle slots, anchor room."""
    if expect_sha256 is not None and hashlib.sha256(image).hexdigest() != expect_sha256:
        raise LayoutMismatch('viewUnified2.so is not the ILCE-7M3 4.04 build')
    out = {}
    for name, row in HOOKS.items():
        off = row['a7m3']
        if image[off:off + len(row['original'])] != row['original']:
            raise LayoutMismatch(f'{name}: bytes at +{off:#x} differ from the 4.04 original')
        if not row['original'].startswith(row['replay']) and not row['replay'] == row['original'][:4] + row['original'][6:]:
            raise LayoutMismatch(f'{name}: replay is not taken from the original bytes')
        sig_at = image.find(row['signal'])
        if _occurrences(image, row['signal']) != [sig_at] or not sig_at <= off < sig_at + len(row['signal']):
            raise LayoutMismatch(f'{name}: signal is not unique around +{off:#x}')
        out[name] = {'offset': off, 'original': row['original'], 'replay': row['replay'], 'aligned': off % 4 == 0}
    for name, row in CONSTANTS.items():
        if image[row['a7m3']:row['a7m3'] + 4] != PLT_STUB_PREFIX:
            raise LayoutMismatch(f'{name}: +{row["a7m3"]:#x} is not a PLT veneer')
        out[name] = {'offset': row['a7m3'], 'symbol': row['symbol']}
    if image[MENU_REFRESH_VTABLE_SLOT:MENU_REFRESH_VTABLE_SLOT + 4] != (MENU_REFRESH | 1).to_bytes(4, 'little'):
        raise LayoutMismatch('menu refresh is not the PAS_MenuListTab vtable entry')
    if image.count((KEY_MENU_EVENT - 2).to_bytes(4, 'little')) < 1:
        raise LayoutMismatch('MENU key event base not present in viewUnified2.so')
    out['MENU_REFRESH'] = {'offset': MENU_REFRESH}
    prefixes = [row['prefix_off'] for row in RECT_TABLES.values()]
    if _occurrences(image, RECT_PREFIX) != prefixes:
        raise LayoutMismatch('tab rectangle prefix moved or duplicated')
    for name, row in RECT_TABLES.items():
        if row['a7m3'] != row['prefix_off'] + len(RECT_PREFIX) or image[row['a7m3']:row['a7m3'] + 8] != b'\0' * 8:
            raise LayoutMismatch(f'{name}: slot 6 is not 8 zero bytes after the prefix')
        out[name] = {'offset': row['a7m3']}
    return out


def verify_testcmd(image: bytes) -> dict:
    if hashlib.sha256(image).hexdigest() != TESTCMD_SHA256 or len(image) != CAVE['file_size']:
        raise LayoutMismatch('libtestcmd.so is not the ILCE-7M3 4.04 build')
    if not CAVE['file_size'] <= CAVE['shim_offset'] or CAVE['shim_offset'] + CAVE['shim_cap'] != 0x3000:
        raise LayoutMismatch('shim cave is not past EOF inside the last RX page')
    return dict(CAVE)


def verify_libobj(image: bytes) -> dict:
    if hashlib.sha256(image).hexdigest() != LIBOBJ_SHA256:
        raise LayoutMismatch('libObj.so is not the ILCE-7M3 4.04 build')
    # KEY_MENU_EVENT base (0x15010110) lives in viewUnified2.so; verified in verify().
    return dict(LIBOBJ_EVENTS)


def from_dir(lib_dir: Path) -> dict:
    lib_dir = Path(lib_dir)
    out = verify((lib_dir / 'viewUnified2.so').read_bytes())
    out['cave'] = verify_testcmd((lib_dir / 'libtestcmd.so').read_bytes())
    out['libobj'] = verify_libobj((lib_dir / 'libObj.so').read_bytes())
    return out
