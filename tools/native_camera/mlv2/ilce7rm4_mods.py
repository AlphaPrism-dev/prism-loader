"""ILCE-7RM4 1.20 (build 39110_04.2020071501) firmware sites of the ported userspace mods (E2600001).

ModsTabLook, MenuTouchFull, RearLcd60fps, SilentShutterUnlock, FilmPost, and ModsUI build with
--target ilce_7rm4 against reference_layout_ilce7rm4.txt; their sources hold 'layout base + offset'
for every row below, and Mod Loader v2 relocates them against live /proc/self/maps at load time.

Every site is verified directly against the unpacked ILCE-7RM4 1.20 /usr/lib binaries (firmware is never
committed).
"""
from __future__ import annotations

import re
import struct
from pathlib import Path

from tools.research.elf32_lite import Elf32Image, thumb_bl_target
from tools.native_camera.mlv2.ilce7rm4_layout import LayoutMismatch, MODS_TAB_LOOK, PLT_STUB_PREFIX

LAYOUT_TXT = Path(__file__).with_name('reference_layout_ilce7rm4.txt')

SITES = {
    # ---- ModsTabLook ----
    'MTL_HOOK':   {'lib': 'libObj.so', 'off': MODS_TAB_LOOK['lookup'], 'kind': 'bytes',
                   'head': MODS_TAB_LOOK['original'].hex()},
    'MTL_CALL':   {'lib': 'libObj.so', 'off': MODS_TAB_LOOK['call'] | 1, 'kind': 'bl_from',
                   'from': MODS_TAB_LOOK['lookup'] + 8},
    'MTL_RESUME': {'lib': 'libObj.so', 'off': MODS_TAB_LOOK['resume'] | 1, 'kind': 'after',
                   'base': MODS_TAB_LOOK['lookup'], 'len': 12},

    # ---- RearLcd60fps ----
    'RLCD_BACKUP_READ':       {'lib': 'libbackup.so', 'off': 0x1204, 'kind': 'sym', 'symbol': 'Backup_read',
                               'head': '80b584b002af07f108034ff0ff32'},
    'RLCD_RESUME':            {'lib': 'libbackup.so', 'off': 0x1213, 'kind': 'after', 'base': 0x1204, 'len': 14},
    'RLCD_GET_MOUNT_ADAPTER': {'lib': 'viewUnified2.so', 'off': 0x33D149, 'kind': 'bytes',
                               'head': '044b054a7b4480b500af9b5893f8c100',
                               'check': 'got:_ZN14FeatureManager15TARGET_SETS_valE'},
    'RLCD_GET_PANEL_OUT_DEV': {'lib': 'viewUnified2.so', 'off': 0x357CE5, 'kind': 'bytes',
                               'head': '90b587b000af0021381d22f654e80620',
                               'check': 'literal:0x1200600b'},
    'RLCD_SET_EE_FPS_NO_ADP': {'lib': 'viewUnified2.so', 'off': 0x43E635, 'kind': 'sym',
                               'symbol': '_ZN29CmnViewModelWrpCameraEeStatus43setCameraDispResolutionEEFrameRateNoAdapterEi'},

    # ---- MenuTouchFull ----
    'MTF_HOOK_REL':   {'lib': 'libObj.so', 'off': 0x6250E8, 'kind': 'bytes', 'head': '2de9f04788b04ff014080122'},
    'MTF_HOOK_PRS':   {'lib': 'libObj.so', 'off': 0x6251F4, 'kind': 'bytes', 'head': '2de9f04788b04ff014090122'},
    'MTF_RESUME_REL': {'lib': 'libObj.so', 'off': 0x6250F5, 'kind': 'after', 'base': 0x6250E8, 'len': 12},
    'MTF_RESUME_PRS': {'lib': 'libObj.so', 'off': 0x625201, 'kind': 'after', 'base': 0x6251F4, 'len': 12},
    'MT_SYS_GET_INST': {'lib': 'libObj.so', 'off': 0x6240CD, 'kind': 'sym',
                        'symbol': '_ZN2ux6wgtsys12WidgetSystem15sys_getInstanceEv'},
    'MT_GET_POS':      {'lib': 'libObj.so', 'off': 0x6243B5, 'kind': 'sym',
                        'symbol': '_ZNK2ux6wgtsys12WidgetSystem24getMousePosInFramebufferEhRsS2_'},
    'MT_WGT_LOOKUP':   {'lib': 'libObj.so', 'off': 0x5FE363, 'kind': 'sym',
                        'symbol': '_ZN2ux6wgtlay14WidgetLayouter9getWidgetEjjjRNS0_9ErrorCodeE'},
    'MT_WGT_IS_HIT':   {'lib': 'libObj.so', 'off': 0x62041D, 'kind': 'sym',
                        'symbol': '_ZN2ux6wgtsys6Widget5isHitERKNS_4core7Vector2E'},
    'MT_WGT_INH_MODE': {'lib': 'libObj.so', 'off': 0x639BB5, 'kind': 'bytes',
                        'head': '98b500af90f8214004e090f821309c42'},
    'MT_VIEW_MGR_SLOT': {'lib': 'libObj.so', 'off': 0x145EE54, 'kind': 'sym', 'symbol': 'pViewManager'},
    'MT_EVMGR_SLOT':    {'lib': 'libObj.so', 'off': 0x145ED18, 'kind': 'sym', 'symbol': 'g_pEvtMgr'},
    'MT_OP_NEW':        {'lib': 'libObj.so', 'off': 0x108D58, 'kind': 'plt_arm', 'symbol': '_Znwj'},
    'MT_EV_CTOR':       {'lib': 'libObj.so', 'off': 0x89B145, 'kind': 'sym', 'symbol': '_ZN5EventC1Emhh'},
    'MT_EVMGR_PUSH':    {'lib': 'libObj.so', 'off': 0x89C6F1, 'kind': 'sym',
                         'symbol': '_ZN12EventManager4pushEP5Eventb'},
    'MT_VT_MENU_TAB':     {'lib': 'viewUnified2.so', 'off': 0xA4B730, 'kind': 'vtable', 'rtti': '15PAS_MenuListTab'},
    'MT_VT_VIEW_SETTING': {'lib': 'viewUnified2.so', 'off': 0x9F35D8, 'kind': 'vtable', 'rtti': '15ViewSettingMenu'},
    'MT_MENU_BINDING':    {'lib': 'viewUnified2.so', 'off': 0x6D7801, 'kind': 'bytes',
                           'head': 'b0b500f5c2358ab005f52b75044600af'},
    'MT_MENU_REFRESH':    {'lib': 'viewUnified2.so', 'off': 0x6D8589, 'kind': 'bytes',
                           'head': '00f5c23303f52a73b0b504461a7800af0d461ab1'},
    'MT_MENU_MAIN_STATE': {'lib': 'viewUnified2.so', 'off': 0x6D68C9, 'kind': 'bytes', 'unique': False,
                           'head': 'd0f8e00180b5a0f10203584200af40eb030080bdd0f8e00180b5a0f10302504200af40eb020080bdf0b583b00c46002b0cbf0325022500af0b683846b2f90010b2f902201e6a'},
    'MT_MENU_ENTER_SEL':  {'lib': 'viewUnified2.so', 'off': 0x6D84BD, 'kind': 'bytes',
                           'head': '00f5c23303f52c732de9f0438bb00d46'},
    'MT_POPUP_OPEN':      {'lib': 'viewUnified2.so', 'off': 0x6DD711, 'kind': 'bytes', 'unique': False,
                           'head': '00f5c84080b500af90f88e0080bd80b5062000af80bd00f5c94080b500af017080bd00f5c94080b500af007880bd00f5c84080b500afd0f88430002b02dd0023'},
    'MT_POPUP_CANCEL':    {'lib': 'viewUnified2.so', 'off': 0x6D7CB5, 'kind': 'bytes', 'unique': False,
                           'head': 'b0b5044600f57a4000af00f59070'},
    'MT_POPUP_UP':        {'lib': 'viewUnified2.so', 'off': 0x6D771B, 'kind': 'bytes', 'unique': False,
                           'head': 'b0b500f57a4404f5907400af002105462046'},
    'MT_POPUP_DOWN':      {'lib': 'viewUnified2.so', 'off': 0x6D7745, 'kind': 'bytes', 'unique': False,
                           'head': '90f8d831b0b5054600af8bb900f57a44012104f590742046'},
    'MT_POPUP_SET_ROW':   {'lib': 'viewUnified2.so', 'off': 0x6DEAC1, 'kind': 'bytes',
                           'head': 'b0b500af04460d46fef722fe88b12046'},
    'MT_POPUP_CONFIRM':   {'lib': 'viewUnified2.so', 'off': 0x6DDF3B, 'kind': 'bytes',
                           'head': '2de9f041044600af142096f6b8e60021'},
    'MT_POPUP_APPLY':     {'lib': 'viewUnified2.so', 'off': 0x27A1E9, 'kind': 'bytes',
                           'head': '2de9f04792b04ff0ff3302afc0f86c31',
                           'check': 'bl_at:0x27aff4'},
    'MT_VT_SETTING_NODE':  {'lib': 'CautionConfig.so', 'off': 0xDE8A70, 'kind': 'vtable',
                            'symbol': '_ZTV18CmnViewSettingNode'},
    'MT_NODE_SEL_INDEX':   {'lib': 'CautionConfig.so', 'off': 0xA32025, 'kind': 'sym',
                            'symbol': '_ZN18CmnViewSettingNode20getIndexSelectedItemERi'},
    'MT_NODE_IDX_CHILD':   {'lib': 'CautionConfig.so', 'off': 0xA31FD5, 'kind': 'sym',
                            'symbol': '_ZN18CmnViewSettingNode17getSubItemBySRNumEiPPS_'},
    'MT_NODE_SET_SEL_IDX': {'lib': 'CautionConfig.so', 'off': 0xA324E9, 'kind': 'sym',
                            'symbol': '_ZN18CmnViewSettingNode22setItemSelectedByIndexEi'},

    # ---- SilentShutterUnlock ----
    'SSU_EXCMGR_HOOK':   {'lib': 'libObj.so', 'off': 0xC5610C, 'kind': 'bytes',
                          'head': '2de9f04104464cf2410000af'},
    'SSU_EXCMGR_RESUME': {'lib': 'libObj.so', 'off': 0xC56119, 'kind': 'after', 'base': 0xC5610C, 'len': 12},
    'SSU_STROBE_GATE':   {'lib': 'libObj.so', 'off': 0xB4239E, 'kind': 'bytes',
                          'head': '03d042f2e633984206d12046ab21'},

    # ---- FilmPost ----
    'FP_WRITE_STILL':  {'lib': 'libmpr.so', 'off': 0x8C89A2, 'kind': 'bytes',
                        'head': 'b0b582b000af044608463a60'},
    'FP_ENCODE_STILL': {'lib': 'libmpr.so', 'off': 0x8C8924, 'kind': 'bytes',
                        'head': 'b0b50c46054600af03c9a269'},

    # ---- ModsUI ----
    'MUI_SEND_ATTACH': {'lib': 'libObj.so', 'off': 0x8BB1E8, 'kind': 'bytes',
                        'head': 'b0b584b00d4604af1446096a'},
}

# Which source holds which rows (as reference-layout addresses, 'base + off').
SOURCES = {
    'tools/native_camera/mods_tab_look_trampoline.S': ('MTL_CALL', 'MTL_RESUME'),
    'mods/mods_tab_look/build_mtl_v2_wsl.sh': ('MTL_HOOK',),
    'mods/rear_lcd_60fps/rear_lcd_60fps_trampoline.S': ('RLCD_RESUME', 'RLCD_GET_MOUNT_ADAPTER',
                                                       'RLCD_GET_PANEL_OUT_DEV', 'RLCD_SET_EE_FPS_NO_ADP'),
    'mods/rear_lcd_60fps/build_v2_wsl.sh': ('RLCD_BACKUP_READ',),
    'mods/menu_touch_full/menu_touch_full_trampoline.S': ('MTF_RESUME_REL', 'MTF_RESUME_PRS'),
    'mods/menu_touch_full/build_mtf_v2_wsl.sh': ('MTF_HOOK_REL', 'MTF_HOOK_PRS'),
    'mods/menu_touch_full/menu_touch_full.c': tuple(k for k in SITES if k.startswith('MT_')),
}


def layout_bases(path: Path = LAYOUT_TXT) -> dict[str, int]:
    """Lowest mapped address of each library in the reference layout, by file name."""
    bases: dict[str, int] = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        if line.startswith('#') or not line.strip():
            continue
        f = line.split()
        if len(f) >= 6:
            name = f[5].rsplit('/', 1)[-1]
            lo = int(f[0].split('-')[0], 16)
            bases[name] = min(lo, bases.get(name, lo))
    return bases


def ref_address(name: str, bases: dict[str, int] | None = None) -> int:
    row = SITES[name]
    return (bases or layout_bases())[row['lib']] + row['off']


def _u32(img: Elf32Image, va: int) -> int:
    return struct.unpack_from('<I', img.data, img.va_to_offset(va))[0]


def _vtable_by_rtti(img: Elf32Image, rtti: str) -> list[int]:
    data = img.data
    out = []
    for m in re.finditer(re.escape(rtti.encode() + b'\0'), data):
        if m.start() and data[m.start() - 1] not in (0, 1):
            continue
        s_va = img.offset_to_va(m.start())
        if s_va is None:
            continue
        for ti_off in range(0, len(data) - 4, 4):
            if struct.unpack_from('<I', data, ti_off)[0] != s_va:
                continue
            ti = img.offset_to_va(ti_off) - 4
            for vt_off in range(0, len(data) - 4, 4):
                if struct.unpack_from('<I', data, vt_off)[0] == ti and struct.unpack_from('<I', data, vt_off - 4)[0] == 0:
                    out.append(img.offset_to_va(vt_off) + 4)
    return out


def verify(lib_dir: Path) -> dict[str, int]:
    """Check every row against the 1.20 libraries; returns {row: offset}. Raises LayoutMismatch."""
    lib_dir = Path(lib_dir)
    imgs: dict[str, Elf32Image] = {}
    syms: dict[str, dict[str, int]] = {}

    def img(lib):
        if lib not in imgs:
            imgs[lib] = Elf32Image((lib_dir / lib).read_bytes())
            table: dict[str, int] = {}
            for s in imgs[lib].symbols():
                table.setdefault(s.name, s.address)
            syms[lib] = table
        return imgs[lib]

    out = {}
    for name, row in SITES.items():
        im = img(row['lib'])
        off, kind = row['off'], row['kind']
        site = off & ~1
        at = im.va_to_offset(site)
        if kind == 'sym':
            addr = syms[row['lib']].get(row['symbol'])
            if addr is None or (addr if off & 1 else addr & ~1) != off:
                raise LayoutMismatch(f'{name}: {row["symbol"]} is not at {off:#x}')
        elif kind == 'plt_arm':
            entry = off - 4
            if im.plt_map().get(entry) != row['symbol'] or im.data[entry:entry + 4] != PLT_STUB_PREFIX:
                raise LayoutMismatch(f'{name}: {off:#x} is not the ARM half of the {row["symbol"]} PLT entry')
        elif kind == 'vtable':
            if 'symbol' in row:
                if syms[row['lib']].get(row['symbol']) != off - 8:
                    raise LayoutMismatch(f'{name}: {row["symbol"]} + 8 is not {off:#x}')
            elif _vtable_by_rtti(im, row['rtti']) != [off]:
                raise LayoutMismatch(f'{name}: the {row["rtti"]} vtable is not (only) at {off:#x}')
        elif kind == 'bl_from':
            if thumb_bl_target(im.data, im.va_to_offset(row['from']), row['from'] - im.va_to_offset(row['from'])) != off:
                raise LayoutMismatch(f'{name}: bl at {row["from"]:#x} does not reach {off:#x}')
        elif kind == 'after':
            if off != (row['base'] + row['len']) | 1:
                raise LayoutMismatch(f'{name}: resume {off:#x} is not {row["base"]:#x} + {row["len"]}')
        if 'head' in row:
            head = bytes.fromhex(row['head'])
            if im.data[at:at + len(head)] != head:
                raise LayoutMismatch(f'{name}: bytes at {site:#x} are not the expected ones')
            if kind == 'bytes' and row.get('unique', True) and im.data.count(head) != 1:
                raise LayoutMismatch(f'{name}: the bytes at {site:#x} are not unique')
        check = row.get('check', '')
        if check.startswith('got:'):
            got_base = (_u32(im, ((site + 4) & ~3) + 16) + site + 4 + 4) & 0xFFFFFFFF
            slot = (got_base + _u32(im, ((site + 2 + 4) & ~3) + 20)) & 0xFFFFFFFF
            rel = {r.r_offset: r.symbol_name for r in im.relocations()}
            if rel.get(slot) != check[4:]:
                raise LayoutMismatch(f'{name}: GOT slot {slot:#x} is not {check[4:]}')
        elif check.startswith('literal:'):
            want = struct.pack('<I', int(check[8:], 16))
            if want not in im.data[at:at + 0x60]:
                raise LayoutMismatch(f'{name}: no {check[8:]} literal in the function')
        elif check.startswith('bl_at:'):
            call = int(check[6:], 16)
            if thumb_bl_target(im.data, im.va_to_offset(call), call - im.va_to_offset(call)) != off:
                raise LayoutMismatch(f'{name}: bl at {call:#x} does not reach {off:#x}')
        out[name] = off
    return out
