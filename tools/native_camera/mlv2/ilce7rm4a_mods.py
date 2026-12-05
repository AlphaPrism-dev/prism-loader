"""ILCE-7RM4A 1.13 (build 39103_07.2026013101) firmware sites of the ILCE-6400 mods ported to it (E0829).

ModsTabLook, MenuTouchFull and RearLcd60fps are built with --target ilce_7rm4a against
reference_layout_ilce7rm4a.txt (a QEMU /proc/<im.elf>/maps capture); their sources hold
'layout base + offset' for every row below. DcvSoft needs no site: its package is the ILCE-6400 8.2.5.7
one, and the three movie tables it checks are byte-identical in /usr/sabin of 1.13.

Each row was found from the ILCE-6400 2.00 (8.2.5.7) site and is checked here against the 1.13 files only
(firmware is never committed):
  sym      .dynsym name                          ('symbol')
  plt_arm  ARM half of a .rel.plt entry          ('symbol')
  vtable   _ZTV symbol + 8, or the vtable whose typeinfo names 'rtti'
  bytes    the bytes at the site ('head', unique in the library unless 'unique' is False); these functions
           are instruction-identical to the 8.2.5.7 ones apart from call targets and literal-pool words
           (masked compare over 64 bytes or more). The two non-unique rows are short PAS_MenuListTab /
           popup accessors that recur in other classes; they were placed by the class-wide offset
           (+0x136bc4 / +0x1383e0) of their 8.2.5.7 neighbours, so their head covers 64 bytes [H]
plus the extra checks named in 'check'.
"""
from __future__ import annotations

import re
import struct
from pathlib import Path

from tools.research.elf32_lite import Elf32Image, thumb_bl_target
from tools.native_camera.mlv2.ilce7rm4a_layout import LayoutMismatch, MODS_TAB_LOOK, PLT_STUB_PREFIX

LAYOUT_TXT = Path(__file__).with_name('reference_layout_ilce7rm4a.txt')

SITES = {
    # ---- ModsTabLook (mods/mods_tab_look, tools/native_camera/mods_tab_look_trampoline.S) ----
    'MTL_HOOK':  {'lib': 'libObj.so', 'off': MODS_TAB_LOOK['lookup'], 'kind': 'bytes',
                  'head': MODS_TAB_LOOK['original'].hex()},
    'MTL_CALL':  {'lib': 'libObj.so', 'off': MODS_TAB_LOOK['call'] | 1, 'kind': 'bl_from', 'from': MODS_TAB_LOOK['lookup'] + 8},
    'MTL_RESUME': {'lib': 'libObj.so', 'off': MODS_TAB_LOOK['resume'] | 1, 'kind': 'after', 'base': MODS_TAB_LOOK['lookup'], 'len': 12},

    # ---- RearLcd60fps (mods/rear_lcd_60fps) ----
    'RLCD_BACKUP_READ': {'lib': 'libbackup.so', 'off': 0x1204, 'kind': 'sym', 'symbol': 'Backup_read',
                         'head': '80b584b002af07f108034ff0ff32'},
    'RLCD_RESUME':      {'lib': 'libbackup.so', 'off': 0x1213, 'kind': 'after', 'base': 0x1204, 'len': 14},
    'RLCD_GET_MOUNT_ADAPTER': {'lib': 'viewUnified2.so', 'off': 0x344BF1, 'kind': 'bytes',
                               'head': '044b054a7b4480b500af9b5893f8c100',
                               'check': 'got:_ZN14FeatureManager15TARGET_SETS_valE'},
    'RLCD_GET_PANEL_OUT_DEV': {'lib': 'viewUnified2.so', 'off': 0x35FD75, 'kind': 'bytes',
                               'head': '90b587b000af0021381d1af66aee0620',
                               'check': 'literal:0x1200600b'},
    'RLCD_SET_EE_FPS_NO_ADP': {'lib': 'viewUnified2.so', 'off': 0x446AB9, 'kind': 'sym',
                               'symbol': '_ZN29CmnViewModelWrpCameraEeStatus43setCameraDispResolutionEEFrameRateNoAdapterEi'},

    # ---- MenuTouchFull (mods/menu_touch_full) ----
    'MTF_HOOK_REL': {'lib': 'libObj.so', 'off': 0x625EE8, 'kind': 'bytes', 'head': '2de9f04788b04ff014080122'},
    'MTF_HOOK_PRS': {'lib': 'libObj.so', 'off': 0x625FF4, 'kind': 'bytes', 'head': '2de9f04788b04ff014090122'},
    'MTF_RESUME_REL': {'lib': 'libObj.so', 'off': 0x625EF5, 'kind': 'after', 'base': 0x625EE8, 'len': 12},
    'MTF_RESUME_PRS': {'lib': 'libObj.so', 'off': 0x626001, 'kind': 'after', 'base': 0x625FF4, 'len': 12},
    'MT_SYS_GET_INST': {'lib': 'libObj.so', 'off': 0x624ECD, 'kind': 'sym', 'symbol': '_ZN2ux6wgtsys12WidgetSystem15sys_getInstanceEv'},
    'MT_GET_POS':      {'lib': 'libObj.so', 'off': 0x6251B5, 'kind': 'sym',
                        'symbol': '_ZNK2ux6wgtsys12WidgetSystem24getMousePosInFramebufferEhRsS2_'},
    'MT_WGT_LOOKUP':   {'lib': 'libObj.so', 'off': 0x5FD38F, 'kind': 'sym',
                        'symbol': '_ZN2ux6wgtlay14WidgetLayouter9getWidgetEjjjRNS0_9ErrorCodeE'},
    'MT_WGT_IS_HIT':   {'lib': 'libObj.so', 'off': 0x62121D, 'kind': 'sym', 'symbol': '_ZN2ux6wgtsys6Widget5isHitERKNS_4core7Vector2E'},
    'MT_WGT_INH_MODE': {'lib': 'libObj.so', 'off': 0x63A9B5, 'kind': 'bytes', 'head': '98b500af90f8214004e090f821309c42'},
    'MT_VIEW_MGR_SLOT': {'lib': 'libObj.so', 'off': 0x1471284, 'kind': 'sym', 'symbol': 'pViewManager'},
    'MT_EVMGR_SLOT':   {'lib': 'libObj.so', 'off': 0x1471148, 'kind': 'sym', 'symbol': 'g_pEvtMgr'},
    'MT_OP_NEW':       {'lib': 'libObj.so', 'off': 0x109CB0, 'kind': 'plt_arm', 'symbol': '_Znwj'},
    'MT_EV_CTOR':      {'lib': 'libObj.so', 'off': 0x8ACC2D, 'kind': 'sym', 'symbol': '_ZN5EventC1Emhh'},
    'MT_EVMGR_PUSH':   {'lib': 'libObj.so', 'off': 0x8AE1D9, 'kind': 'sym', 'symbol': '_ZN12EventManager4pushEP5Eventb'},
    'MT_VT_MENU_TAB':  {'lib': 'viewUnified2.so', 'off': 0xA52470, 'kind': 'vtable', 'rtti': '15PAS_MenuListTab'},
    'MT_VT_VIEW_SETTING': {'lib': 'viewUnified2.so', 'off': 0x9FA3A0, 'kind': 'vtable', 'rtti': '15ViewSettingMenu'},
    'MT_MENU_BINDING':   {'lib': 'viewUnified2.so', 'off': 0x6E2031, 'kind': 'bytes', 'head': 'b0b500f5c2358ab005f52b75044600af'},
    'MT_MENU_REFRESH':   {'lib': 'viewUnified2.so', 'off': 0x6E2DB9, 'kind': 'bytes', 'head': '00f5c23303f52a73b0b504461a7800af0d461ab1'},
    'MT_MENU_MAIN_STATE': {'lib': 'viewUnified2.so', 'off': 0x6E10F9, 'kind': 'bytes', 'unique': False, 'head': 'd0f8e00180b5a0f10203584200af40eb030080bdd0f8e00180b5a0f10302504200af40eb020080bdf0b583b00c46002b0cbf0325022500af0b683846b2f90010b2f902201e6a'},
    'MT_MENU_ENTER_SEL': {'lib': 'viewUnified2.so', 'off': 0x6E2CED, 'kind': 'bytes', 'head': '00f5c23303f52c732de9f0438bb00d46'},
    'MT_POPUP_OPEN':     {'lib': 'viewUnified2.so', 'off': 0x6E7F41, 'kind': 'bytes', 'unique': False, 'head': '00f5c84080b500af90f88e0080bd80b5062000af80bd00f5c94080b500af017080bd00f5c94080b500af007880bd00f5c84080b500afd0f88430002b02dd0023'},
    'MT_POPUP_CANCEL':   {'lib': 'viewUnified2.so', 'off': 0x6E24E5, 'kind': 'bytes', 'head': 'b0b5044600f57a4000af00f5907098f6'},
    'MT_POPUP_UP':       {'lib': 'viewUnified2.so', 'off': 0x6E1F4B, 'kind': 'bytes', 'head': 'b0b500f57a4404f5907400af00210546204693f6'},
    'MT_POPUP_DOWN':     {'lib': 'viewUnified2.so', 'off': 0x6E1F75, 'kind': 'bytes', 'head': '90f8d831b0b5054600af8bb900f57a44012104f59074204693f632e5'},
    'MT_POPUP_SET_ROW':  {'lib': 'viewUnified2.so', 'off': 0x6E92F1, 'kind': 'bytes', 'head': 'b0b500af04460d46fef722fe88b12046'},
    'MT_POPUP_CONFIRM':  {'lib': 'viewUnified2.so', 'off': 0x6E876B, 'kind': 'bytes', 'head': '2de9f041044600af14208df6e4e00021'},
    'MT_POPUP_APPLY':    {'lib': 'viewUnified2.so', 'off': 0x27D8E9, 'kind': 'bytes', 'head': '2de9f04792b04ff0ff3302afc0f86c31',
                          'check': 'bl_at:0x27e722'},
    'MT_VT_SETTING_NODE': {'lib': 'CautionConfig.so', 'off': 0xDE8A70, 'kind': 'vtable', 'symbol': '_ZTV18CmnViewSettingNode'},
    'MT_NODE_SEL_INDEX':  {'lib': 'CautionConfig.so', 'off': 0xA324F9, 'kind': 'sym',
                           'symbol': '_ZN18CmnViewSettingNode20getIndexSelectedItemERi'},
    'MT_NODE_IDX_CHILD':  {'lib': 'CautionConfig.so', 'off': 0xA324A9, 'kind': 'sym',
                           'symbol': '_ZN18CmnViewSettingNode17getSubItemBySRNumEiPPS_'},
    'MT_NODE_SET_SEL_IDX': {'lib': 'CautionConfig.so', 'off': 0xA329BD, 'kind': 'sym',
                            'symbol': '_ZN18CmnViewSettingNode22setItemSelectedByIndexEi'},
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
    """Check every row against the 1.13 libraries; returns {row: offset}. Raises LayoutMismatch."""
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
            if addr is None or (addr if off & 1 else addr & ~1) != off:   # a hook site is the even entry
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
            # ldr r3, [pc, #16]; ldr r2, [pc, #20]; add r3, pc ... ldr r3, [r3, r2]: GOT slot of the named symbol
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
