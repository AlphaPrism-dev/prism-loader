"""ILCE-7C (a7C) Mod Loader v2 layout and binary identity checks.

Resolves and verifies all ILCE-7C firmware offsets against the extracted
viewUnified2.so, libObj.so, libtestcmd.so, and im.elf binaries.
"""
from __future__ import annotations

import hashlib

from tools.research.elf32_lite import Elf32Image

VIEWUNIFIED2_SHA256 = '1e524d4e97e6f0a1fc45e45dbbabec2f5d1a84d59d27e2d22e76f5fad73e2abe'
LIBOBJ_SHA256 = 'ac07a5dfb140381bf95813a76794d83437726231a740928e590be8d4ea5dfdbd'
IM_ELF_SHA256 = 'fca372d437333271f5d21c880768c02a99509bcc2629e3ba00122fb7a9f716af'
TESTCMD_SHA256 = 'ebd2afaab57d26a2e3d93637768a8bb2e0fd2467f4ccbcf27707b53a64545ad5'

PLT_STUB_PREFIX = bytes.fromhex('7847c046')

CAVE = {
    'file': 'libtestcmd.so',
    'file_size': 10080,
    'rx_filesz': 0x203c,
    'rx_page_end': 0x3000,
    'shim_offset': 0x2800,
    'shim_cap': 2048,
}

CONSTANTS = {
    'SET_TEXT': {
        'a7c': 0x181c84,
        'a6400': 0x14f6d0,
        'symbol': '_ZN9GEN_Label13setTextDirectEPKc',
    },
    'SET_MODE': {
        'a7c': 0x188b7c,
        'a6400': 0x155a68,
        'symbol': '_ZN2ux6wgtsys6Widget7setModeENS1_10WidgetModeE',
    },
}

LIBOBJ_EVENTS = {
    'event_new': {
        'a7c': 0x001084d0,
        'a6400': 0x000fd974,
        'symbol': '_Znwj',
        'kind': 'plt',
    },
    'event_ctor': {
        'a7c': 0x00898b11,
        'a6400': 0x000fce20,
        'symbol': '_ZN5EventC1Emhh',
        'kind': 'thumb',
        'signal': bytes.fromhex('0446416000af0272'),
    },
    'event_push': {
        'a7c': 0x0089a0bd,
        'a6400': 0x00100d5d,
        'symbol': '_ZN12EventManager4pushEP5Eventb',
        'kind': 'thumb',
        'signal': bytes.fromhex('e9f04184b0044602af08460d461646ff'),
    },
    'event_mgr': {
        'a7c': 0x01488ea0,
        'a6400': 0x01371984,
        'symbol': 'g_pEvtMgr',
        'kind': 'bss_direct',
    },
}

GOT_RELOC = 0x013d6050

LIBOBJ_SEGMENT = {
    'rw_p_vaddr': 0x0135d4e4,
    'rw_p_offset': 0x013554e4,
    'gap': 0x8000,
}

HOOKS = {
    'set_root': {
        'a7c': 0x7fa2e0,
        'a6400': 0x5ab654,
        'original': bytes.fromhex('044600af51b100f5c23303f52b731960'),
        'replay': bytes.fromhex('044600af51b100f5c23303f52b731960'),
        'signal': bytes.fromhex('044600af51b100f5c23303f52b731960'),
    },
    'refresh': {
        'a7c': 0x7fa718,
        'a6400': 0x5aba80,
        'original': bytes.fromhex('2de9f04f9bb006af044607f120004ff0'),
        'replay': bytes.fromhex('2de9f04f9bb006af044607f12000'),
        'signal': bytes.fromhex('2de9f04f9bb006af044607f12000'),
    },
    'open_item': {
        'a7c': 0x7facdc,
        'a6400': 0x5ac044,
        'original': bytes.fromhex('00f5c23303f52c732de9f043'),
        'replay': bytes.fromhex('00f5c23303f52c73'),
        'signal': bytes.fromhex('00f5c23303f52c732de9'),
    },
}

RECT_PREFIX = bytes([
    0x11, 0x00, 0x00, 0x00, 0x5b, 0x00, 0x42, 0x00,
    0x67, 0x00, 0x00, 0x00, 0x5b, 0x00, 0x42, 0x00,
    0xbd, 0x00, 0x00, 0x00, 0x5b, 0x00, 0x42, 0x00,
    0x13, 0x01, 0x00, 0x00, 0x5b, 0x00, 0x42, 0x00,
    0x69, 0x01, 0x00, 0x00, 0x5b, 0x00, 0x42, 0x00,
    0xbf, 0x01, 0x00, 0x00, 0x5b, 0x00, 0x42, 0x00,
])

RECT_TABLES = {
    'rect_tbl1_slot6': {'a7c': 0x9ff308, 'prefix_off': 0x9ff2d8, 'a6400': 0x802a04},
    'rect_tbl2_slot6': {'a7c': 0x9ff388, 'prefix_off': 0x9ff358, 'a6400': 0x802a84},
}

V1_ANCHOR = {
    'offset': 0xd9e550,
    'bss_vaddr': 0x00d00068,
    'bss_size': 0x09e4e8,
}


class LayoutMismatch(ValueError):
    """Raised when an A7C binary does not match the expected layout."""


def verify(image: bytes, expect_sha256: str | None = VIEWUNIFIED2_SHA256) -> dict:
    if expect_sha256 is not None:
        got = hashlib.sha256(image).hexdigest()
        if got != expect_sha256:
            raise LayoutMismatch(f'viewUnified2.so SHA-256 {got}, expected {expect_sha256}')
    out = {}
    for name, row in HOOKS.items():
        original, signal = row['original'], row['signal']
        at = image[row['a7c']:row['a7c'] + len(original)]
        if at != original:
            raise LayoutMismatch(
                f'{name}: bytes at +{row["a7c"]:#x} are {at.hex()}, expected {original.hex()}'
            )
        hits = []
        pos = 0
        while True:
            i = image.find(signal, pos)
            if i < 0:
                break
            hits.append(i)
            pos = i + 1
        if hits != [row['a7c']]:
            raise LayoutMismatch(
                f'{name}: site occurs at {[hex(h) for h in hits]}, expected once at +{row["a7c"]:#x}'
            )
        out[name] = {
            'offset': row['a7c'],
            'original': original,
            'replay': row['replay'],
            'signal': signal,
            'trap_after': row['replay'],
        }
    # Every Thumb-veneered PLT entry starts with the same 4 bytes, so the prefix alone cannot
    # tell one import from another: the entry must also resolve to the expected symbol.
    plt = Elf32Image(image).plt_map()
    for name, row in CONSTANTS.items():
        stub = image[row['a7c']:row['a7c'] + 4]
        if stub != PLT_STUB_PREFIX:
            raise LayoutMismatch(
                f'{name}: +{row["a7c"]:#x} is {stub.hex()}, expected a PLT stub {PLT_STUB_PREFIX.hex()}'
            )
        imported = plt.get(row['a7c'])
        if imported != row['symbol']:
            raise LayoutMismatch(
                f'{name}: the PLT entry at +{row["a7c"]:#x} imports {imported}, expected {row["symbol"]}'
            )
        out[name] = {'offset': row['a7c'], 'symbol': row['symbol'], 'kind': 'plt'}
    prefix_hits = []
    pos = 0
    while True:
        i = image.find(RECT_PREFIX, pos)
        if i < 0:
            break
        prefix_hits.append(i)
        pos = i + 1
    expected_prefixes = [
        RECT_TABLES['rect_tbl1_slot6']['prefix_off'],
        RECT_TABLES['rect_tbl2_slot6']['prefix_off'],
    ]
    if prefix_hits != expected_prefixes:
        raise LayoutMismatch(
            f'rect_prefix: occurs at {[hex(h) for h in prefix_hits]}, '
            f'expected {[hex(h) for h in expected_prefixes]}'
        )
    for name, row in RECT_TABLES.items():
        slot = image[row['a7c']:row['a7c'] + 8]
        if slot != b'\x00' * 8:
            raise LayoutMismatch(f'{name}: +{row["a7c"]:#x} is {slot.hex()}, expected 8 zero bytes')
        out[name] = {'offset': row['a7c']}
    return out

# --- ILCE-7C FW 2.03 (nflasha15_unpacked/lib/{viewUnified2.so,libtestcmd.so}) ---
FW203_VIEWUNIFIED2_SHA256 = '236532d4434ceaf5b575aca284fbdca99c8bb4cf2eea638c3f2064feb3182d77'
FW203_TESTCMD_SHA256 = 'c0f7997596557184403ca5abe639a4df1feba6905fd6a5ea4f2feb7b8f1594ca'

FW203_CAVE = {
    'file': 'libtestcmd.so',
    'file_size': 10128,
    'rx_filesz': 0x203c,
    'rx_page_end': 0x3000,
    'shim_offset': 0x2800,
    'shim_cap': 2048,
}

FW203_CONSTANTS = {
    'SET_TEXT': {
        'a7c_203': 0x1821ec,
        'got': 0xb84860,
        'symbol': '_ZN9GEN_Label13setTextDirectEPKc',
    },
    'SET_MODE': {
        'a7c_203': 0x18910c,
        'got': 0xb86928,
        'symbol': '_ZN2ux6wgtsys6Widget7setModeENS1_10WidgetModeE',
    },
}

FW203_HOOKS = {
    'set_root': {
        'a7c_203': 0x800bc0,
        'original': HOOKS['set_root']['original'],
        'replay': HOOKS['set_root']['replay'],
        'signal': HOOKS['set_root']['signal'],
    },
    'refresh': {
        'a7c_203': 0x800ff8,
        'original': HOOKS['refresh']['original'],
        'replay': HOOKS['refresh']['replay'],
        'signal': HOOKS['refresh']['signal'],
    },
    'open_item': {
        'a7c_203': 0x8015bc,
        'original': HOOKS['open_item']['original'],
        'replay': HOOKS['open_item']['replay'],
        'signal': HOOKS['open_item']['signal'],
    },
}

FW203_MENU_REFRESH_OFF = 0x801688

FW203_RECT_TABLES = {
    'rect_tbl1_slot6': {'a7c_203': 0xa00460, 'prefix_off': 0xa00430},
    'rect_tbl2_slot6': {'a7c_203': 0xa004e0, 'prefix_off': 0xa004b0},
}

FW203_V1_ANCHOR = {
    'offset': 0xd9f98c,
    'bss_vaddr': 0x00d01448,
    'bss_size': 0x09e544,
}


def verify_fw203_view(image: bytes, expect_sha256: str | None = FW203_VIEWUNIFIED2_SHA256) -> dict:
    """Verify ILCE-7C FW 2.03 viewUnified2.so hooks, PLT entries, and rect tables."""
    if expect_sha256 is not None:
        got = hashlib.sha256(image).hexdigest()
        if got != expect_sha256:
            raise LayoutMismatch(f'viewUnified2.so SHA-256 {got}, expected {expect_sha256}')
    out = {}
    for name, row in FW203_HOOKS.items():
        off = row['a7c_203']
        original, signal = row['original'], row['signal']
        at = image[off:off + len(original)]
        if at != original:
            raise LayoutMismatch(f'{name}: bytes at +{off:#x} are {at.hex()}, expected {original.hex()}')
        hits = []
        pos = 0
        while True:
            i = image.find(signal, pos)
            if i < 0:
                break
            hits.append(i)
            pos = i + 1
        if hits != [off]:
            raise LayoutMismatch(f'{name}: site occurs at {[hex(h) for h in hits]}, expected once at +{off:#x}')
        out[name] = {'offset': off, 'original': original, 'replay': row['replay'], 'signal': signal}
    plt = Elf32Image(image).plt_map()
    for name, row in FW203_CONSTANTS.items():
        off = row['a7c_203']
        if image[off:off + 4] != PLT_STUB_PREFIX:
            raise LayoutMismatch(f'{name}: +{off:#x} is not a Thumb-veneered PLT stub')
        imported = plt.get(off)
        if imported != row['symbol']:
            raise LayoutMismatch(f'{name}: PLT at +{off:#x} imports {imported}, expected {row["symbol"]}')
        out[name] = {'offset': off, 'got': row['got'], 'symbol': row['symbol'], 'kind': 'plt'}
    prefix_hits = []
    pos = 0
    while True:
        i = image.find(RECT_PREFIX, pos)
        if i < 0:
            break
        prefix_hits.append(i)
        pos = i + 1
    expected_prefixes = [
        FW203_RECT_TABLES['rect_tbl1_slot6']['prefix_off'],
        FW203_RECT_TABLES['rect_tbl2_slot6']['prefix_off'],
    ]
    if prefix_hits != expected_prefixes:
        raise LayoutMismatch(
            f'rect_prefix: occurs at {[hex(h) for h in prefix_hits]}, expected {[hex(h) for h in expected_prefixes]}'
        )
    for name, row in FW203_RECT_TABLES.items():
        off = row['a7c_203']
        slot = image[off:off + 8]
        if slot != b'\x00' * 8:
            raise LayoutMismatch(f'{name}: +{off:#x} is {slot.hex()}, expected 8 zero bytes')
        out[name] = {'offset': off}
    return out

# --- ILCE-7C FW 2.03 (nflasha15_unpacked/{lib/libObj.so,bin/im.elf}) ---
FW203_LIBOBJ_SHA256 = 'a05b335ef505cc830d1f7fbead792eca4e77dbdb4e642d2225bd9983201ddfa8'
FW203_IM_ELF_SHA256 = 'ed01c9b3896febbe44e06bc82ddbe0e989ad58da82da9a7fc8c77a68b4da6cab'

FW203_LIBOBJ_EVENTS = {
    'event_new': {
        'a7c_203': 0x00108c40,
        'symbol': '_Znwj',
        'kind': 'plt',
    },
    'event_ctor': {
        'a7c_203': 0x008a02e9,
        'symbol': '_ZN5EventC1Emhh',
        'kind': 'thumb',
        'signal': bytes.fromhex('0446416000af0272'),
    },
    'event_push': {
        'a7c_203': 0x008a1895,
        'symbol': '_ZN12EventManager4pushEP5Eventb',
        'kind': 'thumb',
        'signal': bytes.fromhex('e9f04184b0044602af08460d461646ff'),
    },
    'event_mgr': {
        'a7c_203': 0x0148d210,
        'symbol': 'g_pEvtMgr',
        'kind': 'bss_direct',
    },
}

FW203_GOT_RELOC = {
    'got': 0x013d9e74,
    'r_info': 0x00095c15,
    'file': 0x0d6b30,
}

FW203_LIBOBJ_SEGMENT = {
    'rw_p_vaddr': 0x01361148,
    'rw_p_offset': 0x01359148,
    'gap': 0x8000,
}

FW203_IM_ELF = {
    'entry': 0x92b1,
    'main': 0xa229,
    'argv_dispatch': 0xa7b9,
    'qemu_target_bit_check': 0xaee9,
    'event_suspend_resume_loop': 0x9c91,
    'a_thread_dispatch': 0x972d,
    'infra_threads_dispatch': 0x9783,
    'libobj_dlopen_loader': 0xb4d1,
    'avcam_loader': 0xb5e5,
    'imssi_activate': 0xb6ad,
    'imdb_thread_init': 0xb8bd,
    'mount_table_data': 0x15278,
    'mount_table_count': 26,
}


def verify_fw203_libobj(image: bytes, expect_sha256: str | None = FW203_LIBOBJ_SHA256) -> dict:
    """Verify ILCE-7C FW 2.03 libObj.so event symbols and g_pEvtMgr GOT relocation."""
    import struct
    if expect_sha256 is not None:
        got = hashlib.sha256(image).hexdigest()
        if got != expect_sha256:
            raise LayoutMismatch(f'libObj.so SHA-256 {got}, expected {expect_sha256}')
    out = {}
    plt = Elf32Image(image).plt_map()
    for name, row in FW203_LIBOBJ_EVENTS.items():
        off = row['a7c_203']
        if row['kind'] == 'plt':
            imported = plt.get(off)
            if imported != row['symbol']:
                raise LayoutMismatch(
                    f'{name}: PLT at +{off:#x} imports {imported}, expected {row["symbol"]}'
                )
            out[name] = {'offset': off, 'symbol': row['symbol'], 'kind': 'plt'}
        elif row['kind'] == 'thumb':
            sig = row['signal']
            base = off & ~1
            window = image[base:base + len(sig) + 4]
            if sig not in window:
                raise LayoutMismatch(
                    f'{name}: expected signal {sig.hex()} near +{base:#x}, got {window.hex()}'
                )
            if image.count(sig) != 1:
                raise LayoutMismatch(f'{name}: signal occurs {image.count(sig)} times, expected once')
            out[name] = {'offset': off, 'symbol': row['symbol'], 'kind': 'thumb'}
        else:
            out[name] = {'offset': off, 'symbol': row['symbol'], 'kind': row['kind']}
    rel = FW203_GOT_RELOC
    record = struct.pack('<II', rel['got'], rel['r_info'])
    if image[rel['file']:rel['file'] + 8] != record or image.count(record) != 1:
        raise LayoutMismatch(f'event_mgr: g_pEvtMgr GOT relocation mismatch at +{rel["got"]:#x}')
    out['got_reloc'] = dict(rel)
    return out
