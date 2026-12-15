"""Pack a position-independent ARM Thumb ELF (linked at 0) into an SMOD v2 (.mod) file.

SMOD v2 mods need no code cave: Mod Loader v2 allocates memory for them, applies hook
templates with the load address, and calls the optional on()/off() lifecycle entries.

Example:
  python -m tools.research.pack_mod_v2 --elf mod.elf --name "My Mod" --on my_on --off my_off \
      --hook 0x064b54b6:f8b500af0d460446fff7e2ff:my_hook --out MyMod.mod \
      [--reloc-layout tools/native_camera/mlv2/reference_layout_ilce6400.txt]

--reloc-layout adds a relocation table (SMOD_V2_FLAG_RELOC, see tools/native_camera/mlv2/mlv2.h).
Firmware addresses in mod sources are ILCE-6400 reference addresses. Every 32-bit literal word
(inside an ARM "$d" mapping-symbol region of .text) whose value lies in a library range of the
reference layout is listed with that library; hook targets select their library the same way.
The loader then moves them by (runtime base - reference base), so one .mod runs in any process
layout of the same library builds (the camera, QEMU). Values in anonymous memory or the heap are
never relocated; the JSON report lists every relocated word for review. Embedded data blobs
(icons, tables) also sit in "$d" regions: name them with --data-symbol so their bytes are never
taken for addresses. A "$d" region longer than 256 bytes that would yield relocations stops the
build unless it is named that way, because literal pools are short.
If the layout has a <stem>.bss.json sidecar (tools/research/layout_bss_caps.py), a library's range
ends at its own ELF bss instead of absorbing whatever anonymous mapping follows it in the capture.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path

from tools.research.pack_mod import extract_elf_text, fnv1a_32

SMOD_MAGIC = 0x444F4D53
NO_FIXUP = 0xFF
FLAG_RELOC = 4
FLAG_AUTO_ON = 8
FLAG_ACTION = 16   # command item: press starts it and closes the menu (no ON/OFF switch)
FLAG_SUBMENU = 32  # nested submenu item: SMNU trailer defines configurable options
FLAG_TARGETS = 64  # multi-target descriptor table: TGT1 trailer selects hooks/words by ORIL
FLAG_EXCL = 128    # mutual-exclusion group: EXC1 trailer auto-disables conflicting active mods
RELOC_MAGIC = 0x31434C52
SUBMENU_MAGIC = 0x554E4D53
TARGET_MAGIC = 0x31544754
EXCL_MAGIC = 0x31435845
TARGET_NO_BSS = 0xFFFFFFFF
MAX_TARGETS = 16
MAX_TARGET_PATCHES = 8
SUBMENU_MAX_ITEMS = 8
SUBMENU_MAX_OPTS = 6


def pack_submenu_table(items: list[tuple[str, int, list[str]]], bss_off: int, bss_size: int,
                       cfg_off: int = 0) -> bytes:
    """Pack an SMNU nested submenu trailer (header + items + FNV-1a)."""
    if not 1 <= len(items) <= SUBMENU_MAX_ITEMS:
        raise ValueError(f"submenu must have 1..{SUBMENU_MAX_ITEMS} items")
    if bss_off < 0 or bss_off > 255 or bss_off + len(items) > bss_size:
        raise ValueError(
            f"submenu bss_off ({bss_off}) + {len(items)} items must fit inside --bss ({bss_size})"
        )
    body = bytearray(struct.pack("<IBBHI", SUBMENU_MAGIC, len(items), bss_off, 0, cfg_off))
    for label, default_idx, opts in items:
        if not 2 <= len(opts) <= SUBMENU_MAX_OPTS:
            raise ValueError(f"submenu item {label!r} must have 2..{SUBMENU_MAX_OPTS} options")
        if not 0 <= default_idx < len(opts):
            raise ValueError(f"submenu item {label!r} default {default_idx} out of range")
        lbl_b = label.encode("ascii")
        if len(lbl_b) > 23:
            raise ValueError(f"submenu label {label!r} exceeds 23 ASCII bytes")
        opt_blob = bytearray(SUBMENU_MAX_OPTS * 18)
        for idx, opt in enumerate(opts):
            ob = opt.encode("ascii")
            if len(ob) > 17:
                raise ValueError(f"submenu option {opt!r} exceeds 17 ASCII bytes")
            opt_blob[idx * 18 : idx * 18 + len(ob)] = ob
        body += struct.pack("<BB2x24s", len(opts), default_idx, lbl_b.ljust(24, b"\x00"))
        body += opt_blob
    body += struct.pack("<I", fnv1a_32(bytes(body)))
    return bytes(body)


def _pack_lib_name(name: str) -> bytes:
    b = name.encode("ascii")
    if len(b) > 23:
        raise ValueError(f"library name {name!r} exceeds 23 ASCII bytes")
    return b.ljust(24, b"\x00")


def pack_targets_table(spec: dict, syms: dict[str, int], code_len: int, bss_size: int) -> bytes:
    """Pack a TGT1 multi-target trailer (header + entries + hooks + word patches + FNV-1a)."""
    targets = spec.get("targets") or []
    if not 1 <= len(targets) <= MAX_TARGETS:
        raise ValueError(f"targets must have 1..{MAX_TARGETS} entries, got {len(targets)}")
    raw_bss_off = spec.get("bss_idx_off", TARGET_NO_BSS)
    bss_idx_off = int(raw_bss_off, 0) if isinstance(raw_bss_off, str) else int(raw_bss_off)
    if bss_idx_off != TARGET_NO_BSS:
        if bss_idx_off < 0 or (bss_idx_off % 4) != 0 or bss_idx_off + 4 > bss_size:
            raise ValueError(f"targets bss_idx_off ({bss_idx_off}) must be 4-aligned inside --bss ({bss_size})")
    # Entries are built first (header placeholder reserved=0) so the aux appendix offset --
    # which sits immediately after the table checksum -- is known before the header is sealed.
    entries = bytearray()
    seen_oril: dict[tuple[int, int], set[int]] = {}
    aux_words: list[int] = []
    for ti, tgt in enumerate(targets):
        oril_b8 = int(tgt["oril_b8"], 0) if isinstance(tgt["oril_b8"], str) else int(tgt["oril_b8"])
        oril_bc = int(tgt["oril_bc"], 0) if isinstance(tgt["oril_bc"], str) else int(tgt["oril_bc"])
        aux_raw = tgt.get("oril_aux", 0)
        oril_aux = int(aux_raw, 0) if isinstance(aux_raw, str) else int(aux_raw)
        if oril_b8 == 0 and oril_bc == 0:
            raise ValueError(f"target[{ti}] has (0, 0) ORIL signature; wildcard targets are forbidden")
        prev_auxes = seen_oril.setdefault((oril_b8, oril_bc), set())
        if prev_auxes and (oril_aux in prev_auxes or oril_aux == 0 or 0 in prev_auxes):
            raise ValueError(
                f"target[{ti}] duplicates ORIL signature ({oril_b8:#x}, {oril_bc:#x}) without distinct "
                "non-zero oril_aux words (ORIL header +0x48; see E9106)"
            )
        prev_auxes.add(oril_aux)
        aux_words.append(oril_aux)
        hooks = tgt.get("hooks") or []
        patches = tgt.get("word_patches") or []
        if len(hooks) > 8:
            raise ValueError(f"target[{ti}] exceeds 8 hooks")
        if len(patches) > MAX_TARGET_PATCHES:
            raise ValueError(f"target[{ti}] exceeds {MAX_TARGET_PATCHES} word_patches")
        entries += struct.pack("<IIBBH", oril_b8, oril_bc, len(hooks), len(patches), 0)
        for hi, hk in enumerate(hooks):
            lib = _pack_lib_name(hk["lib"])
            lib_off = int(hk["offset"], 0) if isinstance(hk["offset"], str) else int(hk["offset"])
            orig = bytes.fromhex(hk["orig_hex"])
            if not 1 <= len(orig) <= 16:
                raise ValueError(f"target[{ti}].hooks[{hi}] orig_hex must be 1..16 bytes, got {len(orig)}")
            handler_sym = hk["handler_sym"]
            if handler_sym not in syms or not (syms[handler_sym] & 1):
                raise ValueError(f"target[{ti}].hooks[{hi}] symbol {handler_sym!r} missing or not Thumb")
            tmpl, fix = thumb_abs_template(lib_off, syms[handler_sym], len(orig))
            entries += struct.pack("<24sIBBH16s16s", lib, lib_off, len(orig), fix, 0,
                                orig.ljust(16, b"\x00"), tmpl.ljust(16, b"\x00"))
        for pi, wp in enumerate(patches):
            sym_name = wp["symbol"]
            if sym_name not in syms:
                raise ValueError(f"target[{ti}].word_patches[{pi}] symbol {sym_name!r} missing")
            code_off = syms[sym_name] & ~1
            if (code_off % 4) != 0 or code_off + 4 > code_len:
                raise ValueError(f"target[{ti}].word_patches[{pi}] offset {code_off:#x} invalid for code_len {code_len}")
            lib = _pack_lib_name(wp.get("lib", "")) if wp.get("lib") else b"\x00" * 24
            val = int(wp["value"], 0) if isinstance(wp["value"], str) else int(wp["value"])
            entries += struct.pack("<I24sI", code_off, lib, val)
    has_aux = any(aux_words)
    # Header is 16 bytes; the aux appendix (when any entry carries oril_aux) starts right
    # after the table checksum. Mods without aux keep reserved=0 and byte-identical output.
    aux_off = 16 + len(entries) + 4 if has_aux else 0
    body = bytearray(struct.pack("<IHHII", TARGET_MAGIC, len(targets), 0, bss_idx_off, aux_off))
    body += entries
    body += struct.pack("<I", fnv1a_32(bytes(body)))
    if has_aux:
        appendix = bytearray(struct.pack("<I", len(aux_words)))
        for aux in aux_words:
            appendix += struct.pack("<I", aux)
        appendix += struct.pack("<I", fnv1a_32(bytes(appendix)))
        body += appendix
    return bytes(body)


def bss_caps_path(layout: Path) -> Path:
    """Sidecar of a reference layout: <layout stem>.bss.json (written by tools/research/layout_bss_caps.py)."""
    return layout.with_name(layout.stem + ".bss.json")


def layout_sha256(layout: Path) -> str:
    """SHA-256 of a layout's text with LF line endings, so a CRLF checkout (Windows) pins the same digest."""
    return hashlib.sha256(layout.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def load_bss_caps(layout: Path) -> dict[str, int] | None:
    """Library file name -> bytes of anonymous bss its ELF maps after the file-backed part, or None."""
    sidecar = bss_caps_path(layout)
    if not sidecar.is_file():
        return None
    doc = json.loads(sidecar.read_text(encoding="utf-8"))
    if doc.get("layout_sha256") != layout_sha256(layout):
        raise ValueError(f"{sidecar.name} was generated for a different {layout.name}; regenerate it with "
                         "python -m tools.research.layout_bss_caps")
    caps = {name: entry["anon_bss"] for name, entry in doc["libraries"].items()}
    if not all(isinstance(v, int) and v >= 0 and v % 4096 == 0 for v in caps.values()):
        raise ValueError(f"{sidecar.name}: anon_bss values must be non-negative page multiples")
    return caps


def read_layout(path: Path, bss_caps: dict[str, int] | None = None) -> dict[str, tuple[int, int]]:
    """Library file name -> reference range: all mappings of that file plus a directly following
    anonymous mapping (its bss), from a /proc/PID/maps capture.

    A maps capture cannot tell a library's own bss from an unrelated anonymous mapping that the kernel
    placed (and merged) right after it; that neighbour changes with every load base. With bss caps
    (by default the layout's .bss.json sidecar, see load_bss_caps) the extension stops at the bss
    pages of the library's own ELF, so a value in a neighbour is never relocated. Libraries without a
    cap, and layouts without a sidecar, keep the full-extension behaviour."""
    if bss_caps is None:
        bss_caps = load_bss_caps(path) or {}
    ranges: dict[str, list[int]] = {}
    last = None
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) < 5 or "-" not in parts[0]:
            continue
        lo, hi = (int(x, 16) for x in parts[0].split("-"))
        name = parts[5].rsplit("/", 1)[-1] if len(parts) > 5 and parts[5].startswith("/") else None
        if name:
            r = ranges.setdefault(name, [lo, hi])
            r[0], r[1] = min(r[0], lo), max(r[1], hi)
            last = name
        elif len(parts) == 5 and last and ranges[last][1] == lo:
            cap = bss_caps.get(last)        # bss directly after the library, capped to the ELF's own bss
            ranges[last][1] = hi if cap is None else min(hi, lo + cap)
            last = None
        else:
            last = None
    return {k: (v[0], v[1]) for k, v in ranges.items()}


LARGE_POOL = 256


def data_words(elf: bytes, data_symbols=()) -> list[tuple[int, int]]:
    """(offset, region length) of 4-aligned words in .text inside "$d" mapping-symbol regions,
    excluding regions that start at one of ``data_symbols``."""
    hdr = struct.unpack_from("<16sHHIIIIIHHHHHH", elf)
    secs = [struct.unpack_from("<10I", elf, hdr[6] + i * 40) for i in range(hdr[-2])]
    names = elf[secs[hdr[-1]][4]:secs[hdr[-1]][4] + secs[hdr[-1]][5]]
    text_idx = next(i for i, sec in enumerate(secs) if names[sec[0]:names.index(0, sec[0])] == b".text")
    text = secs[text_idx]
    marks, named = [], set()
    for sec in secs:
        if sec[1] != 2:
            continue
        strtab = secs[sec[6]]
        for off in range(0, sec[5], 16):
            st_name, value, _, _, _, shndx = struct.unpack_from("<IIIBBH", elf, sec[4] + off)
            name = elf[strtab[4] + st_name:elf.index(0, strtab[4] + st_name)]
            if shndx == text_idx and name[:2] in (b"$d", b"$t", b"$a"):
                marks.append((value - text[3], name[:2]))
            elif shndx == text_idx and name.decode(errors="replace") in data_symbols:
                named.add(value - text[3])
    marks.sort()
    out = []
    for i, (start, kind) in enumerate(marks):
        if kind != b"$d":
            continue
        end = marks[i + 1][0] if i + 1 < len(marks) else text[5]
        if any(start <= n < end for n in named):
            continue
        out += [(o, end - start) for o in range((start + 3) & ~3, end - 3, 4)]
    return out


def reloc_table(code: bytes, elf: bytes, layout: dict[str, tuple[int, int]], hook_targets, skip=(),
                data_symbols=()):
    def lib_of(v):
        return next((n for n, (lo, hi) in layout.items() if lo <= v < hi), None)

    used, rel, report = [], [], []
    for t in hook_targets:
        n = lib_of(t)
        if n is None:
            raise ValueError(f"hook target {t:#x} is not inside a library of the reference layout")
        if n not in used:
            used.append(n)
    for off, region in data_words(elf, data_symbols):
        v = struct.unpack_from("<I", code, off)[0]
        n = lib_of(v)
        if n is None or v in skip:
            continue
        if region > LARGE_POOL:
            raise ValueError(f"word {off:#x} ({v:#x}) is in a {region}-byte data region; name embedded data "
                             "with --data-symbol or check that this is a literal pool")
        if n not in used:
            used.append(n)
        rel.append(off | used.index(n) << 24)
        report.append({"offset": hex(off), "value": hex(v), "lib": n})
    if len(used) > 8 or len(rel) > 1024:
        raise ValueError("relocation table exceeds 8 libraries or 1024 words")
    blob = struct.pack("<IHH", RELOC_MAGIC, len(used), len(rel))
    for n in used:
        if len(n) > 23:
            raise ValueError(f"library name too long: {n}")
        blob += struct.pack("<II24s", *layout[n], n.encode())
    blob += struct.pack(f"<{len(rel)}I", *rel)
    blob += struct.pack("<I", fnv1a_32(blob))
    return blob, report, {n: [hex(layout[n][0]), hex(layout[n][1])] for n in used}


def thumb_abs_template(target: int, entry_off: int, length: int) -> tuple[bytes, int]:
    """Absolute Thumb jump into the mod: ldr.w pc, [pc, #k]; .word (base + entry_off).

    Returns (template, fixup_offset). 4-aligned targets use 12 bytes, 2-mod-4 targets 10+2."""
    if target % 4 == 0:
        tmpl = b"\xdf\xf8\x04\xf0\x00\xbf\x00\xbf" + struct.pack("<I", entry_off)   # ldr.w pc,[pc,#4]; nop; nop
        fix = 8
    elif target % 4 == 2:
        tmpl = b"\x00\xbf\xdf\xf8\x00\xf0" + struct.pack("<I", entry_off)           # nop; ldr.w pc,[pc,#0]
        fix = 6
    else:
        raise ValueError("hook target must be halfword aligned")
    if length < len(tmpl):
        raise ValueError(f"hook at {target:#x} needs {len(tmpl)} original bytes, got {length}")
    return tmpl.ljust(length, b"\x00"), fix   # bytes after the jump never execute


def pack_smod_v2(name, code, on_off=0, off_off=0, bss_size=0, hooks=(), flags=0):
    if not code or len(code) % 4:
        raise ValueError("code must be non-empty and 4-byte aligned")
    for off in (on_off, off_off):
        if off and (not off & 1 or off >= len(code)):
            raise ValueError("lifecycle offsets must be Thumb entries inside the code")
    hdr = struct.pack("<III32s6I", SMOD_MAGIC, 2, flags, name.encode("ascii")[:31],
                      len(code), fnv1a_32(code), bss_size, on_off, off_off, len(hooks))
    blob = bytearray(hdr)
    for target, orig, tmpl, fix in hooks:
        if not 1 <= len(orig) <= 16 or len(tmpl) != len(orig):
            raise ValueError(f"invalid hook at {target:#x}")
        blob += struct.pack("<IBB2x16s16s", target, len(orig), fix, orig.ljust(16, b"\0"), tmpl.ljust(16, b"\0"))
    return bytes(blob) + code


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--elf", type=Path, required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--on", help="symbol called after ON (receives 1)")
    ap.add_argument("--off", help="symbol called before OFF (receives 0)")
    ap.add_argument("--bss", type=int, default=0, help="zero-initialized bytes after the code")
    ap.add_argument("--hook", action="append", default=[], help="TARGET:ORIGHEX:SYMBOL (absolute Thumb jump)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--reloc-layout", type=Path, help="reference /proc/PID/maps capture (adds a relocation table)")
    ap.add_argument("--no-reloc", action="append", default=[], help="literal value that must not be relocated")
    ap.add_argument("--auto-on", action="store_true", help="the core switches the mod ON when it first lists it")
    ap.add_argument("--action", action="store_true",
                    help="command item: pressing it starts the mod and closes the menu; no ON/OFF value")
    ap.add_argument("--submenu-item", action="append", default=[],
                    help="LABEL:DEFAULT_IDX:OPT0|OPT1[|...] nested submenu item")
    ap.add_argument("--submenu-bss-off", type=int, default=0,
                    help="offset in --bss where uint8_t[item_count] option values are written")
    ap.add_argument("--submenu-cfg", help="Thumb symbol called with reason=2 when an option changes while ON")
    ap.add_argument("--data-symbol", action="append", default=[],
                    help="symbol of an embedded data blob whose bytes are never relocated")
    ap.add_argument("--targets-json", type=Path,
                    help="JSON spec for TGT1 multi-target trailer (mutually exclusive with --hook)")
    ap.add_argument("--excl-group", type=int, default=0,
                    help="mutual-exclusion group ID (1..255); enabling auto-disables active mods in same group")
    a = ap.parse_args()
    if not 0 <= a.excl_group <= 255:
        raise SystemExit("--excl-group must be 0..255")
    if a.action and a.submenu_item:
        raise SystemExit("--action and --submenu-item cannot be combined")
    if a.targets_json and a.hook:
        raise SystemExit("--targets-json and --hook cannot be combined")
    elf = a.elf.read_bytes()
    _, code, syms = extract_elf_text(elf, expected_code_addr=0)

    def sym(n):
        if n not in syms or not syms[n] & 1:
            raise SystemExit(f"symbol {n} missing or not Thumb")
        return syms[n]

    hooks = []
    for spec in a.hook:
        t, orig_hex, s = spec.split(":")
        target, orig = int(t, 0), bytes.fromhex(orig_hex)
        tmpl, fix = thumb_abs_template(target, sym(s), len(orig))
        hooks.append((target, orig, tmpl, fix))
    table, report, libs = b"", [], {}
    if a.reloc_layout:
        missing = [d for d in a.data_symbol if d not in syms]
        if missing:
            raise SystemExit(f"unknown --data-symbol {missing}")
        table, report, libs = reloc_table(code, elf, read_layout(a.reloc_layout), [h[0] for h in hooks],
                                          {int(v, 0) for v in a.no_reloc}, a.data_symbol)
    submenu_blob = b""
    if a.submenu_item:
        parsed_items = []
        for raw_item in a.submenu_item:
            parts = raw_item.split(":", 2)
            if len(parts) != 3:
                raise SystemExit(f"invalid --submenu-item {raw_item!r}; expected LABEL:DEFAULT_IDX:OPT0|OPT1")
            lbl, def_s, opt_s = parts
            parsed_items.append((lbl, int(def_s, 0), opt_s.split("|")))
        cfg_off = sym(a.submenu_cfg) if a.submenu_cfg else 0
        submenu_blob = pack_submenu_table(parsed_items, a.submenu_bss_off, a.bss, cfg_off)
    targets_blob = b""
    targets_count = 0
    if a.targets_json:
        tspec = json.loads(a.targets_json.read_text())
        targets_count = len(tspec.get("targets") or [])
        targets_blob = pack_targets_table(tspec, syms, len(code), a.bss)
    excl_blob = b""
    if a.excl_group:
        excl_hdr = struct.pack("<IB3x", EXCL_MAGIC, a.excl_group)
        excl_blob = excl_hdr + struct.pack("<I", fnv1a_32(excl_hdr))
    blob = (pack_smod_v2(a.name, code, sym(a.on) if a.on else 0, sym(a.off) if a.off else 0, a.bss, hooks,
                         flags=(FLAG_RELOC if table else 0) | (FLAG_AUTO_ON if a.auto_on else 0) |
                         (FLAG_ACTION if a.action else 0) | (FLAG_SUBMENU if submenu_blob else 0) |
                         (FLAG_TARGETS if targets_blob else 0) | (FLAG_EXCL if excl_blob else 0))
            + table + submenu_blob + targets_blob + excl_blob)
    a.out.write_bytes(blob)
    info = {"name": a.name, "file": str(a.out), "code_bytes": len(code), "hooks": len(hooks),
            "submenu_items": len(a.submenu_item), "targets": targets_count, "excl_group": a.excl_group,
            "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}
    if table:
        info.update(reloc_libs=libs, reloc_words=report)
    if a.reloc_layout:
        caps = bss_caps_path(a.reloc_layout)
        info["reloc_bss_caps"] = caps.name if caps.is_file() else None
    print(json.dumps(info, indent=2))


if __name__ == "__main__":
    main()
