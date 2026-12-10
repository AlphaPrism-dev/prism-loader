# `.MOD` file format -- [WIP]

> **Status: WORK IN PROGRESS -- not a spec.** Notes and open questions only.
> Nothing in this file is decided; do not build against it.
> These are verbose AI-written notes and have not been proofread, unlike the
> final-ish documents.

`.MOD` files live in `SD/PRIVATE/PRISM/MODS/` with uppercase 8.3 names
(`2_prismloader_files.md`). prismloader loads them.

## Starting point: SMOD v2

The current ILCE-6400 format is SMOD v2, defined in
`tools/native_camera/mlv2/mlv2.h` (`SmodV2Header` and the `SMOD_V2_FLAG_*`
bits):

- position-independent code, loaded by the Mod Loader v2 core;
- optional trailing tables selected by flag bits: relocations (`RLC1`), a
  nested submenu (`SMNU`, up to 8 items with up to 6 options each), and a
  multi-target table (`TGT1`, up to 16 targets, each with its own hooks and
  word patches);
- FNV-1a 32 checksums over the code and over each table.

## Option to explore: `.MOD` as a plain ELF executable

Not decided. If mods run as their own processes under prismloader
(`3_prismloader.md`, Option to explore: mods as processes), a `.MOD` becomes
an ordinary ARM ELF executable carrying the same `PRISM` target note as
`PAYLOAD.ELF` (`1_prismboot.md`, Target note format). Hooks, menu entries
and `av-cam` writes are requested at runtime through prismloader's API
instead of being described in SMOD tables. What would still need a
container:

- **inline code blobs** for hot-path hooks that must run inside `im.elf` --
  the remainder of today's SMOD v2, used only where a declarative rule is not
  enough;
- **mod metadata** the menu needs before the mod runs (display name,
  whether it wants toggle events) -- e.g. an extra ELF note or section.

`.MOD` and `.APP` would then be nearly the same thing: both executables run
under prismloader, differing mainly in whether they take over the screen.

## Option to explore: one folder per mod

Not decided. Each mod is a folder whose name is the mod's ID, with the code
under a fixed name and the mod's resources next to it:

```
SD/PRIVATE/PRISM/MODS/
  RLCD60/              # folder name = mod ID (8.3 name, at most 8 characters)
    MAIN.MOD           # the code (fixed name)
    MAIN.MD5           # its expected MD5 digest
    ICON.RLE           # resources, laid out by the mod
    LUTS/LOG3.CUB      # at most one subfolder level
DATA/CONF/RLCD60/      # the mod's own configuration, same ID
```

**What it gives:**

- The mod owns its folder structure; its files cannot collide with another
  mod's.
- Installing or removing a mod is copying or deleting one folder.
- prismloader finds mods by scanning `MODS/*/MAIN.MOD`; a folder without
  `MAIN.MOD` is ignored.
- One ID everywhere: the folder name, `DATA/CONF/<ID>/`, log tags, and the
  mod's identity in prismloader.

**To settle:**

- **Path budget.** `/PRIVATE/PRISM/MODS/<8 chars>/` is 29 characters, which
  leaves 31 of the 60 allowed (`0_prismboot_files.md`). A full 8-character
  subfolder plus a full 8.3 name reaches 50; two full subfolder levels reach
  59, one character under the limit. Proposed rule: at most one subfolder
  level inside a mod, keeping a margin instead of depending on that last
  character.
- **ID collisions.** Eight characters leave little room, so two authors can
  pick the same ID. The human-readable name goes in the mod's metadata (e.g.
  an ELF note in `MAIN.MOD`), not in the folder name, and Mod Manager must
  refuse to install over a different mod with the same ID.
- **Integrity of resources.** `MAIN.MD5` covers only the code. Either
  `MAIN.MOD` carries a manifest (an ELF note listing every resource file and
  its MD5), so the one verified file vouches for the rest, or resources are
  not verified. A manifest is the safer choice for any file the mod parses: a
  corrupt resource can still crash the mod's parser.
- **Card pulls and RO devices.** The code runs from a staged copy anyway.
  Resources can be read when the mod loads, or staged together with the
  code. On RO-SD devices both need the planned read-only block-device driver.
- **Writes.** `MODS/<ID>/` stays read-only to the camera, like all of
  `MODS/`; anything a mod writes goes to `DATA/CONF/<ID>/`.

Small assets (e.g. one icon) can still be embedded in `MAIN.MOD` as an ELF
section, which needs no extra file and is covered by `MAIN.MD5`. Larger or
user-replaceable data (LUTs, today's `SABIN/` and `GRAIN/` data) belongs in
the folder.

## Open questions

- Keep SMOD v2 as is, or extend it (version bump) for alphaprism?
- One file per device/firmware, or one multi-target file (`TGT1`) for many
  bodies?
- Integrity: keep FNV-1a, or use MD5 like `PAYLOAD.ELF`
  (`0_prismboot_files.md`)?
- Mod-owned resources: in the mod's own folder (see "one folder per mod"
  above), packed into the `.MOD` file, or both?
- How does a mod declare which bodies and firmware versions it supports, and
  how does prismloader refuse a mismatch?
- Naming: how are human-readable mod names shown when file names are
  limited to 8.3?
