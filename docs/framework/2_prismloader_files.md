# prismloader files -- mods, apps and configuration

> **Status: final-ish.** The layout and behavior in this document are settled;
> change them only for a concrete reason (a measurement or a decision).

Everything specific to prismloader -- the mod loader that ships as
`PAYLOAD.ELF` -- lives here, separate from the generic boot stage prismboot
(`0_prismboot_files.md`, `1_prismboot.md`). It shares the card folder
`SD/PRIVATE/PRISM/` and its naming and path rules (uppercase 8.3 names,
paths of at most 60 characters, no cross-folder renames; see
`0_prismboot_files.md`).

```
SD/PRIVATE/PRISM/
  MODS/              # mods; contents defined in 4_dotmod_format.md (WIP)
  APPS/              # apps; contents defined in 5_dotapp_format.md (WIP)
  DATA/              # RW-SD only; on RO-SD devices: /setting/prism/DATA/
    CONF/            # PAYLOAD.ELF's own persistent configuration
      SAFEMODE.TXT   # "0" | "1" | "-1" -- read and enforced by PAYLOAD.ELF
```

`MODS/` and `APPS/` are read-only to the camera on every device; they are
filled by Mod Manager or from a computer. `DATA/CONF/` follows the SD
access profile, like `DATA/BOOT/`: on the card on RW-SD devices, in
`/setting/prism/DATA/CONF/` on RO-SD devices.

## `MODS/` and `APPS/`

Settled here: both folders exist, prismloader reads them, and the camera
never writes to them. Everything inside them -- file format, whether a mod
or app is one file or a folder, where its resources live -- is defined by
`4_dotmod_format.md` and `5_dotapp_format.md`, which are still work in
progress. Whatever they settle on must keep the naming and path rules of
`0_prismboot_files.md`: `/PRIVATE/PRISM/MODS/` and `/PRIVATE/PRISM/APPS/` are
20 characters, leaving 40 for what lies below them.

A mod is a persistent ON/OFF change to the stock camera; an app is a
launchable program with its own UI that is opened and closed.

## `DATA/CONF/`

`PAYLOAD.ELF`'s own persistent configuration storage. Format and per-mod
layout are its own concern. `PAYLOAD.ELF` finds the folder at
`$PRISM_DATA_DIR/CONF/` (`1_prismboot.md`), so it never needs to know
which profile the device uses.

## `SAFEMODE.TXT`

| Value | Meaning |
|---|---|
| `0` / missing / unparseable | Normal -- mods load |
| `1` | Mods disabled for **this boot only**; resets to `0` after |
| `-1` | Mods disabled **until manually cleared** |

Enforced by `PAYLOAD.ELF` itself, not prismboot -- intentionally;
prismboot always runs `PAYLOAD.ELF` regardless of this value. The
existence-plus-`1` flag rule from `0_prismboot_files.md` does not apply here since
this is a three-value field, not a plain on/off flag; an unparseable value
defaults to `0`, never to an active value.

Because `DATA/CONF/` is writable in both profiles, the reset from `1` to `0`
works everywhere. On RO-SD devices the file is on the camera, so it cannot
be set from a card reader there.
