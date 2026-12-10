# prismboot files -- SD card layout (`PRIVATE/PRISM/`)

> **Status: final-ish.** The layout and behavior in this document are settled;
> change them only for a concrete reason (a measurement or a decision).

This folder holds everything alphaprism keeps on the card: the payload, mods,
apps and (on RW-SD devices) the loader's state. prismboot's *code*
(hook + `prismboot.sh` + ELF/note helper) lives on the camera's
NAND; see `1_prismboot.md`. Mods and apps are covered in
`2_prismloader_files.md`.

The folder lives under `PRIVATE/` (Sony-reserved, writable, and hidden from
the camera's photo/playback views), not at a hidden dot-path: the a6000's
`FuFsys` SD layer rejects dot-prefixed names (`ENOENT`).

```
SD/PRIVATE/PRISM/
  PAYLOAD.ELF          # the ELF being loaded; real, executable ELF
  PAYLOAD.MD5          # expected MD5 digest of PAYLOAD.ELF
  FALLBACK.ELF         # previous PAYLOAD.ELF, run when PAYLOAD.ELF fails
  FALLBACK.MD5         # expected MD5 digest of FALLBACK.ELF
  BOOT.OFF             # SD-side escape hatch (existence + "1")
  SAFEBOOT.OFF         # dev/emulator-only verification bypass (existence + "1")
  MODS/                # .MOD files (2_prismloader_files.md)
  APPS/                # .APP files (2_prismloader_files.md)
  DATA/                # RW-SD only; on RO-SD devices: /setting/prism/DATA/
    BOOT/
      BOOT.LOG         # verbose log of the current boot only
      DEVBOOT.LOG      # log of the current SAFEBOOT.OFF boot only
      LAST.MD5         # digest of the PAYLOAD.ELF last run as "primary"
      BOOTSLOT.TXT     # slot to run: "primary", "fallback" or "stock"
      BADBOOT.CNT      # consecutive bad boots of the current slot
    CONF/              # PAYLOAD.ELF's configuration (2_prismloader_files.md)
```

On the camera (NAND), in both profiles:

```
/setting/prism/
  BOOT.OFF             # on-device escape hatch (1_prismboot.md)
  DEVICE.INI           # model, firmware, sd_mode (Mod Manager; 1_prismboot.md)
  PAYLOAD.ELF          # run copy of SD PAYLOAD.ELF, refreshed only when its MD5 differs
  FALLBACK.ELF         # run copy of SD FALLBACK.ELF, same rule
  TMP/                 # empty mount point for the SAFEBOOT.OFF tmpfs
  DATA/                # RO-SD only: the DATA/ tree above
```

`DATA/` has the same tree in both SD access profiles; only its root moves.
In the rest of this spec, `DATA/...` means whichever root the profile
selects. Everything outside `DATA/` stays on the card in both profiles and
is only ever read by the camera.

## SD access profiles

Sony camera generations differ in how Linux can access the SD card. Mod
Manager records the profile as `sd_mode` in `DEVICE.INI` at install time:

| Profile | Card access from Linux | `DATA/` root |
|---|---|---|
| **POSIX-RW SD** (e.g. `a6000`, `FuFsys` at `/android/mnt/sdcard`) | read and write through the stock FAT driver once mounted | `SD/PRIVATE/PRISM/DATA/` |
| **Read-only SD** (e.g. `a6400` / non-Android `CXD90045` bodies) | read only, through a read-only block-device driver that gives Linux a read-only mount of the card (planned; Mod Loader v2 uses the raw reader `tools/native_camera/mlv2/card_read.c` today) | `/setting/prism/DATA/` |

On RO-SD devices the RTOS owns SD writes, and write-mounting the card from
Linux at the same time corrupts FAT/exFAT. The camera therefore never
writes to the card there: no state, no logs, no copies, no deletes. The RTOS
keeps writing the card while Linux reads it, so the read-only view is only
relied on for `PRIVATE/PRISM/`, which the camera itself never changes.

## Naming and path rules

Everything under `PRIVATE/PRISM/` follows these rules on every device,
because prismboot, `PAYLOAD.ELF`, mods and apps all read the card through
file-system drivers that impose them:

- **Uppercase 8.3 names only:** a base of 1-8 characters, an optional
  extension of 1-3 characters, one dot, no spaces, no leading dot.
- **Every path at most 60 characters**, counted from the card root including
  the leading `/` (e.g. `/PRIVATE/PRISM/DATA/BOOT/BOOTSLOT.TXT` is 37).
- **No cross-folder rename.** Move a file by copying it, checking the copy
  (size and MD5), then deleting the source.

Measured limits behind these rules:

| Layer | Names | Path length | Rename |
|---|---|---|---|
| a6000 `FuFsys` (emulator, stock firmware driver; `framework/poc/fat83_probe/`) | creates 8.3 only, stored uppercase; PC long names open only by their `~1` alias | file 65, folder 60 characters | cross-folder `EEXIST`, source kept |
| `Fsys` family A, FAT (`docs/WIFISYNC_PORTING.md`) | components over 12 characters refused (`0x80000041`); long names come back as `~1` aliases | parser stops at 60 characters after the drive | -- |
| a5100 / A7 II (JPEGCAM report, not checked here) | cannot create long names; long names show as 8.3 | -- | cross-folder reported success and lost the file |

Lookups are case-insensitive on all three.

## `BOOT.OFF`

SD-side twin of the loader's on-NAND `/setting/prism/BOOT.OFF`
(`1_prismboot.md`): same effect (boot stock, nothing runs), editable
from any card reader instead of needing device access. Overrides
everything else, including a freshly installed `PAYLOAD.ELF` and the boot
slot.

**Flag rule:** every on/off flag (`BOOT.OFF`, `SAFEBOOT.OFF`) requires
existence *and* content `1` to count as set -- an empty or garbage file is
never read as active.

**Reading text files:** every text file prismboot reads (flags, `.MD5`
files, `BOOTSLOT.TXT`, `BADBOOT.CNT`, `DEVICE.INI` values) is compared after
dropping a leading UTF-8 byte-order mark and trimming leading and trailing
whitespace, including CR and LF, so files saved by Windows editors work. MD5
digests are accepted in upper or lower case (PowerShell's `Get-FileHash`
writes uppercase) and compared case-insensitively.

## `SAFEBOOT.OFF`

Development bypass -- not created by default. When set, prismboot skips all
`PAYLOAD.ELF` verification, copies `PAYLOAD.ELF` into a freshly mounted
`tmpfs` at `/setting/prism/TMP/` and `execve()`s it from there with
`PRISM_SLOT=force_payload`. Such a boot writes no file except its log,
`DATA/BOOT/DEVBOOT.LOG` (`1_prismboot.md`).

## `DATA/BOOT/`

All boot-tracking files, one folder.

- `BOOTSLOT.TXT` -- the slot to run: `primary`, `fallback` or `stock`;
  missing or unparseable means `primary`.
- `BADBOOT.CNT` -- consecutive bad boots of the current slot (decimal);
  missing or unparseable means `0`. Two move the slot down
  (`1_prismboot.md`, Boot slot and bad-boot counter).
- `LAST.MD5` -- the `PAYLOAD.MD5` digest the slot and counter apply to. When
  the card's `PAYLOAD.MD5` differs, both are reset and the new payload runs.
- `BOOT.LOG` -- verbose log of the current boot only, for humans: prismboot
  empties it once the card is ready. Which file (`PAYLOAD.ELF` or
  `FALLBACK.ELF`) ran, and why, is recorded here.
- `DEVBOOT.LOG` -- log of the current `SAFEBOOT.OFF` (`force_payload`) boot
  only; the one file such a boot writes.

## `PAYLOAD.ELF` and `PAYLOAD.MD5`

The ELF the loader verifies and runs, paired with its expected MD5 digest in
`PAYLOAD.MD5` (32 hex digits in either case, optionally followed by
`md5sum`'s `  PAYLOAD.ELF`). Must be a real, executable ELF. The loader never runs it
from the card: it runs the copy in `/setting/prism/PAYLOAD.ELF`, which it
checks against `PAYLOAD.MD5` on every boot and refreshes from the card only
when the digests differ (`1_prismboot.md`). The supported devices are listed
in the payload's target note (`1_prismboot.md`, Target note format). What
`PAYLOAD.ELF` does (load `.MOD` files, launch `.APP` files) is covered in
`2_prismloader_files.md`.

## `FALLBACK.ELF` and `FALLBACK.MD5`

The previous `PAYLOAD.ELF` and its digest, on the card in both profiles.
Mod Manager writes them: when it installs a new `PAYLOAD.ELF`, it first
copies the current `PAYLOAD.ELF` + `PAYLOAD.MD5` to `FALLBACK.ELF` +
`FALLBACK.MD5`. It is Mod Manager's safety mechanism (e.g. for beta versions
and updates of the payload). prismboot runs it, through its own run copy,
only when `PAYLOAD.ELF` fails, and never deletes, renames or moves either
payload.

MD5 detects damaged or swapped files; it is not a defense against a
deliberate attacker, which prismboot does not attempt (`1_prismboot.md`,
Device identity).
