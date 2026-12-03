# SD ELF Loader -- SD card layout (`PRIVATE/SBOOT/`)

This folder holds the SD ELF Loader's *data*, not its code -- the loader
itself (hook + `sd_elf_loader_core.sh` + ELF/note helper) lives on the
camera's NAND; see `1_sd_elf_loader.md`. No mod-specific concepts live here
either; mod files (`PRIVATE/SMOD/`) are in `2_sd_layout_mods.md`.

The folder lives under `PRIVATE/` (Sony-reserved, writable, and hidden from
the camera's photo/playback views), not at a hidden dot-path. On the a6000,
the camera exposes the card through a custom FUSE layer (`FuFsys` at
`/android/mnt/sdcard`) that **rejects dot-prefixed names** (`.sboot` -> `ENOENT`),
so a loader running on-device cannot create or write `.sboot/`; `PRIVATE/SBOOT/`
works there and on any Sony card format. (Earlier drafts used `SD/.sboot/`.)

```
SD/PRIVATE/SBOOT/
  boot/
    boot_disable                 # SD-side escape hatch (existence + "1")
    boot_unverified_elf          # dev/emulator-only bypass; not in production
    boot_last                    # "<count> <state>" or "ok" (RW-SD only; local on RO-SD)
    boot_last_payload_hash       # "<primary_sha256> [<bak_sha256>]" (RW-SD only; local on RO-SD)
    boot_log                     # verbose boot log (RW-SD only; /tmp_bt on RO-SD)
    payload.bak.elf              # last known-good payload (updater-managed)
    payload.bak.elf.sha256       # expected SHA-256 digest for payload.bak.elf
    payload.bad.0.elf            # last 3 failed payloads, oldest pruned (RW-SD only)
    payload.bad.1.elf
    payload.bad.2.elf
  payload.elf                    # the ELF being loaded; real, executable ELF
  payload.elf.sha256             # expected SHA-256 digest for payload.elf
```

Every `.elf` lives in `boot/` except `payload.elf` itself.

## SD access profiles

Sony camera generations differ in how Linux can access the SD card:

- **POSIX-RW SD** (e.g. `a6000` via `FuFsys` at `/android/mnt/sdcard`):
  Once mounted, Linux can read and write `PRIVATE/SBOOT/boot/` directly over
  POSIX syscalls. `boot_last`, `boot_last_payload_hash`, `boot_log`, and
  `payload.bad.N.elf` live in `SD/PRIVATE/SBOOT/boot/`.
- **Read-only raw SD** (e.g. `a6400` / non-Android `CXD90045` bodies):
  The RTOS owns SD writes; concurrently write-mounting the card from Linux
  corrupts FAT/exFAT. On these devices, `SD/PRIVATE/SBOOT/` is **read-only**
  from Linux (read via a bounded raw FAT32/exFAT reader such as
  `tools/native_camera/mlv2/card_read.c` on `/dev/mmca1`), and mutable boot
  state lives in a camera-local writable directory (e.g. `/setting/sboot/`
  for small persistent state like `boot_last` / `boot_last_payload_hash`,
  and `/tmp_bt/sboot/` for verbose `boot_log`) instead of `SD/PRIVATE/SBOOT/boot/`.

## `boot/`

All boot-tracking and recovery files, one folder.

**Flag rule:** every on/off flag here (`boot_disable`, `boot_unverified_elf`)
requires existence *and* content `1` to count as set -- an empty or garbage
file is never read as active.

### `boot_disable`

SD-side twin of the loader's on-NAND `sd_boot_disable` (`1_sd_elf_loader.md`):
same effect (boot stock, nothing runs), editable from any card reader
instead of needing device access. Overrides even a freshly updated
`payload.elf`'s clean slate.

### `boot_unverified_elf`

Dev/emulator-only bypass -- not created by default, and **must be disabled or
compiled out in production NAND installs**. When enabled in a dev/emulator
build, it skips all `payload.elf` verification and all `boot_last` bookkeeping
and `execve()`s the staged binary directly.

### `boot_last`

Boot-health state; see `1_sd_elf_loader.md`. Stored in `SD/PRIVATE/SBOOT/boot/`
on RW-SD devices, or in the camera-local persistent state dir on RO-SD devices.

### `boot_last_payload_hash`

SHA-256 hash(es) that `boot_last`'s count applies to; a mismatch against
`payload.elf` resets the count. Stored alongside `boot_last`.

### `boot_log`

Full verbose log, for humans. Which file (`payload.elf` vs `.bak`) actually
ran is recorded here, not in `boot_last`. Stored in `SD/PRIVATE/SBOOT/boot/`
on RW-SD devices, or in `tmpfs` (e.g. `/tmp_bt/sboot/boot_log`) on RO-SD
devices.

### `payload.bak.elf` / `payload.bad.N.elf`

- `payload.bak.elf` (paired with `payload.bak.elf.sha256`): last known-good
  payload, used for fallback; refreshing it is the auto-updater's job, not
  the loader's.
- `payload.bad.N.elf`: payloads quarantined after failing on RW-SD devices,
  newest 3 kept (oldest pruned past that). On RO-SD devices, the loader does
  not rename files on the card; instead it records the failed payload hash in
  its local state store so the same broken payload is not retried.

## `payload.elf` and `payload.elf.sha256`

The ELF the loader verifies and runs, paired with its expected SHA-256 digest
in `payload.elf.sha256`. Must be a real, executable ELF -- the loader stages it
into `tmpfs` (e.g. `/tmp/sboot/` or `/tmp_bt/sboot/`, `chmod 700`) and hands
off via plain `execve()` on the staged copy, never executing in-place from the
SD card (avoiding non-executable `FuFsys` permissions and SD hot-unplug
crashes). Device/firmware tag lives in an ELF note. What `payload.elf`
actually does (load `.mod` files) is outside this document -- see
`2_sd_layout_mods.md`.
