# alphaprism -- Universal Mod Loading Framework (`[WIP]`)

Specification for a cross-device cold-boot mod loading framework for Sony BIONZ X cameras (targeting `a6000`-like Android-runtime bodies and `a6400`-like non-Android bodies).

## Architecture

The framework splits boot-time responsibility into three stages so the permanent NAND footprint stays minimal and device-agnostic:

1. **prismboot (NAND-resident)** — Minimal cold-boot hook + shared core (`prismboot.sh` + small static ELF/note helper). Checks escape hatches, keeps a verified run copy of `PAYLOAD.ELF` in `/setting/prism/`, tracks boot health, and falls back to `FALLBACK.ELF` if needed. Knows nothing about mods.
2. **prismloader (`SD/PRIVATE/PRISM/PAYLOAD.ELF`)** — Device-specific mod loader ELF, run from its `/setting/prism/` copy via `execve()`. Handles menu hooks, safe mode, mod and app scanning, and configuration.
3. **Mods and apps (`SD/PRIVATE/PRISM/MODS/*.MOD`, `SD/PRIVATE/PRISM/APPS/*.APP`)** — SMOD v2 mod binaries and their assets; launchable apps.

## Documents

Settled (final-ish):

- [0_prismboot_files.md](0_prismboot_files.md) — `SD/PRIVATE/PRISM/` layout, naming and path rules (uppercase 8.3, at most 60 characters), escape hatches, and RW-POSIX vs. RO SD profiles.
- [1_prismboot.md](1_prismboot.md) — prismboot behavior, async hook & `LD_PRELOAD` hygiene, the `/setting/prism/` run copy, MD5 verification, boot slot and bad-boot counter, target note format, and environment handoff (`PRISM_*`) to `PAYLOAD.ELF`.
- [2_prismloader_files.md](2_prismloader_files.md) — prismloader: `MODS/`, `APPS/`, `DATA/CONF/` and `SAFEMODE.TXT`.

Work in progress (open questions only, nothing decided; verbose AI-written notes, not proofread):

- [3_prismloader.md](3_prismloader.md) — `[WIP]` prismloader behavior.
- [4_dotmod_format.md](4_dotmod_format.md) — `[WIP]` the `.MOD` file format (starting from SMOD v2).
- [5_dotapp_format.md](5_dotapp_format.md) — `[WIP]` the `.APP` file format and app lifecycle.
- [6_prism_modmanager.md](6_prism_modmanager.md) — `[WIP]` the installer.

## SD Access Profiles

Because different Sony camera generations expose the SD card differently to Linux, the spec distinguishes two storage profiles. Both use the same `DATA/` tree (`BOOT/`, `CONF/`); only its root moves:

- **POSIX-RW SD** (e.g. `a6000` via `FuFsys` at `/android/mnt/sdcard`): Linux reads and writes the card through the stock FAT driver once mounted. `DATA/` is `SD/PRIVATE/PRISM/DATA/`.
- **Read-only SD** (e.g. `a6400` / non-Android `CXD90045` bodies): RTOS owns SD writes; concurrent Linux write-mounting corrupts FAT/exFAT. Linux reads `SD/PRIVATE/PRISM/` through a read-only block-device driver and read-only mount (planned; Mod Loader v2 uses the raw reader `tools/native_camera/mlv2/card_read.c` today) and never writes to the card. `DATA/` is `/setting/prism/DATA/` on the camera.

## Open `[WIP]` Items

- Everything in the `[WIP]` documents above.
- Linking the `a6000` `/setting/env.txt` `LD_PRELOAD` emulator write-up and evidence record once merged.
- Porting and validating `prismboot.sh` on a second device beyond the initial prototype.
- Checking the a6000 naming/path limits and the cross-folder rename result on hardware (measured on the emulator only, `framework/poc/fat83_probe/`).
