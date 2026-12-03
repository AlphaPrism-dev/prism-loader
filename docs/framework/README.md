# Universal Mod Loading Framework (`[WIP]`)

Specification for a cross-device cold-boot mod loading framework for Sony BIONZ X cameras (targeting `a6000`-like Android-runtime bodies and `a6400`-like non-Android bodies).

## Architecture

The framework splits boot-time responsibility into three stages so the permanent NAND footprint stays minimal and device-agnostic:

1. **SD ELF Loader (NAND-resident)** — Minimal cold-boot hook + shared core (`sd_elf_loader_core.sh` + small static ELF/note helper). Checks escape hatches, stages and verifies `payload.elf`, tracks boot health, and falls back to `payload.bak.elf` if needed. Knows nothing about mods.
2. **`payload.elf` (`SD/PRIVATE/SBOOT/payload.elf`)** — Device-specific executable ELF staged into `tmpfs` and started via `execve()`. Handles menu hooks, `boot_safemode`, mod scanning, and per-mod config.
3. **Mods (`SD/PRIVATE/SMOD/mods/*.mod`)** — SMOD v2 mod binaries and their assets.

## Documents

- [0_sd_layout.md](0_sd_layout.md) — `SD/PRIVATE/SBOOT/` layout, companion `.sha256` files, escape hatches, and RW-POSIX vs. RO-raw SD profiles.
- [1_sd_elf_loader.md](1_sd_elf_loader.md) — Loader behavior, async hook & `LD_PRELOAD` hygiene, `tmpfs` staging, SHA-256 verification, `boot_last` state machine, and environment handoff to `payload.elf`.
- [2_sd_layout_mods.md](2_sd_layout_mods.md) — `SD/PRIVATE/SMOD/` layout (`config/`, `boot_safemode`, `mods/`, `tools/` proposal).

## SD Access Profiles

Because different Sony camera generations expose the SD card differently to Linux, the spec distinguishes two storage profiles:

- **POSIX-RW SD** (e.g. `a6000` via `FuFsys` at `/android/mnt/sdcard`): Linux can read and write `PRIVATE/SBOOT/boot/` directly once mounted (dot-prefixed names are rejected, so everything lives under `PRIVATE/`).
- **Read-only raw SD** (e.g. `a6400` / non-Android `CXD90045` bodies): RTOS owns SD writes; concurrent Linux write-mounting corrupts FAT/exFAT. Linux reads `PRIVATE/SBOOT/` and `PRIVATE/SMOD/` through a bounded read-only raw FAT32/exFAT reader on `/dev/mmca1` (like `tools/native_camera/mlv2/card_read.c`), while mutable loader state lives in a camera-local writable directory (`/setting/sboot/` for small persistent state, `/tmp_bt/sboot/` for verbose logs).

## Open `[WIP]` Items

- Exact `payload.elf` CLI/env/menu contract and `tools/` app lifecycle (`2_sd_layout_mods.md`).
- Linking the `a6000` `/setting/env.txt` `LD_PRELOAD` emulator write-up and evidence record once merged.
- Porting and validating `sd_elf_loader_core.sh` on a second device beyond the initial prototype.
