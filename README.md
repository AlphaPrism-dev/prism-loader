# prism-loader

Universal SD ELF Loader, platform payloads, target hook-site tables, and Mod Loader v2 SDK for Sony BIONZ cameras.

- **Maintainer:** `@doughn0` (Org owner: `@ivica00`)
- **Extracted from:** [`AlphaPrism-dev/prism-research`](https://github.com/AlphaPrism-dev/prism-research) with full Git history preserved.

## Current Layout (Initial Extraction)

- `tools/native_camera/mlv2/` — Mod Loader v2 core, guard, shim, trampoline, per-body layouts, and Unicorn/host tests
- `tools/research/pack_mod_v2.py`, `install_mlv2.py`, `package_mlv2_sd.py` — packaging & installation tools (plus helper modules `pack_mod.py`, `elf32_lite.py`, `tools/camera_debugger.py`)
- `docs/framework/`, `docs/MOD_LOADER_V2_DESIGN.md` — framework & loader design documents
- [`docs/ILCE6400_SD_AUTOSTART.md`](docs/ILCE6400_SD_AUTOSTART.md): how to build and test SD autostart on the ILCE-6400 with FW 2.00 (8.2.6.0). On the one camera tested, with the USB debugger and boot hook already installed, Mod Loader v2 and WiFiSync loaded from the SD card in three of three cold starts (battery pulls) on 2026-12-18, and nobody loaded anything by hand. WiFiSync kept running through three power-switch cycles after that. It turns on at the first MENU press after a battery pull, not at power-on (read from the code, not timed on the camera). Those starts used other builds of the core and mods; an archive built from this code has not run on a camera yet. The code is in [PR 7](https://github.com/AlphaPrism-dev/prism-loader/pull/7), not merged as of 2026-12-18; background in [issue 3](https://github.com/AlphaPrism-dev/prism-loader/issues/3).

> Maintainers will organize this repository into `core/`, `platform/<family>/`, `targets/<device-id>/`, and `sdk/` as part of Step 3.
