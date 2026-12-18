# prism-loader

Universal SD ELF Loader, platform payloads, target hook-site tables, and Mod Loader v2 SDK for Sony BIONZ cameras.

- **Maintainer:** `@doughn0` (Org owner: `@ivica00`)
- **Extracted from:** [`AlphaPrism-dev/prism-research`](https://github.com/AlphaPrism-dev/prism-research) with full Git history preserved.

## Current Layout (Initial Extraction)

- `tools/native_camera/mlv2/` — Mod Loader v2 core, guard, shim, trampoline, per-body layouts, and Unicorn/host tests
- `tools/research/pack_mod_v2.py`, `install_mlv2.py`, `package_mlv2_sd.py` — packaging & installation tools (plus helper modules `pack_mod.py`, `elf32_lite.py`, `tools/camera_debugger.py`)
- `docs/framework/`, `docs/MOD_LOADER_V2_DESIGN.md` — framework & loader design documents
- `docs/ILCE6400_SD_AUTOSTART.md`: SD autostart on the ILCE-6400 with FW 2.00, how to build and test it

> Maintainers will organize this repository into `core/`, `platform/<family>/`, `targets/<device-id>/`, and `sdk/` as part of Step 3.
