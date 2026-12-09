# prism-loader Agent Instructions

Standards pin: `AlphaPrism-dev/.github/standards v1`

## Purpose
SD ELF Loader, platform payloads, target hook tables, and Mod Loader v2 SDK.

## Hard Rules
- English-only repository content.
- Never commit Sony firmware bytes or decompiled firmware output.
- Default tests must be hermetic (no live USB/camera access).
- NAND-resident loader changes require hardware verification, documented recovery, and human review (`@doughn0`, `@ivica00`).
- No development bypasses (e.g. `boot_unverified_elf`) in release builds.

## Setup & Verify
- Use the shared AlphaPrism workspace `venv` (see `AlphaPrism-dev/workspace`) or install Python test dependencies.
- Run host/Unicorn loader tests under `tools/native_camera/mlv2/`.
