# prism modmanager -- [WIP]

> **Status: WORK IN PROGRESS -- not a spec.** Notes and open questions only.
> Nothing in this file is decided; do not build against it.
> These are verbose AI-written notes and have not been proofread, unlike the
> final-ish documents.

The installer: it puts prismboot on the camera's NAND and prepares the card.
It is the first stage of the chain (Mod Manager -> prismboot -> prismloader
-> `.MOD` / `.APP`, `1_prismboot.md`).

## Already fixed elsewhere

- It installs the device-specific hook, `prismboot.sh` and the ELF/note
  helper on NAND, and writes `/setting/prism/DEVICE.INI` (`model`,
  `firmware`, `sd_mode`) (`1_prismboot.md`).
- When it installs a new `PAYLOAD.ELF`, it first copies the current
  `PAYLOAD.ELF` + `PAYLOAD.MD5` to `FALLBACK.ELF` + `FALLBACK.MD5` on the card
  (`0_prismboot_files.md`). The baseline framework has no auto-updater; Mod
  Manager is the only thing that installs payloads and mods.
- Card files it creates must follow the naming and path rules: uppercase 8.3
  names, paths of at most 60 characters (`0_prismboot_files.md`).
- On the a6000 the hook is an `LD_PRELOAD` line in `/setting/env.txt`
  (`1_prismboot.md`, Entry point). The stock initrd reads that file only
  while `/setting/mode/dmode` exists; content `3` is the default full boot
  (seen on the emulator, 2026-12-03; no evidence record yet).

## Open questions

- Where does it run: on a computer over USB, from the card (as a Sony
  firmware-updater-style package), or on the camera itself?
- How does it detect the body and firmware version, and refuse an
  unsupported one?
- Uninstall: which files does it remove, and how is a clean uninstall
  verified?
- After an install that writes `/setting`, must it check the result after a
  reboot? (JPEGCAM reported files written to `/setting` through the service
  file API reading back corrupt in the same session on an A7 II.)
