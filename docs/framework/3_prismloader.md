# prismloader -- [WIP]

> **Status: WORK IN PROGRESS -- not a spec.** Notes and open questions only.
> Nothing in this file is decided; do not build against it.
> These are verbose AI-written notes and have not been proofread, unlike the
> final-ish documents.

prismloader is the mod loader that ships as `PAYLOAD.ELF`. prismboot
verifies it and runs it (`1_prismboot.md`); its files are described in
`2_prismloader_files.md`.

## Already fixed elsewhere

- It is started by `execve()` from its run copy in `/setting/prism/`, with
  `PRISM_CORE`, `PRISM_MODEL`, `PRISM_FW`, `PRISM_SD_MODE`, `PRISM_SD_ROOT`,
  `PRISM_DATA_DIR` and `PRISM_SLOT` in its environment (`1_prismboot.md`).
- It reports success with `"$PRISM_CORE" bootlog ok` in either slot, before
  it starts loading mods; this resets the bad-boot counter. From then on it
  needs its own safety mechanism for failing mods. It logs progress with
  `"$PRISM_CORE" bootlog <key> <message>` (`1_prismboot.md`).
- It owns menu hooks, `SAFEMODE.TXT`, mod and app scanning, and
  `DATA/CONF/` (`1_prismboot.md`, Division of responsibility).
- It reads `MODS/` and `APPS/` and never writes to them
  (`2_prismloader_files.md`).
- When started as the fallback (`PRISM_SLOT=fallback`) it can show a warning.
- On RO-SD devices it reads the card through the planned read-only
  block-device driver and read-only mount, like prismboot.

## Starting points

- The ILCE-6400 Mod Loader v2 (`tools/native_camera/mlv2/`,
  `docs/MOD_LOADER_V2_DESIGN.md`): shim, core and SMOD v2 mods, running today
  on CXD90045 bodies.
- The a6000 menu work in `mods/a6000/mods_menu/` (rows added to a Setup page
  instead of a dedicated Mods tab).

## Option to explore: mods as processes

Not decided. A viable alternative to Mod Loader v2's model, where every
mod's code runs inside `im.elf`.

**How v2 works today.** A separate process (`mlv2_guard`) checks `im.elf`
(PID 149) through `/proc`, writes the shim into the free tail of
`libtestcmd.so` and patches three menu functions. From then on everything
runs inside `im.elf`: the core loads each `.mod` into its own mapping,
compares the target's original bytes, and writes `ldr.w pc, [pc, #0]` +
address over the function prologue (address word first, branch last, `dsb`
and cache flush; `core.c` `patch_code_words`). Example: `RearLcd60fps` hooks
`Backup_read` (`libbackup.so + 0x1204`, 14-byte prologue) and changes one
returned byte (BK4 `0x01071489`, 30 -> 60 fps); its ON/OFF calls Sony's
`setCameraDispResolutionEEFrameRateNoAdapter(1)` directly. A bug in any mod
takes down the camera UI.

**The alternative.**

- **prismloader** is a root supervisor process: it starts and stops mod
  processes and is the **only** injector into `im.elf`. Mods never patch
  `im.elf` themselves, so prismloader can arbitrate conflicting hooks, patch
  safely in one tested place, check each mod's target note, and remove
  exactly a mod's hooks when it exits or crashes (`SIGCHLD`).
- **An agent inside `im.elf`** (the v2 shim and core, reduced): trampolines,
  a shared-memory mailbox to prismloader, a fixed set of declarative hook
  rules (before/after call, compare an argument, overwrite an argument or the
  return value, skip the call), `prism_call` (run a Sony function on the UI
  thread at a safe point), and, as the exception, small inline code blobs for
  hot paths that must run synchronously on the UI thread.
- **A mod** is a plain ELF executable with the `PRISM` target note, talking
  to prismloader over a Unix socket: read/write `im.elf` memory, request
  hooks, `prism_call`, add menu rows, receive events.

`RearLcd60fps` in this model: one rule hook ("after `Backup_read` returns 0
with `id == 0x01071489`, set the byte at `arg1` to `1`") plus one
`prism_call` on toggle. No mod-written code runs in `im.elf`; if the mod
crashes, prismloader removes the hook and the camera is stock again.

**Fit by kind of mod.**

| Kind of mod | Fit |
|---|---|
| Changes data/settings, patches constants, polls state | Ideal; little or no hook |
| Reacts to events (menu item, button) | Good; the agent sends the event without blocking the UI |
| Inline behavior change on a hot path (per frame, per draw) | Needs an inline blob in `im.elf` |
| Patches `av-cam` data | Ideal; needs no `im.elf` injection (see below) |

**IPC.**

| Channel | Carries | Constraint |
|---|---|---|
| agent -> prismloader | menu taps, results | Never blocks the UI thread: shared-memory ring buffer + non-blocking pipe |
| prismloader -> agent | hook install/remove, `prism_call`, menu changes | Picked up at safe points (e.g. the next menu hook entry); results come back as events |
| prismloader <-> mod | requests, toggle events, memory access | Unix socket per mod |

**Enable / disable.** Default: ON starts the mod process, OFF stops it.
Mods that must act on each edge (`RearLcd60fps` resets the frame rate on
OFF) can ask for toggle events. OFF never depends on the mod: prismloader
sends OFF, waits briefly, removes the mod's hooks from its own records, then
ends the process. prismloader, not the mod, stores ON/OFF in `DATA/CONF/`
and starts enabled mods at boot (none with `SAFEMODE.TXT`).

**`av-cam` patching as a shared service.** `av-cam.bin` is not a Linux
process; its RAM is reached through `/dev/mem` (PA = VA - `0x60000000`).
Mods such as `bitrate_boost` and `liveview_quality` each carry their own
guarded writer today: check the `ORIL` build header, read-only preflight of
every target word (stock or known patched), one aligned word per 4 KiB page
mapping with `dsb` and readback, rollback on error, restore on OFF. They
patch data, not code. A single prismloader service
(`prism_avcam_write(build, pa, expected_stock, value)`) would hold one
tested copy of those checks, allow only per-build address ranges, and
**restore every word a mod changed when the mod exits or crashes** -- today a
mod that dies leaves `av-cam` patched until the next power cycle. Risks stay
as documented: a wrong physical address reboots the camera (E0647, E0314),
multi-word rows are not written atomically (patch only while not
recording), and addresses are pinned to one `av-cam` build.

**Menu integration as virtual options.** An `av-cam` mod should extend
Sony's own menu rather than only the Mods menu -- e.g. add a higher bitrate
to Sony's Record Setting list. The new entry must not become a new persisted
setting value: settings are saved to `/setting/Backup.bin`, and forced
`Backup.bin` values have survived power cycles and stalled the cold boot
(`docs/map/storage-sd-backup.md`, H01). Instead:

1. a hook adds the entry (e.g. "60M") to Sony's option list;
2. selecting it sets Sony's real setting to a stock neighbour (e.g. the 50M
   option), stores the choice in the mod's `DATA/CONF/`, and patches the
   `av-cam` row for that stock option (as `bitrate_boost` does);
3. a hook on the list's current value shows the virtual entry as selected
   while the mod's config says so;
4. `av-cam` reads the row at every record start, so the change applies to
   the next recording; the row also feeds the encoder start and
   open-complete messages, so file metadata follows.

Without the mod the camera shows and records the stock neighbour; nothing is
left in an unknown state. **Unknown:** adding *rows* to a menu page is
researched (Mods tab on the a6400, Setup page rows on the a6000); adding an
*option to an existing setting's option list* in `viewUnified2.so` is not.
That is the first research step for this kind of mod.

**Costs.** The v2 core is restructured into prismloader + agent (the
per-body layouts and hook addresses carry over); an agent, rule set,
`prism_call` and IPC must be built; each mod process costs some RAM (to be
measured); event latency goes through IPC. The RTOS side stays reachable
only through `/dev/mem`.

## Open questions

- Does it stay resident after loading mods, or exit once hooks are in place?
- How does it reach `im.elf` (the UI process): `LD_PRELOAD`, ptrace, or
  `/proc/<pid>/mem`, per device?
- How is a mod's ON/OFF state stored in `DATA/CONF/`, and in what format?
- What happens when a mod fails to load: skip it, or stop and report?
- Private `tmpfs` per mod (tested on the a6000 emulator: `mount -t tmpfs`
  works and runs ELFs) -- useful for mods, or not needed?
