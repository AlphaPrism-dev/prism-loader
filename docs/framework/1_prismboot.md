# prismboot spec

> **Status: final-ish.** The layout and behavior in this document are settled;
> change them only for a concrete reason (a measurement or a decision).

See `0_prismboot_files.md` for file layout, naming rules and SD access profiles.
This covers the loader's behavior. It knows nothing about mods -- it verifies
and runs an ELF (`PAYLOAD.ELF`); what that ELF happens to do (load `.MOD`
files, launch `.APP` files) is its own business, covered in
`2_prismloader_files.md`.

## Role

The permanent cold-boot stage (Mod Manager -> prismboot -> prismloader
(`PAYLOAD.ELF`) -> `.MOD` / `.APP`). Installed as a lasting NAND change, so
it does as little as possible:

- decide whether to run `PAYLOAD.ELF`, `FALLBACK.ELF` or nothing (stock);
- enforce the escape hatches and the boot slot / bad-boot counter;
- keep verified run copies of the payloads in `/setting/prism/` (ELF sanity
  + target note + MD5 digest) and run them;
- nothing else -- menus, mod scanning, config, safe mode are
  `PAYLOAD.ELF`'s job.

**"Boot stock"** in this spec means: prismboot exits without starting
anything. The hook runs asynchronously, so the camera is already booting
normally and simply carries on.

The hook follows the working ILCE-6400 `mlv2` SD-boot hook
(`tools/native_camera/mlv2/sd_boot_hook.c`); the run copies and the boot
slot are prismboot's own.

## Hook and core

- **Hook** -- device-specific, NAND-resident, at whatever location is
  natural for that device (`/etc/ld.so.preload` on a6400, an `LD_PRELOAD`
  line in `/setting/env.txt` on a6000). It runs **asynchronously**
  (double-fork + `setsid()` + close fds `> 2`, matching
  `tools/native_camera/mlv2/sd_boot_hook.c`) so it never blocks `im.elf`
  startup or leaves zombies. `LD_PRELOAD`-based hooks must also unset or
  strip themselves from `LD_PRELOAD` before `execve()`ing the core so child
  processes do not re-enter the hook.
  **The hook must start the core at most once per power cycle.** If the
  process it hooks is restarted without a reboot, the core must not run
  again (it would count the boot twice and start a second payload). There is
  no universal method -- unsetting `LD_PRELOAD`, a marker in RAM, or whatever
  fits the device -- so each supported device's entry point (below) states
  how it does this.
- **Core** (`prismboot.sh` + a tiny static C helper for ELF/note
  parsing) -- orchestration in `prismboot.sh`, meant to be shared
  across devices (unproven until a second device is ported). Binary ELF
  header and `PT_NOTE` inspection should be handled by the small static C
  helper rather than pure BusyBox shell byte-slicing. Installed on NAND by
  Mod Manager alongside the hook and `DEVICE.INI`.
- **Environment handoff to `PAYLOAD.ELF`** -- rather than requiring the core
  to live at the exact same absolute NAND path across every camera's
  partition layout, the core exports these when `execve()`ing a run copy:

  | Variable | Value |
  |---|---|
  | `PRISM_CORE` | path to `prismboot.sh` |
  | `PRISM_MODEL` | `model` from `DEVICE.INI` |
  | `PRISM_FW` | `firmware` from `DEVICE.INI` |
  | `PRISM_SD_MODE` | `sd_mode` from `DEVICE.INI` (`rw` or `ro`) |
  | `PRISM_SD_ROOT` | the card's `PRIVATE/PRISM/` folder (read-only mount on RO-SD) |
  | `PRISM_DATA_DIR` | the profile's `DATA/` root |
  | `PRISM_SLOT` | `primary`, `fallback` or `force_payload` (`SAFEBOOT.OFF`) |

  On RO-SD devices the card is reached through a read-only block-device
  driver and a read-only mount (`0_prismboot_files.md`); that driver does
  not exist yet.

## Device identity (`DEVICE.INI`)

Written by **Mod Manager** at install time to `/setting/prism/DEVICE.INI`:
`key=value` lines, no sections, no spaces around `=`. Lines starting with
`#` and unknown keys are ignored.

```ini
model=ILCE-6000
firmware=3.21
sd_mode=rw
```

| Key | Value |
|---|---|
| `model` | Sony model code, at most 16 characters |
| `firmware` | firmware version string, at most 10 characters |
| `sd_mode` | SD access profile: `rw` or `ro` (`0_prismboot_files.md`) |

A missing or unreadable `DEVICE.INI`, or a missing or invalid required key,
boots stock. The core checks `model` and `firmware` against the payload's
target note (Verification, below). No live cross-check against the camera's
own firmware record -- trust is Mod Manager's install plus the payload note
matching, nothing more.

**Sony firmware updates are not supported.** After a Sony update the install
is undefined: the hook may be gone or may no longer run, and `DEVICE.INI`
still names the old firmware. Reinstall with Mod Manager afterwards.

## Escape hatches

| Flag | Where | Set/cleared by |
|---|---|---|
| `BOOT.OFF` (NAND) | `/setting/prism/BOOT.OFF` | out-of-band device access only |
| `BOOT.OFF` (SD) | `SD/PRIVATE/PRISM/BOOT.OFF` | any card reader |

Both checked by the core first, before anything else (with the NAND flag
checked before waiting on or reading the SD card). Either one set: do
nothing, camera boots stock. Neither is ever set automatically by the core --
only deliberate human action. A missing or unreadable SD card after the
bounded mount/device poll-wait is handled the same way (nothing to load, not
logged as a failure).

prismboot never deletes, renames or moves a payload, and never sets an
escape hatch. Its only automatic reaction to failures is the boot slot
(below).

## Storage profile, poll-wait, and the run copy

1. **Bounded poll-wait:** `im.elf` can start before the SD card is mounted or
   `/dev/mmca1` is ready. The core polls for up to **120 s**, then exits
   cleanly to stock boot. (On the a6000 emulator the card appeared 54 s after
   `im.elf` started.)
2. **Data directory (`PRISM_DATA_DIR`):**
   - On **POSIX-RW SD** devices (`sd_mode=rw`): `SD/PRIVATE/PRISM/DATA/`,
     written through the stock FAT driver, following the naming and path
     rules of `0_prismboot_files.md`.
   - On **RO-SD** devices (`sd_mode=ro`): `/setting/prism/DATA/`.
     `SD/PRIVATE/PRISM/` is read through the read-only mount and never
     written.
3. **Run copy (`/setting/prism/`):** prismboot never runs a payload from the
   card. To run a slot it computes the MD5 of the slot's run copy
   (`/setting/prism/PAYLOAD.ELF` or `/setting/prism/FALLBACK.ELF`) and
   compares it with the digest in the card's `.MD5` file:
   - **equal:** run the run copy; the card's ELF is not read at all;
   - **different, or the run copy is missing:** hash the card's ELF *first*.
     If it does not match its `.MD5`, the slot fails verification and
     nothing is written to `/setting`. If it matches, copy it to
     `/setting/prism/<NAME>.NEW`, check the copy's MD5, rename it to
     `<NAME>.ELF` in the same folder and run it. If the copy fails (e.g.
     no space), delete `<NAME>.NEW` and boot stock. The card's ELF is hashed in
     place on both profiles (through the stock driver on RW-SD, through the
     read-only mount on RO-SD).

   `/setting` is NAND (`vfat`, `sync`, files mode `0755` on the a6000), so a
   run copy is written only when a payload changes, survives power-off, and
   keeps running if the card is pulled. The digest is checked on every boot,
   so a damaged or half-written run copy is replaced, never run.
4. **MD5:** always called as `busybox md5sum`, never plain `md5sum`. The
   applet works on the a6000 (checked on the emulator) and on a live
   ILCE-6400, where it exists only as an applet with no `md5sum` link
   (E0757).

## `SAFEBOOT.OFF`

Development bypass. Checked right after the escape hatches and SD readiness,
before `BOOT.LOG` is touched. If set: skip all verification, mount a private
`tmpfs` on the empty folder `/setting/prism/TMP/`
(`mount -t tmpfs -o size=<payload size, rounded up>,mode=0700`), copy the
card's `PAYLOAD.ELF` into it, and `execve()` that copy with
`PRISM_SLOT=force_payload` (else boot stock). (A private `tmpfs` mount and
running an ELF from it were checked on the a6000 emulator.)

A `force_payload` boot writes **no file** except `DATA/BOOT/DEVBOOT.LOG`:
`BOOTSLOT.TXT`, `BADBOOT.CNT`, `LAST.MD5`, `BOOT.LOG` and the run copies in
`/setting/prism/` are left exactly as they were. The core empties
`DEVBOOT.LOG` at the start of such a boot and sends all of that boot's
`bootlog` lines there; `bootlog ok` only logs and resets nothing. A
development payload therefore writes nothing but its log and never disturbs
the boot slot or the run copies of the installed payloads. (On RO-SD
devices `DATA/` is on `/setting`, so that log is a NAND write.)

prismboot always honors `SAFEBOOT.OFF`. Whether a production install should
ship with a way to disable it is not prismboot's responsibility.

## Boot slot and bad-boot counter

Two files in `DATA/BOOT/` decide what runs:

| File | Content | Missing or unparseable |
|---|---|---|
| `BOOTSLOT.TXT` | `primary`, `fallback` or `stock` | `primary` |
| `BADBOOT.CNT` | decimal count of consecutive bad boots of the current slot | `0` |

`LAST.MD5` holds the `PAYLOAD.MD5` digest these two apply to.

**Rules, in order:**

1. **New payload:** if the card's `PAYLOAD.MD5` differs from `LAST.MD5`,
   store it in `LAST.MD5`, set `BOOTSLOT.TXT` to `primary` and
   `BADBOOT.CNT` to `0`, and boot normally.
2. **Too many bad boots:** if `BADBOOT.CNT` is `2` or more, move the slot
   down -- `primary` -> `fallback`, `fallback` -> `stock` -- and reset
   `BADBOOT.CNT` to `0`.
3. **`stock`:** boot stock. The slot stays `stock` until `PAYLOAD.MD5`
   changes (rule 1).
4. **Verification failure:** if the slot's payload fails verification (MD5,
   including a missing `.MD5` file, ELF sanity or target note), or
   `FALLBACK.ELF` is absent, move the slot
   down at once and reset `BADBOOT.CNT` to `0`; the next slot is tried in the
   same boot.
5. **Run:** increment `BADBOOT.CNT` *before* `execve()`ing the slot's run
   copy with `PRISM_SLOT` set to the slot.
6. **Success:** the payload reports success with `"$PRISM_CORE" bootlog ok`,
   which sets `BADBOOT.CNT` back to `0`. The same call is used in either
   slot; `BOOTSLOT.TXT` already records which one ran. The payload calls it
   before it starts loading mods; failures after that are the payload's own
   concern.

A boot that never reaches step 6 -- a crash, a hang, or the camera switched
off before the payload reports success -- leaves the counter raised. Two in a
row move the slot down; one good boot in between clears it.

A fallback boot is reported at runtime, not by moving files: prismloader sees
`PRISM_SLOT=fallback` and can show a warning. Which slot ran and why is also
recorded in `BOOT.LOG`.

**Cost on RO-SD devices.** There `DATA/` is on `/setting`, a NAND partition
mounted `sync`. Every normal boot writes `BADBOOT.CNT` twice (before the
payload runs and at `bootlog ok`) and empties and appends to `BOOT.LOG`.
These writes are small and accepted; any further per-boot write should be
weighed against them.

`FALLBACK.ELF` is put on the card by Mod Manager (the previous `PAYLOAD.ELF`,
`0_prismboot_files.md`), never by the core. The fallback is Mod Manager's
safety mechanism -- e.g. for beta versions and updates of the payload -- so
only a new `PAYLOAD.MD5` resets the slot and counter (rule 1). Replacing only
`FALLBACK.ELF` changes nothing until the next payload install.

## Reporting (`bootlog`)

The core empties `BOOT.LOG` once the card is ready (after the poll-wait, the
SD `BOOT.OFF` check and the `SAFEBOOT.OFF` check), so the log always covers
exactly one boot.
`PAYLOAD.ELF` reports through `PRISM_CORE` (`prismboot.sh`, passed via
environment) -- no separate utility:

- `"$PRISM_CORE" bootlog ok` -- success; resets `BADBOOT.CNT` to `0` and
  logs a line naming the slot (`PRISM_SLOT`). In the `force_payload` slot it
  only logs (to `DEVBOOT.LOG`).
- `"$PRISM_CORE" bootlog <key> <message>` -- appends a line to `BOOT.LOG`
  only, e.g. progress keys `payload_start`, `payload_verify_mods`,
  `payload_load_mods`. `ok` is the one reserved key.

`PAYLOAD.ELF` is free to do its own separate, more performant logging beyond
that.

## Verification

In order, stop at first failure. The MD5 check runs twice when a run copy is
refreshed: on the card's file before anything is copied, and on the run copy
in `/setting/prism/` afterwards. ELF sanity and the target note are checked
on the run copy.

1. **ELF sanity** -- `\x7fELF`, `ELFCLASS32`, `ELFDATA2LSB`, `EM_ARM`,
   `ET_EXEC`/`ET_DYN` (checked by the static C helper).
2. **Target note** -- the payload must list the device in its `PRISM` note
   (checked by the static C helper; format below).
3. **Integrity hash** -- MD5 of the run copy compared against the expected
   digest in the card's `PAYLOAD.MD5` (or `FALLBACK.MD5`).

### Target note format

The payload carries one ELF note in an allocated `SHT_NOTE` section
(`.note.prism`), which the linker places in a `PT_NOTE` program header. The
helper finds it through the program headers, not the section headers.

| Offset | Field | Size | Value |
|---|---|---|---|
| 0 | `namesz` | u32 | `6` (length of `"PRISM\0"`) |
| 4 | `descsz` | u32 | `8 + 26 × count` (unpadded descriptor size) |
| 8 | `type` | u32 | `1` (supported targets) |
| 12 | `name` | 8 bytes | `"PRISM\0"`, padded to a multiple of 4 |
| 20 | `version` | u16 | `1` |
| 22 | `count` | u16 | number of entries, `1`-`16` |
| 24 | `reserved` | u32 | `0` |
| 28 + 26×i | `model` | 16 bytes | Sony model code, e.g. `"ILCE-6000"`, NUL-padded |
| 44 + 26×i | `fw` | 10 bytes | firmware version string, e.g. `"3.21"`, NUL-padded |

All integers are little-endian. Each entry names one exact model + firmware
pair; a payload that supports several firmware versions or bodies lists each
one in its own entry (up to 16). A value that fills its whole field has no
NUL; the field width is its length limit. ELF pads the descriptor to a
multiple of 4 bytes in the file; `descsz` is the size before padding.

**Check:** exactly one note with name `PRISM` and type `1`; `version == 1`;
`1 <= count <= 16`; `descsz == 8 + 26 × count`; and one entry whose `model`
and `fw` equal `DEVICE.INI`'s `model` and `firmware`, compared over the full
field width. Anything else fails verification.

Declaring it in a payload (C):

```c
__attribute__((used, section(".note.prism"), aligned(4)))
static const struct {
    uint32_t namesz, descsz, type;
    char     name[8];
    uint16_t version, count;
    uint32_t reserved;
    struct { char model[16]; char fw[10]; } t[2];
} prism_note = { 6, 8 + 26 * 2, 1, "PRISM", 1, 2, 0,
                 { { "ILCE-6000", "3.20" }, { "ILCE-6000", "3.21" } } };
```

## Full per-boot sequence (`prismboot.sh`, invoked by the hook)

```
 1. NAND BOOT.OFF set?                          -> stop, boot stock.
    Read DEVICE.INI; missing/invalid?           -> stop, boot stock.
 2. Poll-wait for SD mount/device (up to 120 s).
    Unavailable or SD BOOT.OFF set?             -> stop, boot stock.
 3. SAFEBOOT.OFF set?
      yes -> empty DEVBOOT.LOG; PAYLOAD.ELF exists? mount tmpfs on
             /setting/prism/TMP/, copy it there,
             execve with PRISM_SLOT = force_payload (no other file writes).
             else stop, boot stock.
    Empty BOOT.LOG.
 4. PAYLOAD.MD5 != LAST.MD5?
      yes -> LAST.MD5 = PAYLOAD.MD5; BOOTSLOT = primary; BADBOOT = 0.
 5. BADBOOT >= 2?
      yes -> BOOTSLOT = next(BOOTSLOT); BADBOOT = 0.
             (primary -> fallback -> stock)
 6. BOOTSLOT == stock?                          -> stop, boot stock.
 7. Refresh + verify the slot's run copy (hash card ELF first, copy only
    if it matches).
      fail -> BOOTSLOT = next(BOOTSLOT); BADBOOT = 0; go to 6.
 8. BADBOOT += 1; execve(run copy), PRISM_SLOT = BOOTSLOT. Done.
    (The payload's "bootlog ok" sets BADBOOT = 0.)
```

## Division of responsibility

| prismboot | prismloader (`PAYLOAD.ELF`) |
|---|---|
| Hook (async entry point, `LD_PRELOAD` hygiene) | Menu-hook installation |
| Escape hatches, `BOOTSLOT.TXT` / `BADBOOT.CNT`, run copies in `/setting/prism/` | Safe-mode enforcement; fallback warning (`PRISM_SLOT=fallback`) |
| `PAYLOAD.ELF`/`FALLBACK.ELF` verification | Mod and app scanning, lifecycle, `DATA/CONF/` |
| `bootlog` subcommand + env handoff (`PRISM_*`) | Calls `"$PRISM_CORE" bootlog ok`; own logging beyond that |

## Entry point (device-specific)

- **a6400**: a preload `.so` via `/etc/ld.so.preload`, modeled on Mod Loader
  v2's `mlv2_sd_boot_hook.so` (proven on hardware): self-filters on
  `/proc/self/exe` + `getuid()==0` and double-forks an async worker. Uses the
  RO-SD profile (read-only mount of `/dev/mmca1` + `/setting/prism/DATA/`).
- **a6000**: an `LD_PRELOAD` line in `/setting/env.txt` (read by the stock
  initrd, inherited by the camera stack) pointing at a NAND-resident preload
  `.so` that self-filters on `/proc/self/exe == /usr/bin/im.elf`, clears
  `LD_PRELOAD` for children, and double-forks once. Because `im.elf` can
  start before `FuFsys` finishes mounting `/android/mnt/sdcard`, the core
  poll-waits before reading the card. (*TODO: link the a6000
  `/setting/env.txt` emulator write-up / evidence record once merged.*)

Each entry point must also state how it starts the core at most once per
power cycle (Hook and core, above). Neither entry above has settled this
yet.

Future devices should re-evaluate rather than assume either transfers.
