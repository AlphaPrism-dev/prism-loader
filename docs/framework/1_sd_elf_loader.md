# SD ELF Loader spec

See `0_sd_layout.md` for file layout and SD access profiles. This covers the
loader's behavior. It knows nothing about mods -- it verifies and runs an ELF
(`payload.elf`); what that ELF happens to do (load `.mod` files) is its own
business, covered in `2_sd_layout_mods.md`.

## Role

The permanent cold-boot stage (Mod Manager -> SD ELF Loader -> `payload.elf`
-> `.mod`). Installed as a lasting NAND change, so it does as little as
possible:

- decide whether to run `payload.elf` at all;
- enforce the escape hatches and `boot_last` bookkeeping;
- stage `payload.elf` to `tmpfs` and verify it (ELF sanity + device/fw tag +
  SHA-256 digest) before running it, falling back to `.bak`;
- nothing else -- menus, mod scanning, config, `boot_safemode` are
  `payload.elf`'s job.

Same shape as the working ILCE-6400 `mlv2` SD-boot system
(`tools/native_camera/mlv2/sd_boot_hook.c`, `sd_boot.sh`, `mlv2_guard.c`).

## Hook and core

- **Hook** -- device-specific, NAND-resident, at whatever location is
  natural for that device (`/etc/ld.so.preload` on a6400, an `LD_PRELOAD`
  line in `/setting/env.txt` on a6000). It runs **asynchronously**
  (double-fork + `setsid()` + close fds `> 2`, matching
  `tools/native_camera/mlv2/sd_boot_hook.c`) so it never blocks `im.elf`
  startup or leaves zombies. `LD_PRELOAD`-based hooks must also unset or
  strip themselves from `LD_PRELOAD` before `execve()`ing the core so child
  processes do not re-enter the hook.
- **Core** (`sd_elf_loader_core.sh` + a tiny static C helper for ELF/note
  parsing) -- orchestration in `sd_elf_loader_core.sh`, meant to be shared
  across devices (unproven until a second device is ported). Binary ELF
  header and `PT_NOTE` inspection should be handled by the small static C
  helper rather than pure BusyBox shell byte-slicing. Installed on NAND by
  Mod Manager alongside the hook and device identity.
- **Environment handoff to `payload.elf`** -- rather than requiring the core
  to live at the exact same absolute NAND path across every camera's
  partition layout, the core exports `SBOOT_CORE` (path to
  `sd_elf_loader_core.sh`), `SBOOT_DEVICE`, `SBOOT_SD_MODE` (`rw` or `ro`),
  `SBOOT_SD_ROOT`, `SBOOT_STATE_DIR`, and `SBOOT_SLOT` (`primary` or `bak`)
  when `execve()`ing the staged `payload.elf`.

## Device identity

Burned into the hook (or a config file next to it) by **Mod Manager** at
install time, passed to the core, and checked against `payload.elf`'s own
ELF-note tag. No live cross-check against the camera's own firmware record --
trust is Mod Manager's install plus the payload header matching, nothing more.

## Escape hatches

| Flag | Where | Set/cleared by |
|---|---|---|
| `sd_boot_disable` | camera NAND, next to the hook | out-of-band device access only |
| `boot_disable` | `SD/PRIVATE/SBOOT/boot/boot_disable` | any card reader |

Both checked by the core first, before anything else (with `sd_boot_disable`
checked before waiting on or reading the SD card). Either one set: do
nothing, camera boots stock. Neither is ever set automatically by the core --
only deliberate human action. A missing or unreadable SD card after the
bounded mount/device poll-wait is handled the same way (nothing to load, not
logged as a failure).

**Recovery and lockout behavior:** if both `payload.elf` and `payload.bak.elf`
fail verification (or `.bak` is absent), the loader records
`err_invalid_payload` (tied to the failed payload's SHA-256) and boots stock
cleanly on subsequent boots without touching the escape hatches. As soon as a
verifiably new `payload.elf` (different SHA-256) is placed on the card, or a
human clears `boot_last`, the loader automatically retries with a fresh slate.

## Storage profile, poll-wait, and `tmpfs` staging

1. **Bounded poll-wait:** `im.elf` can start before the SD card is mounted or
   `/dev/mmca1` is ready. The core polls with a bounded timeout (e.g. up to
   10-30 s, exiting cleanly to stock boot on timeout).
2. **State directory (`SBOOT_STATE_DIR`):**
   - On **POSIX-RW SD** devices (`SBOOT_SD_MODE=rw`): `boot_last`,
     `boot_last_payload_hash`, and `boot_log` live in
     `SD/PRIVATE/SBOOT/boot/`.
   - On **RO-raw SD** devices (`SBOOT_SD_MODE=ro`): `SD/PRIVATE/SBOOT/` is
     read via a bounded raw FAT32/exFAT reader (`card_read.c` on
     `/dev/mmca1`); `boot_last` and `boot_last_payload_hash` live in a
     camera-local persistent directory (e.g. `/setting/sboot/`), and
     `boot_log` lives in `tmpfs` (e.g. `/tmp_bt/sboot/boot_log`).
3. **`tmpfs` staging:** before verifying or executing `payload.elf` (or
   `payload.bak.elf`), the core copies it (and its `.sha256` file) into a
   private `tmpfs` staging directory (e.g. `/tmp/sboot/` or `/tmp_bt/sboot/`,
   remounting `/tmp_bt` larger if needed as `sd_boot.sh` does), sets
   `chmod 700`, verifies the **staged** file (preventing TOCTOU and avoiding
   `FuFsys` non-executable mounts or hot-unplug crashes), and runs `execve()`
   on the staged binary.

## `boot_unverified_elf`

Dev/emulator-only bypass -- **must be disabled/excluded in production NAND
installs**. Checked right after the escape hatches and SD readiness. If
enabled in a dev build: skip all `payload.elf` verification and all `boot_last`
bookkeeping, stage `payload.elf` to `tmpfs` (`chmod 700`), and `execve()` it
directly if it exists (else boot stock).

## Promoting `.bak`

At the start of every boot on **RW-SD** devices, before the hash check: if
`payload.elf` is missing and `payload.bak.elf` exists, only copy `.bak` ->
`payload.elf` (along with `.bak.elf.sha256` -> `payload.elf.sha256`) if
`boot_last` is **not** `err_invalid_payload` for `.bak`'s SHA-256. That way a
failed `.bak` does not re-promote and loop on the next boot, while a valid
`.bak` gets promoted and receives a clean `boot_last` slate from the hash
check. (On RO-SD devices, `.bak` is staged directly without modifying the card.)

## `payload.elf` hash check

Compute the SHA-256 of `payload.elf` and compare it to the primary hash in
`boot_last_payload_hash`. Mismatch -> reset `boot_last` to a clean state and
store the new hash. A different payload always gets a fresh set of attempts.

## `boot_last` state machine

| State | Written by |
|---|---|
| `ok` | `payload.elf` -- resets the count, stored bare |
| `payload_verify` | core |
| `payload_exec` | core |
| `err_invalid_payload` | core |
| `payload_start` | `payload.elf` |
| `payload_verify_mods` | `payload.elf` |
| `payload_load_mods` | `payload.elf` |

Every state but `ok` is `"<count> <state>"`; `count` = consecutive non-`ok`
boots, updated once per boot (`1` on the first attempt after `ok`/missing/reset,
incrementing by `1` on each subsequent non-`ok` boot). Which file
(`payload.elf` vs `.bak`) actually ran is recorded in `boot_log`, not here.

**Per boot:**
- Inherited `err_invalid_payload` (for the current primary/bak hash pair) ->
  boot stock immediately.
- `count > 3` (after 3 consecutive failed boots of `payload.elf`) -> skip
  straight to `.bak` fallback.
- Otherwise stage + verify `payload.elf`: pass -> `execve()` staged binary;
  fail -> fall back to `.bak` immediately, regardless of count.

**`.bak` fallback (verify-before-quarantine):**
1. Check that `payload.bak.elf` exists. If not -> write `err_invalid_payload`
   (storing the failed primary hash), boot stock.
2. Stage and verify `payload.bak.elf` **first**.
   - **Pass:** on RW-SD devices, quarantine the broken `payload.elf` by
     renaming it to `payload.bad.N.elf` (next unused index; oldest pruned once
     3 exist); on RO-SD devices, leave the card untouched and record the failed
     primary hash. Write `payload_exec` and `execve()` the staged `.bak`.
   - **Fail:** do **not** rename `payload.elf` (avoiding a destructive
     quarantine loop on next boot). Write `err_invalid_payload` (recording both
     primary and `.bak` hashes) and boot stock. Never touches the escape
     hatches.

`payload.bak.elf` is refreshed by the auto-updater, not by the core.

## Marking state

`payload.elf` writes its own states and ad-hoc log lines through `SBOOT_CORE`
(`sd_elf_loader_core.sh`, passed via environment) -- no separate utility:

- `"$SBOOT_CORE" mark state <key> [<message>]` writes one of the fixed
  `boot_last` states to `SBOOT_STATE_DIR` and appends a line to `boot_log`.
- `"$SBOOT_CORE" mark log <key> <message>` writes only to `boot_log`, never
  touching `boot_last`.

`payload.elf` is free to do its own separate, more performant logging beyond
that.

## Verification

In order, on the **staged** `tmpfs` copy, stop at first failure:

1. **ELF sanity** -- `\x7fELF`, `ELFCLASS32`, `ELFDATA2LSB`, `EM_ARM`,
   `ET_EXEC`/`ET_DYN` (checked by the static C helper).
2. **Device/firmware tag** -- an ELF `PT_NOTE` checked against the identity
   the hook passed in (checked by the static C helper).
3. **Integrity hash** -- `sha256sum` over the staged payload contents compared
   against the expected digest in `payload.elf.sha256` (or
   `payload.bak.elf.sha256`).

## Full per-boot sequence (`sd_elf_loader_core.sh`, invoked by the hook)

```
 1. sd_boot_disable set?                        -> stop, boot stock.
 2. Poll-wait for SD mount/device (bounded).
    Unavailable or boot_disable set?            -> stop, boot stock.
 3. Dev-only boot_unverified_elf set?
      yes -> payload.elf exists? stage to tmpfs, chmod 700, execve.
             else stop, boot stock.
 4. RW-SD only: payload.elf missing, payload.bak.elf present, and
    !(boot_last == err_invalid_payload && bak_hash matches)?
      yes -> copy bak + bak.sha256 -> payload.elf + payload.elf.sha256.
 5. payload.elf (and .bak) both absent?         -> stop, boot stock.
 6. Hash payload.elf vs boot_last_payload_hash; mismatch -> reset boot_last, store hash.
 7. Read boot_last; count = 1 (missing/"ok"/reset) or previous+1.
 8. inherited == err_invalid_payload -> stop, boot stock.
    count > 3                        -> go to 10.
 9. write payload_verify; stage + verify payload.elf.
      pass -> write payload_exec; execve(staged). Done.
      fail -> go to 10.
10. payload.bak.elf exists?
      no  -> write err_invalid_payload, stop, boot stock.
      yes -> write payload_verify; stage + verify payload.bak.elf.
               pass -> (RW-SD: rename elf -> payload.bad.N.elf, prune >3);
                       write payload_exec; execve(staged bak). Done.
               fail -> write err_invalid_payload (store primary+bak hashes),
                       stop, boot stock.
```

## Division of responsibility

| SD ELF Loader | `payload.elf` |
|---|---|
| Hook (async entry point, `LD_PRELOAD` hygiene) | Menu-hook installation |
| Escape hatches, `boot_last`/hash bookkeeping, `tmpfs` staging | `boot_safemode` enforcement |
| `payload.elf`/`.bak` verification and fallback | Mod scanning, lifecycle, `config/` |
| `mark` subcommand + env handoff (`SBOOT_*`) | Calls `"$SBOOT_CORE" mark` for its states; own logging beyond that |

## Entry point (device-specific)

- **a6400**: `mlv2_sd_boot_hook.so` via `/etc/ld.so.preload`, self-filters
  on `/proc/self/exe` + `getuid()==0`, double-forks async worker. Proven on
  hardware. Uses the RO-raw SD profile (`/dev/mmca1` + local state dir).
- **a6000**: an `LD_PRELOAD` line in `/setting/env.txt` (read by the stock
  initrd, inherited by the camera stack) pointing at a NAND-resident preload
  `.so` that self-filters on `/proc/self/exe == /usr/bin/im.elf`, clears
  `LD_PRELOAD` for children, and double-forks once. Because `im.elf` can
  start before `FuFsys` finishes mounting `/android/mnt/sdcard`, the core
  poll-waits with a bounded timeout before reading the card, and stages the
  binary to `/tmp` before `execve()`. Supersedes the earlier
  `/usr/bin/s_start_android.sh` idea -- `/usr` is a read-only LZPT partition
  with no runtime write path. (*TODO: link the a6000 `/setting/env.txt`
  emulator write-up / evidence record once merged.*)

Future devices should re-evaluate rather than assume either transfers.
