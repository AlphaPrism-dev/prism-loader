# SD autostart on the ILCE-6400 with FW 2.00 (8.2.6.0)

With the USB debugger already installed, the camera can load Mod Loader v2 from `MLV2.TAR` on the SD card at every cold start.

A cold start here means a battery pull. A power-switch cycle keeps the running system, so it starts nothing new.

## Build

```sh
MLV2_ILCE6400_FORM=joint \
MLV2_COMPACT_LIBC=/path/to/libc-2.11.2.so \
MLV2_MODS_ROOT=/path/to/prism-mods/mods \
MLV2_WIFISYNC_MOD=/path/to/prism-mods/mods/wifisync/WiFiSync.mod \
bash tools/native_camera/mlv2/build_wsl.sh NEW_DIR --target ilce_6400
```

You need `arm-linux-gnueabi-gcc`, Python 3 and a prism-mods checkout. `libc-2.11.2.so` and the `ld-linux.so.3` beside it come from `/lib` in your own camera's `nflasha7`. The build checks both by SHA-256 and stops before any output if either is missing or different. Neither file belongs in this repository.

The output is `card/MLV2.TAR` for the card, and in `companion/` the preload hook, the worker `mlv2_sd_boot.sh` and the card reader for `/setting`.

`MLV2.TAR` holds `guard`, `mlv2.req`, `core.bin`, `MenuTouchFull.mod`, `ModsTabIcon.rle` and `WiFiSync.mod`. The packager sets the auto-on flag in its copy of WiFiSync, so the core switches that mod ON the first time MENU is opened after a cold start. The source file is not changed.

Put your own `wifisync.cfg` in `mods/` on the card before the first start. Auto-on means that opening MENU also starts Wi-Fi. Without that file WiFiSync opens an access point with a published password, so anyone nearby can fetch photos.

The worker unpacks the archive in `/tmp_bt`. In the emulator the firmware mounts that at 1 MiB; nobody has read its size on a camera. The 620 KB static guard does not fit, so this form takes only the small guard (about 13 KB), and the packager refuses an archive whose peak use is over 1 MiB.

An `ilce_6400` build without `MLV2_ILCE6400_FORM=joint` is refused before it makes any output. It would pack the static guard, and this worker does not enlarge `/tmp_bt` as the older `sd_boot.sh` did. For the loader alone, without an SD package, set `CI_SKIP_SYSROOT=1`. Builds for other bodies are not affected.

## What happens at a cold start

1. The camera's loader reads `/etc/ld.so.preload` and loads the hook into every program. The hook starts the worker only inside `/setting/a6400_usb_debugd.elf`, only as root, and only when the lookup of `/setting/disable_sd_boot` returns `-ENOENT`. If the marker is there, or the lookup fails in any other way, nothing starts.
2. The worker waits for the card and for `im.elf`, checks the archive's digest, unpacks it and runs `guard check`.
3. It counts a strike, then runs `guard install`.
4. It waits 60 s once. If the same `im.elf` (PID and start time) is still running, it clears the strike. Then it exits.

Nothing reads the card or polls `/proc` after a good install. The mods stay ON without the worker, because the core looks only for `sd-managed` and `sd-disabled` in `/tmp_bt/mlv2`. A card that is pulled or swapped while the camera is on is not noticed until the next cold start.

The guard can fail to attach to a thread that ends at that moment. If it wrote nothing and let every thread go, the worker waits 1 s, checks that the card and the same `im.elf` are still there, and runs the guard once more. That second run adds no strike.

## Strikes and the boot log

The worker writes two files in `/setting`, each replaced through a `.tmp` file.

`mlv2_sd_strikes` is the number of starts that got as far as the guard install and did not stay up 60 s. At 2 the worker stops before the install, so an unattended restart loop ends after two tries. A missing file counts as 0. A file that cannot be read, or holds anything but a number from 0 to 99, also stops the install. To recover, fix the cause and write `0` to the file. Taking the card out does not reset it.

The counter cannot see every failure. If the UI freezes while `im.elf` stays alive, the strike is still cleared after 60 s. A failure before step 3 adds no strike.

`mlv2_sd_boot.log` gets one `<boot id> <OUTCOME>` line per event and survives a battery pull. A good start is `MLV2_SD_INSTALLED` and then `MLV2_SD_STRIKES_CLEARED`. At 8 KiB the worker cuts the log to its newest 4 KiB.

## Camera results

One ILCE-6400 on FW 2.00, December 2026. Each row is a number of cold starts.

| Worker                                                                      | Starts | UI froze |
| --------------------------------------------------------------------------- | ------ | -------- |
| Guard install, then a loop that checked the card and read `/proc` every 2 s | 2      | 2        |
| Guard stop and resume only, no patches, no endless loop                     | 2      | 0        |
| Guard install, mods left off, then exit                                     | 2      | 0        |
| Guard install, mods left on, one 60 s wait, then exit (this worker)         | 3      | 0        |

This points at the loop, but does not prove it, and three good starts are not proof either.

Those three starts ran the same worker code, hook, reader and small guard as this branch builds. The core, MenuTouchFull and WiFiSync in their archive came from prism-research and are not the ones this build packs, so an archive built from this branch has not yet run on a camera.

## Tests

The tests run on the host. They start the real worker script against fake camera folders.

```sh
python -m unittest \
  tools.native_camera.mlv2.test_mlv2_sd_boot_ilce6400_worker \
  tools.native_camera.mlv2.test_mlv2_sd_boot_hook \
  tools.native_camera.mlv2.test_mlv2_sd_package_ilce6400
```

`JointBuildTests` also runs the real build. It is skipped unless the ARM compiler and the inputs above are there.
