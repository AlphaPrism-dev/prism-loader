"""Multi-body fast resilient RAM-only uploader & hot-reloader for Sony BIONZ X (MSC -> 054C:0336).

Generalizes flash_a7c_fast.py across BIONZ X bodies (a7c_203, a7c, ilce_7m3, ilce_6400, ilce_6400a,
ilce_7rm4, ilce_7rm4a, a6100, zv_e10, ilce_7rm3a) while preserving every hardened single-session reliability
and safety invariant:
- Separate child process (--enter-only) for MSC -> 054C:0336 so 054C:0336 opens in a clean libusb context.
- Linux kernel usb-storage driver detach before claiming MSC/Senser interfaces.
- 48 KiB chunks + gzip compression ON by default (--no-gzip to disable) + same-session clear_halt retry.
- Readback-verified chunk resume keyed by (launcher pid, tar sha256).
- SMOD_V2_FLAG_AUTO_ON (0x08) RAM-buffer patch on upload (opt-out --no-auto-on).
- RAM-only hot-reload (--push-mod <path>) and optional Wi-Fi TCP push (--wifi <ip[:port]>).
- Live-camera core capability gate before every push: TGT1/EXC1 mods need a core with
  `oril_id`; mods whose TGT1 entries carry ORIL +0x48 aux words need an aux-capable core
  (`tgt_aux_nomatch` marker). --core-bin checks a local core offline (Wi-Fi); --upgrade-core
  uploads a verified replacement core.bin through the watcher protocol (current ram_launch
  watchers accept a `core.bin` payload; older stages answer PUSH_ERR and surface that).
- Cross-host fast-dev loop: --watch rebuilds (tools.build_mod, when the mod dir has a
  targets.json) -> verifies -> pushes -> pulls mod_loader/film_sim_live logs, on Windows
  (via WSL for builds), macOS, and Linux. USB setup hints are platform-specific.
"""
import argparse
import gzip
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import types
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True)

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / ".cache/Sony-PMCA-RE"))
sys.modules["pmca.apk"] = types.ModuleType("pmca.apk")

from src.a6400.mod_manager.tools_bundle import configure_libusb_backend  # noqa: E402

configure_libusb_backend()

try:
    import usb.core  # noqa: E402
    import usb.util  # noqa: E402
    from pmca.usb.driver.generic import GenericUsbDriver, MscBbbDriver  # noqa: E402
    from pmca.usb.driver.generic.libusb import UsbBackend  # noqa: E402
    from pmca.usb.sony import SonySenserAuthDevice, SonySenserDevice  # noqa: E402
except ImportError:
    usb = None  # type: ignore[assignment]
    GenericUsbDriver = None  # type: ignore[assignment,misc]
    MscBbbDriver = None  # type: ignore[assignment,misc]
    UsbBackend = None  # type: ignore[assignment,misc]
    SonySenserAuthDevice = None  # type: ignore[assignment,misc]
    SonySenserDevice = None  # type: ignore[assignment,misc]

CHUNK_SZ = 16000


@dataclass(frozen=True)
class TargetFlashConfig:
    target_id: str
    msc_pid: int | None
    pc_remote_pid: int | None
    stage_dir: Path
    default_mod: Path
    usb_switch_bin: Path | None


_TARGET_ALIASES = {
    "a6400": "ilce_6400",
    "a6400a": "ilce_6400a",
    "ilce_6100": "a6100",
    "ilce_7c": "a7c",
    "ilce_7c_203": "a7c_203",
    "a7m3": "ilce_7m3",
    "a7m3_404": "ilce_7m3",
    "a7iii": "ilce_7m3",
    "a7rm4": "ilce_7rm4",
    "a7r4": "ilce_7rm4",
    "a7rm4a": "ilce_7rm4a",
    "a7rm3a": "ilce_7rm3a",
    "zve10": "zv_e10",
    "zv-e10": "zv_e10",
}

_MOD_PATHS = {
    "a7c_203": ROOT / "mods/ilce_7c_203/FilmSimulations.mod",
    "a7c": ROOT / "mods/focus_bracket_a7c/FocusBracket.mod",
    "ilce_7m3": ROOT / "mods/ilce_7m3/FilmSimulations.mod",
    "ilce_6400": ROOT / "mods/film_sims/FilmSimulations.mod",
    "ilce_6400a": ROOT / "mods/ilce_6400a/MenuTouchFull.mod",
    "a6100": ROOT / "mods/ilce_6100/PhotonBin6MP.mod",
}

_STAGE_DIRS = {
    "a7c_203": ROOT / "artifacts/tests/a7c_203_stage_a_filmsim",
    "a7c": ROOT / "artifacts/tests/a7c_stage_a_filmsim",
    "ilce_7m3": ROOT / "artifacts/tests/ilce_7m3_stage_a_filmsim",
    "ilce_6400": ROOT / "artifacts/tests/ilce_6400_stage_a_filmsim",
    "ilce_6400a": ROOT / "artifacts/tests/ilce_6400a_stage_a_filmsim",
    "ilce_7rm4": ROOT / "artifacts/tests/ilce_7rm4_stage_a_filmsim",
    "ilce_7rm4a": ROOT / "artifacts/tests/ilce_7rm4a_stage_a_filmsim",
    "a6100": ROOT / "artifacts/tests/a6100_stage_a_filmsim",
    "zv_e10": ROOT / "artifacts/tests/zv_e10_stage_a_filmsim",
    "ilce_7rm3a": ROOT / "artifacts/tests/ilce_7rm3a_stage_a_filmsim",
}

_USB_SWITCH_BINS = {
    "a7c_203": ROOT / "artifacts/tests/usb_pc_remote_a7c_203/usb_pc_remote_arm",
    "ilce_7m3": ROOT / "artifacts/tests/usb_pc_remote_ilce_7m3/usb_pc_remote_arm",
    "ilce_6400": ROOT / "artifacts/tests/usb_pc_remote_a6400/usb_pc_remote_arm",
}


def _profile_pid(profile_id: str, key: str) -> int | None:
    try:
        from src.a6400.targets import get_profile

        prof = get_profile(profile_id)
        entry = prof.usb.pids.get(key)
        return entry.value if entry is not None else None
    except Exception:
        return None


def resolve_flash_config(target: str = "a7c_203") -> TargetFlashConfig:
    """Resolve MSC/PC-Remote PIDs, stage dir, default mod, and switch helper for a body."""
    tid = _TARGET_ALIASES.get(target.lower(), target.lower())
    profile_id = {
        "a7c_203": "ilce_7c",
        "a7c": "ilce_7c",
        "a6100": "ilce_6100",
        "ilce_7rm3a": "ilce_7m3",
    }.get(tid, tid)
    msc_pid = _profile_pid(profile_id, "mass_storage") or _profile_pid(profile_id, "stock_0ca8")
    if msc_pid is None and tid == "ilce_7rm4":
        msc_pid = 0x0CCA
    if msc_pid is None and tid == "ilce_7rm4a":
        msc_pid = 0x0D9D
    pc_pid = _profile_pid(profile_id, "pc_remote")
    stage_dir = _STAGE_DIRS.get(tid, ROOT / f"artifacts/tests/{tid}_stage_a_filmsim")
    default_mod = _MOD_PATHS.get(tid, ROOT / "mods/film_sims/FilmSimulations.mod")
    switch_bin = _USB_SWITCH_BINS.get(tid)
    return TargetFlashConfig(
        target_id=tid,
        msc_pid=msc_pid,
        pc_remote_pid=pc_pid,
        stage_dir=stage_dir,
        default_mod=default_mod,
        usb_switch_bin=switch_bin,
    )


DEFAULT_CFG = resolve_flash_config("a7c_203")
STAGE_DIR = DEFAULT_CFG.stage_dir
PROGRESS_FILE = STAGE_DIR / "flash_progress.json"
DEFAULT_MOD = DEFAULT_CFG.default_mod
USB_SWITCH_BIN = DEFAULT_CFG.usb_switch_bin or (ROOT / "artifacts/tests/usb_pc_remote_a7c_203/usb_pc_remote_arm")
KNOWN_MSC_PIDS = (0x0D29, 0x0C02, 0x0CA8, 0x0F0F, 0x0CCA, 0x0D9D)
KNOWN_PC_REMOTE_PIDS = (0x0D2B, 0x0CAA, 0x0D9F, 0x0C34)


def usb_platform_hint() -> str:
    """One exact remediation line for 'camera not found' on this host platform."""
    if sys.platform.startswith("linux"):
        return ("Linux: check udev permissions for USB 054C devices (user in the plugdev "
                "group or a 054C udev rule), then re-run; WSL users: use usbipd-win to attach "
                "the camera to the distro (see docs/HOST_SWITCHING.md).")
    if sys.platform == "darwin":
        return ("macOS: install libusb (brew install libusb) for the venv python, keep the "
                "camera in USB mass-storage/PC-Remote mode, and re-run; no kernel-driver "
                "detach exists on macOS (libusb claims the interface directly).")
    return ("Windows: install WinUSB for the 054C interfaces via the Mod Manager/Zadig flow "
            "(see docs/MOD_MANAGER_GUI.md), then re-run.")


def _detach_linux_driver(dev) -> None:
    # Linux needs the kernel usb-storage driver detached before libusb can claim the
    # interface; on macOS there is no detach step (guarded no-op there in practice).
    if not (sys.platform.startswith("linux") or sys.platform == "darwin"):
        return
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except Exception:
        pass


def _find_msc_device(msc_pid: int | None):
    if msc_pid is not None:
        return usb.core.find(idVendor=0x054C, idProduct=msc_pid)
    for pid in KNOWN_MSC_PIDS:
        d = usb.core.find(idVendor=0x054C, idProduct=pid)
        if d is not None:
            return d
    return None


@contextmanager
def temporary_msc_winusb_swap(
    msc_pid: int | None,
    *,
    data_dir: Path | None = None,
    enabled: bool = True,
    broker_factory=None,
    usb_driver_mod=None,
    senser_present_fn=None,
):
    """Temporarily bind WinUSB to a USBSTOR Sony MSC device for Senser entry, then restore USBSTOR.

    No-op (zero UAC prompts) when ``enabled=False``, on non-Windows hosts, when ``054C:0336`` is
    already connected, or when the MSC device is already bound to WinUSB/libusbK.
    """
    state: dict[str, object] = {"swapped": [], "restored": []}
    if not enabled or (os.name != "nt" and usb_driver_mod is None):
        yield state
        return

    already_senser = (
        senser_present_fn()
        if senser_present_fn is not None
        else (usb is not None and usb.core.find(idVendor=0x054C, idProduct=0x0336) is not None)
    )
    if already_senser:
        state["reason"] = "senser_already_present"
        yield state
        return

    if usb_driver_mod is None:
        from src.a6400.mod_manager import driver_broker, usb_driver as ud
    else:
        from src.a6400.mod_manager import driver_broker
        ud = usb_driver_mod

    records = ud.scan_sony_usb()
    target_pids = {int(msc_pid)} if msc_pid is not None else set(KNOWN_MSC_PIDS)
    swap_pids = sorted(
        {
            int(c["pid"])
            for c in (ud.classify_device(r) for r in records)
            if int(c["pid"]) in target_pids
            and c["role"] == "mass_storage"
            and c["needs_driver"]
            and c["eligible"]
        }
    )
    if not swap_pids:
        state["reason"] = "no_usbstor_msc"
        yield state
        return

    helper = ud.helper_status()
    if not helper.get("verified"):
        pids_str = ", ".join(f"054C:{p:04X}" for p in swap_pids)
        print(
            f"[driver-swap] {pids_str} is on Windows USBSTOR, and bundled_tools/libwdi/wdi-simple.exe "
            f"is unavailable ({helper.get('detail')}); skipping automatic swap."
        )
        state["error"] = helper.get("detail")
        yield state
        return

    swap_data_dir = Path(data_dir) if data_dir is not None else (ROOT / "artifacts" / "mod-manager" / "flash-driver-swap")
    swap_data_dir.mkdir(parents=True, exist_ok=True)
    broker = (broker_factory or driver_broker.BrokerClient)(swap_data_dir)
    bound: list[int] = []
    try:
        try:
            for pid in swap_pids:
                broker.call("bind", pid=pid)
                bound.append(pid)
                state["swapped"] = list(bound)
                print(f"[driver-swap] Temporarily bound WinUSB to 054C:{pid:04X} (will restore USBSTOR automatically)...")
        except driver_broker.BrokerUnavailable as exc:
            print(f"[driver-swap] Elevated driver broker unavailable ({exc}); continuing without swap.")
            state["error"] = str(exc)
            yield state
            return
        except Exception:
            for pid in bound:
                try:
                    broker.call("restore", pid=pid)
                    state["restored"] = [*state["restored"], pid]  # type: ignore[misc]
                except Exception as rest_exc:
                    state["restore_error"] = f"{type(rest_exc).__name__}: {rest_exc}"
            raise

        try:
            yield state
        finally:
            for pid in bound:
                try:
                    broker.call("restore", pid=pid)
                    state["restored"] = [*state["restored"], pid]  # type: ignore[misc]
                    print(f"[driver-swap] Restored Windows USBSTOR driver on 054C:{pid:04X}.")
                except Exception as rest_exc:
                    state["restore_error"] = f"{type(rest_exc).__name__}: {rest_exc}"
                    print(f"[driver-swap] WARNING: failed to restore USBSTOR on 054C:{pid:04X}: {rest_exc}")
    finally:
        broker.close()


def enter_senser_child(msc_pid: int | None = None) -> None:
    for _ in range(30):
        if usb.core.find(idVendor=0x054C, idProduct=0x0336) is None:
            break
        time.sleep(0.3)
    udev = None
    for _ in range(200):
        udev = _find_msc_device(msc_pid)
        if udev is not None:
            break
        time.sleep(0.3)
    if udev is None:
        pid_desc = f"0x{msc_pid:04X}" if msc_pid is not None else "known MSC"
        raise RuntimeError(f"NO_MSC ({pid_desc}). {usb_platform_hint()}")
    found_pid = getattr(udev, "idProduct", msc_pid or 0)
    _detach_linux_driver(udev)
    time.sleep(0.5)
    for attempt in range(2):
        try:
            if attempt > 0:
                try:
                    usb.util.claim_interface(udev, 0)
                    udev.clear_halt(0x81)
                    udev.clear_halt(0x02)
                except Exception:
                    pass
            drv = MscBbbDriver(UsbBackend(udev))
            auth = SonySenserAuthDevice(drv)
            auth.start()
            auth.authenticate()
            print(f"054C:{found_pid:04X} authenticated -> switching to 054C:0336")
            return
        except Exception as e:
            if attempt == 1:
                raise
            print(f"   [enter retry after: {e}]")
            time.sleep(0.5)


if "--enter-only" in sys.argv:
    _msc_pid = None
    if "--msc-pid" in sys.argv:
        _idx = sys.argv.index("--msc-pid")
        if _idx + 1 < len(sys.argv):
            _msc_pid = int(sys.argv[_idx + 1], 0)
    enter_senser_child(_msc_pid)
    sys.exit(0)


class SenserSession:
    def __init__(self, msc_pid: int | None = None) -> None:
        self.msc_pid = msc_pid
        self.dev = None
        self.sdev = None
        self.auth = None
        self.connect()

    def connect(self) -> None:
        for attempt in range(3):
            try:
                already_0336 = usb.core.find(idVendor=0x054C, idProduct=0x0336) is not None
                if not already_0336:
                    cmd = [sys.executable, __file__, "--enter-only"]
                    if self.msc_pid is not None:
                        cmd.extend(["--msc-pid", f"0x{self.msc_pid:04X}"])
                    subprocess.run(cmd, check=True)
                    time.sleep(0.4)
                dev = None
                for _ in range(60):
                    dev = usb.core.find(idVendor=0x054C, idProduct=0x0336)
                    if dev is not None:
                        break
                    time.sleep(0.25)
                if dev is None:
                    raise RuntimeError(f"NO_0336. {usb_platform_hint()}")
                if not already_0336:
                    time.sleep(0.6)
                _detach_linux_driver(dev)
                self.dev = dev
                drv = GenericUsbDriver(UsbBackend(dev))
                self.auth = SonySenserAuthDevice(drv)
                self.sdev = SonySenserDevice(drv)
                if already_0336:
                    try:
                        self.jiritsu(0x02, b"\x00\x00")
                        return
                    except Exception:
                        self.clear_pipes()
                for auth_try in range(3):
                    try:
                        self.auth.start()
                        self.auth.authenticate()
                        self.jiritsu(0x02, b"\x00\x00")
                        return
                    except Exception:
                        if auth_try == 2:
                            raise
                        self.clear_pipes()
                        time.sleep(0.4)
                return
            except Exception as e:
                if attempt == 2:
                    raise
                print(f"   [connect retry {attempt+1}: {e}]")
                self.close()
                time.sleep(2.5)

    def clear_pipes(self) -> None:
        if self.dev is None:
            return
        for ep in (0x81, 0x02, 0x82, 0x01):
            try:
                self.dev.clear_halt(ep)
            except Exception:
                pass
        time.sleep(0.25)

    def close(self) -> None:
        if self.sdev is not None:
            try:
                self.jiritsu(0x02, b"\x00\x01", check=False)
            except Exception:
                pass
        if self.auth is not None:
            try:
                self.auth.stop()
            except Exception:
                pass
        if self.dev is not None:
            try:
                usb.util.dispose_resources(self.dev)
            except Exception:
                pass
        self.dev = None
        self.sdev = None
        self.auth = None

    def reconnect(self) -> None:
        print("   [reconnecting 054C:0336...]")
        self.close()
        time.sleep(0.8)
        self.connect()

    def jiritsu(self, cmd: int, body: bytes, check: bool = True) -> tuple[int, bytes]:
        time.sleep(0.05)
        res, data = self.sdev.sendSenserPacket(0x40, struct.pack("<HH", 0x1001, cmd) + body)
        data = bytes(data)
        if res != 0 or len(data) < 4:
            raise RuntimeError(f"Senser error cmd=0x{cmd:04x} res={res} len={len(data)}")
        status = struct.unpack_from("<I", data)[0]
        if check and status != 0:
            raise RuntimeError(f"Jiritsu cmd=0x{cmd:04x} status=0x{status:08x}")
        return status, data[4:]

    def j_set_path(self, target_path: str) -> None:
        self.jiritsu(0x0F, b"\x00" + target_path.encode("ascii") + b"\x00")

    def j_write(self, target_path: str, payload: bytes) -> None:
        for attempt in range(5):
            try:
                self.j_set_path(target_path)
                self.jiritsu(0x10, b"\x00\xff\x00" + payload)
                return
            except Exception as e:
                if attempt == 4:
                    raise
                name = target_path.split("/")[-1]
                if "0x1000001c" in str(e):
                    print(f"   [camera rejected {name} (0x1000001c); clearing partial file and retrying same session]")
                    try:
                        self.j_delete(target_path)
                    except Exception:
                        pass
                    time.sleep(1.5)
                    continue
                if attempt < 2:
                    print(f"   [same-session retry {attempt+1} for {name}: {e}]")
                    self.clear_pipes()
                    time.sleep(0.3 if attempt == 0 else 0.8)
                else:
                    print(f"   [write retry {attempt} for {name}: {e}]")
                    self.reconnect()
                try:
                    self.j_delete(target_path)
                except Exception:
                    pass

    def j_read(self, target_path: str) -> tuple[int, bytes]:
        for attempt in range(5):
            try:
                self.j_set_path(target_path)
                return self.jiritsu(0x11, b"\x00\xff\x00", check=False)
            except Exception as e:
                if attempt == 4:
                    raise
                if attempt < 2:
                    self.clear_pipes()
                    time.sleep(0.3 if attempt == 0 else 0.8)
                else:
                    print(f"   [read retry {attempt}: {e}]")
                    self.reconnect()
        raise RuntimeError("unreachable")

    def j_delete(self, target_path: str) -> int:
        self.j_set_path(target_path)
        st, _ = self.jiritsu(0x12, b"\x00\xff", check=False)
        return st


def parse_launcher_pid(receipt: str) -> str | None:
    m = re.search(r"A7M3_RAM_LAUNCH_START pid=(\d+)", receipt)
    return m.group(1) if m else None


def load_progress(progress_file: Path = PROGRESS_FILE) -> dict:
    if progress_file.exists():
        try:
            return json.loads(progress_file.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_progress(data: dict, progress_file: Path = PROGRESS_FILE) -> None:
    progress_file.parent.mkdir(parents=True, exist_ok=True)
    progress_file.write_text(json.dumps(data), encoding="utf-8")


def core_capability(core_bytes: bytes | None) -> dict[str, bool]:
    """Capability markers baked into core.bin: TGT1/EXC1 needs `oril_id`; the TGT1 aux
    appendix (ORIL +0x48 disambiguation) needs the `tgt_aux_nomatch` log string."""
    if not core_bytes:
        return {"present": False, "tgt1": False, "aux": False}
    return {
        "present": True,
        "tgt1": b"oril_id" in core_bytes,
        "aux": b"tgt_aux_nomatch" in core_bytes,
    }


def mod_requirements(mod_path: Path) -> dict[str, bool]:
    from src.a6400.mod_manager.smod import parse_smod

    info = parse_smod(mod_path.read_bytes(), filename=mod_path.name)
    return {
        "tgt1": info.has_targets,
        "excl": info.has_excl,
        "aux": any(aux != 0 for _b8, _bc, aux in info.target_orils),
    }


def check_core_gate(mod_path: Path, core_bytes: bytes | None, *, target: str = "a7c_203",
                    allow_old_core: bool = False, upgrade_core: Path | None = None) -> dict[str, bool]:
    """Fail closed when the live/local core cannot load this mod's trailers.

    Returns the capability dict. With upgrade_core set, a capable replacement core is
    verified and named in the refusal: the USB/Wi-Fi push paths upload it through the
    watcher `core.bin` payload case before pushing (older stage watchers refuse it with
    PUSH_ERR not_mod; those stages need the base-flash reinstall printed in the message).
    """
    req = mod_requirements(mod_path)
    cap = core_capability(core_bytes)
    missing: list[str] = []
    if (req["tgt1"] or req["excl"]) and not cap["tgt1"]:
        missing.append("TGT1/EXC1 (oril_id)")
    if req["aux"] and not cap["aux"]:
        missing.append("TGT1 aux (tgt_aux_nomatch)")
    if not missing:
        return cap
    need = " + ".join(missing)
    if allow_old_core:
        print(f"WARNING: pushing {mod_path.name} onto a core without {need} (--allow-old-core); "
              "TGT1/aux entries may be ignored or matched to the wrong target.")
        return cap
    stage_hint = (f"bash tools/native_camera/mlv2/build_wsl.sh <stage-dir> --target {target} && "
                  f"python -m tools.native_camera.mlv2.flash_ram_fast --target {target} --stage-dir <stage-dir>")
    if upgrade_core is not None:
        up_cap = core_capability(Path(upgrade_core).read_bytes())
        if up_cap["tgt1"] and (not req["aux"] or up_cap["aux"]):
            raise RuntimeError(
                f"{mod_path.name} requires a core with {need}; verified upgrade core {upgrade_core} "
                f"is capable -- re-run the push so it uploads via the watcher, or install it with "
                f"the base flash ({stage_hint})."
            )
        raise RuntimeError(
            f"{mod_path.name} requires a core with {need}; upgrade core {upgrade_core} is NOT capable "
            f"(tgt1={up_cap['tgt1']}, aux={up_cap['aux']}). Rebuild mlv2 from current source first: {stage_hint}"
        )
    raise RuntimeError(
        f"{mod_path.name} requires a core with {need} (live core capability: {cap}); "
        f"refusing to push. Upgrade via base flash: {stage_hint} "
        "or pass --upgrade-core <core.bin> to verify a replacement core."
    )


def prepare_mod_payload(
    mod_path: Path,
    *,
    auto_on: bool = True,
    use_gzip: bool = True,
    core_bytes: bytes | None = None,
    allow_old_core: bool = False,
    upgrade_core: Path | None = None,
    target: str = "a7c_203",
) -> tuple[str, bytes]:
    """Load/validate a .mod, optionally set SMOD_V2_FLAG_AUTO_ON, and optionally gzip-compress it."""
    from src.a6400.mod_manager.smod import parse_smod

    mod_bytes = bytearray(mod_path.read_bytes())
    info = parse_smod(bytes(mod_bytes), filename=mod_path.name)
    if core_bytes is not None:
        check_core_gate(mod_path, core_bytes, target=target, allow_old_core=allow_old_core,
                        upgrade_core=upgrade_core)
    if auto_on and len(mod_bytes) >= 12 and mod_bytes[:4] == b"SMOD":
        flags = struct.unpack_from("<I", mod_bytes, 8)[0]
        if (flags & 0x08) == 0:
            struct.pack_into("<I", mod_bytes, 8, flags | 0x08)
            print(f"Set SMOD_V2_FLAG_AUTO_ON (flags 0x{flags:x} -> 0x{flags|0x08:x}) in RAM upload")
    raw = bytes(mod_bytes)
    mod_name = mod_path.name
    if use_gzip:
        gz = gzip.compress(raw, compresslevel=6)
        if len(gz) < len(raw):
            return mod_name + ".gz", gz
    return mod_name, raw


def resolve_push_mod_list(mod_path: Path, target_id: str) -> list[Path]:
    """Expand ``mod_path`` with any required dependency mods (dependencies first)."""
    from src.a6400.mod_manager.catalog import resolve_required_mod_paths

    paths, auto_deps = resolve_required_mod_paths([mod_path], target_id=target_id, deps_first=True)
    for req_by, dep_path in auto_deps:
        print(f"[deps] {req_by} requires {dep_path.name} -> flashing {dep_path} as well")
    return paths


def wifi_push_mod(
    mod_path: Path,
    host_spec: str,
    *,
    auto_on: bool = True,
    use_gzip: bool = True,
    timeout_s: float = 5.0,
    core_bytes: bytes | None = None,
    allow_old_core: bool = False,
    upgrade_core: Path | None = None,
    target: str = "a7c_203",
) -> tuple[str, int, float]:
    """Push a .mod / .mod.gz to the opt-in ram_launch Wi-Fi TCP listener without leaving PC Remote."""
    if ":" in host_spec:
        host, port_s = host_spec.rsplit(":", 1)
        port = int(port_s)
    else:
        host, port = host_spec, 49152
    t0 = time.monotonic()
    mod_name, payload = prepare_mod_payload(mod_path, auto_on=auto_on, use_gzip=use_gzip,
                                             core_bytes=core_bytes, allow_old_core=allow_old_core,
                                             upgrade_core=upgrade_core, target=target)
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        sock.sendall((mod_name + "\n").encode("ascii") + payload)
        sock.shutdown(socket.SHUT_WR)
    dt = time.monotonic() - t0
    print(f"[{dt:.2f}s] Wi-Fi pushed {mod_name} ({len(payload)} B) -> {host}:{port}")
    return mod_name, len(payload), dt


def push_mod_via_watcher(sess: SenserSession, mod_path: Path, t0: float, *, auto_on: bool = True,
                         use_gzip: bool = False, allow_old_core: bool = False,
                         upgrade_core: Path | None = None, target: str = "a7c_203") -> None:
    core_bytes: bytes | None = None
    try:
        st_c, raw_c = sess.j_read("/tmp/jiritsu/../../tmp_bt/mlv2/core.bin")
        if st_c == 0 and raw_c:
            core_bytes = raw_c
    except Exception:
        core_bytes = None
    print(f"[{time.monotonic()-t0:.1f}s] Live core capability: {core_capability(core_bytes)}")
    if not allow_old_core and _core_insufficient(mod_path, core_bytes):
        # Covers an unreadable live core.bin too (core_bytes is None): fail closed,
        # or upgrade first -- but only after verifying the replacement satisfies this
        # mod, so a still-incapable core is never uploaded over the live one.
        if upgrade_core is None:
            check_core_gate(mod_path, core_bytes, target=target, upgrade_core=None)
        elif _core_insufficient(mod_path, upgrade_core.read_bytes()):
            check_core_gate(mod_path, core_bytes, target=target, upgrade_core=upgrade_core)
        else:
            upload_core_via_watcher(sess, upgrade_core, t0)
            try:
                st_c, raw_c = sess.j_read("/tmp/jiritsu/../../tmp_bt/mlv2/core.bin")
                if st_c == 0 and raw_c:
                    core_bytes = raw_c
            except Exception:
                pass
            print(f"[{time.monotonic()-t0:.1f}s] Live core capability after upgrade: {core_capability(core_bytes)}")
    mod_name, mod_bytes = prepare_mod_payload(mod_path, auto_on=auto_on, use_gzip=use_gzip,
                                               core_bytes=core_bytes, allow_old_core=allow_old_core,
                                               upgrade_core=upgrade_core, target=target)
    n_chunks = (len(mod_bytes) + CHUNK_SZ - 1) // CHUNK_SZ
    print(f"[{time.monotonic()-t0:.1f}s] Hot-pushing {mod_name} ({len(mod_bytes)} B in {n_chunks}x{CHUNK_SZ // 1024} KiB chunks)...")
    try:
        sess.j_delete("/tmp/jiritsu/../../tmp_bt/mlv2/push_res")
    except Exception:
        pass
    for idx, off in enumerate(range(0, len(mod_bytes), CHUNK_SZ)):
        chunk = mod_bytes[off : off + CHUNK_SZ]
        sess.j_write(f"/tmp/jiritsu/../../tmp_bt/mlv2/u{idx:03d}", chunk)
        print(f"   mod chunk u{idx:03d} ({len(chunk)} B)")
    extra_idx = n_chunks
    while extra_idx < n_chunks + 16:
        try:
            if sess.j_delete(f"/tmp/jiritsu/../../tmp_bt/mlv2/u{extra_idx:03d}") != 0:
                break
        except Exception:
            break
        extra_idx += 1
    sess.j_write("/tmp/jiritsu/../../tmp_bt/mlv2/push_go", mod_name.encode("ascii"))
    time.sleep(1.5)
    for _ in range(20):
        st, raw = sess.j_read("/tmp/jiritsu/../../tmp_bt/mlv2/push_res")
        if st == 0 and raw:
            res = raw.decode(errors="replace").strip()
            print(f"[{time.monotonic()-t0:.1f}s] Watcher result: {res}")
            if not res.startswith("PUSH_OK"):
                raise RuntimeError(f"Watcher push failed: {res}")
            return
        time.sleep(0.5)
    raise RuntimeError("Timed out waiting for /tmp_bt/mlv2/push_res")


def upload_core_via_watcher(sess: SenserSession, core_path: Path, t0: float) -> str:
    """Upload a replacement core.bin through the watcher chunk protocol.

    Current ram_launch watchers accept a `core.bin` push_go target (atomic replace in
    /tmp_bt/mlv2); older stage watchers answer PUSH_ERR not_mod, which surfaces here as
    the watcher result. The running core reloads the new file on the next MENU open
    (core fnv change detection). Returns the verified SHA-256 (readback compared).
    """
    data = core_path.read_bytes()
    cap = core_capability(data)
    if not cap["present"] or not cap["tgt1"]:
        raise RuntimeError(f"upgrade core {core_path} is not TGT1-capable (missing oril_id marker)")
    sha = hashlib.sha256(data).hexdigest()
    n_chunks = (len(data) + CHUNK_SZ - 1) // CHUNK_SZ
    print(f"[{time.monotonic()-t0:.1f}s] Uploading core.bin ({len(data)} B, sha256={sha[:16]}...) "
          f"in {n_chunks}x{CHUNK_SZ // 1024} KiB chunks...")
    try:
        sess.j_delete("/tmp/jiritsu/../../tmp_bt/mlv2/push_res")
    except Exception:
        pass
    for idx, off in enumerate(range(0, len(data), CHUNK_SZ)):
        sess.j_write(f"/tmp/jiritsu/../../tmp_bt/mlv2/u{idx:03d}", data[off:off + CHUNK_SZ])
    # Clear stale higher chunks from an aborted larger upload, as the mod push does:
    # the watcher concatenates u[0-9][0-9][0-9], so leftovers would corrupt core.bin.
    extra_idx = n_chunks
    while extra_idx < n_chunks + 16:
        try:
            if sess.j_delete(f"/tmp/jiritsu/../../tmp_bt/mlv2/u{extra_idx:03d}") != 0:
                break
        except Exception:
            break
        extra_idx += 1
    sess.j_write("/tmp/jiritsu/../../tmp_bt/mlv2/push_go", b"core.bin")
    for _ in range(30):
        st, raw = sess.j_read("/tmp/jiritsu/../../tmp_bt/mlv2/push_res")
        if st == 0 and raw:
            res = raw.decode(errors="replace").strip()
            print(f"[{time.monotonic()-t0:.1f}s] Watcher core result: {res}")
            if not res.startswith("PUSH_OK"):
                raise RuntimeError(
                    f"Watcher refused core.bin upload ({res}); the stage watcher predates the "
                    "core.bin payload case -- reinstall the stage (base flash) or use Mod Manager sync."
                )
            break
        time.sleep(0.5)
    else:
        raise RuntimeError("Timed out waiting for core.bin push_res")
    st_v, raw_v = sess.j_read("/tmp/jiritsu/../../tmp_bt/mlv2/core.bin")
    if st_v != 0 or hashlib.sha256(bytes(raw_v)).hexdigest() != sha:
        raise RuntimeError("core.bin readback verification failed after upload")
    print(f"[{time.monotonic()-t0:.1f}s] core.bin upgraded and verified (sha256={sha[:16]}...); "
          "nudge MENU on the camera to reload the core.")
    return sha


def _core_insufficient(mod_path: Path, core_bytes: bytes | None) -> bool:
    req = mod_requirements(mod_path)
    cap = core_capability(core_bytes)
    return bool((req["tgt1"] or req["excl"]) and not cap["tgt1"]) or bool(req["aux"] and not cap["aux"])


def wifi_push_core(core_path: Path, host_spec: str, *, timeout_s: float = 30.0) -> int:
    """Push a raw core.bin to the Wi-Fi watcher listener (install_mod_payload core.bin case)."""
    if ":" in host_spec:
        host, port_s = host_spec.rsplit(":", 1)
        port = int(port_s)
    else:
        host, port = host_spec, 49152
    data = core_path.read_bytes()
    cap = core_capability(data)
    if not cap["tgt1"]:
        raise RuntimeError(f"upgrade core {core_path} is not TGT1-capable (missing oril_id marker)")
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        sock.sendall(b"core.bin\n" + data)
        sock.shutdown(socket.SHUT_WR)
    print(f"Wi-Fi pushed core.bin ({len(data)} B) -> {host}:{port}; nudge MENU to reload the core.")
    return len(data)


def _wifi_ensure_core(mod_path: Path, host_spec: str, *, core_bytes: bytes | None,
                      allow_old_core: bool, upgrade_core: Path | None, target: str) -> bytes | None:
    if not _core_insufficient(mod_path, core_bytes):
        return core_bytes
    if allow_old_core:
        check_core_gate(mod_path, core_bytes, target=target, allow_old_core=True)
        return core_bytes
    if upgrade_core is not None:
        up_bytes = upgrade_core.read_bytes()
        up_cap = core_capability(up_bytes)
        req = mod_requirements(mod_path)
        if up_cap["tgt1"] and (not req["aux"] or up_cap["aux"]):
            wifi_push_core(upgrade_core, host_spec)
            return up_bytes
    check_core_gate(mod_path, core_bytes, target=target, allow_old_core=allow_old_core,
                    upgrade_core=upgrade_core)
    return core_bytes  # unreachable when insufficient (gate raises), kept for type checkers


WATCH_LOG_NAMES = ("film_sim_live.log", "mod_loader.log")
WATCH_SUFFIXES = {".c", ".h", ".S", ".s", ".mod", ".json"}


def snapshot_paths(paths: list[Path]) -> dict[str, tuple[int, int]]:
    """{path: (mtime_ns, size)} for files and watched source trees (suffix-filtered)."""
    snap: dict[str, tuple[int, int]] = {}
    for base in paths:
        if base.is_dir():
            files = [p for p in base.rglob("*") if p.is_file() and p.suffix in WATCH_SUFFIXES]
        elif base.is_file():
            files = [base]
        else:
            continue
        for f in files:
            try:
                st = f.stat()
                snap[str(f)] = (st.st_mtime_ns, st.st_size)
            except OSError:
                continue
    return snap


def watch_loop(*, snapshot_fn, on_change, interval: float = 1.0, max_cycles: int = 0,
               sleep_fn=time.sleep, log=print) -> int:
    """Poll snapshot_fn; on a settled change run on_change(). Returns completed cycles.

    The initial state counts as cycle 1 (build+push current state immediately), so
    max_cycles=N bounds total build/push cycles (0 = run until interrupted).
    """
    state = snapshot_fn()
    cycles = 0
    while True:
        try:
            on_change()
        except Exception as exc:  # keep watching: a failed build/push must not kill the loop
            log(f"[watch] cycle failed: {exc}")
        cycles += 1
        state = snapshot_fn()
        if max_cycles and cycles >= max_cycles:
            return cycles
        while True:
            sleep_fn(interval)
            new_state = snapshot_fn()
            if new_state == state:
                break
            # Debounce: wait for the tree to settle (editor multi-file saves).
            state = new_state
            sleep_fn(min(interval, 1.0))


def pull_watch_logs(sess: SenserSession, log_dir: Path, stamp: str) -> list[Path]:
    written: list[Path] = []
    log_dir.mkdir(parents=True, exist_ok=True)
    for name in WATCH_LOG_NAMES:
        try:
            st, raw = sess.j_read(f"/tmp/jiritsu/../../tmp_bt/mods/{name}")
        except Exception:
            continue
        if st == 0 and raw:
            dest = log_dir / f"{stamp}-{name}"
            dest.write_bytes(raw)
            written.append(dest)
    return written


def _watch_build(args, mod_path: Path) -> None:
    """Watch-cycle rebuild. On Windows this must go through tools.build_mod.main(),
    which owns the WSL re-exec; calling build_mod.build_mod() directly there raises
    in resolve_toolchain() (no native ARM gcc on Windows)."""
    if args.no_build or not (mod_path.parent / "targets.json").is_file():
        mod_requirements(mod_path)  # parse-verify only
        return
    if sys.platform == "win32":
        from tools.build_mod import main as _build_mod_main

        try:
            rel_mod = mod_path.parent.resolve().relative_to(ROOT.resolve())
        except ValueError:
            raise RuntimeError(
                "--watch on Windows rebuilds via WSL and needs --push-mod inside the repository"
            ) from None
        # as_posix: the WSL-side python receives these strings literally; Windows
        # backslashes would not resolve to the mod directory there.
        argv = [rel_mod.as_posix(), "--out", rel_mod.as_posix()]
        if args.watch_target:
            argv += ["--target", args.watch_target]
        if args.watch_skip_tests:
            argv.append("--skip-tests")
        rc = _build_mod_main(argv)
        if rc != 0:
            raise RuntimeError(f"tools.build_mod failed in watch cycle (exit {rc})")
        _clean_watch_intermediates(mod_path.parent)
        return
    from tools.build_mod import build_mod as _build_one

    _build_one(str(mod_path.parent), args.watch_target, out_dir=mod_path.parent,
               skip_tests=args.watch_skip_tests)
    _clean_watch_intermediates(mod_path.parent)


def _clean_watch_intermediates(mod_dir: Path) -> None:
    """Remove build_mod intermediates from an in-place watch build (keep the .mod)."""
    for pattern in ("*.o", "*.elf", "*.dis", "*.sym", "pack.json", "targets.generated.json"):
        for stale in mod_dir.glob(pattern):
            try:
                stale.unlink()
            except OSError:
                pass


def _run_watch(args, cfg, msc_pid: int | None) -> None:
    """Fast-dev loop: rebuild (tools.build_mod when a targets.json sits next to the .mod)
    -> Unicorn verify (inside build_mod) -> push -> pull logs. Identical on Windows
    (builds re-exec via WSL inside tools.build_mod), macOS, and Linux."""
    mod_path: Path = args.push_mod
    watch_paths: list[Path] = args.watch_src or [mod_path]
    log_dir: Path = args.watch_log_dir or (ROOT / "artifacts/tests/watch-logs")
    local_core = args.core_bin.read_bytes() if args.core_bin else None

    def cycle() -> None:
        nonlocal local_core
        t0 = time.monotonic()
        print(f"[watch] cycle start: {mod_path}", flush=True)
        _watch_build(args, mod_path)
        if args.wifi is not None:
            local_core = _wifi_ensure_core(mod_path, args.wifi, core_bytes=local_core,
                                           allow_old_core=args.allow_old_core,
                                           upgrade_core=args.upgrade_core, target=cfg.target_id)
            wifi_push_mod(mod_path, args.wifi, auto_on=not args.no_auto_on, use_gzip=args.gzip,
                          core_bytes=local_core, allow_old_core=args.allow_old_core,
                          upgrade_core=args.upgrade_core, target=cfg.target_id)
            print("[watch] pushed via Wi-Fi (logs are pulled over USB only)")
            return
        sess = SenserSession(msc_pid=msc_pid)
        try:
            st0, raw0 = sess.j_read("/tmp/jiritsu/../../tmp_bt/mlv2/receipt")
            receipt = raw0.decode(errors="replace") if st0 == 0 else ""
            if "A7M3_RAM_WATCH_READY" not in receipt:
                raise RuntimeError("Camera is not running the RAM watcher (A7M3_RAM_WATCH_READY missing). Run base flash first.")
            use_gzip = args.gzip and ("gzip=1" in receipt)
            push_mod_via_watcher(sess, mod_path, t0, auto_on=not args.no_auto_on, use_gzip=use_gzip,
                                 allow_old_core=args.allow_old_core, upgrade_core=args.upgrade_core,
                                 target=cfg.target_id)
            stamp = time.strftime("%Y%m%d-%H%M%S")
            for pulled in pull_watch_logs(sess, log_dir, stamp):
                print(f"[watch] pulled {pulled}")
        finally:
            sess.close()
        print(f"[watch] cycle done in {time.monotonic()-t0:.1f}s; nudging MENU on the camera activates the mod")

    cycles = watch_loop(snapshot_fn=lambda: snapshot_paths(watch_paths), on_change=cycle,
                        interval=args.watch_interval, max_cycles=args.watch_cycles)
    print(f"[watch] stopped after {cycles} cycle(s)")


def main(default_target: str = "a7c_203") -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default=default_target, help=f"Camera body/firmware target (default: {default_target})")
    ap.add_argument("--msc-pid", default=None, help="Override Mass Storage USB PID (e.g. 0x0D29)")
    ap.add_argument("--push-mod", type=Path, default=None, help="Hot-push/reload a single .mod via the RAM watcher")
    ap.add_argument("--no-default-mod", action="store_true", help="Skip pushing default FilmSimulations.mod after base install")
    ap.add_argument("--no-auto-on", action="store_true", help="Do not set SMOD_V2_FLAG_AUTO_ON on uploaded .mod")
    ap.add_argument("--arm-test", default=None, help="Write /tmp_bt/mods/filmsim_test (e.g. '90 150') in RAM")
    ap.add_argument("--pull-log", type=Path, default=None, help="Read /tmp_bt/mods/film_sim_live.log to a local file")
    ap.add_argument("--gzip", dest="gzip", action="store_true", default=True, help="Gzip-compress MLV2.TAR and hot-pushed .mod payloads (default: on)")
    ap.add_argument("--no-gzip", dest="gzip", action="store_false", help="Disable gzip compression")
    ap.add_argument("--enable-wifi", nargs="?", const="49152", default=None, help="Enable opt-in Wi-Fi push listener on camera (default port 49152)")
    ap.add_argument("--wifi", default=None, help="Hot-push --push-mod over Wi-Fi TCP (<ip[:port]>) without leaving PC Remote")
    ap.add_argument("--pc-remote-a1", action="store_true", help="Stage 1 (A1): install RAM-only Bkup_Read GOT override for PC Remote")
    ap.add_argument("--auto-pc-remote", action="store_true", help="Stage 2 (A2): install A1 + trigger startRemoteUSB() after Senser closes")
    ap.add_argument("--usb-switch-delay", type=int, default=1, help="Seconds to wait after Senser closes before firing A2 startRemoteUSB() (default: 1)")
    ap.add_argument("--no-wait-pc-remote", action="store_true", help="Do not wait for PC Remote enumeration after --auto-pc-remote")
    ap.add_argument("--stage-dir", type=Path, default=None, help="Override staging directory holding libJit.so and MLV2.TAR")
    ap.add_argument("--usb-switch-bin", type=Path, default=None, help="Override path to usb_pc_remote_arm helper binary")
    ap.add_argument("--no-driver-swap", action="store_true", help="Do not temporarily swap Windows USBSTOR->WinUSB on the MSC PID")
    ap.add_argument("--core-bin", type=Path, default=None, help="Local core.bin to capability-check before pushing (required for Wi-Fi pushes of TGT1/aux mods)")
    ap.add_argument("--upgrade-core", type=Path, default=None, help="Replacement core.bin uploaded via the watcher when the live core is too old (verified by capability markers + readback SHA-256)")
    ap.add_argument("--allow-old-core", action="store_true", help="Downgrade the core capability gate to a warning")
    ap.add_argument("--watch", action="store_true", help="Fast-dev loop: rebuild -> Unicorn verify -> push -> pull logs, repeat on change")
    ap.add_argument("--watch-src", type=Path, action="append", default=None, help="Source file/dir to watch (repeatable; default: --push-mod)")
    ap.add_argument("--watch-target", default=None, help="tools.build_mod target to build (default: universal if present)")
    ap.add_argument("--watch-log-dir", type=Path, default=None, help="Pulled watch logs directory (default: artifacts/tests/watch-logs)")
    ap.add_argument("--watch-interval", type=float, default=1.0, help="Watch poll interval seconds (default: 1.0)")
    ap.add_argument("--watch-cycles", type=int, default=0, help="Stop after N build/push cycles (0 = forever; initial cycle counts)")
    ap.add_argument("--no-build", action="store_true", help="Watch mode: push the .mod as-is without rebuilding")
    ap.add_argument("--watch-skip-tests", action="store_true", help="Watch mode: skip the mod Unicorn harness during rebuild")
    args = ap.parse_args()

    cfg = resolve_flash_config(args.target)
    msc_pid = int(args.msc_pid, 0) if args.msc_pid else cfg.msc_pid
    pc_remote_pid = cfg.pc_remote_pid
    stage_dir = args.stage_dir or cfg.stage_dir
    progress_file = stage_dir / "flash_progress.json"
    usb_switch_bin = args.usb_switch_bin or cfg.usb_switch_bin
    default_mod = cfg.default_mod

    if args.watch:
        if args.push_mod is None:
            raise RuntimeError("--watch requires --push-mod <path>")
        if args.wifi is not None:
            _run_watch(args, cfg, msc_pid)
        else:
            from tools.camera_debugger import host_lock

            with host_lock():
                _run_watch(args, cfg, msc_pid)
        return

    if args.wifi is not None:
        if args.push_mod is None:
            raise RuntimeError("--wifi requires --push-mod <path>")
        local_core = args.core_bin.read_bytes() if args.core_bin else None
        local_core = _wifi_ensure_core(args.push_mod, args.wifi, core_bytes=local_core,
                                       allow_old_core=args.allow_old_core,
                                       upgrade_core=args.upgrade_core, target=cfg.target_id)
        for m_path in resolve_push_mod_list(args.push_mod, cfg.target_id):
            wifi_push_mod(m_path, args.wifi, auto_on=not args.no_auto_on, use_gzip=args.gzip,
                          core_bytes=local_core, allow_old_core=args.allow_old_core,
                          upgrade_core=args.upgrade_core, target=cfg.target_id)
        print("HOT-RELOAD QUEUED via Wi-Fi! Nudge MENU on the camera to activate.")
        return

    from tools.camera_debugger import host_lock
    t0 = time.monotonic()
    with host_lock():
        with temporary_msc_winusb_swap(msc_pid, enabled=not args.no_driver_swap):
            _run_flash_session(args, cfg, msc_pid, pc_remote_pid, stage_dir, default_mod, usb_switch_bin, t0)


def _run_flash_session(args, cfg, msc_pid, pc_remote_pid, stage_dir, default_mod, usb_switch_bin, t0):
    progress_file = stage_dir / "flash_progress.json"
    sess = SenserSession(msc_pid=msc_pid)
    try:
        st0, raw0 = sess.j_read("/tmp/jiritsu/../../tmp_bt/mlv2/receipt")
        receipt = raw0.decode(errors="replace") if st0 == 0 else ""
        print("=== initial receipt ===")
        print(receipt)

        if args.push_mod is not None:
            if "A7M3_RAM_WATCH_READY" not in receipt:
                raise RuntimeError("Camera is not running the RAM watcher (A7M3_RAM_WATCH_READY missing). Run base flash first.")
            use_gzip = args.gzip
            if use_gzip and "gzip=1" not in receipt:
                print(f"[{time.monotonic()-t0:.1f}s] Note: running watcher lacks gzip=1 marker; falling back to uncompressed hot-push.")
                use_gzip = False
            for m_path in resolve_push_mod_list(args.push_mod, cfg.target_id):
                push_mod_via_watcher(sess, m_path, t0, auto_on=not args.no_auto_on, use_gzip=use_gzip,
                                     allow_old_core=getattr(args, "allow_old_core", False),
                                     upgrade_core=getattr(args, "upgrade_core", None),
                                     target=cfg.target_id)
            if args.arm_test:
                payload = (args.arm_test.strip() + "\n").encode("ascii")
                sess.j_write("/tmp/jiritsu/../../tmp_bt/mods/filmsim_test", payload)
                print(f"[{time.monotonic()-t0:.1f}s] Armed /tmp_bt/mods/filmsim_test: {args.arm_test!r}")
            print(f"[{time.monotonic()-t0:.1f}s] HOT-RELOAD QUEUED! Open or nudge MENU on the camera to activate.")
            return

        if args.pull_log is not None and args.push_mod is None and not args.arm_test:
            st_l, raw_l = sess.j_read("/tmp/jiritsu/../../tmp_bt/mods/film_sim_live.log")
            if st_l != 0:
                raise RuntimeError(f"Could not read film_sim_live.log (st={hex(st_l)})")
            args.pull_log.parent.mkdir(parents=True, exist_ok=True)
            args.pull_log.write_bytes(raw_l)
            print(f"[{time.monotonic()-t0:.1f}s] Pulled film_sim_live.log ({len(raw_l)} B) -> {args.pull_log}")
            return

        if args.arm_test and args.push_mod is None and "A7M3_RAM_INSTALLED" in receipt:
            payload = (args.arm_test.strip() + "\n").encode("ascii")
            sess.j_write("/tmp/jiritsu/../../tmp_bt/mods/filmsim_test", payload)
            print(f"[{time.monotonic()-t0:.1f}s] Armed /tmp_bt/mods/filmsim_test: {args.arm_test!r}")
            return

        if "A7M3_RAM_INSTALLED" not in receipt:
            libjit = (stage_dir / "libJit.so").read_bytes()
            raw_tar = (stage_dir / "MLV2.TAR").read_bytes()
            tar_bytes = gzip.compress(raw_tar, compresslevel=6) if args.gzip else raw_tar
            tar_sha = hashlib.sha256(tar_bytes).hexdigest()

            if "A7M3_RAM_USB_WAIT" not in receipt or "A7M3_RAM_USB_TIMEOUT" in receipt:
                print(f"[{time.monotonic()-t0:.1f}s] Phase 1: uploading libJit.so ({len(libjit)} B)...")
                if "A7M3_RAM_USB_TIMEOUT" in receipt:
                    sess.j_delete("/tmp/jiritsu/../../tmp_bt/mlv2/receipt")
                    sess.j_delete("/tmp/jiritsu/../../tmp_bt/mlv2/usb_ready")
                lj_ok = False
                for lj_try in range(4):
                    try:
                        sess.j_set_path("/tmp/jiritsu/libJit.so")
                        sess.jiritsu(0x10, b"\x00\xff\x00" + libjit)
                        try:
                            sess.j_delete("/tmp/jiritsu/libJit.so")
                        except Exception:
                            pass
                        lj_ok = True
                        break
                    except Exception as e:
                        print(f"   [libJit.so try {lj_try+1} err: {e}; reconnecting & checking receipt...]")
                        sess.reconnect()
                        st_chk, raw_chk = sess.j_read("/tmp/jiritsu/../../tmp_bt/mlv2/receipt")
                        if st_chk == 0 and b"A7M3_RAM_USB_WAIT" in raw_chk:
                            print("   [libJit.so already triggered!]")
                            lj_ok = True
                            break
                if not lj_ok:
                    raise RuntimeError("Phase 1 libJit.so upload failed after 4 attempts")
                time.sleep(0.3)
                st, raw = -1, b""
                for _ in range(45):
                    st, raw = sess.j_read("/tmp/jiritsu/../../tmp_bt/mlv2/receipt")
                    if st == 0 and b"A7M3_RAM_USB_WAIT" in raw:
                        receipt = raw.decode(errors="replace")
                        break
                    time.sleep(0.35)
                if st != 0 or b"A7M3_RAM_USB_WAIT" not in raw:
                    raise RuntimeError(f"No A7M3_RAM_USB_WAIT; st={hex(st)} receipt:\n{raw.decode(errors='replace')}")
            else:
                print(f"[{time.monotonic()-t0:.1f}s] Phase 1: worker already waiting (A7M3_RAM_USB_WAIT)...")

            pid = parse_launcher_pid(receipt) or "unknown"
            prog = load_progress(progress_file)
            done_set = set(prog.get("done", [])) if (prog.get("pid") == pid and prog.get("sha") == tar_sha) else set()
            n_chunks = (len(tar_bytes) + CHUNK_SZ - 1) // CHUNK_SZ
            for idx in sorted(done_set):
                off = idx * CHUNK_SZ
                want = tar_bytes[off : off + CHUNK_SZ]
                try:
                    st_v, raw_v = sess.j_read(f"/tmp/jiritsu/../../tmp_bt/mlv2/p{idx:03d}")
                except Exception:
                    st_v, raw_v = -1, b""
                if st_v != 0 or bytes(raw_v) != want:
                    print(f"   [chunk p{idx:03d} on camera is missing/corrupt; will re-send]")
                    done_set.discard(idx)
            if done_set:
                print(f"[{time.monotonic()-t0:.1f}s] Resuming base MLV2.TAR ({len(done_set)}/{n_chunks} chunks already on camera)...")
            else:
                print(f"[{time.monotonic()-t0:.1f}s] Uploading slim base MLV2.TAR{' (gzip)' if args.gzip else ''} ({len(tar_bytes)} B in {n_chunks}x{CHUNK_SZ // 1024} KiB chunks)...")

            for idx, off in enumerate(range(0, len(tar_bytes), CHUNK_SZ)):
                if idx in done_set:
                    continue
                chunk = tar_bytes[off : off + CHUNK_SZ]
                sess.j_write(f"/tmp/jiritsu/../../tmp_bt/mlv2/p{idx:03d}", chunk)
                done_set.add(idx)
                save_progress({"pid": pid, "sha": tar_sha, "done": sorted(done_set)}, progress_file)
                print(f"   chunk p{idx:03d}/{n_chunks-1:03d} ({len(chunk)} B)")

            sess.j_write("/tmp/jiritsu/../../tmp_bt/mlv2/usb_ready", b"gz\n" if args.gzip else b"1\n")
            print(f"[{time.monotonic()-t0:.1f}s] Base TAR uploaded; waiting for guard install...")
            time.sleep(6.5)
            receipt = ""
            term_markers = (
                "A7M3_RAM_WATCH_READY",
                "A7M3_RAM_GUARD_REFUSED",
                "A7M3_RAM_VERIFY_FAILED",
                "A7M3_RAM_BAD_MEMBER",
                "A7M3_RAM_REFUSED",
            )
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                st, raw = sess.j_read("/tmp/jiritsu/../../tmp_bt/mlv2/receipt")
                if st == 0 and raw:
                    receipt = raw.decode(errors="replace")
                    if any(m in receipt for m in term_markers):
                        break
                time.sleep(0.4)
            print("=== receipt ===")
            print(receipt)
            if "A7M3_RAM_INSTALLED" not in receipt:
                raise RuntimeError(f"guard install not finished:\n{receipt}")
            save_progress({}, progress_file)

        if not args.no_default_mod and default_mod.exists():
            if "A7M3_RAM_WATCH_READY" in receipt:
                use_gz_def = args.gzip and ("gzip=1" in receipt)
                if args.gzip and not use_gz_def:
                    print(f"[{time.monotonic()-t0:.1f}s] Note: running watcher lacks gzip=1 marker; falling back to uncompressed hot-push.")
                for m_path in resolve_push_mod_list(default_mod, cfg.target_id):
                    push_mod_via_watcher(sess, m_path, t0, auto_on=not args.no_auto_on, use_gzip=use_gz_def,
                                         allow_old_core=getattr(args, "allow_old_core", False),
                                         upgrade_core=getattr(args, "upgrade_core", None),
                                         target=cfg.target_id)
            else:
                print("Note: A7M3_RAM_WATCH_READY not in receipt; skipping hot-push.")

        if args.arm_test:
            payload = (args.arm_test.strip() + "\n").encode("ascii")
            sess.j_write("/tmp/jiritsu/../../tmp_bt/mods/filmsim_test", payload)
            print(f"[{time.monotonic()-t0:.1f}s] Armed /tmp_bt/mods/filmsim_test: {args.arm_test!r}")

        if args.enable_wifi is not None and "A7M3_RAM_WATCH_READY" in receipt:
            wport = str(int(args.enable_wifi))
            sess.j_write("/tmp/jiritsu/../../tmp_bt/mlv2/wifi_enable", (wport + "\n").encode("ascii"))
            print(f"[{time.monotonic()-t0:.1f}s] Enabled opt-in Wi-Fi push listener on port {wport}")

        if args.pull_log is not None:
            st_l, raw_l = sess.j_read("/tmp/jiritsu/../../tmp_bt/mods/film_sim_live.log")
            if st_l != 0:
                raise RuntimeError(f"Could not read film_sim_live.log (st={hex(st_l)})")
            args.pull_log.parent.mkdir(parents=True, exist_ok=True)
            args.pull_log.write_bytes(raw_l)
            print(f"[{time.monotonic()-t0:.1f}s] Pulled film_sim_live.log ({len(raw_l)} B) -> {args.pull_log}")

        if args.pc_remote_a1 or args.auto_pc_remote:
            if usb_switch_bin is None or not usb_switch_bin.exists():
                raise RuntimeError(f"Missing USB switch helper for target {cfg.target_id} ({usb_switch_bin})")
            sw_mode = "a2" if args.auto_pc_remote else "a1"
            sw_delay = max(0, min(15, int(args.usb_switch_delay)))
            sw_bytes = usb_switch_bin.read_bytes()
            try:
                sess.j_delete("/tmp/jiritsu/../../tmp_bt/mlv2/usb_pc_remote_bin")
            except Exception:
                pass
            sess.j_write("/tmp/jiritsu/../../tmp_bt/mlv2/usb_pc_remote_bin", sw_bytes)
            eff_delay = max(2, sw_delay) if sw_mode == "a2" else sw_delay
            sess.j_write("/tmp/jiritsu/../../tmp_bt/mlv2/usb_switch_req", f"{sw_mode} {eff_delay}\n".encode("ascii"))
            print(f"[{time.monotonic()-t0:.1f}s] Queued RAM-only PC Remote ({sw_mode}, delay={eff_delay}s); pre-arming before Senser exit...")
            if sw_mode == "a2":
                time.sleep(1.8)

        print(f"[{time.monotonic()-t0:.1f}s] DONE!")
    finally:
        sess.close()

    if args.auto_pc_remote and not args.no_wait_pc_remote:
        wait_pids = (cfg.pc_remote_pid,) if cfg.pc_remote_pid is not None else KNOWN_PC_REMOTE_PIDS
        print(f"Waiting for PC Remote ({', '.join(f'054C:{p:04X}' for p in wait_pids)}) enumeration...")
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            for p in wait_pids:
                if usb.core.find(idVendor=0x054C, idProduct=p) is not None:
                    print(f"PC Remote (054C:{p:04X}) enumerated!")
                    return
            time.sleep(0.35)
        raise RuntimeError("PC Remote did not enumerate within 20s; check /tmp_bt/mlv2/usb_switch.log or replug USB.")


if __name__ == "__main__":
    main()
