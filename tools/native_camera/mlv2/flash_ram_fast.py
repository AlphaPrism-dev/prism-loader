"""Multi-body fast resilient RAM-only uploader & hot-reloader for Sony BIONZ X (MSC -> 054C:0336).

Generalizes flash_a7c_fast.py across BIONZ X bodies (a7c_203, a7c, ilce_7m3, ilce_6400, ilce_6400a,
ilce_7rm4a, a6100, zv_e10, ilce_7rm3a) while preserving every hardened single-session reliability
and safety invariant:
- Separate child process (--enter-only) for MSC -> 054C:0336 so 054C:0336 opens in a clean libusb context.
- Linux kernel usb-storage driver detach before claiming MSC/Senser interfaces.
- 48 KiB chunks + gzip compression ON by default (--no-gzip to disable) + same-session clear_halt retry.
- Readback-verified chunk resume keyed by (launcher pid, tar sha256).
- SMOD_V2_FLAG_AUTO_ON (0x08) RAM-buffer patch on upload (opt-out --no-auto-on).
- RAM-only hot-reload (--push-mod <path>) and optional Wi-Fi TCP push (--wifi <ip[:port]>).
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
KNOWN_MSC_PIDS = (0x0D29, 0x0C02, 0x0CA8, 0x0F0F, 0x0D9D)
KNOWN_PC_REMOTE_PIDS = (0x0D2B, 0x0CAA, 0x0D9F, 0x0C34)


def _detach_linux_driver(dev) -> None:
    if not sys.platform.startswith("linux"):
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
        raise RuntimeError(f"NO_MSC ({pid_desc})")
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
                    raise RuntimeError("NO_0336")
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


def prepare_mod_payload(
    mod_path: Path,
    *,
    auto_on: bool = True,
    use_gzip: bool = True,
    core_bytes: bytes | None = None,
) -> tuple[str, bytes]:
    """Load/validate a .mod, optionally set SMOD_V2_FLAG_AUTO_ON, and optionally gzip-compress it."""
    from src.a6400.mod_manager.smod import parse_smod

    mod_bytes = bytearray(mod_path.read_bytes())
    info = parse_smod(bytes(mod_bytes), filename=mod_path.name)
    if core_bytes is not None and (info.has_targets or info.has_excl) and b"oril_id" not in core_bytes:
        raise RuntimeError(f"{mod_path.name} requires a TGT1/EXC1-capable core.bin (missing oril_id)")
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
) -> tuple[str, int, float]:
    """Push a .mod / .mod.gz to the opt-in ram_launch Wi-Fi TCP listener without leaving PC Remote."""
    if ":" in host_spec:
        host, port_s = host_spec.rsplit(":", 1)
        port = int(port_s)
    else:
        host, port = host_spec, 49152
    t0 = time.monotonic()
    mod_name, payload = prepare_mod_payload(mod_path, auto_on=auto_on, use_gzip=use_gzip, core_bytes=core_bytes)
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        sock.sendall((mod_name + "\n").encode("ascii") + payload)
        sock.shutdown(socket.SHUT_WR)
    dt = time.monotonic() - t0
    print(f"[{dt:.2f}s] Wi-Fi pushed {mod_name} ({len(payload)} B) -> {host}:{port}")
    return mod_name, len(payload), dt


def push_mod_via_watcher(sess: SenserSession, mod_path: Path, t0: float, *, auto_on: bool = True, use_gzip: bool = False) -> None:
    core_bytes: bytes | None = None
    try:
        st_c, raw_c = sess.j_read("/tmp/jiritsu/../../tmp_bt/mlv2/core.bin")
        if st_c == 0 and raw_c:
            core_bytes = raw_c
    except Exception:
        core_bytes = None
    mod_name, mod_bytes = prepare_mod_payload(mod_path, auto_on=auto_on, use_gzip=use_gzip, core_bytes=core_bytes)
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
    args = ap.parse_args()

    cfg = resolve_flash_config(args.target)
    msc_pid = int(args.msc_pid, 0) if args.msc_pid else cfg.msc_pid
    pc_remote_pid = cfg.pc_remote_pid
    stage_dir = args.stage_dir or cfg.stage_dir
    progress_file = stage_dir / "flash_progress.json"
    usb_switch_bin = args.usb_switch_bin or cfg.usb_switch_bin
    default_mod = cfg.default_mod

    if args.wifi is not None:
        if args.push_mod is None:
            raise RuntimeError("--wifi requires --push-mod <path>")
        for m_path in resolve_push_mod_list(args.push_mod, cfg.target_id):
            wifi_push_mod(m_path, args.wifi, auto_on=not args.no_auto_on, use_gzip=args.gzip)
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
                push_mod_via_watcher(sess, m_path, t0, auto_on=not args.no_auto_on, use_gzip=use_gzip)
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
                    push_mod_via_watcher(sess, m_path, t0, auto_on=not args.no_auto_on, use_gzip=use_gz_def)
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
