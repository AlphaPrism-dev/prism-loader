"""Package a Mod Loader v2 build for the camera-side SD worker."""

import argparse
import hashlib
import io
import os
import struct
import tarfile
from pathlib import Path

# The worker templates are this repository's own. In the shared workspace PROJECT_ROOT is the prism-research
# checkout, which has older workers under the same names.
LOADER_ROOT = Path(__file__).resolve().parents[2]
try:
    from project_paths import PROJECT_ROOT
except ImportError:
    PROJECT_ROOT = LOADER_ROOT
# Where the released mods are: MLV2_MODS_ROOT, for example a prism-mods checkout's mods/.
MODS_ROOT = Path(os.environ.get("MLV2_MODS_ROOT") or PROJECT_ROOT / "mods")

MENU_TOUCH_FULL_SHA256 = (
    "01e64ae70e8ae82ad8fa87ef6db35abdb86203891de3e211b2d43d149352c821"
)
MODS_TAB_ICON_SHA256 = (
    "1690720dce59a39505284190f049425e8fcceef3c6c302288c19b3ff17ae0fc6"
)
SMOD_MAGIC = 0x444F4D53
SMOD_V2_FLAG_AUTO_ON = 8
# The joint ILCE-6400 package unpacks in /tmp_bt, which FW 2.00 mounts at 1 MiB (seen in the emulator).
TMP_BT_BYTES = 1024 * 1024
MAX_JOINT_ARCHIVE = 1024 * 1024
PAGE_BYTES = 4096


def _tmpfs_pages(size: int) -> int:
    """Pages a tmpfs file takes on the camera's kernel 3.0.27: whole pages, and past 16 of them its
    index pages, which kernels before 3.1 also charge to the mount."""
    pages = -(-size // PAGE_BYTES)
    return pages + (1 + -(-pages // 1024) if pages > 16 else 0)


def tmp_bt_peak(archive: bytes) -> int:
    """Peak bytes of /tmp_bt that sd_boot_ilce6400.sh uses to unpack this MLV2.TAR.

    The peak is the end of the unpack, when card.tar still lies beside all its members. The worker's own
    receipt and check.log are counted as one page each. Anything else the firmware keeps there is not.
    """
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as card:
        sizes = [member.size for member in card.getmembers() if member.isfile()]
    worker_files = 2
    return PAGE_BYTES * (
        _tmpfs_pages(len(archive)) + sum(map(_tmpfs_pages, sizes)) + worker_files
    )


def auto_on_wifisync(path: Path) -> bytes:
    """A WiFiSync.mod with the auto-on flag set, every other byte kept. The file itself is not changed.

    The flags word is outside the code that the header's hash covers.
    """
    data = bytearray(path.read_bytes())
    if len(data) < 68:
        raise ValueError(f"{path} is not an SMOD v2 WiFiSync build")
    magic, version, flags = struct.unpack_from("<III", data, 0)
    name = bytes(data[12:44]).split(b"\0", 1)[0]
    if magic != SMOD_MAGIC or version != 2 or name != b"WiFiSync":
        raise ValueError(f"{path} is not an SMOD v2 WiFiSync build")
    struct.pack_into("<I", data, 8, flags | SMOD_V2_FLAG_AUTO_ON)
    return bytes(data)


def build_mlv2_sd_package(
    build: Path,
    *,
    target: str = "ilce_6400",
    include_arrivederci: bool = False,
    mods: list[Path] | None = None,
    dirs: list[Path] | None = None,
    card_out: Path | None = None,
    script_out: Path | None = None,
    wifisync: Path | None = None,
) -> dict[str, object]:
    """Write card/MLV2.TAR and companion/mlv2_sd_boot.sh for one build.

    wifisync selects the joint ILCE-6400 form (MLV2_ILCE6400_FORM=joint in build_wsl.sh): the default bundle
    with its pinned assets and the small guard only, then that file as an auto-on WiFiSync.mod, with room to
    unpack in the camera's 1 MiB /tmp_bt.
    """
    norm_target = {
        "a6100": "ilce_6100",
        "a7c": "ilce_7c",
        "a7c_203": "ilce_7c_203",
        "a7m3": "ilce_7m3",
    }.get(target, target)
    if norm_target not in (
        "ilce_6400",
        "ilce_6400a",
        "ilce_6100",
        "ilce_7c",
        "ilce_7c_203",
        "ilce_7m3",
        "ilce_7rm4a",
    ):
        raise ValueError(f"Unsupported SD package target: {target!r}")
    wifisync_data = None
    if wifisync is not None:
        if norm_target != "ilce_6400":
            raise ValueError(
                "The joint form with an auto-on WiFiSync is ILCE-6400 only"
            )
        if mods or dirs:
            raise ValueError(
                "The joint form keeps the default bundle; --mod and --dir replace it"
            )
        wifisync_data = auto_on_wifisync(wifisync)

    guard_path = build / "companion/mlv2_guard_compact.elf"
    if not guard_path.is_file():
        if norm_target == "ilce_6400":
            raise ValueError(
                f"No {guard_path}: the ILCE-6400 package needs the small guard, which build_wsl.sh links against "
                "the camera's libc (MLV2_ILCE6400_FORM=joint with MLV2_COMPACT_LIBC); the static guard does not "
                "fit /tmp_bt"
            )
        guard_path = build / "mlv2_guard_arm"
    members = {
        "guard": guard_path.read_bytes(),
        "mlv2.req": (build / "mlv2.req").read_bytes(),
        "core.bin": (build / "core.bin").read_bytes(),
    }
    mod_list = list(mods or [])
    dir_list = list(dirs or [])
    if mod_list:
        try:
            from src.a6400.mod_manager.catalog import resolve_required_mod_paths
        except ImportError:
            resolve_required_mod_paths = None
        if resolve_required_mod_paths is not None:
            mod_list, _auto_deps = resolve_required_mod_paths(
                mod_list, target_id=norm_target
            )
    if mod_list or dir_list:
        for mod_path in mod_list:
            members[mod_path.name] = mod_path.read_bytes()
        for dir_path in dir_list:
            for item in sorted(dir_path.iterdir()):
                if item.is_file():
                    members[f"{dir_path.name}/{item.name}"] = item.read_bytes()
    elif norm_target == "ilce_7rm4a":
        # No released mods for this body yet (E0828): the build's three hookless demo mods.
        for name in ("HelloA7M3.mod", "HelloAction.mod", "HelloOptions.mod"):
            members[name] = (build / name).read_bytes()
    elif norm_target in (
        "ilce_6400a",
        "ilce_6100",
        "ilce_7c",
        "ilce_7c_203",
        "ilce_7m3",
    ):
        mod_dir = (
            MODS_ROOT
            / {
                "ilce_6400a": "ilce_6400a",
                "ilce_6100": "ilce_6100",
                "ilce_7c": "focus_bracket_a7c",
                "ilce_7c_203": "ilce_7c_203",
                "ilce_7m3": "ilce_7m3",
            }[norm_target]
        )
        excluded = {"UsbStreamingTest.mod"}
        if not include_arrivederci:
            excluded.add("Arrivederci.mod")
        for mod_path in sorted(mod_dir.glob("*.mod"), key=lambda p: p.name):
            if mod_path.name in excluded:
                continue
            members[mod_path.name] = mod_path.read_bytes()
    else:
        touch = MODS_ROOT / "menu_touch_full/MenuTouchFull.mod"
        icon = PROJECT_ROOT / (
            "artifacts/publish/mod-loader-sd/artifacts/hardware/sd-standalone-v1/"
            "boot-mod-loader/ModsTabIcon.rle"
        )
        if not icon.is_file():
            icon = MODS_ROOT / "mods_tab_look/mods_tab_icon.rle"
        verified_assets = (
            ("MenuTouchFull.mod", touch, MENU_TOUCH_FULL_SHA256),
            ("ModsTabIcon.rle", icon, MODS_TAB_ICON_SHA256),
        )
        for member_name, path, expected in verified_assets:
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"Asset identity mismatch: {path}")
            members[member_name] = data
        if wifisync_data is not None:
            members["WiFiSync.mod"] = wifisync_data

    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w", format=tarfile.USTAR_FORMAT) as card:
        for name, data in members.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o600
            card.addfile(member, io.BytesIO(data))
    payload = archive.getvalue()
    if len(payload) > 4 * 1024 * 1024:
        raise ValueError("SD archive exceeds the camera reader limit")
    if wifisync_data is not None:
        if len(payload) > MAX_JOINT_ARCHIVE:
            raise ValueError(
                f"Joint SD archive is {len(payload)} B; the installer takes at most {MAX_JOINT_ARCHIVE} B"
            )
        peak = tmp_bt_peak(payload)
        if peak > TMP_BT_BYTES:
            raise ValueError(
                f"Joint SD archive needs {peak} B of /tmp_bt to unpack; the camera mounts it at {TMP_BT_BYTES} B "
                f"(guard {len(members['guard'])} B, archive {len(payload)} B)"
            )

    if norm_target == "ilce_7rm4a":
        sh_template = "tools/native_camera/mlv2/sd_boot_ilce7rm4a.sh"
    elif norm_target == "ilce_7m3":
        sh_template = "tools/native_camera/mlv2/sd_boot_ilce7m3.sh"
    elif norm_target in ("ilce_6400a", "ilce_6100", "ilce_7c", "ilce_7c_203"):
        sh_template = "tools/native_camera/mlv2/sd_boot_ilce6400a.sh"
    else:
        sh_template = "tools/native_camera/mlv2/sd_boot_ilce6400.sh"
    body = (LOADER_ROOT / sh_template).read_text(encoding="ascii")
    header, body = body.split("\n", 1)
    digest = hashlib.sha256(payload).hexdigest()
    # The ILCE-6400 worker takes either digest by its length. The SHA-1 form is the one its camera runs used.
    script_digest = (
        hashlib.sha1(payload).hexdigest() if norm_target == "ilce_6400" else digest
    )
    script_text = f"{header}\nset -- {script_digest}\n{body}"

    dest_tar = card_out if card_out is not None else (build / "card/MLV2.TAR")
    dest_sh = (
        script_out if script_out is not None else (build / "companion/mlv2_sd_boot.sh")
    )
    dest_tar.parent.mkdir(parents=True, exist_ok=True)
    dest_sh.parent.mkdir(parents=True, exist_ok=True)
    with dest_tar.open("wb") as output:
        output.write(payload)
    with dest_sh.open("w", encoding="ascii", newline="\n") as output:
        output.write(script_text)

    return {
        "tar_path": str(dest_tar),
        "script_path": str(dest_sh),
        "tar_bytes": len(payload),
        "tar_sha256": digest,
        "members": list(members.keys()),
    }


def main(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument(
        "--target",
        choices=(
            "ilce_6400",
            "ilce_6400a",
            "ilce_6100",
            "a6100",
            "ilce_7c",
            "a7c",
            "ilce_7c_203",
            "a7c_203",
            "ilce_7m3",
            "a7m3",
            "ilce_7rm4a",
        ),
        default="ilce_6400",
    )
    parser.add_argument(
        "--include-arrivederci",
        action="store_true",
        help="Explicitly bundle Arrivederci.mod into MLV2.TAR (color matrix persists in Backup.bin if powered off while ON).",
    )
    parser.add_argument(
        "--mod",
        type=Path,
        action="append",
        default=[],
        help="Extra .mod file to include instead of the default target bundle",
    )
    parser.add_argument(
        "--dir",
        type=Path,
        action="append",
        default=[],
        help="Extra directory (e.g. sabin, grain) to include at archive root",
    )
    parser.add_argument(
        "--wifisync",
        type=Path,
        help="Joint ILCE-6400 form: add this WiFiSync.mod, switched to auto-on, beside the default bundle.",
    )
    args = parser.parse_args(argv)
    res = build_mlv2_sd_package(
        args.build,
        target=args.target,
        include_arrivederci=args.include_arrivederci,
        mods=args.mod,
        dirs=args.dir,
        wifisync=args.wifisync,
    )
    print(
        f"Packaged MLV2.TAR ({res['tar_bytes']} B, sha256={str(res['tar_sha256'])[:12]}...) "
        f"with {len(res['members'])} entries"
    )


if __name__ == "__main__":
    main()
