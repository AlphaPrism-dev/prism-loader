"""Package a Mod Loader v2 build for the camera-side SD worker."""

import argparse
import hashlib
import io
import tarfile
from pathlib import Path

try:
    from project_paths import PROJECT_ROOT
except ImportError:
    # project_paths is part of the shared workspace. Without it, the project root is this repository.
    PROJECT_ROOT = Path(__file__).resolve().parents[2]


def build_mlv2_sd_package(
    build: Path,
    *,
    target: str = "ilce_6400",
    include_arrivederci: bool = False,
    mods: list[Path] | None = None,
    dirs: list[Path] | None = None,
    card_out: Path | None = None,
    script_out: Path | None = None,
) -> dict[str, object]:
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

    guard_path = build / "companion/mlv2_guard_compact.elf"
    if not guard_path.is_file():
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
            PROJECT_ROOT
            / {
                "ilce_6400a": "mods/ilce_6400a",
                "ilce_6100": "mods/ilce_6100",
                "ilce_7c": "mods/focus_bracket_a7c",
                "ilce_7c_203": "mods/ilce_7c_203",
                "ilce_7m3": "mods/ilce_7m3",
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
        touch = PROJECT_ROOT / "mods/menu_touch_full/MenuTouchFull.mod"
        icon = PROJECT_ROOT / (
            "artifacts/publish/mod-loader-sd/artifacts/hardware/sd-standalone-v1/"
            "boot-mod-loader/ModsTabIcon.rle"
        )
        if not icon.is_file():
            icon = PROJECT_ROOT / "mods/mods_tab_look/mods_tab_icon.rle"
        verified_assets = (
            (
                "MenuTouchFull.mod",
                touch,
                "01e64ae70e8ae82ad8fa87ef6db35abdb86203891de3e211b2d43d149352c821",
            ),
            (
                "ModsTabIcon.rle",
                icon,
                "1690720dce59a39505284190f049425e8fcceef3c6c302288c19b3ff17ae0fc6",
            ),
        )
        for member_name, path, expected in verified_assets:
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"Asset identity mismatch: {path}")
            members[member_name] = data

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

    if norm_target == "ilce_7rm4a":
        sh_template = "tools/native_camera/mlv2/sd_boot_ilce7rm4a.sh"
    elif norm_target == "ilce_7m3":
        sh_template = "tools/native_camera/mlv2/sd_boot_ilce7m3.sh"
    elif norm_target in ("ilce_6400a", "ilce_6100", "ilce_7c", "ilce_7c_203"):
        sh_template = "tools/native_camera/mlv2/sd_boot_ilce6400a.sh"
    else:
        sh_template = "tools/native_camera/mlv2/sd_boot.sh"
    body = (PROJECT_ROOT / sh_template).read_text(encoding="ascii")
    header, body = body.split("\n", 1)
    digest = hashlib.sha256(payload).hexdigest()
    script_text = f"{header}\nset -- {digest}\n{body}"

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
    args = parser.parse_args(argv)
    res = build_mlv2_sd_package(
        args.build,
        target=args.target,
        include_arrivederci=args.include_arrivederci,
        mods=args.mod,
        dirs=args.dir,
    )
    print(
        f"Packaged MLV2.TAR ({res['tar_bytes']} B, sha256={str(res['tar_sha256'])[:12]}...) "
        f"with {len(res['members'])} entries"
    )


if __name__ == "__main__":
    main()
