"""The ILCE-6400 FW 2.00 SD package: what MLV2.TAR holds, the worker beside it, and the build switch.

Run from the repository root: ``python -m unittest tools.native_camera.mlv2.test_mlv2_sd_package_ilce6400``

The package tests use stand-in mods and need nothing else. ``JointBuildTests`` runs the real build; it is
skipped unless arm-linux-gnueabi-gcc is on PATH and MLV2_COMPACT_LIBC, MLV2_MODS_ROOT and MLV2_WIFISYNC_MOD are
set as build_wsl.sh describes them.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.native_camera.mlv2.sd_boot_harness import make_card_tar
from tools.research import package_mlv2_sd

MLV2 = Path(__file__).resolve().parent
WORKER = MLV2 / "sd_boot_ilce6400.sh"
DEFAULT_MEMBERS = [
    "guard",
    "mlv2.req",
    "core.bin",
    "MenuTouchFull.mod",
    "ModsTabIcon.rle",
]
JOINT_MEMBERS = [*DEFAULT_MEMBERS, "WiFiSync.mod"]
TOUCH, ICON = b"SMODMTF", b"RLEICON"

ARM_GCC = shutil.which("arm-linux-gnueabi-gcc")
BUILD_INPUTS = ("MLV2_COMPACT_LIBC", "MLV2_MODS_ROOT", "MLV2_WIFISYNC_MOD")


def smod_v2(name: str, flags: int) -> bytes:
    """A minimal SMOD v2 file: header and a two-instruction body."""
    code = b"\x70\x47\x00\xbf"
    return (
        struct.pack(
            "<III32s6I",
            0x444F4D53,
            2,
            flags,
            name.encode("ascii").ljust(32, b"\0"),
            len(code),
            0,
            0,
            1,
            1,
            0,
        )
        + code
    )


def smod_flags(data: bytes) -> int:
    return struct.unpack_from("<I", data, 8)[0]


def tar_members(path: Path) -> dict[str, bytes]:
    with tarfile.open(path, mode="r:") as tf:
        return {m.name: tf.extractfile(m).read() for m in tf.getmembers()}  # type: ignore[union-attr]


def run_build(
    out: Path, *args: str, env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    """build_wsl.sh OUT ARGS with the target, the form, its inputs and CI_SKIP_SYSROOT taken only from env."""
    dropped = ("MLV2_TARGET", "MLV2_ILCE6400_FORM", "CI_SKIP_SYSROOT", *BUILD_INPUTS)
    full = {k: v for k, v in os.environ.items() if k not in dropped} | env
    return subprocess.run(
        ["bash", str(MLV2 / "build_wsl.sh"), str(out), *args],
        env=full,
        capture_output=True,
        text=True,
        check=False,
    )


class PackageTests(unittest.TestCase):
    """package_mlv2_sd with a stand-in build and stand-in mods."""

    def setUp(self) -> None:
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.build = tmp / "build"
        (self.build / "companion").mkdir(parents=True)
        for name, data in (
            ("mlv2_guard_arm", b"STATIC"),
            ("mlv2.req", b"R"),
            ("core.bin", b"C"),
            ("companion/mlv2_guard_compact.elf", b"SMALL"),
        ):
            (self.build / name).write_bytes(data)
        self.mods = tmp / "mods"
        for name, data in (
            ("menu_touch_full/MenuTouchFull.mod", TOUCH),
            ("mods_tab_look/mods_tab_icon.rle", ICON),
        ):
            path = self.mods / name
            path.parent.mkdir(parents=True)
            path.write_bytes(data)
        self.wifisync = tmp / "WiFiSync.mod"
        self.wifisync.write_bytes(smod_v2("WiFiSync", 0x24))
        for name, value in (
            ("MODS_ROOT", self.mods),
            ("PROJECT_ROOT", tmp),
            ("MENU_TOUCH_FULL_SHA256", hashlib.sha256(TOUCH).hexdigest()),
            ("MODS_TAB_ICON_SHA256", hashlib.sha256(ICON).hexdigest()),
        ):
            self.enterContext(mock.patch.object(package_mlv2_sd, name, value))
        self.tar = self.build / "card/MLV2.TAR"
        self.script = self.build / "companion/mlv2_sd_boot.sh"

    def package(self, **kwargs: object) -> dict[str, object]:
        return package_mlv2_sd.build_mlv2_sd_package(self.build, **kwargs)  # type: ignore[arg-type]

    def assert_refused(self, why: str, **kwargs: object) -> None:
        with self.assertRaisesRegex(ValueError, why):
            self.package(**kwargs)
        self.assertFalse(self.tar.exists())
        self.assertFalse(self.script.exists())

    def test_default_package_holds_the_bundle(self) -> None:
        res = self.package()
        self.assertEqual(res["members"], DEFAULT_MEMBERS)
        self.assertEqual(list(tar_members(self.tar)), DEFAULT_MEMBERS)

    def test_script_is_the_worker_with_the_archive_digest_on_line_two(self) -> None:
        for label, kwargs in (("default", {}), ("joint", {"wifisync": self.wifisync})):
            with self.subTest(label):
                self.package(**kwargs)
                lines = self.script.read_text(encoding="ascii").split("\n")
                self.assertEqual(
                    lines[1],
                    f"set -- {hashlib.sha1(self.tar.read_bytes()).hexdigest()}",
                )
                del lines[1]
                self.assertEqual("\n".join(lines), WORKER.read_text(encoding="ascii"))
                # The installer sends it as one upload.
                self.assertLessEqual(self.script.stat().st_size, 16_000)

    def test_joint_package_adds_an_auto_on_wifisync_and_leaves_the_source_alone(
        self,
    ) -> None:
        source = self.wifisync.read_bytes()
        res = self.package(wifisync=self.wifisync)
        members = tar_members(self.tar)
        self.assertEqual(list(members), JOINT_MEMBERS)
        self.assertEqual(res["members"], JOINT_MEMBERS)
        self.assertEqual(members["guard"], b"SMALL")
        packed = members["WiFiSync.mod"]
        self.assertEqual(smod_flags(packed), 0x2C)
        self.assertEqual(
            packed[:8] + packed[12:],
            source[:8] + source[12:],
            "only the flags word differs",
        )
        self.assertEqual(self.wifisync.read_bytes(), source)

    def test_joint_package_refuses_another_mod_body_or_bundle(self) -> None:
        other = self.build / "Other.mod"
        other.write_bytes(smod_v2("Other", 0x24))
        short = self.build / "Short.mod"
        short.write_bytes(b"SMOD")
        self.assert_refused("WiFiSync", wifisync=other)
        self.assert_refused("WiFiSync", wifisync=short)
        self.assert_refused("ILCE-6400", wifisync=self.wifisync, target="ilce_6400a")
        self.assert_refused("default bundle", wifisync=self.wifisync, mods=[other])

    def test_an_asset_that_is_not_the_pinned_one_is_refused(self) -> None:
        (self.mods / "menu_touch_full/MenuTouchFull.mod").write_bytes(b"other")
        self.assert_refused("Asset identity mismatch", wifisync=self.wifisync)

    def test_no_ilce6400_package_takes_the_static_guard(self) -> None:
        (self.build / "companion/mlv2_guard_compact.elf").unlink()
        for label, kwargs in (("default", {}), ("joint", {"wifisync": self.wifisync})):
            with self.subTest(label):
                self.assert_refused("MLV2_ILCE6400_FORM=joint", **kwargs)

    def test_joint_package_that_overfills_tmp_bt_is_refused(self) -> None:
        # About the size of the static guard.
        (self.build / "companion/mlv2_guard_compact.elf").write_bytes(b"G" * 620_732)
        self.assert_refused("/tmp_bt.*1048576", wifisync=self.wifisync)

    def test_tmp_bt_peak_counts_pages_of_the_archive_its_members_and_the_worker_files(
        self,
    ) -> None:
        for label, members, pages in (
            # 10,240-byte archive: 3 pages. Members: 2 + 1. The worker's receipt and check.log: 2.
            ("small files", {"guard": b"G" * 5000, "core.bin": b"C"}, 8),
            # 71,680-byte archive: 18 pages and 2 index pages. Member: 17 and 2 index pages. Worker: 2.
            ("past 16 pages", {"guard": b"G" * 65_537}, 41),
        ):
            with self.subTest(label):
                self.assertEqual(
                    package_mlv2_sd.tmp_bt_peak(make_card_tar(members)), pages * 4096
                )


@unittest.skipUnless(
    shutil.which("bash") and shutil.which("sha256sum"), "needs bash and coreutils"
)
class FormSwitchTests(unittest.TestCase):
    """build_wsl.sh refuses an ILCE-6400 build it cannot package before it makes the output folder."""

    def setUp(self) -> None:
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def assert_refused(self, says: str, *args: str, env: dict[str, str]) -> None:
        out = self.tmp / "out"
        res = run_build(out, *args, env=env)
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn(says, res.stderr)
        self.assertFalse(out.exists())

    def test_no_form_names_the_joint_form(self) -> None:
        for label, args in (
            ("no target", ()),
            ("ilce_6400", ("--target", "ilce_6400")),
            ("a6400", ("--target", "a6400")),
        ):
            with self.subTest(label):
                self.assert_refused("needs MLV2_ILCE6400_FORM=joint", *args, env={})

    def test_unknown_form_other_body_or_skipped_companions(self) -> None:
        for label, target, env in (
            ("unknown form", "ilce_6400", {"MLV2_ILCE6400_FORM": "bogus"}),
            ("another body", "a7c", {"MLV2_ILCE6400_FORM": "joint"}),
            (
                "skipped companions",
                "ilce_6400",
                {"MLV2_ILCE6400_FORM": "joint", "CI_SKIP_SYSROOT": "1"},
            ),
        ):
            with self.subTest(label):
                self.assert_refused("MLV2_ILCE6400_FORM", "--target", target, env=env)

    def test_a_libc_that_is_not_this_cameras(self) -> None:
        other = self.tmp / "libc-2.11.2.so"
        other.write_bytes(b"\x7fELF another body's libc")
        for label, env in (
            ("unset", {}),
            ("missing file", {"MLV2_COMPACT_LIBC": str(self.tmp / "absent.so")}),
            ("another libc", {"MLV2_COMPACT_LIBC": str(other)}),
        ):
            with self.subTest(label):
                self.assert_refused(
                    "MLV2_COMPACT_LIBC",
                    "--target",
                    "ilce_6400",
                    env={"MLV2_ILCE6400_FORM": "joint", **env},
                )


@unittest.skipUnless(
    ARM_GCC and all(os.environ.get(name) for name in BUILD_INPUTS),
    f"needs arm-linux-gnueabi-gcc on PATH and {', '.join(BUILD_INPUTS)}",
)
class JointBuildTests(unittest.TestCase):
    """One real joint build, one loader-only build and one ILCE-6400A build."""

    out: dict[str, Path]

    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        inputs = {name: os.environ[name] for name in BUILD_INPUTS}
        mods = {"MLV2_MODS_ROOT": inputs["MLV2_MODS_ROOT"]}
        cls.out = {}
        for form, target, env in (
            ("joint", "ilce_6400", {"MLV2_ILCE6400_FORM": "joint", **inputs}),
            ("loader only", "ilce_6400", {"CI_SKIP_SYSROOT": "1"}),
            ("ilce_6400a", "ilce_6400a", mods),
        ):
            cls.out[form] = Path(tmp.name) / form
            res = run_build(cls.out[form], "--target", target, env=env)
            if res.returncode:
                raise AssertionError(
                    f"{form} build failed ({res.returncode}):\n{res.stdout}\n{res.stderr}"
                )

    def test_another_body_is_packaged_from_the_named_mods_folder(self) -> None:
        # This repository has no mods/, so only MLV2_MODS_ROOT can lead the build to them.
        members = tar_members(self.out["ilce_6400a"] / "card/MLV2.TAR")
        self.assertIn("MenuTouchFull.mod", members)
        self.assertTrue(
            (self.out["ilce_6400a"] / "companion/mlv2_sd_boot_hook.so").is_file()
        )

    def test_the_hook_names_the_debugger_and_not_the_camera_process(self) -> None:
        hook = (self.out["joint"] / "companion/mlv2_sd_boot_hook.so").read_bytes()
        self.assertIn(b"/setting/a6400_usb_debugd.elf\0", hook)
        self.assertNotIn(b"/usr/bin/im.elf\0", hook)

    def test_a_build_without_the_companions_makes_the_loader_and_no_package(
        self,
    ) -> None:
        out = self.out["loader only"]
        for name in ("core.bin", "mlv2.req", "mlv2_guard_arm", "TestMod.mod"):
            self.assertTrue((out / name).is_file(), name)
        self.assertFalse((out / "card").exists())
        self.assertFalse((out / "companion").exists())

    def test_members_of_the_joint_archive(self) -> None:
        members = tar_members(self.out["joint"] / "card/MLV2.TAR")
        self.assertEqual(list(members), JOINT_MEMBERS)
        source = Path(os.environ["MLV2_WIFISYNC_MOD"]).read_bytes()
        packed = members["WiFiSync.mod"]
        self.assertEqual(
            smod_flags(packed),
            smod_flags(source) | package_mlv2_sd.SMOD_V2_FLAG_AUTO_ON,
        )
        self.assertEqual(packed[:8] + packed[12:], source[:8] + source[12:])

    def test_joint_archive_holds_the_small_guard_and_fits_tmp_bt(self) -> None:
        joint = self.out["joint"]
        guard = tar_members(joint / "card/MLV2.TAR")["guard"]
        self.assertEqual(
            guard, (joint / "companion/mlv2_guard_compact.elf").read_bytes()
        )
        self.assertLess(len(guard), 20_000)
        self.assertLessEqual(
            package_mlv2_sd.tmp_bt_peak((joint / "card/MLV2.TAR").read_bytes()),
            1_048_576,
        )


if __name__ == "__main__":
    unittest.main()
