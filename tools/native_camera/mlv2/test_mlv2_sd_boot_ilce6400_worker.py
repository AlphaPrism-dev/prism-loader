"""The ILCE-6400 FW 2.00 SD worker: strike counter, boot log, and an install that ends with the mods ON.

Runs the real ``sd_boot_ilce6400.sh`` on the host through ``sd_boot_harness.py``; no camera.
Run from the repository root:
``python -m unittest tools.native_camera.mlv2.test_mlv2_sd_boot_ilce6400_worker``
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tools.native_camera.mlv2.sd_boot_harness import (
    BOOT_LOG,
    CAMERA_BUSYBOX_APPLETS,
    GUARD_CHECK_OK,
    GUARD_FREEZE_93,
    GUARD_FREEZE_93_NOT_RESUMED,
    GUARD_FREEZE_95,
    GUARD_INSTALLED,
    HOST_OVERRIDES,
    MODELLED_APPLETS,
    OUTCOMES,
    SETTING_WRITES,
    STRIKES,
    WORKER,
    BootResult,
    SdBootRig,
    log_with_lines,
    make_card_tar,
)

HOST_OK = os.name != "nt" and all(
    shutil.which(tool)
    for tool in ("sh", "sha256sum", "tar", "cut", "grep", "sed", "tail", "wc")
)


INSTALL_CALL = ("guard", "install", "mlv2.req")


@unittest.skipUnless(HOST_OK, "needs a POSIX sh and coreutils")
class SdWorkerStrikeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rig = self.new_rig()

    def new_rig(self) -> SdBootRig:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return SdBootRig(Path(tmp.name), clear_secs=6)

    def boot(self, rig: SdBootRig | None = None, **plan: object) -> BootResult:
        """One boot, checked for the invariants every boot must keep."""
        result = (rig or self.rig).boot(**plan)
        self.assertFalse(
            result.clock_limit_hit, "worker ran past the fake-time ceiling"
        )
        self.assertLessEqual(
            result.setting_changes,
            SETTING_WRITES,
            f"writes outside the allowed /setting files: {result.stderr}",
        )
        self.assertEqual(result.etc_changes, frozenset())
        return result

    def assert_stopped_without_install(
        self, result: BootResult, rig: SdBootRig | None = None
    ) -> None:
        self.assertFalse(result.installed, result)
        self.assertEqual(result.guard_calls, (("guard", "check", "mlv2.req"),))
        self.assertEqual(
            (rig or self.rig).log_lines(), [f"{result.boot_id} MLV2_SD_STRIKE_STOP"]
        )
        # Cleanup as on any early exit: no stage dir, no mods dir left behind.
        self.assertFalse(result.dirs.stage.exists())
        self.assertFalse(result.dirs.mods.exists())

    def test_no_strikes_file_installs_and_writes_1(self) -> None:
        result = self.boot(im_exit_at=3)
        self.assertTrue(result.installed, result)
        self.assertEqual(self.rig.strikes(), b"1\n")
        self.assertEqual(
            result.receipt,
            f"{GUARD_CHECK_OK}\n{GUARD_INSTALLED}\nMLV2_SD_INSTALLED\n",
        )

    def test_strikes_1_installs_and_writes_2(self) -> None:
        self.rig.strikes_path.write_bytes(b"1\n")
        result = self.boot(im_exit_at=3)
        self.assertTrue(result.installed, result)
        self.assertEqual(self.rig.strikes(), b"2\n")

    def test_strikes_2_stops_before_guard_install(self) -> None:
        self.rig.strikes_path.write_bytes(b"2\n")
        result = self.boot()
        self.assert_stopped_without_install(result)
        self.assertEqual(self.rig.strikes(), b"2\n")

    def test_bad_strikes_file_stops_without_install(self) -> None:
        cases = {
            "empty": b"",
            "newline only": b"\n",
            "not a number": b"x\n",
            "negative": b"-1\n",
            "two lines": b"1\n2\n",
            "leading space": b" 1\n",
            "leading zero": b"01\n",
            "carriage return": b"1\r\n",
            "out of range": b"100\n",
        }
        for label, content in cases.items():
            with self.subTest(label):
                rig = self.new_rig()
                rig.strikes_path.write_bytes(content)
                result = self.boot(rig)
                self.assert_stopped_without_install(result, rig)
                self.assertEqual(rig.strikes(), content)

    @unittest.skipIf(
        hasattr(os, "geteuid") and os.geteuid() == 0, "root reads a mode-000 file"
    )
    def test_unreadable_strikes_file_stops_without_install(self) -> None:
        self.rig.strikes_path.write_bytes(b"1\n")
        self.rig.strikes_path.chmod(0)
        result = self.boot()
        self.assert_stopped_without_install(result)
        self.rig.strikes_path.chmod(0o600)
        self.assertEqual(self.rig.strikes(), b"1\n")

    def test_failed_strike_write_step_stops_without_install(self) -> None:
        # (failure, plan changes, strikes after): the start had strikes 1.
        cases = (
            ("temporary write", {}, b"1\n"),
            (
                "rename",
                {"fail": ((0, "mv -f *mlv2_sd_strikes.tmp *mlv2_sd_strikes"),)},
                b"1\n",
            ),
            ("sync", {"fail": ((0, "sync"),)}, b"2\n"),
            ("read-back", {"fail": ((1, "cat *mlv2_sd_strikes"),)}, b"2\n"),
        )
        for label, plan, strikes_after in cases:
            with self.subTest(label):
                rig = self.new_rig()
                rig.strikes_path.write_bytes(b"1\n")
                if label == "temporary write":
                    # A directory in the temporary file's place makes the write fail.
                    (rig.setting / "mlv2_sd_strikes.tmp").mkdir()
                result = self.boot(rig, **plan)
                self.assert_stopped_without_install(result, rig)
                self.assertEqual(rig.strikes(), strikes_after)
                if label != "temporary write":
                    self.assertFalse((rig.setting / "mlv2_sd_strikes.tmp").exists())

    def test_alive_past_clear_interval_clears_strikes_once(self) -> None:
        # Clear interval 6 s; im.elf lives 20 s after guard install.
        self.rig.strikes_path.write_bytes(b"1\n")
        result = self.boot(im_exit_at=20)
        self.assertTrue(result.installed)
        self.assertEqual(self.rig.strikes(), b"0\n")
        self.assertEqual(
            self.rig.log_lines(),
            [
                f"{result.boot_id} MLV2_SD_INSTALLED",
                f"{result.boot_id} MLV2_SD_STRIKES_CLEARED",
            ],
        )
        # The receipt keeps its outcomes; the clear is only in the persistent log.
        self.assertEqual(
            result.receipt,
            f"{GUARD_CHECK_OK}\n{GUARD_INSTALLED}\nMLV2_SD_INSTALLED\n",
        )

    def test_im_elf_exiting_before_clear_interval_keeps_strikes(self) -> None:
        self.rig.strikes_path.write_bytes(b"1\n")
        result = self.boot(im_exit_at=5)
        self.assertTrue(result.installed)
        self.assertEqual(self.rig.strikes(), b"2\n")
        self.assertEqual(self.rig.log_lines(), [f"{result.boot_id} MLV2_SD_INSTALLED"])

    def test_reused_pid_with_later_start_time_keeps_strikes(self) -> None:
        # Another im.elf takes the PID at 3 s and lives past the interval.
        result = self.boot(im_pid_reused_at=3, im_exit_at=20)
        self.assertTrue(result.installed)
        self.assertEqual(self.rig.strikes(), b"1\n")
        self.assertEqual(self.rig.log_lines(), [f"{result.boot_id} MLV2_SD_INSTALLED"])

    def test_failed_clear_write_logs_no_clear(self) -> None:
        # The second sync is the clear's.
        result = self.boot(im_exit_at=20, fail=((1, "sync"),))
        self.assertTrue(result.installed)
        self.assertEqual(self.rig.strikes(), b"0\n")
        self.assertEqual(self.rig.log_lines(), [f"{result.boot_id} MLV2_SD_INSTALLED"])

    def test_failed_guard_install_logs_guard_failed_not_installed(self) -> None:
        result = self.boot(guard_installs=(GUARD_FREEZE_95,))
        self.assertIn(INSTALL_CALL, result.guard_calls)
        self.assertNotEqual(result.rc, 0)
        self.assertEqual(
            self.rig.log_lines(), [f"{result.boot_id} MLV2_SD_GUARD_FAILED"]
        )
        # Counted: the failure came after the increment.
        self.assertEqual(self.rig.strikes(), b"1\n")
        # The receipt survives (guard install started) and never claims an install.
        self.assertIsNotNone(result.receipt)
        self.assertNotIn("MLV2_SD_INSTALLED", result.receipt or "")

    def assert_start(
        self, rig: SdBootRig, result: BootResult, *, installs: int, log: list[str]
    ) -> None:
        """The start ran guard install this often and logged exactly these outcomes."""
        self.assertEqual(result.guard_calls.count(INSTALL_CALL), installs)
        mine = [line for line in rig.log_lines() if line.startswith(result.boot_id)]
        self.assertEqual(mine, [f"{result.boot_id} {outcome}" for outcome in log])

    def test_freeze_failure_is_retried_once_and_the_start_counts_once(self) -> None:
        result = self.boot(
            guard_installs=(GUARD_FREEZE_93, GUARD_INSTALLED), im_exit_at=3
        )
        self.assert_start(
            self.rig,
            result,
            installs=2,
            log=["MLV2_SD_GUARD_RETRY", "MLV2_SD_INSTALLED"],
        )
        self.assertEqual(self.rig.strikes(), b"1\n")
        self.assertIn(("sleep", "1"), result.busybox_calls)
        # Both runs' output is in the receipt.
        self.assertEqual(
            result.receipt,
            f"{GUARD_CHECK_OK}\n{GUARD_FREEZE_93}\n{GUARD_INSTALLED}\nMLV2_SD_INSTALLED\n",
        )

    def test_retried_start_clears_its_strike_after_the_hold(self) -> None:
        result = self.boot(
            guard_installs=(GUARD_FREEZE_93, GUARD_INSTALLED), im_exit_at=20
        )
        self.assert_start(
            self.rig,
            result,
            installs=2,
            log=["MLV2_SD_GUARD_RETRY", "MLV2_SD_INSTALLED", "MLV2_SD_STRIKES_CLEARED"],
        )
        self.assertEqual(self.rig.strikes(), b"0\n")

    def test_second_guard_failure_is_final(self) -> None:
        for label, second in (
            ("freeze again", GUARD_FREEZE_93),
            ("another failure", GUARD_FREEZE_95),
        ):
            with self.subTest(label):
                rig = self.new_rig()
                # A third run would install.
                result = self.boot(
                    rig, guard_installs=(GUARD_FREEZE_93, second, GUARD_INSTALLED)
                )
                self.assert_start(
                    rig,
                    result,
                    installs=2,
                    log=["MLV2_SD_GUARD_RETRY", "MLV2_SD_GUARD_FAILED"],
                )
                self.assertEqual(result.rc, 1)
                self.assertEqual(rig.strikes(), b"1\n")

    def test_other_first_failures_are_not_retried(self) -> None:
        for label, first in (
            ("another freeze failure", GUARD_FREEZE_95),
            ("threads not let go", GUARD_FREEZE_93_NOT_RESUMED),
            ("no resume line", "MLV2_RESULT=-93 freeze"),
            ("result line not exact", f"{GUARD_FREEZE_93} x"),
        ):
            with self.subTest(label):
                rig = self.new_rig()
                result = self.boot(rig, guard_installs=(first, GUARD_INSTALLED))
                self.assert_start(rig, result, installs=1, log=["MLV2_SD_GUARD_FAILED"])
                self.assertEqual(rig.strikes(), b"1\n")

    def test_im_elf_changed_during_the_wait_gets_no_second_run(self) -> None:
        for label, plan in (
            ("exited", {"im_exit_at": 1}),
            ("PID reused", {"im_pid_reused_at": 1}),
        ):
            with self.subTest(label):
                rig = self.new_rig()
                result = self.boot(
                    rig, guard_installs=(GUARD_FREEZE_93, GUARD_INSTALLED), **plan
                )
                self.assert_start(
                    rig,
                    result,
                    installs=1,
                    log=["MLV2_SD_GUARD_FAILED"],
                )
                self.assertEqual(rig.strikes(), b"1\n")

    def test_card_pulled_before_the_retry_gets_no_second_run(self) -> None:
        # The card goes during the sleep between the two tries; a second run would install.
        pulled = {
            "guard_installs": (GUARD_FREEZE_93, GUARD_INSTALLED),
            "card_removed_at": 1,
        }
        for strikes in (b"1\n", b"2\n"):
            result = self.boot(**pulled)
            self.assert_start(
                self.rig, result, installs=1, log=["MLV2_SD_PACKAGE_UNAVAILABLE"]
            )
            self.assertEqual(result.rc, 0)
            # The strike counted before the first try stays.
            self.assertEqual(self.rig.strikes(), strikes)
            self.assertEqual(
                result.receipt,
                f"{GUARD_CHECK_OK}\n{GUARD_FREEZE_93}\nMLV2_SD_PACKAGE_UNAVAILABLE\n",
            )
        # Two such starts stop the next one, card in or not.
        third = self.boot()
        self.assert_start(self.rig, third, installs=0, log=["MLV2_SD_STRIKE_STOP"])

    def test_two_starts_that_fail_their_retry_stop_the_third(self) -> None:
        for strikes in (b"1\n", b"2\n"):
            result = self.boot(guard_installs=(GUARD_FREEZE_93,))
            self.assertEqual(result.guard_calls.count(INSTALL_CALL), 2)
            self.assertEqual(self.rig.strikes(), strikes)
        third = self.boot()
        self.assert_start(self.rig, third, installs=0, log=["MLV2_SD_STRIKE_STOP"])
        self.assertEqual(self.rig.strikes(), b"2\n")

    def test_each_outcome_logs_one_boot_id_line(self) -> None:
        # (outcome, plan, the log's lines after the boot as outcomes, the receipt's outcome lines).
        cases = (
            ("not ready", {"ready_at": None}, ["MLV2_SD_NOT_READY"], None),
            ("no package", {"card": False}, ["MLV2_SD_PACKAGE_UNAVAILABLE"], None),
            (
                "installed",
                {"im_exit_at": 3},
                ["MLV2_SD_INSTALLED"],
                ["MLV2_SD_INSTALLED"],
            ),
            (
                "cleared",
                {"im_exit_at": 8},
                ["MLV2_SD_INSTALLED", "MLV2_SD_STRIKES_CLEARED"],
                ["MLV2_SD_INSTALLED"],
            ),
            (
                "guard install failed",
                {"guard_installs": (GUARD_FREEZE_95,)},
                ["MLV2_SD_GUARD_FAILED"],
                [],
            ),
        )
        for label, plan, outcomes, receipt_outcomes in cases:
            with self.subTest(label):
                rig = self.new_rig()
                result = self.boot(rig, **plan)
                self.assertEqual(
                    rig.log_lines(), [f"{result.boot_id} {o}" for o in outcomes]
                )
                if receipt_outcomes is None:
                    self.assertIsNone(result.receipt)
                else:
                    receipt = (result.receipt or "").splitlines()
                    self.assertEqual(
                        [line for line in receipt if line.startswith("MLV2_SD_")],
                        receipt_outcomes,
                    )
        # The strike stop's line: boot two of a rig at strikes 2.
        rig = self.new_rig()
        rig.strikes_path.write_bytes(b"2\n")
        result = self.boot(rig)
        self.assertEqual(rig.log_lines(), [f"{result.boot_id} MLV2_SD_STRIKE_STOP"])

    def test_boot_id_is_the_kernel_boot_id_prefix(self) -> None:
        result = self.boot(im_exit_at=3)
        self.assertEqual(result.boot_id, "b0070001")
        self.assertEqual(self.rig.log_lines(), ["b0070001 MLV2_SD_INSTALLED"])

    def test_boot_id_falls_back_to_uptime(self) -> None:
        # No boot_id: the first field of /proc/uptime when the worker started (20.00 s).
        self.boot(kernel_boot_id=False, ready_at=4, im_exit_at=7)
        self.assertEqual(self.rig.log_lines(), ["20.00 MLV2_SD_INSTALLED"])

    def test_log_about_to_pass_8_kib_rotates_to_newest_half_of_complete_lines(
        self,
    ) -> None:
        # The strike stop appends one 29-byte line ("b0070001 MLV2_SD_STRIKE_STOP\n").
        # 27-byte lines: the 4 KiB cut falls inside a line. 32-byte lines: on a line boundary.
        for width in (27, 32):
            with self.subTest(line_bytes=width):
                rig = self.new_rig()
                rig.strikes_path.write_bytes(b"2\n")
                # As many lines as fit in 8 KiB: 8181 and 8192 bytes.
                old = [
                    f"{i:0{width - 19}d} MLV2_SD_INSTALLED"
                    for i in range(8192 // width)
                ]
                self.assertTrue(all(len(line) + 1 == width for line in old))
                rig.log_path.write_bytes(log_with_lines(old))
                self.assertGreater(rig.log_path.stat().st_size + 29, 8192)
                result = self.boot(rig)
                # Newest complete lines that fit in 4096 bytes, counted line by line.
                kept: list[str] = []
                for line in reversed(old):
                    if sum(len(k) + 1 for k in kept) + len(line) + 1 > 4096:
                        break
                    kept.insert(0, line)
                self.assertEqual(
                    rig.log_lines(), kept + [f"{result.boot_id} MLV2_SD_STRIKE_STOP"]
                )
                self.assertFalse((rig.setting / "mlv2_sd_boot.log.tmp").exists())

    def test_log_reaching_exactly_8_kib_is_not_rotated(self) -> None:
        self.rig.strikes_path.write_bytes(b"2\n")
        # 25-byte lines plus one filler line: 8163 bytes, so the 29-byte append ends at 8192.
        old = [f"{i:06d} MLV2_SD_INSTALLED" for i in range(8163 // 25)]
        filler = "x" * (8163 - 25 * len(old) - 1)
        lines = [filler] + old
        self.rig.log_path.write_bytes(log_with_lines(lines))
        self.assertEqual(self.rig.log_path.stat().st_size + 29, 8192)
        result = self.boot()
        self.assertEqual(
            self.rig.log_lines(), lines + [f"{result.boot_id} MLV2_SD_STRIKE_STOP"]
        )

    def test_host_mode_refuses_without_every_override(self) -> None:
        for name in HOST_OVERRIDES:
            with self.subTest(missing=name):
                rig = self.new_rig()
                result = rig.boot(drop_env=(name,))
                self.assertNotEqual(result.rc, 0)
                self.assertEqual(result.busybox_calls, ())
                self.assertEqual(result.reader_calls, ())
                self.assertEqual(result.guard_calls, ())
                self.assertIn(name, result.stderr)
                self.assertEqual(result.setting_changes, frozenset())
        for label, env in (
            ("empty override", (("MLV2_SD_HOST_PROC", ""),)),
            ("clear interval not a number", (("MLV2_SD_HOST_CLEAR_SECS", "6s"),)),
            ("unknown switch value", (("MLV2_SD_HOST", "yes"),)),
        ):
            with self.subTest(label):
                result = self.new_rig().boot(env=env)
                self.assertNotEqual(result.rc, 0)
                self.assertEqual(result.busybox_calls, ())

    def test_stand_in_models_only_camera_busybox_applets(self) -> None:
        self.assertLessEqual(MODELLED_APPLETS, CAMERA_BUSYBOX_APPLETS)
        self.assertNotIn("head", CAMERA_BUSYBOX_APPLETS)
        self.assertNotIn("printf", CAMERA_BUSYBOX_APPLETS)

    def test_guard_check_failure_is_logged_and_not_counted(self) -> None:
        cases: tuple[tuple[str, dict[str, Any], int], ...] = (
            (
                "hooks not stock",
                {"guard_check_output": "STATE hooks=foreign v1_build=-1 shim=zero"},
                1,
            ),
            ("guard exits 5", {"guard_check_rc": 5}, 5),
        )
        for label, plan, rc in cases:
            with self.subTest(label):
                rig = self.new_rig()
                rig.strikes_path.write_bytes(b"1\n")
                result = self.boot(rig, **plan)
                self.assertFalse(result.installed)
                self.assertEqual(result.rc, rc)
                self.assertEqual(rig.strikes(), b"1\n")
                self.assertEqual(
                    rig.log_lines(), [f"{result.boot_id} MLV2_SD_GUARD_CHECK_FAILED"]
                )
                self.assertNotIn(("cat", str(rig.strikes_path)), result.busybox_calls)
                self.assertFalse(result.dirs.stage.exists())

    def test_card_pulled_before_the_strike_costs_no_strike(self) -> None:
        self.rig.strikes_path.write_bytes(b"1\n")
        result = self.boot(fail=((0, "timeout 8 *reader --present"),))
        self.assert_start(
            self.rig, result, installs=0, log=["MLV2_SD_PACKAGE_UNAVAILABLE"]
        )
        self.assertEqual(self.rig.strikes(), b"1\n")
        self.assertFalse(result.dirs.stage.exists())

    def test_card_pulled_after_the_strike_stops_before_guard_install(self) -> None:
        result = self.boot(fail=((1, "timeout 8 *reader --present"),))
        self.assert_start(
            self.rig, result, installs=0, log=["MLV2_SD_PACKAGE_UNAVAILABLE"]
        )
        self.assertEqual(self.rig.strikes(), b"1\n")
        self.assertFalse(result.dirs.mods.exists())

    def test_failed_stage_step_after_the_strike_logs_stage_failed(self) -> None:
        # A package member under sd-managed/ leaves a directory where the flag file goes.
        blocked = make_card_tar(
            {"guard": b"G", "mlv2.req": b"R", "core.bin": b"C", "sd-managed/x": b"X"}
        )
        cases: tuple[tuple[str, dict[str, Any], dict[str, Any]], ...] = (
            ("mods folder", {}, {"fail": ((0, "mkdir *mods"),)}),
            ("mod move", {}, {"fail": ((0, "mv -f MenuTouchFull.mod *"),)}),
            ("flag file", {"card_tar": blocked}, {}),
        )
        for label, rig_options, plan in cases:
            with self.subTest(label):
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                rig = SdBootRig(Path(tmp.name), clear_secs=6, **rig_options)
                result = self.boot(rig, **plan)
                self.assert_start(rig, result, installs=0, log=["MLV2_SD_STAGE_FAILED"])
                self.assertNotEqual(result.rc, 0)
                self.assertEqual(rig.strikes(), b"1\n")
                self.assertFalse(result.dirs.mods.exists())

    def test_the_worker_logs_exactly_the_harness_outcomes(self) -> None:
        logged = re.findall(
            r"^[^#\n]*\bsd_log (\S+?);?(?:\s|$)",
            WORKER.read_text(encoding="ascii"),
            re.MULTILINE,
        )
        self.assertEqual(set(logged), set(OUTCOMES))

    def test_failed_unpack_step_logs_unpack_failed_and_cleans_up(self) -> None:
        # An archive that ends inside its last member: tar writes the first files, then fails.
        whole = make_card_tar({"guard": b"G" * 600, "core.bin": b"C" * 60_000})
        cases: tuple[tuple[str, dict[str, Any], dict[str, Any]], ...] = (
            ("digest mismatch", {"digest": "0" * 64}, {}),
            ("archive cut short", {"card_tar": whole[:20_000]}, {}),
            ("tar", {}, {"fail": ((0, "tar -xf card.tar"),)}),
            ("chmod", {}, {"fail": ((0, "chmod 700 guard"),)}),
        )
        for label, rig_options, plan in cases:
            with self.subTest(label):
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                rig = SdBootRig(Path(tmp.name), clear_secs=6, **rig_options)
                rig.strikes_path.write_bytes(b"1\n")
                result = self.boot(rig, **plan)
                self.assertEqual(
                    rig.log_lines(), [f"{result.boot_id} MLV2_SD_UNPACK_FAILED"]
                )
                self.assertNotEqual(result.rc, 0)
                self.assertEqual(result.guard_calls, ())
                self.assertEqual(rig.strikes(), b"1\n")
                self.assertFalse(result.dirs.stage.exists())
                self.assertFalse(result.dirs.mods.exists())

    def test_failed_unpack_on_a_first_start_leaves_no_strike_file(self) -> None:
        result = self.boot(fail=((0, "tar -xf card.tar"),))
        self.assertEqual(
            self.rig.log_lines(), [f"{result.boot_id} MLV2_SD_UNPACK_FAILED"]
        )
        self.assertIsNone(self.rig.strikes())

    def test_two_failed_starts_then_strike_stop(self) -> None:
        # Two starts in a row where im.elf dies before the clear interval, then a third boot.
        first = self.boot(im_exit_at=2)
        second = self.boot(im_exit_at=2)
        third = self.boot()
        self.assertTrue(first.installed)
        self.assertTrue(second.installed)
        self.assertFalse(third.installed)
        self.assertEqual(self.rig.strikes(), b"2\n")
        self.assertEqual(
            self.rig.log_lines(),
            [
                f"{first.boot_id} MLV2_SD_INSTALLED",
                f"{second.boot_id} MLV2_SD_INSTALLED",
                f"{third.boot_id} MLV2_SD_STRIKE_STOP",
            ],
        )
        self.assertEqual(len({first.boot_id, second.boot_id, third.boot_id}), 3)


# What the menu code must find for the mods to be ON: sd-managed and core.bin, no sd-disabled.
MODS_ON = {"core.bin", "receipt", "sd-managed"}
MODS_OFF = MODS_ON | {"sd-disabled"}
MOD_FILES = {"MenuTouchFull.mod", "ModsTabIcon.rle"}
INSTALLED = "MLV2_SD_INSTALLED"
CLEARED = "MLV2_SD_STRIKES_CLEARED"


def names(path: Path) -> set[str]:
    return {p.name for p in path.iterdir()}


@unittest.skipUnless(HOST_OK, "needs a POSIX sh and coreutils")
class SdWorkerInstallAndExitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.rig = self.new_rig("rig")

    def new_rig(self, name: str) -> SdBootRig:
        return SdBootRig(self.tmp / name, clear_secs=6)

    def boot(self, rig: SdBootRig | None = None, **plan: object) -> BootResult:
        result = (rig or self.rig).boot(**plan)
        self.assertFalse(result.clock_limit_hit)
        self.assertLessEqual(result.setting_changes, SETTING_WRITES)
        self.assertEqual(result.etc_changes, frozenset())
        return result

    def words(self, rig: SdBootRig, result: BootResult) -> list[str]:
        return [
            line.split(" ")[1]
            for line in rig.log_lines()
            if line.startswith(result.boot_id)
        ]

    def test_nothing_after_the_install_can_read_the_card_or_loop(self) -> None:
        # The shell could open the device itself, which no stand-in would see.
        after = WORKER.read_text(encoding="ascii").split("\ninstalled=1\n")[1]
        for word in ("reader", "card_dev", "mmca", "while", "until", "for "):
            self.assertNotIn(word, after)

    def test_a_good_start_ends_with_the_mods_on(self) -> None:
        # im.elf never exits here, so the worker can only end by itself.
        boot = self.boot(im_exit_at=None)
        self.assertEqual((boot.rc, boot.stderr), (0, ""))
        self.assertEqual(names(boot.dirs.stage), MODS_ON)
        self.assertEqual(names(boot.dirs.mods), MOD_FILES)
        self.assertEqual(self.words(self.rig, boot), [INSTALLED, CLEARED])
        self.assertEqual(self.rig.strikes(), b"0\n")
        self.assertEqual(boot.setting_changes, {STRIKES, BOOT_LOG})
        # One wait of the clear interval, and nothing else after it.
        self.assertEqual(boot.uptime_end, 20 + 6)
        self.assertEqual(
            boot.reader_calls,
            (("reader",), ("reader", "--present"), ("reader", "--present")),
        )

    def test_one_proc_look_and_one_sync_after_the_install(self) -> None:
        boot = self.boot(im_exit_at=None)
        calls = boot.busybox_calls
        after = calls[calls.index(("rm", "-f", "card.tar", "guard", "mlv2.req")) :]
        self.assertEqual([c for c in after if c[0] == "sleep"], [("sleep", "6")])
        self.assertEqual(after.count(("sync",)), 1)
        proc = str(boot.dirs.proc)
        self.assertEqual(
            [c for c in after if any(proc in a for a in c)],
            [("cat", f"{proc}/321/stat")],
        )
        dev = str(boot.dirs.dev)
        self.assertFalse(
            [c for c in after if any(dev in a or a.endswith("reader") for a in c)]
        )

    def test_the_mods_stay_on_whatever_fails_after_the_install(self) -> None:
        # (name, plan, strikes after, outcomes).
        for name, plan, strikes, outcomes in (
            ("im.elf gone", {"im_exit_at": 3}, b"1\n", [INSTALLED]),
            ("pid reused", {"im_pid_reused_at": 3}, b"1\n", [INSTALLED]),
            (
                "delete",
                {"fail": ((0, "rm -f card.tar guard *"),)},
                b"0\n",
                [INSTALLED, CLEARED],
            ),
            ("wait", {"fail": ((0, "sleep 6"),)}, b"1\n", [INSTALLED]),
            ("clear's sync", {"fail": ((1, "sync"),)}, b"0\n", [INSTALLED]),
            ("card pulled", {"card_removed_at": 1}, b"0\n", [INSTALLED, CLEARED]),
        ):
            with self.subTest(name):
                rig = self.new_rig(re.sub(r"\W", "_", name))
                boot = self.boot(rig, **{"im_exit_at": None, **plan})
                self.assertEqual(boot.rc, 0)
                self.assertEqual(names(boot.dirs.stage), MODS_ON)
                self.assertEqual(names(boot.dirs.mods), MOD_FILES)
                self.assertEqual(rig.strikes(), strikes)
                self.assertEqual(self.words(rig, boot), outcomes)

    def test_a_failed_install_ends_with_the_mods_off(self) -> None:
        for name, plan, outcomes in (
            (
                "failed",
                {"guard_installs": (GUARD_FREEZE_95,)},
                ["MLV2_SD_GUARD_FAILED"],
            ),
            (
                "failed_twice",
                {"guard_installs": (GUARD_FREEZE_93,)},
                ["MLV2_SD_GUARD_RETRY", "MLV2_SD_GUARD_FAILED"],
            ),
            (
                "card_gone_before_the_retry",
                {"guard_installs": (GUARD_FREEZE_93,), "card_removed_at": 1},
                ["MLV2_SD_PACKAGE_UNAVAILABLE"],
            ),
        ):
            with self.subTest(name):
                rig = self.new_rig(name)
                boot = self.boot(rig, im_exit_at=None, **plan)
                self.assertEqual(names(boot.dirs.stage), MODS_OFF)
                self.assertEqual(rig.strikes(), b"1\n")
                self.assertEqual(self.words(rig, boot), outcomes)

    def test_a_start_that_dies_in_the_wait_counts_and_a_good_one_resets(self) -> None:
        self.boot(im_exit_at=3)
        self.assertEqual(self.rig.strikes(), b"1\n")
        self.boot(im_exit_at=None)
        self.assertEqual(self.rig.strikes(), b"0\n")
        for strikes in (b"1\n", b"2\n"):
            self.assertTrue(self.boot(im_exit_at=3).installed)
            self.assertEqual(self.rig.strikes(), strikes)
        third = self.boot(im_exit_at=None)
        self.assertFalse(third.installed)
        self.assertEqual(self.words(self.rig, third), ["MLV2_SD_STRIKE_STOP"])

    def test_real_clear_interval(self) -> None:
        # The camera starts the worker without host mode, so this is the wait there.
        text = WORKER.read_text(encoding="ascii")
        self.assertEqual(text.count("\nclear_secs=60\n"), 1)

    def test_posix_syntax(self) -> None:
        subprocess.run(["sh", "-n", str(WORKER)], check=True)


if __name__ == "__main__":
    unittest.main()
