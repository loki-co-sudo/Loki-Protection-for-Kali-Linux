import argparse
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from loki_protection import cli
from loki_protection.authorized_flows import FLOW_RULE_TAG_PREFIX, flow_id
from loki_protection.cli import _cmd_status


class StatusCommandTest(unittest.TestCase):
    def _run_status(self, config_path):
        args = argparse.Namespace(config=str(config_path))
        return _cmd_status(args)

    def test_missing_pid_file_reports_stopped(self):
        with TemporaryDirectory() as d:
            config_path = Path(d) / "config.json"
            pid_path = Path(d) / "loki-protection.pid"
            config_path.write_text(json.dumps({"pid_file": str(pid_path)}), encoding="utf-8")
            self.assertEqual(self._run_status(config_path), 1)

    def test_stale_pid_file_reports_stopped(self):
        with TemporaryDirectory() as d:
            config_path = Path(d) / "config.json"
            pid_path = Path(d) / "loki-protection.pid"
            # 実在しないであろう大きなPIDを使い、ProcessLookupErrorを誘発する
            pid_path.write_text("999999", encoding="utf-8")
            config_path.write_text(json.dumps({"pid_file": str(pid_path)}), encoding="utf-8")
            with mock.patch("loki_protection.cli.os.kill", side_effect=ProcessLookupError):
                self.assertEqual(self._run_status(config_path), 1)

    def test_running_pid_reports_running(self):
        with TemporaryDirectory() as d:
            config_path = Path(d) / "config.json"
            pid_path = Path(d) / "loki-protection.pid"
            pid_path.write_text(str(os.getpid()), encoding="utf-8")
            config_path.write_text(json.dumps({"pid_file": str(pid_path)}), encoding="utf-8")
            self.assertEqual(self._run_status(config_path), 0)

    def test_unreadable_pid_file_reports_running_instead_of_crashing(self):
        # PIDファイルはroot専用(600)で作成されることが多く、非rootユーザーには読めない。
        # read_text() が PermissionError を送出しても未処理の例外で落ちず、
        # 「稼働中の可能性がある」旨を報告して終了コード0を返すべき。
        with TemporaryDirectory() as d:
            config_path = Path(d) / "config.json"
            pid_path = Path(d) / "loki-protection.pid"
            pid_path.write_text("123", encoding="utf-8")
            config_path.write_text(json.dumps({"pid_file": str(pid_path)}), encoding="utf-8")
            with mock.patch(
                "loki_protection.cli.Path.read_text",
                side_effect=PermissionError,
            ):
                self.assertEqual(self._run_status(config_path), 0)


class _FakeUfw:
    """cli.FirewallController の代役。許可ルールの集合でUFWの状態を模す（実機のUFWには触れない）。"""

    rules: dict = {}
    extra_lines: list = []
    fail_delete = False

    def __init__(self, *a, **k):
        pass

    def allow_flow(self, src, port, comment):
        type(self).rules[(src, port)] = comment
        return True

    def delete_flow(self, src, port):
        if type(self).fail_delete:
            return False
        type(self).rules.pop((src, port), None)
        return True

    def list_rules(self):
        lines = [f"{p}/tcp   ALLOW IN   {s}   # {c}" for (s, p), c in type(self).rules.items()]
        return lines + type(self).extra_lines


class AllowFlowCommandTest(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        d = Path(self._tmp.name)
        self.state = d / "flows.json"
        self.config = d / "config.json"
        self.config.write_text(
            json.dumps(
                {
                    "log_path": str(d / "loki.log"),
                    "network": {"authorized_flows": {"state_path": str(self.state)}},
                }
            ),
            encoding="utf-8",
        )
        _FakeUfw.rules = {}
        _FakeUfw.extra_lines = []
        _FakeUfw.fail_delete = False
        for p in (
            mock.patch.object(cli, "FirewallController", _FakeUfw),
            mock.patch.object(cli, "_is_root", return_value=True),
            mock.patch.object(cli, "_flow_reaper_timer_active", return_value=True),
        ):
            p.start()
            self.addCleanup(p.stop)

    def _run(self, *argv):
        return cli.main(["--config", str(self.config), "allow-flow", *argv])

    def test_add_creates_a_one_hour_flow_by_default(self):
        self.assertEqual(self._run("add", "192.168.40.39", "8765"), 0)
        self.assertIn(("192.168.40.39", 8765), _FakeUfw.rules)
        self.assertEqual(_FakeUfw.rules[("192.168.40.39", 8765)], FLOW_RULE_TAG_PREFIX + flow_id("192.168.40.39", 8765))
        flow = json.loads(self.state.read_text(encoding="utf-8"))["flows"][0]
        self.assertEqual(flow["expires_at"] - flow["created_at"], 3600)

    def test_add_with_ttl_and_over_the_cap(self):
        self.assertEqual(self._run("add", "192.168.40.39", "8765", "--ttl", "24h"), 0)
        self.assertEqual(self._run("add", "192.168.40.40", "8765", "--ttl", "25h"), 1)
        self.assertEqual(self._run("add", "192.168.40.41", "8765", "--ttl", "0"), 1)
        self.assertNotIn(("192.168.40.40", 8765), _FakeUfw.rules)
        self.assertNotIn(("192.168.40.41", 8765), _FakeUfw.rules)

    def test_add_refuses_cidr_and_port_ranges(self):
        self.assertEqual(self._run("add", "192.168.40.0/24", "8765"), 1)
        self.assertEqual(self._run("add", "192.168.40.39", "1-65535"), 1)
        self.assertEqual(_FakeUfw.rules, {})
        self.assertFalse(self.state.exists())

    def test_add_is_refused_while_the_independent_reaper_timer_is_not_running(self):
        with mock.patch.object(cli, "_flow_reaper_timer_active", return_value=False):
            self.assertEqual(self._run("add", "192.168.40.39", "8765"), 1)
        self.assertEqual(_FakeUfw.rules, {})
        self.assertFalse(self.state.exists())

    def test_requires_root(self):
        with mock.patch.object(cli, "_is_root", return_value=False):
            self.assertEqual(self._run("list"), 1)
            self.assertEqual(self._run("add", "192.168.40.39", "8765"), 1)

    def test_add_warns_about_an_existing_deny_without_deleting_it(self):
        _FakeUfw.extra_lines = ["[ 1] Anywhere   DENY IN   192.168.40.39   # loki-protection:auto-block"]
        with mock.patch("sys.stdout") as out:
            self.assertEqual(self._run("add", "192.168.40.39", "8765"), 0)
        printed = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertIn("既存の遮断ルール", printed)
        self.assertIn("unblock 192.168.40.39", printed)
        self.assertEqual(_FakeUfw.extra_lines[0].count("DENY"), 1)

    def test_list_and_remove(self):
        self._run("add", "192.168.40.39", "8765")
        self.assertEqual(self._run("list"), 0)
        self.assertEqual(self._run("remove", "192.168.40.39", "8765"), 0)
        self.assertEqual(_FakeUfw.rules, {})
        self.assertEqual(self._run("remove", "192.168.40.39", "8765"), 1)

    def test_remove_failure_is_reported_and_the_flow_is_revoked(self):
        self._run("add", "192.168.40.39", "8765")
        _FakeUfw.fail_delete = True
        self.assertEqual(self._run("remove", "192.168.40.39", "8765"), 1)
        flow = json.loads(self.state.read_text(encoding="utf-8"))["flows"][0]
        import time

        self.assertLessEqual(flow["expires_at"], time.time(), "UFWルールを閉じられなくても信頼は即時に失効する")

    def test_reap_closes_expired_flows_and_orphans(self):
        self._run("add", "192.168.40.39", "8765")
        data = json.loads(self.state.read_text(encoding="utf-8"))
        data["flows"][0]["expires_at"] = 1.0  # 期限切れにする
        self.state.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(self.state, 0o600)
        _FakeUfw.rules[("192.168.40.77", 9999)] = FLOW_RULE_TAG_PREFIX + "deadbeef"  # 孤児
        _FakeUfw.rules[("192.168.40.50", 7000)] = "temporary-manual-rule"  # タグ無しは触らない
        self.assertEqual(self._run("reap"), 0)
        self.assertEqual(list(_FakeUfw.rules), [("192.168.40.50", 7000)])
        self.assertEqual(json.loads(self.state.read_text(encoding="utf-8"))["flows"], [])

    def test_reap_exits_nonzero_when_a_rule_cannot_be_closed(self):
        self._run("add", "192.168.40.39", "8765")
        data = json.loads(self.state.read_text(encoding="utf-8"))
        data["flows"][0]["expires_at"] = 1.0
        self.state.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(self.state, 0o600)
        _FakeUfw.fail_delete = True
        self.assertEqual(self._run("reap"), 1)
        self.assertIn(("192.168.40.39", 8765), _FakeUfw.rules)

    # ---- 回収timerの死活(heartbeat / status) ----

    def _heartbeat(self):
        path = Path(str(self.state) + ".reaper-heartbeat")
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    def test_reap_records_a_heartbeat_each_run(self):
        self.assertIsNone(self._heartbeat())
        self.assertEqual(self._run("reap"), 0)
        beat = self._heartbeat()
        self.assertTrue(beat["ok"])
        import time

        self.assertLess(abs(beat["last_run"] - time.time()), 30)

    def test_reap_heartbeat_marks_a_failed_run_but_still_proves_the_timer_ran(self):
        self._run("add", "192.168.40.39", "8765")
        data = json.loads(self.state.read_text(encoding="utf-8"))
        data["flows"][0]["expires_at"] = 1.0
        self.state.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(self.state, 0o600)
        _FakeUfw.fail_delete = True
        self.assertEqual(self._run("reap"), 1)
        self.assertFalse(self._heartbeat()["ok"])

    def test_dry_run_reap_does_not_write_a_heartbeat(self):
        self.assertEqual(self._run("reap", "--dry-run"), 0)
        self.assertIsNone(self._heartbeat())

    def test_status_is_healthy_when_the_timer_runs_and_nothing_is_stuck(self):
        self._run("add", "192.168.40.39", "8765")
        self._run("reap")  # heartbeat
        self.assertEqual(self._run("status"), 0)

    def test_status_fails_when_the_timer_is_not_running(self):
        with mock.patch.object(cli, "_flow_reaper_timer_active", return_value=False):
            self.assertEqual(self._run("status"), 1)

    def test_status_fails_when_the_heartbeat_is_stale_while_flows_exist(self):
        self._run("add", "192.168.40.39", "8765")
        data = json.loads(self.state.read_text(encoding="utf-8"))
        data["flows"][0]["created_at"] -= 3600  # 1時間前に作られ、heartbeatは一度も無い
        self.state.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(self.state, 0o600)
        self.assertEqual(self._run("status"), 1)

    def test_list_warns_on_stderr_when_the_reaper_looks_stalled(self):
        self._run("add", "192.168.40.39", "8765")
        data = json.loads(self.state.read_text(encoding="utf-8"))
        data["flows"][0]["created_at"] -= 3600
        self.state.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(self.state, 0o600)
        with mock.patch("sys.stderr") as err:
            self.assertEqual(self._run("list"), 0)
        self.assertIn("heartbeat", "".join(c.args[0] for c in err.write.call_args_list))

    def test_existing_whitelist_and_block_commands_still_parse(self):
        parser = cli.build_parser()
        self.assertEqual(parser.parse_args(["whitelist", "add", "1.2.3.4"]).wl_command, "add")
        self.assertEqual(parser.parse_args(["block", "1.2.3.4"]).command, "block")
        self.assertEqual(parser.parse_args(["unblock", "1.2.3.4"]).command, "unblock")


class InstallUnitsTest(unittest.TestCase):
    """非editable（wheel）配備でもユニットが見つかり、systemctl失敗を成功と誤認しない。"""

    def test_unit_files_ship_inside_the_package(self):
        for name in ("loki-protection.service", *cli._FLOW_REAPER_UNITS):
            self.assertTrue((cli._UNIT_DIR / name).is_file(), name)
        self.assertEqual(cli._UNIT_DIR.parent, Path(cli.__file__).resolve().parent)

    def test_pyproject_declares_the_units_as_package_data(self):
        text = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("[tool.setuptools.package-data]", text)
        self.assertIn("systemd/*.service", text)
        self.assertIn("systemd/*.timer", text)

    def _install(self, returncodes):
        with TemporaryDirectory() as d:
            calls = []

            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                return mock.Mock(returncode=returncodes.get(cmd[1], 0))

            with mock.patch.object(cli, "_is_root", return_value=True), mock.patch.object(
                cli, "_SYSTEMD_SYSTEM_DIR", Path(d)
            ), mock.patch.object(cli.subprocess, "run", side_effect=fake_run):
                rc = cli.main(["install-flow-reaper"])
            installed = sorted(p.name for p in Path(d).iterdir())
        return rc, calls, installed

    def test_install_flow_reaper_copies_both_units_and_enables_the_timer(self):
        rc, calls, installed = self._install({})
        self.assertEqual(rc, 0)
        self.assertEqual(installed, sorted(cli._FLOW_REAPER_UNITS))
        self.assertIn(["systemctl", "enable", "--now", cli._FLOW_REAPER_TIMER], calls)

    def test_install_flow_reaper_fails_when_systemctl_fails(self):
        rc, _, _ = self._install({"enable": 1})
        self.assertEqual(rc, 1)
        rc, _, _ = self._install({"daemon-reload": 1})
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
