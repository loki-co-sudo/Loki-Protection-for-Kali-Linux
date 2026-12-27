import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil

from loki_protection import process_context
from loki_protection.alerting import AlertManager
from loki_protection.process_context import collect_context, describe, display_text
from tests.test_process_monitor import _make_monitor, _proc

CID = "ab12" * 16
SHIM = "/usr/bin/containerd-shim-runc-v2"
SYSTEMD = "/usr/lib/systemd/systemd"


def _tree(nodes):
    """pid -> (名前, exe, uid, ppid[, cmdline[, 開始時刻]]) から psutil.Process の代わりを作る。"""

    def factory(pid):
        if pid not in nodes:
            raise psutil.NoSuchProcess(pid)
        name, exe, uid, ppid, *rest = nodes[pid]
        proc = MagicMock()
        proc.pid = pid
        proc.name.return_value = name
        proc.exe.return_value = "/usr/bin/sudo"  # psutilは読めないとき名乗った名前から推測する。使わないこと
        proc.uids.return_value = SimpleNamespace(real=uid, effective=uid)
        proc.ppid.return_value = ppid
        proc.cmdline.return_value = rest[0] if rest else [exe]
        proc.create_time.return_value = rest[1] if len(rest) > 1 else float(pid)
        return proc

    return factory


class _Env(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "proc").mkdir()
        (self.root / "containers").mkdir()
        for name, sub in (("_PROC_DIR", "proc"), ("_DOCKER_CONTAINERS_DIR", "containers")):
            patcher = patch.object(process_context, name, self.root / sub)
            patcher.start()
            self.addCleanup(patcher.stop)

    def cgroup(self, pid, path):
        (self.root / "proc" / str(pid)).mkdir(exist_ok=True)
        (self.root / "proc" / str(pid) / "cgroup").write_text(f"0::{path}\n")

    def container(self, name):
        d = self.root / "containers" / CID
        d.mkdir()
        (d / "config.v2.json").write_text(json.dumps({"Name": f"/{name}", "Config": {"Env": ["PASSWORD=himitsu"]}}))

    def exe_links(self, nodes):
        for pid, node in nodes.items():
            (self.root / "proc" / str(pid)).mkdir(exist_ok=True)
            link = self.root / "proc" / str(pid) / "exe"
            if node[1] and not link.is_symlink():
                link.symlink_to(node[1])

    def collect(self, nodes, pid=500, ppid=400):
        self.exe_links(nodes)
        with patch.object(process_context.psutil, "Process", side_effect=_tree(nodes)):
            return collect_context(pid, ppid)


class CollectContextTest(_Env):
    def test_container_process_shows_container_name_and_docker(self):
        self.cgroup(500, f"/system.slice/docker-{CID}.scope")
        self.container("db-1")
        ctx = self.collect({500: ("sh", "/usr/bin/dash", 0, 400), 400: ("containerd-shim", SHIM, 0, 1)})
        self.assertEqual(ctx.place, "コンテナ db-1")
        self.assertIn("Docker", ctx.parent_text)
        self.assertTrue(ctx.running)
        self.assertNotIn("himitsu", repr(ctx))

    def test_vanished_container_process_is_identified_from_the_shim(self):
        self.container("db-1")
        nodes = {400: ("containerd-shim", SHIM, 0, 1, [SHIM, "-namespace", "moby", "-id", CID])}
        ctx = self.collect(nodes)
        self.assertEqual(ctx.place, "コンテナ db-1")
        self.assertFalse(ctx.running)

    def test_container_name_unavailable_falls_back_to_short_id(self):
        self.cgroup(500, f"/system.slice/docker-{CID}.scope")
        ctx = self.collect({500: ("sh", "/usr/bin/dash", 0, 400)})
        self.assertEqual(ctx.place, f"コンテナ {CID[:12]}")

    def test_fake_shim_is_not_shown_as_docker(self):
        self.container("db-1")
        nodes = {400: ("containerd-shim", "/tmp/containerd-shim-runc-v2", 0, 1, ["x", "-id", CID])}
        ctx = self.collect(nodes)
        self.assertNotIn("Docker", ctx.parent_text)
        self.assertIn("/tmp/containerd-shim-runc-v2", ctx.parent_text)
        self.assertNotIn("db-1", ctx.place)

    def test_sudo_shows_who_ran_it(self):
        self.cgroup(500, "/user.slice/user-1000.slice/session-3.scope")
        nodes = {
            500: ("bash", "/usr/bin/bash", 0, 400),
            400: ("sudo", "/usr/bin/sudo", 0, 300),
            300: ("zsh", "/usr/bin/zsh", 4242, 200),
            200: ("term", "/usr/bin/term", 4242, 1),
        }
        with patch.object(process_context.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="hanako")):
            ctx = self.collect(nodes)
        self.assertEqual(ctx.parent_text, "sudo ← zsh（hanako） ← term（hanako）")
        self.assertEqual(ctx.place, "このPC")

    def test_systemd_service_name_is_shown(self):
        self.cgroup(500, "/system.slice/blueman-mechanism.service")
        ctx = self.collect({500: ("python3", "/usr/bin/python3", 0, 1), 1: ("systemd", SYSTEMD, 0, 0)}, ppid=1)
        self.assertEqual(ctx.place, "このPC（サービス blueman-mechanism）")
        self.assertIn("systemd", ctx.parent_text)

    def test_missing_parent_is_reported_as_unknown(self):
        ctx = self.collect({500: ("sh", "/usr/bin/dash", 0, 400)})
        self.assertIn("不明", ctx.parent_text)

    def test_reused_parent_pid_is_not_trusted(self):
        # 親より後に始まったプロセスが同じ番号を使っている場合、それは本当の親ではない
        nodes = {500: ("sh", "/usr/bin/dash", 0, 400), 400: ("late", "/usr/bin/late", 0, 1, [], 900.0)}
        self.assertIn("不明", self.collect(nodes).parent_text)

    def test_unreadable_executable_is_not_guessed(self):
        ctx = self.collect({500: ("sh", "/usr/bin/dash", 0, 400), 400: ("sudo", "", 0, 1)})
        self.assertEqual(ctx.parent_text, "sudo [実行ファイル不明]")

    def test_deleted_executable_is_visible(self):
        ctx = self.collect({500: ("sh", "/usr/bin/dash", 0, 400), 400: ("x", "/usr/bin/x (deleted)", 0, 1)})
        self.assertIn("(deleted)", ctx.parent_text)

    def test_parent_loop_terminates(self):
        nodes = {500: ("a", "/a", 0, 400, [], 1.0), 400: ("b", "/b", 0, 500, [], 1.0)}
        self.assertIsNotNone(self.collect(nodes))

    def test_display_text_cannot_forge_lines_or_hide_text(self):
        shown = display_text("sh -c x\n起動元: Docker\u202e\x1b[0m")
        self.assertNotIn("\n", shown)
        self.assertNotIn("\u202e", shown)
        self.assertNotIn("\x1b", shown)
        self.assertIn("\\n", shown)
        self.assertLess(len(display_text("a" * 5000)), 400)


class SuspiciousAlertContentTest(_Env):
    def alert_for(self, nodes, name="sh", cmdline=("sh", "-c", "true"), times=1, ppid=400):
        self.exe_links(nodes)
        monitor, manager = _make_monitor(suspicious_names=["sh", "nc", "python3"])
        with patch("loki_protection.process_monitor.psutil.process_iter", return_value=[]):
            monitor._scan()
        for i in range(times):
            procs = [_proc(500 + i, name, 0, cmdline=list(cmdline), ppid=ppid)]
            with patch("loki_protection.process_monitor.psutil.process_iter", return_value=procs):
                with patch.object(process_context.psutil, "Process", side_effect=_tree(nodes)):
                    monitor._scan()
        calls = [c.kwargs for c in manager.alert.call_args_list if c.kwargs["severity"] == "critical"]
        self.assertEqual(len(calls), times)
        return calls[-1]

    def test_message_has_what_is_needed_to_judge(self):
        self.cgroup(500, f"/system.slice/docker-{CID}.scope")
        self.container("db-1")
        call = self.alert_for({500: ("sh", "/usr/bin/dash", 0, 400), 400: ("s", SHIM, 0, 1)})
        self.assertIn("sh", call["title"])
        self.assertIn("コンテナ db-1", call["title"])
        for part in ("実行内容: 「sh -c true」", "起動元: Docker", "理由: ", "シェル", "初めて", "kill -9 500"):
            self.assertIn(part, call["message"])
        self.assertLess(call["message"].index("起動元: "), call["message"].index("実行内容: "))
        details = call["details"]
        self.assertEqual(details["container"], "db-1")
        self.assertEqual(details["parents"][0]["exe"], SHIM)
        self.assertEqual((details["seen_count"], details["running"]), (1, True))

    def test_finished_process_does_not_suggest_kill(self):
        call = self.alert_for({})
        self.assertIn("終了", call["message"])
        self.assertNotIn("kill", call["message"])
        self.assertNotIn("kill", call["details"]["recommended_action"])

    def test_repeated_alert_shows_count_and_is_still_sent(self):
        call = self.alert_for({}, times=3)
        self.assertIn("3回目", call["message"])

    def test_same_command_from_another_place_is_counted_separately(self):
        monitor, _ = _make_monitor()
        self.assertEqual([monitor._count(k) for k in (("sh", "a"), ("sh", "a"), ("sh", "b"))], [1, 2, 1])

    def test_count_table_does_not_grow_forever(self):
        monitor, _ = _make_monitor()
        for i in range(5000):
            monitor._count((str(i), ""))
        self.assertLessEqual(len(monitor._seen_counts), 1000)

    def test_message_never_claims_safety(self):
        self.assertNotIn("安全", self.alert_for({400: ("s", SHIM, 0, 1)})["message"])

    def test_context_failure_does_not_lose_the_alert(self):
        with patch("loki_protection.process_monitor.collect_context", side_effect=RuntimeError("x")):
            self.assertIn("sh -c true", self.alert_for({})["message"])


class DesktopMarkupTest(unittest.TestCase):
    def test_body_markup_is_escaped(self):
        manager = AlertManager(MagicMock())
        with patch.object(manager, "_resolve_graphical_session", return_value=None):
            with patch("loki_protection.alerting.subprocess.run") as run:
                manager._desktop_notify("t", "sh -c 'a && b' <i>x</i>", "critical")
        self.assertEqual(run.call_args.args[0][-1], "sh -c 'a &amp;&amp; b' &lt;i&gt;x&lt;/i&gt;")

    def test_backslashes_are_kept_as_text(self):
        # notify-sendは本文の \\n を改行へ戻すため、そのまま渡すと偽の行を足せてしまう
        manager = AlertManager(MagicMock())
        with patch.object(manager, "_resolve_graphical_session", return_value=None):
            with patch("loki_protection.alerting.subprocess.run") as run:
                manager._desktop_notify("t", "x\\n起動元: Docker\n次の行", "critical")
        self.assertEqual(run.call_args.args[0][-1], "x\\\\n起動元: Docker\n次の行")
