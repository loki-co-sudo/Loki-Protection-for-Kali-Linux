import copy
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import MagicMock

from loki_protection.config import DEFAULT_CONFIG
from loki_protection.integrity_monitor import IntegrityMonitor, _TargetPathHandler


def _event(event_type, src_path, dest_path=None, is_directory=False):
    return SimpleNamespace(event_type=event_type, src_path=src_path, dest_path=dest_path, is_directory=is_directory)


class TargetPathHandlerIgnorePathsTest(unittest.TestCase):
    """T4-1: Loki Hearing (ai-edr) の隔離(quarantine)先等を除外し相互誤検知を避ける。"""

    def test_ignored_source_path_suppresses_alert(self):
        alert_manager = MagicMock()
        handler = _TargetPathHandler(
            {"/root/.ssh/authorized_keys"}, alert_manager, ignore_paths=["/root/.ssh/authorized_keys"]
        )
        handler._handle(_event("modified", "/root/.ssh/authorized_keys"))
        alert_manager.alert.assert_not_called()

    def test_ignored_directory_prefix_suppresses_alert(self):
        alert_manager = MagicMock()
        handler = _TargetPathHandler(
            {"/root/.ssh"}, alert_manager, ignore_paths=["/var/lib/ai-edr/quarantine"]
        )
        handler._handle(
            _event("moved", "/root/.ssh/id_rsa", dest_path="/var/lib/ai-edr/quarantine/id_rsa.1")
        )
        # src_pathは無視対象ではないため、移動元自体の変更検知アラートは通常通り発報される
        alert_manager.alert.assert_called_once()
        self.assertEqual(alert_manager.alert.call_args.kwargs["details"]["path"], "/root/.ssh/id_rsa")

    def test_ignored_source_and_destination_both_suppressed(self):
        alert_manager = MagicMock()
        handler = _TargetPathHandler(
            {"/root/.ssh"},
            alert_manager,
            ignore_paths=["/root/.ssh/authorized_keys"],
        )
        handler._handle(
            _event(
                "moved",
                "/root/.ssh/authorized_keys",
                dest_path="/var/lib/ai-edr/quarantine/authorized_keys.1",
            )
        )
        alert_manager.alert.assert_not_called()

    def test_unrelated_change_still_alerts(self):
        # ignore_pathsがあっても、無関係なパスの変更検知は従来通り動作すること（回帰確認）
        alert_manager = MagicMock()
        handler = _TargetPathHandler(
            {"/etc/passwd"}, alert_manager, ignore_paths=["/var/lib/ai-edr/quarantine"]
        )
        handler._handle(_event("modified", "/etc/passwd"))
        alert_manager.alert.assert_called_once()

    def test_alert_includes_recommended_action_hint(self):
        # 検知しただけで終わらず、次に何をすればいいかの導線をdetailsとmessage双方に含めること
        alert_manager = MagicMock()
        handler = _TargetPathHandler({"/etc/passwd"}, alert_manager, ignore_paths=[])
        handler._handle(_event("modified", "/etc/passwd"))
        kwargs = alert_manager.alert.call_args.kwargs
        self.assertIn("protection_mode", kwargs["details"]["recommended_action"])
        self.assertIn(kwargs["details"]["recommended_action"], kwargs["message"])


class ConfigFileWatchTest(unittest.TestCase):
    """T5-3: 実際に読み込まれたconfig.json自体も改ざん検知対象に自動的に含める。"""

    def _make_config(self):
        cfg = copy.deepcopy(DEFAULT_CONFIG)
        cfg["integrity"]["watch_paths"] = []
        return cfg

    def test_config_path_is_added_to_watch_paths_by_default(self):
        monitor = IntegrityMonitor(
            self._make_config(), MagicMock(), threading.Event(), config_path="/etc/loki-protection/config.json"
        )
        self.assertIn("/etc/loki-protection/config.json", monitor._watch_paths)

    def test_config_path_not_duplicated_if_already_in_watch_paths(self):
        cfg = self._make_config()
        cfg["integrity"]["watch_paths"] = ["/etc/loki-protection/config.json"]
        monitor = IntegrityMonitor(cfg, MagicMock(), threading.Event(), config_path="/etc/loki-protection/config.json")
        self.assertEqual(monitor._watch_paths.count("/etc/loki-protection/config.json"), 1)

    def test_watch_config_file_false_opts_out(self):
        cfg = self._make_config()
        cfg["integrity"]["watch_config_file"] = False
        monitor = IntegrityMonitor(cfg, MagicMock(), threading.Event(), config_path="/etc/loki-protection/config.json")
        self.assertNotIn("/etc/loki-protection/config.json", monitor._watch_paths)

    def test_no_config_path_leaves_watch_paths_untouched(self):
        monitor = IntegrityMonitor(self._make_config(), MagicMock(), threading.Event(), config_path=None)
        self.assertEqual(monitor._watch_paths, [])


class ConfigTamperDetectionEndToEndTest(unittest.TestCase):
    """T5-3受け入れ条件: 設定ファイルの改ざんが実際にCritical検知されること（実ファイルシステムで検証）。"""

    def test_config_file_change_triggers_critical_alert(self):
        with TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text('{"a": 1}', encoding="utf-8")

            cfg = copy.deepcopy(DEFAULT_CONFIG)
            cfg["integrity"]["watch_paths"] = []
            alert_manager = MagicMock()
            stop_event = threading.Event()
            monitor = IntegrityMonitor(cfg, alert_manager, stop_event, config_path=str(config_path))
            monitor.start()
            try:
                deadline = time.monotonic() + 5
                while monitor._observer is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                time.sleep(0.3)  # observer.start()完了を待つ猶予

                config_path.write_text('{"a": 2}', encoding="utf-8")

                deadline = time.monotonic() + 5
                while not alert_manager.alert.called and time.monotonic() < deadline:
                    time.sleep(0.1)
            finally:
                stop_event.set()
                monitor.join(timeout=5)

            alert_manager.alert.assert_called()
            kwargs = alert_manager.alert.call_args.kwargs
            self.assertEqual(kwargs["severity"], "critical")
            self.assertEqual(kwargs["details"]["path"], str(config_path))


if __name__ == "__main__":
    unittest.main()
