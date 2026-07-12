import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from loki_protection.config import DEFAULT_CONFIG
from loki_protection.daemon import LokiProtectionDaemon


def _make_config(tmp_dir: str) -> dict:
    import copy

    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg["network"]["enabled"] = False
    cfg["integrity"]["enabled"] = False
    cfg["process"]["enabled"] = False
    cfg["notification"]["enabled"] = False
    cfg["log_path"] = os.path.join(tmp_dir, "loki.log")
    cfg["pid_file"] = os.path.join(tmp_dir, "loki.pid")
    return cfg


class DaemonCrashMarkerTest(unittest.TestCase):
    """T5-1: SIGKILL等の異常終了後、自動再起動時にCriticalアラートが出ること。"""

    def test_clean_start_and_stop_does_not_alert_unclean_restart(self):
        with TemporaryDirectory() as tmp:
            marker_path = Path(tmp) / "alive"
            cfg = _make_config(tmp)
            daemon = LokiProtectionDaemon(cfg, dry_run=True, crash_marker_path=marker_path)
            daemon._alert_manager = MagicMock()
            daemon.start(foreground=False)
            daemon.stop()

            event_types = [c.kwargs["event_type"] for c in daemon._alert_manager.alert.call_args_list]
            self.assertNotIn("daemon_unclean_restart", event_types)
            self.assertFalse(marker_path.exists())

    def test_restart_after_unclean_shutdown_alerts_critical(self):
        with TemporaryDirectory() as tmp:
            marker_path = Path(tmp) / "alive"
            cfg = _make_config(tmp)

            # 1回目の起動: stop()を呼ばない（SIGKILLで消えたことを模擬）
            daemon1 = LokiProtectionDaemon(cfg, dry_run=True, crash_marker_path=marker_path)
            daemon1._alert_manager = MagicMock()
            daemon1.start(foreground=False)
            self.assertTrue(marker_path.exists())

            # 2回目の起動（systemd Restart=alwaysによる自動再起動を模擬）
            daemon2 = LokiProtectionDaemon(cfg, dry_run=True, crash_marker_path=marker_path)
            daemon2._alert_manager = MagicMock()
            daemon2.start(foreground=False)

            kwargs_list = [c.kwargs for c in daemon2._alert_manager.alert.call_args_list]
            unclean_alerts = [k for k in kwargs_list if k["event_type"] == "daemon_unclean_restart"]
            self.assertEqual(len(unclean_alerts), 1)
            self.assertEqual(unclean_alerts[0]["severity"], "critical")

            daemon2.stop()
            self.assertFalse(marker_path.exists())


class DaemonSdNotifyTest(unittest.TestCase):
    def test_ready_notify_sent_on_start(self):
        with TemporaryDirectory() as tmp:
            marker_path = Path(tmp) / "alive"
            cfg = _make_config(tmp)
            daemon = LokiProtectionDaemon(cfg, dry_run=True, crash_marker_path=marker_path)
            with patch("loki_protection.daemon.sd_notify") as mock_notify:
                daemon.start(foreground=False)
                mock_notify.assert_any_call("READY=1")
            daemon.stop()

    def test_stopping_notify_sent_on_stop(self):
        with TemporaryDirectory() as tmp:
            marker_path = Path(tmp) / "alive"
            cfg = _make_config(tmp)
            daemon = LokiProtectionDaemon(cfg, dry_run=True, crash_marker_path=marker_path)
            daemon.start(foreground=False)
            with patch("loki_protection.daemon.sd_notify") as mock_notify:
                daemon.stop()
                mock_notify.assert_any_call("STOPPING=1")


if __name__ == "__main__":
    unittest.main()
