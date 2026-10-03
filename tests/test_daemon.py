import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from loki_protection.config import DEFAULT_CONFIG
from loki_protection.daemon import LokiProtectionDaemon
from loki_protection.integrity_monitor import IntegrityMonitor


def _make_config(tmp_dir: str) -> dict:
    import copy

    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg["network"]["enabled"] = False
    # 許可フローの回収はUFWと状態ファイル(/var/lib)に触れるため、既存のライフサイクル系テストでは
    # 無効にする（許可フロー自体は tests/test_authorized_flows.py で検証する）
    cfg["network"]["authorized_flows"]["enabled"] = False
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

    def test_stop_after_signal_handler_still_runs_cleanup(self):
        """SIGTERMハンドラは _stop_event を立ててから、メインループが stop() を呼ぶ。
        stop() が「既に立っている」ことを理由に即returnすると、`systemctl restart` のたびに
        クリーン停止の後始末（マーカー削除・daemon_stop・default-deny復元）が走らず、
        次の起動が「異常終了からの復帰」(Critical)と誤判定される（2026-10-03、実機で発生）。"""
        with TemporaryDirectory() as tmp:
            marker_path = Path(tmp) / "alive"
            cfg = _make_config(tmp)
            daemon = LokiProtectionDaemon(cfg, dry_run=True, crash_marker_path=marker_path)
            daemon._alert_manager = MagicMock()
            daemon.start(foreground=False)
            daemon._stop_event.set()  # シグナルハンドラが行うこと
            daemon.stop()

            event_types = [c.kwargs["event_type"] for c in daemon._alert_manager.alert.call_args_list]
            self.assertIn("daemon_stop", event_types)
            self.assertFalse(marker_path.exists(), "クリーン停止ではマーカーを消す")

    def test_stop_is_idempotent(self):
        with TemporaryDirectory() as tmp:
            cfg = _make_config(tmp)
            daemon = LokiProtectionDaemon(cfg, dry_run=True, crash_marker_path=Path(tmp) / "alive")
            daemon._alert_manager = MagicMock()
            daemon.start(foreground=False)
            daemon.stop()
            daemon.stop()
            stops = [c for c in daemon._alert_manager.alert.call_args_list if c.kwargs["event_type"] == "daemon_stop"]
            self.assertEqual(len(stops), 1)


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


class DaemonEventExportWiringTest(unittest.TestCase):
    """T4-2: event_export.enabledの設定がAlertManagerのevent_exporterへ反映されること。
    無効時（既定）は既存挙動が不変であることも併せて確認する。"""

    def test_event_export_disabled_by_default_leaves_exporter_none(self):
        with TemporaryDirectory() as tmp:
            marker_path = Path(tmp) / "alive"
            cfg = _make_config(tmp)
            daemon = LokiProtectionDaemon(cfg, dry_run=True, crash_marker_path=marker_path)
            self.assertIsNone(daemon._alert_manager._event_exporter)

    def test_event_export_enabled_wires_exporter_with_configured_output_path(self):
        with TemporaryDirectory() as tmp:
            marker_path = Path(tmp) / "alive"
            export_path = Path(tmp) / "events.jsonl"
            cfg = _make_config(tmp)
            cfg["event_export"] = {"enabled": True, "output_path": str(export_path), "min_severity": "critical"}
            daemon = LokiProtectionDaemon(cfg, dry_run=True, crash_marker_path=marker_path)
            exporter = daemon._alert_manager._event_exporter
            self.assertIsNotNone(exporter)
            self.assertEqual(exporter._output_path, export_path)


class DaemonConfigPathWiringTest(unittest.TestCase):
    """T5-3: --config で読み込んだ設定ファイル自身がIntegrityMonitorの監視対象へ渡ること。"""

    def test_config_path_reaches_integrity_monitor_watch_paths(self):
        with TemporaryDirectory() as tmp:
            marker_path = Path(tmp) / "alive"
            config_path = Path(tmp) / "config.json"
            config_path.write_text("{}", encoding="utf-8")

            cfg = _make_config(tmp)
            cfg["integrity"]["enabled"] = True
            cfg["integrity"]["watch_paths"] = []

            daemon = LokiProtectionDaemon(
                cfg, dry_run=True, crash_marker_path=marker_path, config_path=str(config_path)
            )
            daemon.start(foreground=False)
            try:
                integrity_threads = [t for t in daemon._threads if isinstance(t, IntegrityMonitor)]
                self.assertEqual(len(integrity_threads), 1)
                self.assertIn(str(config_path), integrity_threads[0]._watch_paths)
            finally:
                daemon.stop()


class DaemonAuthorizedFlowTest(unittest.TestCase):
    """起動時・停止時に期限切れの許可フローを回収する（停止中に切れた許可を残さない）。"""

    def _daemon(self, tmp):
        cfg = _make_config(tmp)
        state = Path(tmp) / "flows.json"
        cfg["network"]["authorized_flows"].update({"enabled": True, "state_path": str(state)})
        daemon = LokiProtectionDaemon(cfg, dry_run=True, crash_marker_path=Path(tmp) / "alive")
        daemon._alert_manager = MagicMock()
        return daemon, state

    @staticmethod
    def _write_flow(state, expires_at):
        import json

        state.write_text(
            json.dumps(
                {
                    "version": 1,
                    "flows": [
                        {"id": "x", "src": "192.168.40.39", "port": 8765, "proto": "tcp",
                         "created_at": 0.0, "expires_at": expires_at, "comment": ""}
                    ],
                }
            ),
            encoding="utf-8",
        )
        os.chmod(state, 0o600)

    def _event_types(self, daemon):
        return [c.kwargs["event_type"] for c in daemon._alert_manager.alert.call_args_list]

    def test_flow_that_expired_while_the_daemon_was_down_is_reaped_at_start(self):
        import json

        with TemporaryDirectory() as tmp:
            daemon, state = self._daemon(tmp)
            self._write_flow(state, expires_at=1.0)  # 停止中に期限が切れた
            daemon.start(foreground=False)
            try:
                self.assertEqual(json.loads(state.read_text(encoding="utf-8"))["flows"], [])
                self.assertIn("authorized_flow_expired", self._event_types(daemon))
            finally:
                daemon.stop()

    def test_flow_that_expires_while_running_is_reaped_at_stop(self):
        import json
        import time

        with TemporaryDirectory() as tmp:
            daemon, state = self._daemon(tmp)
            self._write_flow(state, expires_at=time.time() + 3600)
            daemon.start(foreground=False)
            self.assertEqual(len(json.loads(state.read_text(encoding="utf-8"))["flows"]), 1, "期限内は残る")
            self._write_flow(state, expires_at=1.0)  # 稼働中に期限切れ（補助スレッドの周期より前に停止）
            daemon.stop()
            self.assertEqual(json.loads(state.read_text(encoding="utf-8"))["flows"], [])

    def test_start_logs_that_authorized_flows_are_enabled(self):
        with TemporaryDirectory() as tmp:
            daemon, state = self._daemon(tmp)
            # ロガーはプロセス全体で共有される（先に動いたテストの出力先が残る）ため、
            # ファイルではなくロガー呼び出しを直接確認する
            daemon._logger = MagicMock()
            daemon.start(foreground=False)
            daemon.stop()
            messages = [c.args[0] for c in daemon._logger.info.call_args_list]
            self.assertTrue(any("許可フロー(Authorized Flow)を有効化しました" in m and str(state) in m for m in messages))

    def test_disabled_by_config_creates_no_reaper(self):
        with TemporaryDirectory() as tmp:
            cfg = _make_config(tmp)
            daemon = LokiProtectionDaemon(cfg, dry_run=True, crash_marker_path=Path(tmp) / "alive")
            self.assertIsNone(daemon._flow_manager)


if __name__ == "__main__":
    unittest.main()
