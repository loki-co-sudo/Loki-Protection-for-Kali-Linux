import logging
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from loki_protection.alerting import AlertManager


class AlertManagerTest(unittest.TestCase):
    def setUp(self):
        self.logger = logging.getLogger("test_alerting")
        self.logger.handlers.clear()

    def test_info_severity_does_not_trigger_desktop_notify(self):
        alert = AlertManager(self.logger, notification_enabled=True)
        with patch.object(alert, "_desktop_notify") as mock_notify:
            alert.alert("test_event", "info", "title", "message")
            mock_notify.assert_not_called()

    def test_critical_severity_triggers_desktop_notify(self):
        alert = AlertManager(self.logger, notification_enabled=True)
        with patch.object(alert, "_desktop_notify") as mock_notify:
            alert.alert("test_event", "critical", "title", "message")
            mock_notify.assert_called_once()

    def _notify_and_log(self, **kwargs):
        logger = MagicMock()
        alert = AlertManager(logger)
        with patch("loki_protection.alerting.log_event") as log, patch.object(alert, "_desktop_notify") as notify:
            alert.alert("test_event", "critical", "title", "本文", {"pid": 1}, **kwargs)
        return log.call_args.args[3], notify

    def test_notification_and_log_share_a_report_id(self):
        # 通知を見た人が番号を伝えるだけで、相談された側が該当のログを探せるようにする
        details, notify = self._notify_and_log()
        self.assertRegex(details["report_id"], r"^[2-9A-HJKMNP-Z]{5}$")
        shown = notify.call_args.args[1]
        self.assertTrue(shown.startswith("本文\n"))
        self.assertTrue(shown.endswith(f"相談用の番号: {details['report_id']}"))
        self.assertEqual(details["message"], "本文")

    def test_report_ids_differ_between_alerts(self):
        self.assertEqual(len({self._notify_and_log()[0]["report_id"] for _ in range(50)}), 50)

    def test_no_report_id_when_nothing_is_shown(self):
        details, notify = self._notify_and_log(notify=False)
        self.assertNotIn("report_id", details)
        notify.assert_not_called()

    def test_notification_disabled_skips_desktop_notify(self):
        alert = AlertManager(self.logger, notification_enabled=False)
        with patch.object(alert, "_desktop_notify") as mock_notify:
            alert.alert("test_event", "critical", "title", "message")
            mock_notify.assert_not_called()

    def test_notify_false_skips_desktop_notify_even_when_critical(self):
        # network.egress.notify=false 等、通知だけを個別に抑制するケースの回帰確認。
        # notification_enabled は true のままでも、呼び出し側が notify=False を渡せば
        # デスクトップ通知だけが止まり、ログ記録自体には影響しないこと。
        alert = AlertManager(self.logger, notification_enabled=True)
        with patch.object(alert, "_desktop_notify") as mock_notify:
            alert.alert("test_event", "critical", "title", "message", notify=False)
            mock_notify.assert_not_called()

    def test_desktop_notify_failure_does_not_raise(self):
        alert = AlertManager(self.logger, notification_enabled=True)
        with patch.object(alert, "_desktop_notify", side_effect=RuntimeError("boom")):
            # 例外が外に漏れないこと（デーモンをクラッシュさせない）
            alert.alert("test_event", "critical", "title", "message")

    def test_desktop_notify_uses_runuser_not_sudo(self):
        # systemdユニットのNoNewPrivileges=true下ではsudoがsetuid経由の権限取得に
        # 依存しているため機能しない（実機のsystemd管理下起動で確認済み）。
        # setuidに依存しないrunuserを使うことの回帰確認。
        alert = AlertManager(self.logger, notification_enabled=True)
        alert._graphical_target = (1000, "loki", ":0")
        alert._graphical_target_resolved = True
        with patch("loki_protection.alerting.subprocess.run") as mock_run:
            alert._desktop_notify("title", "message", "critical")
        called_cmd = mock_run.call_args.args[0]
        self.assertEqual(called_cmd[0], "runuser")
        self.assertNotIn("sudo", called_cmd)

    def test_desktop_notify_failure_logs_returncode_and_stderr(self):
        # 通知失敗はデーモンを止めないが、原因調査ができるようwarningログへ残すことの回帰確認
        alert = AlertManager(self.logger, notification_enabled=True)
        alert._graphical_target = (1000, "loki", ":0")
        alert._graphical_target_resolved = True
        fake_result = SimpleNamespace(returncode=1, stderr=b"connection refused")
        with patch("loki_protection.alerting.subprocess.run", return_value=fake_result):
            with patch.object(self.logger, "warning") as mock_warning:
                alert._desktop_notify("title", "message", "critical")
        mock_warning.assert_called_once()
        self.assertIn("connection refused", mock_warning.call_args.args[0])

    def test_resolve_graphical_session_handles_missing_loginctl(self):
        alert = AlertManager(self.logger, notification_enabled=True)
        with patch("loki_protection.alerting.subprocess.run", side_effect=FileNotFoundError("no loginctl")):
            result = alert._resolve_graphical_session()
            self.assertIsNone(result)


class AlertManagerEventExportTest(unittest.TestCase):
    """T4-2: event_exporterが指定された場合のみアラートが外部連携出力へ渡ること。"""

    def setUp(self):
        self.logger = logging.getLogger("test_alerting_export")
        self.logger.handlers.clear()

    def test_event_exporter_none_by_default_does_not_change_existing_behavior(self):
        # 連携無効時（既定）の既存挙動が不変であることの回帰確認
        alert = AlertManager(self.logger, notification_enabled=False)
        alert.alert("test_event", "critical", "title", "message")  # 例外を出さないこと

    def test_event_exporter_receives_alert_when_configured(self):
        exporter = MagicMock()
        alert = AlertManager(self.logger, notification_enabled=False, event_exporter=exporter)
        alert.alert("unknown_inbound_connection", "critical", "title", "msg", details={"remote_ip": "203.0.113.1"})

        exporter.export.assert_called_once()
        args = exporter.export.call_args.args
        self.assertEqual(args[0], "unknown_inbound_connection")
        self.assertEqual(args[1], "critical")
        self.assertEqual(args[2]["remote_ip"], "203.0.113.1")

    def test_event_exporter_failure_does_not_raise(self):
        exporter = MagicMock()
        exporter.export.side_effect = RuntimeError("boom")
        alert = AlertManager(self.logger, notification_enabled=False, event_exporter=exporter)
        alert.alert("test_event", "critical", "title", "message")  # 例外が外に漏れないこと


if __name__ == "__main__":
    unittest.main()
