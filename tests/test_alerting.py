import logging
import unittest
from unittest.mock import patch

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

    def test_notification_disabled_skips_desktop_notify(self):
        alert = AlertManager(self.logger, notification_enabled=False)
        with patch.object(alert, "_desktop_notify") as mock_notify:
            alert.alert("test_event", "critical", "title", "message")
            mock_notify.assert_not_called()

    def test_desktop_notify_failure_does_not_raise(self):
        alert = AlertManager(self.logger, notification_enabled=True)
        with patch.object(alert, "_desktop_notify", side_effect=RuntimeError("boom")):
            # 例外が外に漏れないこと（デーモンをクラッシュさせない）
            alert.alert("test_event", "critical", "title", "message")

    def test_resolve_graphical_session_handles_missing_loginctl(self):
        alert = AlertManager(self.logger, notification_enabled=True)
        with patch("loki_protection.alerting.subprocess.run", side_effect=FileNotFoundError("no loginctl")):
            result = alert._resolve_graphical_session()
            self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
