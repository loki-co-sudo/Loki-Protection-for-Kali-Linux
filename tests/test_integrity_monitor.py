import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

from loki_protection.integrity_monitor import _TargetPathHandler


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


if __name__ == "__main__":
    unittest.main()
