import unittest
from unittest.mock import MagicMock, patch

from loki_protection.firewall import FirewallController, FirewallError


class FirewallControllerTest(unittest.TestCase):
    def test_rejects_invalid_ip(self):
        fw = FirewallController(dry_run=True)
        with self.assertRaises(FirewallError):
            fw.block_ip("not-an-ip; rm -rf /")

    def test_dry_run_does_not_call_subprocess(self):
        fw = FirewallController(dry_run=True)
        with patch("loki_protection.firewall.subprocess.run") as mock_run:
            fw._ufw_path = "/usr/sbin/ufw"
            result = fw.block_ip("198.51.100.1")
            self.assertTrue(result)
            mock_run.assert_not_called()

    def test_block_ip_builds_safe_argument_list(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stderr="")
                ok = fw.block_ip("198.51.100.1", comment="test")
                self.assertTrue(ok)
                called_cmd = mock_run.call_args[0][0]
                self.assertEqual(
                    called_cmd,
                    ["/usr/sbin/ufw", "insert", "1", "deny", "from", "198.51.100.1", "to", "any", "comment", "test"],
                )
                # shell=True が使われていないこと（コマンドインジェクション対策）
                self.assertNotIn("shell", mock_run.call_args[1])

    def test_non_root_prefixes_sudo(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=1000):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stderr="")
                fw.unblock_ip("198.51.100.1")
                called_cmd = mock_run.call_args[0][0]
                self.assertEqual(called_cmd[0], "sudo")

    def test_ufw_missing_raises(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = None
        with self.assertRaises(FirewallError):
            fw.block_ip("198.51.100.1")

    def test_failed_command_returns_false(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=1, stderr="ERROR")
                ok = fw.block_ip("198.51.100.1")
                self.assertFalse(ok)

    def test_block_ip_falls_back_to_append_when_insert_position_invalid(self):
        # ufwは既存ルールが0件だと `insert 1` を "Invalid position" で拒否する。
        # enable直後のルール未追加環境で自動遮断が全滅しないよう、末尾追加へ
        # フォールバックすること。
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        results = [
            MagicMock(returncode=1, stderr="ERROR: Invalid position '1'"),
            MagicMock(returncode=0, stderr=""),
        ]
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run", side_effect=results) as mock_run:
                ok = fw.block_ip("198.51.100.1", comment="test")
        self.assertTrue(ok)
        self.assertEqual(mock_run.call_count, 2)
        fallback_cmd = mock_run.call_args_list[1][0][0]
        self.assertEqual(
            fallback_cmd,
            ["/usr/sbin/ufw", "deny", "from", "198.51.100.1", "to", "any", "comment", "test"],
        )

    def test_block_out_to_falls_back_to_append_when_insert_position_invalid(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        results = [
            MagicMock(returncode=1, stderr="ERROR: Invalid position '1'"),
            MagicMock(returncode=0, stderr=""),
        ]
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run", side_effect=results) as mock_run:
                ok = fw.block_out_to("198.51.100.1", comment="test")
        self.assertTrue(ok)
        fallback_cmd = mock_run.call_args_list[1][0][0]
        self.assertEqual(
            fallback_cmd,
            ["/usr/sbin/ufw", "deny", "out", "to", "198.51.100.1", "comment", "test"],
        )

    def test_allow_from_builds_safe_argument_list(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stderr="")
                ok = fw.allow_from("203.0.113.0/24", comment="test")
                self.assertTrue(ok)
                called_cmd = mock_run.call_args[0][0]
                self.assertEqual(
                    called_cmd,
                    ["/usr/sbin/ufw", "allow", "from", "203.0.113.0/24", "to", "any", "comment", "test"],
                )

    def test_allow_from_rejects_invalid_cidr(self):
        fw = FirewallController(dry_run=True)
        with self.assertRaises(FirewallError):
            fw.allow_from("not-a-cidr; rm -rf /")

    def test_set_default_deny_incoming_builds_expected_command(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stderr="")
                fw.set_default_deny_incoming(True)
                self.assertEqual(mock_run.call_args[0][0], ["/usr/sbin/ufw", "default", "deny", "incoming"])
                fw.set_default_deny_incoming(False)
                self.assertEqual(mock_run.call_args[0][0], ["/usr/sbin/ufw", "default", "allow", "incoming"])

    def test_allow_out_to_builds_safe_argument_list(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stderr="")
                ok = fw.allow_out_to("203.0.113.0/24", comment="test")
                self.assertTrue(ok)
                called_cmd = mock_run.call_args[0][0]
                self.assertEqual(
                    called_cmd,
                    ["/usr/sbin/ufw", "allow", "out", "to", "203.0.113.0/24", "comment", "test"],
                )

    def test_allow_out_to_rejects_invalid_cidr(self):
        fw = FirewallController(dry_run=True)
        with self.assertRaises(FirewallError):
            fw.allow_out_to("not-a-cidr; rm -rf /")

    def test_block_out_to_builds_safe_argument_list(self):
        # egress(outbound)遮断は"from"ではなく"out to"方向でなければ、C2宛の外向き
        # 通信を実際には遮断できない（inbound用ルールとの取り違え防止の回帰確認）
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stderr="")
                ok = fw.block_out_to("198.51.100.1", comment="test")
                self.assertTrue(ok)
                called_cmd = mock_run.call_args[0][0]
                self.assertEqual(
                    called_cmd,
                    ["/usr/sbin/ufw", "insert", "1", "deny", "out", "to", "198.51.100.1", "comment", "test"],
                )

    def test_block_out_to_rejects_invalid_ip(self):
        fw = FirewallController(dry_run=True)
        with self.assertRaises(FirewallError):
            fw.block_out_to("not-an-ip; rm -rf /")

    def test_unblock_out_to_builds_safe_argument_list(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stderr="")
                ok = fw.unblock_out_to("198.51.100.1")
                self.assertTrue(ok)
                called_cmd = mock_run.call_args[0][0]
                self.assertEqual(
                    called_cmd,
                    ["/usr/sbin/ufw", "delete", "deny", "out", "to", "198.51.100.1"],
                )

    def test_set_default_deny_outgoing_builds_expected_command(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stderr="")
                fw.set_default_deny_outgoing(True)
                self.assertEqual(mock_run.call_args[0][0], ["/usr/sbin/ufw", "default", "deny", "outgoing"])
                fw.set_default_deny_outgoing(False)
                self.assertEqual(mock_run.call_args[0][0], ["/usr/sbin/ufw", "default", "allow", "outgoing"])

    def test_reload_builds_expected_command(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stderr="")
                fw.reload()
                self.assertEqual(mock_run.call_args[0][0], ["/usr/sbin/ufw", "reload"])

    def test_is_active_true_when_status_active(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stdout="Status: active\n", stderr="")
                self.assertTrue(fw.is_active())

    def test_is_active_false_when_status_inactive(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stdout="Status: inactive\n", stderr="")
                self.assertFalse(fw.is_active())

    def test_is_active_false_when_ufw_not_installed(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = None
        with patch("loki_protection.firewall.subprocess.run") as mock_run:
            self.assertFalse(fw.is_active())
            mock_run.assert_not_called()

    def test_is_active_runs_regardless_of_dry_run(self):
        # is_active()は読み取り専用のクエリなので、dry_runでも実際に実行されるべき
        fw = FirewallController(dry_run=True)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stdout="Status: active\n", stderr="")
                self.assertTrue(fw.is_active())
                mock_run.assert_called_once()


class FirewallFlowRuleTest(unittest.TestCase):
    """許可フロー用のルールは、単一IP・単一TCPポートに限定され、全許可にならない。"""

    def _fw(self):
        fw = FirewallController(dry_run=False)
        fw._ufw_path = "/usr/sbin/ufw"
        return fw

    def test_allow_flow_builds_a_single_ip_single_port_tcp_rule(self):
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as run:
                run.return_value = MagicMock(returncode=0, stderr="")
                self.assertTrue(self._fw().allow_flow("192.168.40.39", 8765, "loki-protection:flow:abc"))
                self.assertEqual(
                    run.call_args[0][0],
                    ["/usr/sbin/ufw", "allow", "in", "proto", "tcp", "from", "192.168.40.39", "to", "any",
                     "port", "8765", "comment", "loki-protection:flow:abc"],
                )
                self.assertNotIn("shell", run.call_args[1])

    def test_delete_flow_uses_the_same_rule_spec(self):
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as run:
                run.return_value = MagicMock(returncode=0, stderr="")
                self.assertTrue(self._fw().delete_flow("192.168.40.39", 8765))
                self.assertEqual(
                    run.call_args[0][0],
                    ["/usr/sbin/ufw", "delete", "allow", "in", "proto", "tcp", "from", "192.168.40.39", "to", "any",
                     "port", "8765"],
                )

    def test_flow_rules_reject_cidr_and_bad_ports(self):
        fw = self._fw()
        with patch("loki_protection.firewall.subprocess.run") as run:
            for call in (
                lambda: fw.allow_flow("192.168.40.0/24", 8765, "c"),
                lambda: fw.allow_flow("any", 8765, "c"),
                lambda: fw.allow_flow("192.168.40.39", 0, "c"),
                lambda: fw.allow_flow("192.168.40.39", 70000, "c"),
                lambda: fw.allow_flow("192.168.40.39", "8765", "c"),
                lambda: fw.allow_flow("192.168.40.39", True, "c"),
                lambda: fw.delete_flow("192.168.40.39", "80;reboot"),
            ):
                with self.assertRaises(FirewallError):
                    call()
            run.assert_not_called()

    def test_dry_run_flow_operations_do_not_touch_ufw(self):
        fw = FirewallController(dry_run=True)
        fw._ufw_path = "/usr/sbin/ufw"
        with patch("loki_protection.firewall.subprocess.run") as run:
            self.assertTrue(fw.allow_flow("192.168.40.39", 8765, "c"))
            self.assertTrue(fw.delete_flow("192.168.40.39", 8765))
            self.assertIsNone(fw.list_rules())
            run.assert_not_called()

    def test_list_rules_asks_for_the_numbered_format(self):
        # 通常の `ufw status` は incoming の IN を省略するため、パーサが前提にする numbered を使う
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as run:
                run.return_value = MagicMock(returncode=0, stdout="")
                self._fw().list_rules()
                self.assertEqual(run.call_args[0][0], ["/usr/sbin/ufw", "status", "numbered"])

    def test_list_rules_returns_status_lines_or_none_on_failure(self):
        fw = self._fw()
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as run:
                run.return_value = MagicMock(returncode=0, stdout="Status: active\n\n8765/tcp ALLOW IN 1.2.3.4\n")
                self.assertEqual(fw.list_rules()[0], "Status: active")
                run.return_value = MagicMock(returncode=1, stdout="")
                self.assertIsNone(fw.list_rules())
                run.side_effect = OSError("no ufw")
                self.assertIsNone(fw.list_rules())

    def test_existing_block_and_unblock_commands_are_unchanged(self):
        with patch("loki_protection.firewall.os.geteuid", return_value=0):
            with patch("loki_protection.firewall.subprocess.run") as run:
                run.return_value = MagicMock(returncode=0, stderr="")
                self._fw().block_ip("198.51.100.1", comment="loki-protection:auto-block")
                self.assertEqual(
                    run.call_args[0][0],
                    ["/usr/sbin/ufw", "insert", "1", "deny", "from", "198.51.100.1", "to", "any",
                     "comment", "loki-protection:auto-block"],
                )
                self._fw().unblock_ip("198.51.100.1")
                self.assertEqual(
                    run.call_args[0][0], ["/usr/sbin/ufw", "delete", "deny", "from", "198.51.100.1", "to", "any"]
                )


if __name__ == "__main__":
    unittest.main()
