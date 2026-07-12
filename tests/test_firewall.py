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


if __name__ == "__main__":
    unittest.main()
