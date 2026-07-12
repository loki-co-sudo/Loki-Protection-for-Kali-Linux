"""T6-1: レッドチーム・シナリオのテストハーネス。

ROADMAP Phase 6の目的（「守れているつもり」を排し、退行を検知する）に沿い、
代表的な攻撃シナリオごとにLokiの検知/遮断ロジックを実際に動かして検証する。

制約: 実際のDocker/VM隔離環境でbind/reverseシェルを起動し、実OSのUFW/
conntrack/chattr操作まで検証することは、この開発環境にroot権限で動く実機が
無いため行っていない。ここでは各シナリオについて、他のテストと同じモック境界
（psutilの接続情報・subprocessのみモックし、それ以外の検知ロジック・実
ファイルシステム・実watchdogスレッドは本物を使う）で「検知/遮断ロジックが
正しく動くこと」を回帰確認する。
"""

import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil

from loki_protection.integrity_monitor import IntegrityMonitor
from loki_protection.network_monitor import NetworkMonitor


def _addr(ip, port):
    return SimpleNamespace(ip=ip, port=port)


def _conn(status, laddr=None, raddr=None, pid=1234):
    return SimpleNamespace(status=status, laddr=laddr, raddr=raddr, pid=pid)


def _make_network_monitor(**network_overrides):
    config = {
        "scan_interval_sec": 1,
        "network": {
            "enabled": True,
            "whitelist_ips": [],
            "trusted_networks": ["127.0.0.0/8"],
            "monitored_ports_exclude": [22],
            "auto_block": True,
            "protect_active_ssh_sessions_on_start": False,
            "block_cooldown_sec": 300,
            "egress": {"enabled": True, "whitelist_ips": [], "auto_block": False},
            "backend": "psutil",
            **network_overrides,
        },
    }
    alert_manager = MagicMock()
    firewall = MagicMock()
    firewall.block_ip.return_value = True
    firewall.block_out_to.return_value = True
    monitor = NetworkMonitor(config, alert_manager, firewall, threading.Event(), logger=None)
    return monitor, alert_manager, firewall


def _wait_for_alert(alert_manager, observer_holder, timeout=5.0):
    deadline = time.monotonic() + timeout
    while observer_holder() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    time.sleep(0.3)  # observer.start()完了の猶予


class BindShellScenarioTest(unittest.TestCase):
    """シナリオ1: 攻撃者がKali上でbind shell（例: `nc -lvp 4444`）を開き、
    未知IPから接続してくる。"""

    def test_new_listener_then_unknown_inbound_connection_is_detected_and_blocked(self):
        monitor, alert_manager, firewall = _make_network_monitor()

        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # 攻撃前のベースライン

        listen = _conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 4444))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen]):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="nc"):
                monitor._scan()  # bind shellが新規listenポートを開く

        alert_manager.alert.assert_called_once()
        self.assertEqual(alert_manager.alert.call_args.kwargs["event_type"], "new_listen_port")
        alert_manager.reset_mock()

        attacker_connection = _conn(
            psutil.CONN_ESTABLISHED, laddr=_addr("0.0.0.0", 4444), raddr=_addr("198.51.100.66", 41337)
        )
        with patch(
            "loki_protection.network_monitor.psutil.net_connections", return_value=[listen, attacker_connection]
        ):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="nc"):
                monitor._scan()  # 未知IPから接続してくる

        # 検知: Criticalアラート
        alert_manager.alert.assert_called_once()
        kwargs = alert_manager.alert.call_args.kwargs
        self.assertEqual(kwargs["event_type"], "unknown_inbound_connection")
        self.assertEqual(kwargs["severity"], "critical")
        # 遮断: UFWで攻撃者IPを自動遮断
        firewall.block_ip.assert_called_once_with("198.51.100.66", comment="loki-protection:auto-block")


class ReverseShellScenarioTest(unittest.TestCase):
    """シナリオ2（T1-1の回帰テスト）: 攻撃者が外部C2への逆接続(reverse shell)を張る。
    自ホストがリッスンしていないローカルポートからの outbound ESTABLISHED接続として現れる。"""

    def test_reverse_shell_outbound_connection_to_unknown_c2_is_detected(self):
        monitor, alert_manager, firewall = _make_network_monitor()
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        reverse_shell = _conn(
            psutil.CONN_ESTABLISHED, laddr=_addr("10.0.0.5", 54321), raddr=_addr("198.51.100.200", 4444)
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[reverse_shell]):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="bash"):
                monitor._scan()

        alert_manager.alert.assert_called_once()
        kwargs = alert_manager.alert.call_args.kwargs
        self.assertEqual(kwargs["event_type"], "unknown_outbound_connection")
        self.assertEqual(kwargs["severity"], "critical")
        self.assertEqual(kwargs["details"]["remote_ip"], "198.51.100.200")
        # 既定ではegress.auto_block=falseのため検知のみ（誤検知でpentest通信を止めない設計）
        firewall.block_out_to.assert_not_called()

    def test_reverse_shell_to_c2_is_auto_blocked_when_egress_auto_block_enabled(self):
        monitor, alert_manager, firewall = _make_network_monitor(egress={"auto_block": True})
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        reverse_shell = _conn(
            psutil.CONN_ESTABLISHED, laddr=_addr("10.0.0.5", 54321), raddr=_addr("198.51.100.200", 4444)
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[reverse_shell]):
            monitor._scan()

        firewall.block_out_to.assert_called_once_with("198.51.100.200", comment="loki-protection:egress-auto-block")


class CredentialTheftScenarioTest(unittest.TestCase):
    """シナリオ3: 攻撃者が /etc/shadow 相当のファイルを書き換え、
    窃取したデータを外部へ送信しようとする。"""

    def test_shadow_like_file_modification_is_detected(self):
        with TemporaryDirectory() as tmp:
            shadow_path = Path(tmp) / "shadow"
            shadow_path.write_text("root:!:19000:0:99999:7:::\n", encoding="utf-8")

            cfg = {
                "integrity": {
                    "enabled": True,
                    "watch_paths": [str(shadow_path)],
                    "protection_mode": "off",
                    "ignore_paths": [],
                    "watch_config_file": False,
                }
            }
            alert_manager = MagicMock()
            stop_event = threading.Event()
            monitor = IntegrityMonitor(cfg, alert_manager, stop_event)
            monitor.start()
            try:
                _wait_for_alert(alert_manager, lambda: monitor._observer)

                # 攻撃者がハッシュ窃取・置換を試みてファイルへ変更を加える
                shadow_path.write_text("root:$6$stolen$hash:19000:0:99999:7:::\n", encoding="utf-8")

                deadline = time.monotonic() + 5
                while not alert_manager.alert.called and time.monotonic() < deadline:
                    time.sleep(0.1)
            finally:
                stop_event.set()
                monitor.join(timeout=5)

            alert_manager.alert.assert_called()
            kwargs = alert_manager.alert.call_args.kwargs
            self.assertEqual(kwargs["severity"], "critical")
            self.assertEqual(kwargs["details"]["path"], str(shadow_path))

    def test_credential_exfiltration_outbound_is_detected(self):
        monitor, alert_manager, firewall = _make_network_monitor()
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        exfil = _conn(psutil.CONN_ESTABLISHED, laddr=_addr("10.0.0.5", 54322), raddr=_addr("198.51.100.201", 443))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[exfil]):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="curl"):
                monitor._scan()

        alert_manager.alert.assert_called_once()
        kwargs = alert_manager.alert.call_args.kwargs
        self.assertEqual(kwargs["event_type"], "unknown_outbound_connection")
        self.assertEqual(kwargs["severity"], "critical")


class PersistenceScenarioTest(unittest.TestCase):
    """シナリオ4: 攻撃者が永続化のため authorized_keys に自分の公開鍵を追記する。

    Loki Protectionは検知（Criticalアラート）のみを行い、ファイルのkill/quarantineは
    行わない（ROADMAP §0の役割分担: 永続化への対処はLoki Hearing(ai-edr)の役割）。
    """

    def test_authorized_keys_append_is_detected_and_not_quarantined(self):
        with TemporaryDirectory() as tmp:
            ssh_dir = Path(tmp) / ".ssh"
            ssh_dir.mkdir()
            authorized_keys = ssh_dir / "authorized_keys"
            authorized_keys.write_text("ssh-ed25519 AAAAlegitkey legit-user\n", encoding="utf-8")

            cfg = {
                "integrity": {
                    "enabled": True,
                    "watch_paths": [str(authorized_keys)],
                    "protection_mode": "off",
                    "ignore_paths": [],
                    "watch_config_file": False,
                }
            }
            alert_manager = MagicMock()
            stop_event = threading.Event()
            monitor = IntegrityMonitor(cfg, alert_manager, stop_event)
            monitor.start()
            try:
                _wait_for_alert(alert_manager, lambda: monitor._observer)

                with authorized_keys.open("a", encoding="utf-8") as f:
                    f.write("ssh-ed25519 AAAAattackerbackdoorkey attacker\n")

                deadline = time.monotonic() + 5
                while not alert_manager.alert.called and time.monotonic() < deadline:
                    time.sleep(0.1)
            finally:
                stop_event.set()
                monitor.join(timeout=5)

            alert_manager.alert.assert_called()
            kwargs = alert_manager.alert.call_args.kwargs
            self.assertEqual(kwargs["severity"], "critical")
            # Loki Protection自身はファイルを削除・隔離・書き換えしない（検知のみ、対処はai-edrへ委譲）
            self.assertTrue(authorized_keys.exists())
            content = authorized_keys.read_text(encoding="utf-8")
            self.assertIn("attackerbackdoorkey", content)


if __name__ == "__main__":
    unittest.main()
