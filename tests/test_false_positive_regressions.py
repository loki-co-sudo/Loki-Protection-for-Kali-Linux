"""T6-2: 誤検知（false positive）の回帰スイート。

目的（ROADMAP Phase 6）: 正当な pentest 操作（Metasploit、nmap、自分のSSH）で
誤爆しないことを固定化する。

方針: 「正当」を判定する唯一の根拠は Loki の信頼できる出所/宛先メカニズム
（trusted_networks / whitelist_ips / egress.whitelist_ips / 起動時アクティブSSH
セッション保護）であり、通信内容の振る舞いから「これは無害そうだ」と推測する
ロジックは実装にもテストにも存在しない。したがって本ファイルのテストは、
未知の送信元/宛先に対する検知そのものを黙らせる方向のアサートは行わない
（それは検知ロジックの後退であり、T4-1で見つけた `main.py` 部分一致の
回避策と同じ失敗パターンになるため）。あくまで「管理者が明示的に信頼した
経路の正当な操作」が誤検知・誤遮断されないことだけを固定化する。
"""

import threading
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil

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
            "protect_active_ssh_sessions_on_start": True,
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


class LegitimateSSHScenarioTest(unittest.TestCase):
    """自分のSSH: 管理者自身のログインでセルフロックアウトを起こさないことの回帰確認
    （最も重要: これが壊れると管理者がKaliから閉め出される）。"""

    def test_active_ssh_session_at_startup_is_protected_from_self_lockout(self):
        monitor, alert_manager, firewall = _make_network_monitor()
        admin_ssh = _conn(psutil.CONN_ESTABLISHED, laddr=_addr("0.0.0.0", 22), raddr=_addr("203.0.113.10", 51000))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[admin_ssh]):
            monitor._protect_active_ssh_sessions()  # デーモン起動時に呼ばれる保護処理

        self.assertIn("203.0.113.10", monitor._protected_ips)

        # 保護登録後にベースラインスキャン → その後、同じ管理者IPから再接続してきても誤検知しない
        listen = _conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 22))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen, admin_ssh]):
            monitor._scan()  # baseline（起動時点で既に張られているSSHセッションとして扱われる）

        reconnect = _conn(
            psutil.CONN_ESTABLISHED, laddr=_addr("0.0.0.0", 22), raddr=_addr("203.0.113.10", 51999)
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen, reconnect]):
            monitor._scan()

        alert_manager.alert.assert_not_called()
        firewall.block_ip.assert_not_called()

    def test_whitelisted_admin_ip_ssh_connection_is_not_blocked(self):
        # 起動時アクティブセッション保護に頼らず、明示的にwhitelist_ipsへ登録した
        # 管理用IPからのSSH接続も同様に誤検知・誤遮断しないこと
        monitor, alert_manager, firewall = _make_network_monitor(whitelist_ips=["203.0.113.10"])
        listen = _conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 22))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen]):
            monitor._scan()  # baseline

        admin_connection = _conn(
            psutil.CONN_ESTABLISHED, laddr=_addr("0.0.0.0", 22), raddr=_addr("203.0.113.10", 52000)
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen, admin_connection]):
            monitor._scan()

        alert_manager.alert.assert_not_called()
        firewall.block_ip.assert_not_called()


class NmapScenarioTest(unittest.TestCase):
    """nmap: 管理者が信頼済みの監査用ホストからKali自身をポートスキャンしても
    誤遮断しないこと（trusted_networks/whitelist_ipsに登録済みの監査元を想定）。"""

    def test_port_scan_from_trusted_audit_host_across_multiple_ports_is_not_blocked(self):
        monitor, alert_manager, firewall = _make_network_monitor(whitelist_ips=["203.0.113.20"])
        listen_ports = [_conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", p)) for p in (80, 443, 8080)]
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=listen_ports):
            monitor._scan()  # baseline

        # nmapのconnectスキャンは複数ポートへ短時間に接続する
        scan_conns = listen_ports + [
            _conn(psutil.CONN_ESTABLISHED, laddr=_addr("0.0.0.0", p), raddr=_addr("203.0.113.20", 40000 + p))
            for p in (80, 443, 8080)
        ]
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=scan_conns):
            monitor._scan()

        alert_manager.alert.assert_not_called()
        firewall.block_ip.assert_not_called()


class MetasploitScenarioTest(unittest.TestCase):
    """Metasploit: 自分のハンドラ（C2インフラ）宛のoutbound通信で誤爆しないこと。
    egress.whitelist_ipsへ運用インフラを登録した場合は検知そのものが発生しない。"""

    def test_outbound_to_whitelisted_own_handler_does_not_alert(self):
        monitor, alert_manager, firewall = _make_network_monitor(egress={"whitelist_ips": ["198.51.100.77"]})
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        meterpreter_callback = _conn(
            psutil.CONN_ESTABLISHED, laddr=_addr("10.0.0.5", 54444), raddr=_addr("198.51.100.77", 4444)
        )
        with patch(
            "loki_protection.network_monitor.psutil.net_connections", return_value=[meterpreter_callback]
        ):
            monitor._scan()

        alert_manager.alert.assert_not_called()
        firewall.block_ip.assert_not_called()

    def test_outbound_to_not_yet_whitelisted_handler_is_detected_but_not_blocked_by_default(self):
        # egress.auto_blockの既定値はfalse（「pentest中の正当な外向き通信を誤って
        # 止めないよう」というconfig.pyのコメント通りの設計）。ホワイトリスト登録を
        # 忘れた場合でも、検知（可視化）はするが接続そのものは妨げない既定挙動を固定化する。
        monitor, alert_manager, firewall = _make_network_monitor()
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        meterpreter_callback = _conn(
            psutil.CONN_ESTABLISHED, laddr=_addr("10.0.0.5", 54444), raddr=_addr("198.51.100.77", 4444)
        )
        with patch(
            "loki_protection.network_monitor.psutil.net_connections", return_value=[meterpreter_callback]
        ):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="msfconsole"):
                monitor._scan()

        firewall.block_ip.assert_not_called()
        self.assertFalse(alert_manager.alert.call_args.kwargs["details"]["blocked"])


if __name__ == "__main__":
    unittest.main()
