import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil

from loki_protection.authorized_flows import FlowManager, FlowStore
from loki_protection.conntrack_backend import ConntrackEventSource
from loki_protection.network_monitor import NetworkMonitor


def _addr(ip, port):
    return SimpleNamespace(ip=ip, port=port)


def _conn(status, laddr=None, raddr=None, pid=1234):
    return SimpleNamespace(status=status, laddr=laddr, raddr=raddr, pid=pid)


def _make_monitor(**network_overrides):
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
            # テストでは実環境のconntrack有無に左右されないよう明示的にpsutilポーリングへ固定する
            "backend": "psutil",
            **network_overrides,
        },
    }
    alert_manager = MagicMock()
    firewall = MagicMock()
    firewall.block_ip.return_value = True
    firewall.block_out_to.return_value = True
    stop_event = threading.Event()
    monitor = NetworkMonitor(config, alert_manager, firewall, stop_event, logger=None)
    return monitor, alert_manager, firewall


class NetworkMonitorTrustTest(unittest.TestCase):
    def test_trusted_network_default_loopback(self):
        monitor, _, _ = _make_monitor()
        self.assertTrue(monitor._is_trusted("127.0.0.1"))
        self.assertFalse(monitor._is_trusted("198.51.100.1"))

    def test_whitelist_ip_is_trusted(self):
        monitor, _, _ = _make_monitor(whitelist_ips=["203.0.113.10"])
        self.assertTrue(monitor._is_trusted("203.0.113.10"))

    def test_whitelist_cidr_is_trusted(self):
        monitor, _, _ = _make_monitor(whitelist_ips=["203.0.113.0/24"])
        self.assertTrue(monitor._is_trusted("203.0.113.55"))
        self.assertFalse(monitor._is_trusted("203.0.114.55"))

    def test_protected_ip_is_trusted(self):
        monitor, _, _ = _make_monitor()
        monitor._protected_ips.add("198.51.100.9")
        self.assertTrue(monitor._is_trusted("198.51.100.9"))


class NetworkMonitorScanTest(unittest.TestCase):
    def setUp(self):
        # 実機のソケット一覧に結果が左右されないようにする（一覧を使うテストは個別に差し替える）
        patcher = patch("loki_protection.network_monitor._PROC_NET_TCP_FILES", ())
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_baseline_scan_does_not_alert(self):
        monitor, alert_manager, firewall = _make_monitor()
        conns = [
            _conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 4444)),
            _conn(psutil.CONN_ESTABLISHED, laddr=_addr("0.0.0.0", 4444), raddr=_addr("198.51.100.1", 55555)),
        ]
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=conns):
            monitor._scan()
        alert_manager.alert.assert_not_called()
        firewall.block_ip.assert_not_called()

    def test_new_port_after_baseline_alerts_low_severity(self):
        monitor, alert_manager, firewall = _make_monitor()
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        new_conns = [_conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 4444))]
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=new_conns):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="python3"):
                monitor._scan()

        alert_manager.alert.assert_called_once()
        kwargs = alert_manager.alert.call_args.kwargs
        self.assertEqual(kwargs["event_type"], "new_listen_port")
        self.assertEqual(kwargs["severity"], "low")

    def _scan_new_listener(self, bind_ips, *, uid, pid=1234, notify_loopback_listen=False):
        monitor, alert_manager, _ = _make_monitor(notify_loopback_listen=notify_loopback_listen)
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline
        conns = [_conn(psutil.CONN_LISTEN, laddr=_addr(ip, 40000), pid=pid) for ip in bind_ips]
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=conns):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="python3"):
                with patch.object(NetworkMonitor, "_safe_proc_uid", return_value=uid):
                    monitor._scan()
        alert_manager.alert.assert_called_once()
        return alert_manager.alert.call_args.kwargs

    def test_loopback_listener_notifies_by_default(self):
        kwargs = self._scan_new_listener(["127.0.0.1"], uid=1000, notify_loopback_listen=True)
        self.assertTrue(kwargs["notify"])

    def test_loopback_only_non_root_listener_is_logged_without_notification(self):
        kwargs = self._scan_new_listener(["127.0.0.1"], uid=1000)
        self.assertFalse(kwargs["notify"])
        self.assertEqual(kwargs["event_type"], "new_listen_port")
        self.assertEqual(kwargs["details"]["bind_addrs"], ["127.0.0.1"])
        self.assertEqual(kwargs["details"]["owner_uid"], 1000)

    def test_loopback_variants_are_treated_as_loopback(self):
        for ip in ("127.0.0.53", "::1", "::ffff:127.0.0.1"):
            with self.subTest(ip=ip):
                self.assertFalse(self._scan_new_listener([ip], uid=1000)["notify"])

    def test_wildcard_listener_still_notifies(self):
        for ip in ("0.0.0.0", "::"):
            with self.subTest(ip=ip):
                self.assertTrue(self._scan_new_listener([ip], uid=1000)["notify"])

    def test_non_loopback_address_still_notifies(self):
        self.assertTrue(self._scan_new_listener(["192.168.1.5"], uid=1000)["notify"])

    def test_mixed_loopback_and_wildcard_on_same_port_notifies(self):
        self.assertTrue(self._scan_new_listener(["127.0.0.1", "0.0.0.0"], uid=1000)["notify"])

    def test_root_owned_loopback_listener_still_notifies(self):
        self.assertTrue(self._scan_new_listener(["127.0.0.1"], uid=0)["notify"])

    def test_unknown_owner_loopback_listener_still_notifies(self):
        self.assertTrue(self._scan_new_listener(["127.0.0.1"], uid=None)["notify"])

    def test_loopback_listener_without_pid_still_notifies(self):
        # _safe_proc_uid をパッチせず、pidが無い場合の実挙動を確認する
        monitor, alert_manager, _ = _make_monitor(notify_loopback_listen=False)
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()
        conns = [_conn(psutil.CONN_LISTEN, laddr=_addr("127.0.0.1", 40000), pid=None)]
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=conns):
            monitor._scan()
        self.assertTrue(alert_manager.alert.call_args.kwargs["notify"])

    # --- 持ち主のプロセスが分からないとき、カーネルのソケット一覧で補う ---
    def _scan_ownerless_listener(self, rows, *, bind_ip="127.0.0.1", pid=None):
        """pidの分からない待受（ポート40000）を、与えた /proc/net/tcp の内容で判定させる。"""
        header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        with tempfile.TemporaryDirectory() as tmp:
            table = Path(tmp) / "tcp"
            table.write_text(header + "".join(rows), encoding="ascii")
            monitor, alert_manager, _ = _make_monitor(notify_loopback_listen=False)
            files = (str(table), str(Path(tmp) / "tcp6-missing"))
            with patch("loki_protection.network_monitor._PROC_NET_TCP_FILES", files):
                with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
                    monitor._scan()
                conns = [_conn(psutil.CONN_LISTEN, laddr=_addr(bind_ip, 40000), pid=pid)]
                with patch("loki_protection.network_monitor.psutil.net_connections", return_value=conns):
                    monitor._scan()
        return alert_manager.alert.call_args.kwargs

    @staticmethod
    def _tcp_row(uid, *, port=40000, state="0A"):
        return (
            f"   0: 0100007F:{port:04X} 00000000:0000 {state} 00000000:00000000 "
            f"00:00000000 00000000 {uid:5d}        0 123456 1 0000000000000000 100 0 0 10 0\n"
        )

    def test_ownerless_listener_uses_socket_uid(self):
        kwargs = self._scan_ownerless_listener([self._tcp_row(1000)])
        self.assertFalse(kwargs["notify"])
        self.assertEqual(kwargs["details"]["owner_uid"], 1000)
        self.assertEqual(kwargs["details"]["owner_source"], "socket")

    def test_vanished_process_uses_socket_uid(self):
        with patch("loki_protection.network_monitor.psutil.Process", side_effect=psutil.NoSuchProcess(1)):
            self.assertFalse(self._scan_ownerless_listener([self._tcp_row(1000)], pid=1)["notify"])

    def test_ownerless_root_socket_still_notifies(self):
        for rows in ([self._tcp_row(0)], [self._tcp_row(1000), self._tcp_row(0)]):
            with self.subTest(rows=len(rows)):
                kwargs = self._scan_ownerless_listener(rows)
                self.assertTrue(kwargs["notify"])
                self.assertEqual(kwargs["details"]["owner_uid"], 0)

    def test_ownerless_external_listener_still_notifies(self):
        self.assertTrue(self._scan_ownerless_listener([self._tcp_row(1000)], bind_ip="0.0.0.0")["notify"])

    def test_socket_owners_are_read_once_before_any_alert(self):
        # 1件ごとに読み直すと、通知を送っている間に後ろの待受が消えてしまう
        monitor, alert_manager, _ = _make_monitor(notify_loopback_listen=False)
        with tempfile.TemporaryDirectory() as tmp:
            table = Path(tmp) / "tcp"
            table.write_text("header\n" + self._tcp_row(1000) + self._tcp_row(1000, port=40001), encoding="ascii")
            alert_manager.alert.side_effect = lambda **_: table.write_text("header\n", encoding="ascii")
            with patch("loki_protection.network_monitor._PROC_NET_TCP_FILES", (str(table),)):
                with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
                    monitor._scan()
                conns = [_conn(psutil.CONN_LISTEN, laddr=_addr("127.0.0.1", p), pid=None) for p in (40000, 40001)]
                with patch("loki_protection.network_monitor.psutil.net_connections", return_value=conns):
                    monitor._scan()
        self.assertEqual([c.kwargs["notify"] for c in alert_manager.alert.call_args_list], [False, False])

    def _scan_with_table_changing_during_snapshot(self, before, after):
        """psutilが調べている間に、ソケット一覧が before から after へ変わる状況を作る。"""
        monitor, alert_manager, _ = _make_monitor(notify_loopback_listen=False)
        with tempfile.TemporaryDirectory() as tmp:
            table = Path(tmp) / "tcp"
            with patch("loki_protection.network_monitor._PROC_NET_TCP_FILES", (str(table),)):
                with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
                    monitor._scan()
                table.write_text("header\n" + "".join(before), encoding="ascii")

                def snapshot(kind):
                    table.write_text("header\n" + "".join(after), encoding="ascii")
                    return [_conn(psutil.CONN_LISTEN, laddr=_addr("127.0.0.1", 40000), pid=None)]

                with patch("loki_protection.network_monitor.psutil.net_connections", side_effect=snapshot):
                    monitor._scan()
        return alert_manager.alert.call_args.kwargs

    def test_listener_closed_during_snapshot_uses_uid_read_before_it(self):
        self.assertFalse(self._scan_with_table_changing_during_snapshot([self._tcp_row(1000)], [])["notify"])

    def test_root_seen_on_either_side_of_snapshot_still_notifies(self):
        user, root = [self._tcp_row(1000)], [self._tcp_row(0)]
        for before, after in ((root, []), (user, root), (root, user)):
            with self.subTest(before=before, after=after):
                self.assertTrue(self._scan_with_table_changing_during_snapshot(before, after)["notify"])

    def test_undetermined_socket_owner_still_notifies(self):
        cases = {
            "一覧に無い": [],
            "別のポート": [self._tcp_row(1000, port=40001)],
            "待受ではない": [self._tcp_row(1000, state="01")],
            "持ち主が複数": [self._tcp_row(1000), self._tcp_row(1001)],
            "読めない行": [self._tcp_row(1000), "   1: broken 0A\n"],
        }
        for name, rows in cases.items():
            with self.subTest(name):
                kwargs = self._scan_ownerless_listener(rows)
                self.assertTrue(kwargs["notify"])
                self.assertIsNone(kwargs["details"]["owner_uid"])

    def test_safe_proc_uid_returns_none_when_process_is_gone(self):
        with patch(
            "loki_protection.network_monitor.psutil.Process", side_effect=psutil.NoSuchProcess(1)
        ):
            self.assertIsNone(NetworkMonitor._safe_proc_uid(1))
        self.assertIsNone(NetworkMonitor._safe_proc_uid(None))

    def test_excluded_port_does_not_alert(self):
        monitor, alert_manager, firewall = _make_monitor()
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()

        new_conns = [_conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 22))]
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=new_conns):
            monitor._scan()

        alert_manager.alert.assert_not_called()

    def test_unknown_inbound_connection_blocked_after_baseline(self):
        monitor, alert_manager, firewall = _make_monitor()
        listen = _conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 4444))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen]):
            monitor._scan()  # baseline: ポート4444はリッスン中として記録される

        inbound = _conn(
            psutil.CONN_ESTABLISHED,
            laddr=_addr("0.0.0.0", 4444),
            raddr=_addr("198.51.100.1", 55555),
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen, inbound]):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="nc"):
                monitor._scan()

        firewall.block_ip.assert_called_once_with("198.51.100.1", comment="loki-protection:auto-block")
        alert_manager.alert.assert_called_once()
        kwargs = alert_manager.alert.call_args.kwargs
        self.assertEqual(kwargs["severity"], "critical")
        self.assertTrue(kwargs["details"]["blocked"])
        # 遮断済みの場合は誤検知時の解除コマンドを案内する
        self.assertIn("unblock 198.51.100.1", kwargs["details"]["recommended_action"])

    def test_trusted_inbound_connection_not_blocked(self):
        monitor, alert_manager, firewall = _make_monitor(whitelist_ips=["198.51.100.1"])
        listen = _conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 4444))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen]):
            monitor._scan()

        inbound = _conn(
            psutil.CONN_ESTABLISHED,
            laddr=_addr("0.0.0.0", 4444),
            raddr=_addr("198.51.100.1", 55555),
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen, inbound]):
            monitor._scan()

        firewall.block_ip.assert_not_called()
        alert_manager.alert.assert_not_called()

    def test_cooldown_prevents_repeated_block(self):
        monitor, alert_manager, firewall = _make_monitor()
        listen = _conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 4444))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen]):
            monitor._scan()

        inbound1 = _conn(psutil.CONN_ESTABLISHED, laddr=_addr("0.0.0.0", 4444), raddr=_addr("198.51.100.1", 55555))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen, inbound1]):
            monitor._scan()
        self.assertEqual(firewall.block_ip.call_count, 1)

        # 同じIPから別のポートで再接続してもクールダウン中は再遮断コマンドを呼ばない
        inbound2 = _conn(psutil.CONN_ESTABLISHED, laddr=_addr("0.0.0.0", 4444), raddr=_addr("198.51.100.1", 55556))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen, inbound1, inbound2]):
            monitor._scan()
        self.assertEqual(firewall.block_ip.call_count, 1)

    def test_auto_block_disabled_still_alerts_without_blocking(self):
        monitor, alert_manager, firewall = _make_monitor(auto_block=False)
        listen = _conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 4444))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen]):
            monitor._scan()

        inbound = _conn(psutil.CONN_ESTABLISHED, laddr=_addr("0.0.0.0", 4444), raddr=_addr("198.51.100.1", 55555))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen, inbound]):
            monitor._scan()

        firewall.block_ip.assert_not_called()
        alert_manager.alert.assert_called_once()
        kwargs = alert_manager.alert.call_args.kwargs
        self.assertFalse(kwargs["details"]["blocked"])
        # 未遮断の場合は「遮断 or ホワイトリスト追加」の両方の導線を案内する
        self.assertIn("loki-protection block 198.51.100.1", kwargs["details"]["recommended_action"])
        self.assertIn("whitelist add 198.51.100.1", kwargs["details"]["recommended_action"])


class NetworkMonitorEgressTest(unittest.TestCase):
    def test_outbound_connection_to_unknown_ip_alerts_critical(self):
        monitor, alert_manager, firewall = _make_monitor()
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        # ローカルポート 54321 は listen していないため outbound (egress) として分類される
        outbound = _conn(
            psutil.CONN_ESTABLISHED,
            laddr=_addr("10.0.0.5", 54321),
            raddr=_addr("198.51.100.50", 4444),
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[outbound]):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="bash"):
                monitor._scan()

        alert_manager.alert.assert_called_once()
        kwargs = alert_manager.alert.call_args.kwargs
        self.assertEqual(kwargs["event_type"], "unknown_outbound_connection")
        self.assertEqual(kwargs["severity"], "critical")
        # egress の auto_block は既定 false なので検知のみで遮断は呼ばれない
        firewall.block_ip.assert_not_called()
        self.assertFalse(kwargs["details"]["blocked"])
        # プロセスを特定できた場合はkillコマンドと、whitelist追加(手動編集)の両方を案内する
        self.assertIn("kill -9", kwargs["details"]["recommended_action"])
        self.assertIn("network.egress.whitelist_ips", kwargs["details"]["recommended_action"])

    def test_outbound_connection_to_whitelisted_ip_does_not_alert(self):
        monitor, alert_manager, firewall = _make_monitor(egress={"whitelist_ips": ["198.51.100.50"]})
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        outbound = _conn(
            psutil.CONN_ESTABLISHED,
            laddr=_addr("10.0.0.5", 54321),
            raddr=_addr("198.51.100.50", 4444),
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[outbound]):
            monitor._scan()

        alert_manager.alert.assert_not_called()
        firewall.block_ip.assert_not_called()

    def test_outbound_connection_to_trusted_network_does_not_alert(self):
        monitor, alert_manager, firewall = _make_monitor()
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        outbound = _conn(
            psutil.CONN_ESTABLISHED,
            laddr=_addr("127.0.0.1", 54321),
            raddr=_addr("127.0.0.1", 8080),
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[outbound]):
            monitor._scan()

        alert_manager.alert.assert_not_called()

    def test_outbound_connection_auto_block_when_enabled(self):
        monitor, alert_manager, firewall = _make_monitor(egress={"auto_block": True})
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        outbound = _conn(
            psutil.CONN_ESTABLISHED,
            laddr=_addr("10.0.0.5", 54321),
            raddr=_addr("198.51.100.50", 4444),
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[outbound]):
            monitor._scan()

        firewall.block_out_to.assert_called_once_with("198.51.100.50", comment="loki-protection:egress-auto-block")
        self.assertTrue(alert_manager.alert.call_args.kwargs["details"]["blocked"])

    def test_egress_notify_false_still_alerts_but_suppresses_notification(self):
        # 普段使いのデスクトップでegress検知のCritical通知が頻発するのを避けるための
        # network.egress.notify=false: 検知(alert呼び出し自体)は維持しつつ、
        # AlertManager側へ notify=False を渡してデスクトップ通知だけを止める。
        monitor, alert_manager, firewall = _make_monitor(egress={"notify": False})
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        outbound = _conn(
            psutil.CONN_ESTABLISHED,
            laddr=_addr("10.0.0.5", 54321),
            raddr=_addr("198.51.100.50", 4444),
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[outbound]):
            monitor._scan()

        alert_manager.alert.assert_called_once()
        self.assertFalse(alert_manager.alert.call_args.kwargs["notify"])

    def test_egress_notify_defaults_true(self):
        monitor, alert_manager, firewall = _make_monitor()
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        outbound = _conn(
            psutil.CONN_ESTABLISHED,
            laddr=_addr("10.0.0.5", 54321),
            raddr=_addr("198.51.100.50", 4444),
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[outbound]):
            monitor._scan()

        self.assertTrue(alert_manager.alert.call_args.kwargs["notify"])

    def test_egress_disabled_suppresses_outbound_alert(self):
        monitor, alert_manager, firewall = _make_monitor(egress={"enabled": False})
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        outbound = _conn(
            psutil.CONN_ESTABLISHED,
            laddr=_addr("10.0.0.5", 54321),
            raddr=_addr("198.51.100.50", 4444),
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[outbound]):
            monitor._scan()

        alert_manager.alert.assert_not_called()
        firewall.block_out_to.assert_not_called()

    def test_inbound_and_outbound_still_distinguished_by_listen_state(self):
        # 既存の inbound 挙動が outbound 分類の追加で壊れていないことの回帰確認
        monitor, alert_manager, firewall = _make_monitor()
        listen = _conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 4444))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen]):
            monitor._scan()  # baseline

        inbound = _conn(
            psutil.CONN_ESTABLISHED,
            laddr=_addr("0.0.0.0", 4444),
            raddr=_addr("198.51.100.1", 55555),
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen, inbound]):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="nc"):
                monitor._scan()

        alert_manager.alert.assert_called_once()
        kwargs = alert_manager.alert.call_args.kwargs
        self.assertEqual(kwargs["event_type"], "unknown_inbound_connection")


class NetworkMonitorConntrackBackendTest(unittest.TestCase):
    def test_backend_auto_falls_back_to_psutil_when_conntrack_unavailable(self):
        with patch("loki_protection.conntrack_backend.shutil.which", return_value=None):
            monitor, alert_manager, firewall = _make_monitor(backend="auto")
        self.assertIsNone(monitor._conntrack_source)

        # フォールバック後も通常のpsutilポーリング経路が正しく動作すること（回帰確認）
        listen = _conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 4444))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen]):
            monitor._scan()  # baseline

        inbound = _conn(psutil.CONN_ESTABLISHED, laddr=_addr("0.0.0.0", 4444), raddr=_addr("198.51.100.1", 55555))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen, inbound]):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="nc"):
                monitor._scan()

        alert_manager.alert.assert_called_once()
        self.assertEqual(alert_manager.alert.call_args.kwargs["event_type"], "unknown_inbound_connection")

    def test_backend_conntrack_mode_warns_and_falls_back_when_missing(self):
        logger = MagicMock()
        with patch("loki_protection.conntrack_backend.shutil.which", return_value=None):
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
                    "backend": "conntrack",
                },
            }
            monitor = NetworkMonitor(config, MagicMock(), MagicMock(), threading.Event(), logger=logger)
        self.assertIsNone(monitor._conntrack_source)
        logger.warning.assert_called_once()

    def test_scan_uses_conntrack_source_for_established_when_active(self):
        # conntrackイベントバックエンドを注入し、psutilの1秒ポーリングでは見えない
        # （スナップショット時に既に閉じている想定の）短命な接続でもESTABLISHEDとして
        # 拾えることを確認する
        monitor, alert_manager, firewall = _make_monitor()
        source = ConntrackEventSource(conntrack_path="/usr/sbin/conntrack")
        source._local_ips = {"10.0.0.5"}
        monitor._conntrack_source = source

        listen = _conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 4444))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen]):
            monitor._scan()  # baseline: ポート4444はリッスン中として記録、conntrackのsnapshot()も空

        source.handle_line(
            "[NEW] tcp 6 120 ESTABLISHED src=198.51.100.9 dst=10.0.0.5 sport=55555 dport=4444 "
            "[UNREPLIED] src=10.0.0.5 dst=198.51.100.9 sport=4444 dport=55555"
        )

        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen]):
            monitor._scan()

        alert_manager.alert.assert_called_once()
        kwargs = alert_manager.alert.call_args.kwargs
        self.assertEqual(kwargs["event_type"], "unknown_inbound_connection")
        self.assertEqual(kwargs["details"]["remote_ip"], "198.51.100.9")

    def test_conntrack_inbound_to_non_listening_port_is_not_misclassified_as_egress(self):
        # リッスンしていないポートへのinbound SYN（ポートスキャン等）もconntrackの
        # [NEW]イベントとして現れる。LISTENポートによる推定だとoutboundと誤分類され、
        # 「egress(リバースシェル)検知」の誤報や攻撃元IPへの誤った方向の遮断
        # （deny out to <攻撃元>）につながるため、conntrackの確定方向を使うこと。
        monitor, alert_manager, firewall = _make_monitor()
        source = ConntrackEventSource(conntrack_path="/usr/sbin/conntrack")
        source._local_ips = {"10.0.0.5"}
        monitor._conntrack_source = source

        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline（リッスン中のポートは無い）

        source.handle_line(
            "[NEW] tcp 6 120 SYN_SENT src=198.51.100.9 dst=10.0.0.5 sport=55555 dport=9999 "
            "[UNREPLIED] src=10.0.0.5 dst=198.51.100.9 sport=9999 dport=55555"
        )

        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="unknown"):
                monitor._scan()

        alert_manager.alert.assert_called_once()
        kwargs = alert_manager.alert.call_args.kwargs
        self.assertEqual(kwargs["event_type"], "unknown_inbound_connection")
        firewall.block_ip.assert_called_once_with("198.51.100.9", comment="loki-protection:auto-block")
        firewall.block_out_to.assert_not_called()

    def test_conntrack_outbound_direction_still_classified_as_egress(self):
        monitor, alert_manager, firewall = _make_monitor()
        source = ConntrackEventSource(conntrack_path="/usr/sbin/conntrack")
        source._local_ips = {"10.0.0.5"}
        monitor._conntrack_source = source

        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            monitor._scan()  # baseline

        source.handle_line(
            "[NEW] tcp 6 120 SYN_SENT src=10.0.0.5 dst=198.51.100.50 sport=54321 dport=4444 "
            "[UNREPLIED] src=198.51.100.50 dst=10.0.0.5 sport=4444 dport=54321"
        )

        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[]):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="bash"):
                monitor._scan()

        alert_manager.alert.assert_called_once()
        self.assertEqual(alert_manager.alert.call_args.kwargs["event_type"], "unknown_outbound_connection")

    def test_dead_conntrack_stream_does_not_blind_psutil_detection(self):
        # conntrackプロセスの起動(Popen)自体は成功しても、権限不足等で実際には
        # イベントを一切流せていない（snapshot()が常に空）ケースの回帰テスト。
        # このとき psutil 由来の inbound 検知（既存の中核機能）が死んではならない。
        monitor, alert_manager, firewall = _make_monitor()
        dead_source = ConntrackEventSource(conntrack_path="/usr/sbin/conntrack")
        monitor._conntrack_source = dead_source  # snapshot() は常に [] のまま

        listen = _conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 4444))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen]):
            monitor._scan()  # baseline

        inbound = _conn(
            psutil.CONN_ESTABLISHED,
            laddr=_addr("0.0.0.0", 4444),
            raddr=_addr("198.51.100.1", 55555),
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen, inbound]):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="nc"):
                monitor._scan()

        alert_manager.alert.assert_called_once()
        self.assertEqual(alert_manager.alert.call_args.kwargs["event_type"], "unknown_inbound_connection")
        firewall.block_ip.assert_called_once_with("198.51.100.1", comment="loki-protection:auto-block")


class _FlowFirewall:
    """FlowManager が使うUFWの代役（ルールの作成・削除を記録するだけ）。"""

    def allow_flow(self, src, port, comment):
        return True

    def delete_flow(self, src, port):
        return True

    def list_rules(self):
        return []


class NetworkMonitorAuthorizedFlowTest(unittest.TestCase):
    """2026-10-02の誤遮断の再現: UFWで許可した Surface(192.168.40.39)→8765/tcp を、自動遮断が
    送信元IP全体のDENYで潰した。許可フローに一致する通信だけを遮断対象から外し、それ以外は
    従来の検知ポリシーのまま評価する。"""

    SURFACE = "192.168.40.39"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state_path = Path(self._tmp.name) / "flows.json"
        self.store = FlowStore(self.state_path)
        self.manager = FlowManager(self.store, _FlowFirewall())

    def _monitor(self):
        monitor, alert_manager, firewall = _make_monitor()
        monitor._flows = self.store
        return monitor, alert_manager, firewall

    def _scan_inbound(self, monitor, peer_ip, local_port, listen_ports=(8765, 4444)):
        listens = [_conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", p)) for p in listen_ports]
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=listens):
            monitor._scan()  # baseline
        inbound = _conn(
            psutil.CONN_ESTABLISHED, laddr=_addr("192.168.40.118", local_port), raddr=_addr(peer_ip, 55013)
        )
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[*listens, inbound]):
            with patch.object(NetworkMonitor, "_safe_proc_name", return_value="python3"):
                monitor._scan()

    def test_unauthorized_peer_is_still_blocked_as_before(self):
        monitor, alert_manager, firewall = self._monitor()
        self._scan_inbound(monitor, self.SURFACE, 8765)
        firewall.block_ip.assert_called_once_with(self.SURFACE, comment="loki-protection:auto-block")

    def test_authorized_source_and_port_is_not_blocked_and_is_logged_quietly(self):
        self.manager.add(self.SURFACE, 8765)
        monitor, alert_manager, firewall = self._monitor()
        self._scan_inbound(monitor, self.SURFACE, 8765)

        firewall.block_ip.assert_not_called()
        alert_manager.alert.assert_called_once()
        kwargs = alert_manager.alert.call_args.kwargs
        self.assertEqual(kwargs["event_type"], "authorized_flow_connection")
        self.assertEqual(kwargs["severity"], "info")
        self.assertFalse(kwargs["notify"])
        self.assertEqual(kwargs["details"]["local_port"], 8765)

    def test_authorized_flow_is_logged_once_per_cooldown_not_every_scan(self):
        self.manager.add(self.SURFACE, 8765)
        monitor, alert_manager, _ = self._monitor()
        self._scan_inbound(monitor, self.SURFACE, 8765)
        # 新しい接続（別の送信元ポート）が来ても、クールダウン中は重複して記録しない
        listens = [_conn(psutil.CONN_LISTEN, laddr=_addr("0.0.0.0", 8765))]
        again = _conn(psutil.CONN_ESTABLISHED, laddr=_addr("192.168.40.118", 8765), raddr=_addr(self.SURFACE, 55014))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[*listens, again]):
            monitor._scan()
        self.assertEqual(alert_manager.alert.call_count, 1)

    def test_same_source_on_another_port_is_evaluated_by_the_existing_policy(self):
        # 8765だけを許可。同じIPが別ポート(4444)へ来たら、新しい特別ルールではなく、
        # 従来どおり「未知のIP」として検知・遮断される。
        self.manager.add(self.SURFACE, 8765)
        monitor, alert_manager, firewall = self._monitor()
        self._scan_inbound(monitor, self.SURFACE, 4444)
        firewall.block_ip.assert_called_once_with(self.SURFACE, comment="loki-protection:auto-block")
        self.assertEqual(alert_manager.alert.call_args.kwargs["event_type"], "unknown_inbound_connection")

    def test_another_source_on_the_authorized_port_is_blocked(self):
        self.manager.add(self.SURFACE, 8765)
        monitor, _, firewall = self._monitor()
        self._scan_inbound(monitor, "192.168.40.117", 8765)
        firewall.block_ip.assert_called_once_with("192.168.40.117", comment="loki-protection:auto-block")

    def test_expired_flow_no_longer_protects_the_connection(self):
        flow = self.manager.add(self.SURFACE, 8765, ttl_sec=60)
        store = FlowStore(self.state_path, clock=lambda: flow.expires_at + 1)  # 期限後
        monitor, _, firewall = self._monitor()
        monitor._flows = store
        self._scan_inbound(monitor, self.SURFACE, 8765)
        firewall.block_ip.assert_called_once()

    def test_corrupt_state_file_fails_closed_and_blocking_continues(self):
        self.manager.add(self.SURFACE, 8765)
        self.state_path.write_text("{corrupt", encoding="utf-8")
        os.chmod(self.state_path, 0o600)
        monitor, _, firewall = self._monitor()
        monitor._flows = FlowStore(self.state_path)
        self._scan_inbound(monitor, self.SURFACE, 8765)
        firewall.block_ip.assert_called_once()

    def test_ipv4_mapped_peer_matches_the_ipv4_flow(self):
        self.manager.add(self.SURFACE, 8765)
        monitor, _, firewall = self._monitor()
        self._scan_inbound(monitor, "::ffff:" + self.SURFACE, 8765)
        firewall.block_ip.assert_not_called()

    def test_without_a_flow_store_behaviour_is_unchanged(self):
        monitor, _, firewall = _make_monitor()  # 設定キー無し=許可フロー無効
        self.assertIsNone(monitor._flows)
        self._scan_inbound(monitor, self.SURFACE, 8765)
        firewall.block_ip.assert_called_once()

    def test_enabled_by_config_builds_a_store_at_the_configured_path(self):
        monitor, _, _ = _make_monitor(authorized_flows={"enabled": True, "state_path": str(self.state_path)})
        self.assertIsNotNone(monitor._flows)
        self.assertEqual(monitor._flows.path, self.state_path)

    def test_trusted_peer_never_reaches_the_flow_check(self):
        monitor, _, firewall = self._monitor()
        monitor._flows = MagicMock()
        self._scan_inbound(monitor, "127.0.0.1", 8765)
        monitor._flows.match.assert_not_called()
        firewall.block_ip.assert_not_called()


class NetworkMonitorIPv4MappedTrustTest(unittest.TestCase):
    """デュアルスタックのソケットはIPv4クライアントを ::ffff:a.b.c.d で報告する。バージョン違いの
    ipaddress比較は常にFalseのため、正規化しないと信頼済みの相手まで未知のIPとして遮断される
    （2026-10-02の実機UFWに ::ffff:127.0.0.1 のDENYが残っていた）。"""

    def test_mapped_loopback_is_trusted(self):
        monitor, _, _ = _make_monitor()
        self.assertTrue(monitor._is_trusted("::ffff:127.0.0.1"))

    def test_mapped_whitelisted_ip_and_cidr_are_trusted(self):
        monitor, _, _ = _make_monitor(whitelist_ips=["203.0.113.10", "198.51.100.0/24"])
        self.assertTrue(monitor._is_trusted("::ffff:203.0.113.10"))
        self.assertTrue(monitor._is_trusted("::ffff:198.51.100.77"))

    def test_mapped_untrusted_ip_is_still_untrusted(self):
        monitor, _, _ = _make_monitor()
        self.assertFalse(monitor._is_trusted("::ffff:192.168.40.117"))

    def test_mapped_ssh_session_ip_is_protected(self):
        monitor, _, _ = _make_monitor(protect_active_ssh_sessions_on_start=True)
        ssh = _conn(psutil.CONN_ESTABLISHED, laddr=_addr("::ffff:192.168.40.118", 22),
                    raddr=_addr("::ffff:192.168.40.50", 40000))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[ssh]):
            monitor._protect_active_ssh_sessions()
        self.assertTrue(monitor._is_trusted("192.168.40.50"))
        self.assertTrue(monitor._is_trusted("::ffff:192.168.40.50"))

    def test_mapped_loopback_inbound_is_not_blocked(self):
        monitor, _, firewall = _make_monitor()
        listen = _conn(psutil.CONN_LISTEN, laddr=_addr("::", 8765))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen]):
            monitor._scan()
        inbound = _conn(psutil.CONN_ESTABLISHED, laddr=_addr("::", 8765), raddr=_addr("::ffff:127.0.0.1", 50000))
        with patch("loki_protection.network_monitor.psutil.net_connections", return_value=[listen, inbound]):
            monitor._scan()
        firewall.block_ip.assert_not_called()


if __name__ == "__main__":
    unittest.main()
