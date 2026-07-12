import unittest
from unittest.mock import MagicMock, patch

from loki_protection.conntrack_backend import ConntrackEventSource, parse_conntrack_line

_LOCAL_IPS = {"10.0.0.5", "127.0.0.1", "::1"}


class ParseConntrackLineTest(unittest.TestCase):
    def test_inbound_new_connection_is_classified(self):
        line = (
            "[NEW] tcp 6 120 ESTABLISHED src=198.51.100.9 dst=10.0.0.5 sport=55555 dport=4444 "
            "[UNREPLIED] src=10.0.0.5 dst=198.51.100.9 sport=4444 dport=55555"
        )
        result = parse_conntrack_line(line, _LOCAL_IPS)
        self.assertEqual(result, ("inbound", "198.51.100.9", 55555, 4444))

    def test_outbound_new_connection_is_classified(self):
        line = (
            "[NEW] tcp 6 120 ESTABLISHED src=10.0.0.5 dst=198.51.100.50 sport=54321 dport=4444 "
            "[UNREPLIED] src=198.51.100.50 dst=10.0.0.5 sport=4444 dport=54321"
        )
        result = parse_conntrack_line(line, _LOCAL_IPS)
        self.assertEqual(result, ("outbound", "198.51.100.50", 4444, 54321))

    def test_non_new_event_returns_none(self):
        line = "[DESTROY] tcp 6 src=198.51.100.9 dst=10.0.0.5 sport=55555 dport=4444"
        self.assertIsNone(parse_conntrack_line(line, _LOCAL_IPS))

    def test_update_event_returns_none(self):
        line = "[UPDATE] tcp 6 120 ESTABLISHED src=198.51.100.9 dst=10.0.0.5 sport=55555 dport=4444"
        self.assertIsNone(parse_conntrack_line(line, _LOCAL_IPS))

    def test_missing_fields_returns_none(self):
        line = "[NEW] tcp 6 120 ESTABLISHED src=198.51.100.9 dport=4444"
        self.assertIsNone(parse_conntrack_line(line, _LOCAL_IPS))

    def test_neither_side_local_returns_none(self):
        # 自ホストに無関係な通信（別マシン間のNATされたトラフィックの見え方など）は無視する
        line = "[NEW] tcp 6 120 ESTABLISHED src=203.0.113.1 dst=198.51.100.9 sport=1234 dport=80"
        self.assertIsNone(parse_conntrack_line(line, _LOCAL_IPS))

    def test_both_sides_local_returns_none(self):
        line = "[NEW] tcp 6 120 ESTABLISHED src=10.0.0.5 dst=127.0.0.1 sport=1234 dport=80"
        self.assertIsNone(parse_conntrack_line(line, _LOCAL_IPS))

    def test_malformed_port_returns_none(self):
        line = "[NEW] tcp 6 120 ESTABLISHED src=198.51.100.9 dst=10.0.0.5 sport=abc dport=4444"
        self.assertIsNone(parse_conntrack_line(line, _LOCAL_IPS))


class ConntrackEventSourceTest(unittest.TestCase):
    def test_is_available_reflects_conntrack_path(self):
        self.assertTrue(ConntrackEventSource(conntrack_path="/usr/sbin/conntrack").is_available())
        self.assertFalse(ConntrackEventSource(conntrack_path=None).is_available())

    def test_start_returns_false_when_unavailable(self):
        source = ConntrackEventSource(conntrack_path=None)
        self.assertFalse(source.start())

    def test_start_falls_back_when_popen_fails(self):
        source = ConntrackEventSource(conntrack_path="/usr/sbin/conntrack")
        with patch("loki_protection.conntrack_backend.subprocess.Popen", side_effect=OSError("no perm")):
            self.assertFalse(source.start())
        self.assertFalse(source.is_available())

    def test_handle_line_accumulates_established_connections(self):
        source = ConntrackEventSource(conntrack_path="/usr/sbin/conntrack")
        source._local_ips = {"10.0.0.5"}
        source.handle_line(
            "[NEW] tcp 6 120 ESTABLISHED src=198.51.100.9 dst=10.0.0.5 sport=55555 dport=4444"
        )
        snapshot = source.snapshot()
        self.assertEqual(len(snapshot), 1)
        conn = snapshot[0]
        self.assertEqual(conn.raddr.ip, "198.51.100.9")
        self.assertEqual(conn.raddr.port, 55555)
        self.assertEqual(conn.laddr.port, 4444)
        self.assertIsNone(conn.pid)
        # NetworkMonitor側でLISTENポート推定より優先して使う確定方向を持つこと
        self.assertEqual(conn.direction, "inbound")

    def test_handle_line_preserves_outbound_direction(self):
        source = ConntrackEventSource(conntrack_path="/usr/sbin/conntrack")
        source._local_ips = {"10.0.0.5"}
        source.handle_line(
            "[NEW] tcp 6 120 ESTABLISHED src=10.0.0.5 dst=198.51.100.50 sport=54321 dport=4444"
        )
        self.assertEqual(source.snapshot()[0].direction, "outbound")

    def test_handle_line_ignores_unrelated_lines(self):
        source = ConntrackEventSource(conntrack_path="/usr/sbin/conntrack")
        source._local_ips = {"10.0.0.5"}
        source.handle_line("some unrelated log noise\n")
        self.assertEqual(source.snapshot(), [])

    def test_established_dict_is_bounded(self):
        source = ConntrackEventSource(conntrack_path="/usr/sbin/conntrack")
        source._local_ips = {"10.0.0.5"}
        with patch("loki_protection.conntrack_backend._MAX_TRACKED", 3):
            for port in range(5):
                source.handle_line(
                    f"[NEW] tcp 6 120 ESTABLISHED src=198.51.100.{port} dst=10.0.0.5 sport=1000 dport={5000 + port}"
                )
            self.assertEqual(len(source.snapshot()), 3)

    def test_stop_without_start_does_not_raise(self):
        source = ConntrackEventSource(conntrack_path="/usr/sbin/conntrack")
        source.stop()  # プロセスを起動していない状態でも例外を出さないこと


if __name__ == "__main__":
    unittest.main()
