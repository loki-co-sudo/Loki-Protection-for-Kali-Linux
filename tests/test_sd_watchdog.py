import os
import socket
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from loki_protection.sd_watchdog import CrashMarker, notify, watchdog_interval_sec


class NotifyTest(unittest.TestCase):
    def test_notify_returns_false_when_not_under_systemd(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NOTIFY_SOCKET", None)
            self.assertFalse(notify("READY=1"))

    def test_notify_sends_datagram_to_notify_socket(self):
        with TemporaryDirectory() as tmp:
            sock_path = os.path.join(tmp, "notify.sock")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            server.bind(sock_path)
            received = []

            def _listen():
                data, _ = server.recvfrom(1024)
                received.append(data)

            t = threading.Thread(target=_listen)
            t.start()
            try:
                with patch.dict(os.environ, {"NOTIFY_SOCKET": sock_path}):
                    result = notify("READY=1")
                t.join(timeout=2)
                self.assertTrue(result)
                self.assertEqual(received, [b"READY=1"])
            finally:
                server.close()

    def test_notify_returns_false_on_invalid_socket(self):
        with patch.dict(os.environ, {"NOTIFY_SOCKET": "/nonexistent/path.sock"}):
            self.assertFalse(notify("WATCHDOG=1"))


class WatchdogIntervalTest(unittest.TestCase):
    def test_returns_none_when_unset(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WATCHDOG_USEC", None)
            self.assertIsNone(watchdog_interval_sec())

    def test_returns_half_of_watchdog_usec_in_seconds(self):
        with patch.dict(os.environ, {"WATCHDOG_USEC": "30000000"}):
            self.assertEqual(watchdog_interval_sec(), 15.0)

    def test_returns_none_on_malformed_value(self):
        with patch.dict(os.environ, {"WATCHDOG_USEC": "not-a-number"}):
            self.assertIsNone(watchdog_interval_sec())


class CrashMarkerTest(unittest.TestCase):
    def test_no_marker_means_clean_start(self):
        with TemporaryDirectory() as tmp:
            marker = CrashMarker(marker_path=Path(tmp) / "alive")
            self.assertFalse(marker.check_unclean_shutdown())

    def test_marker_persists_across_instances_until_clean_stop(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "alive"

            marker1 = CrashMarker(marker_path=path)
            marker1.mark_running()
            self.assertTrue(path.exists())

            # SIGKILL相当: マーカーを消さずにプロセスが消える（次のインスタンスで検出）
            marker2 = CrashMarker(marker_path=path)
            self.assertTrue(marker2.check_unclean_shutdown())

            marker2.mark_clean_stop()
            self.assertFalse(path.exists())

            marker3 = CrashMarker(marker_path=path)
            self.assertFalse(marker3.check_unclean_shutdown())

    def test_mark_clean_stop_without_marker_does_not_raise(self):
        with TemporaryDirectory() as tmp:
            marker = CrashMarker(marker_path=Path(tmp) / "alive")
            marker.mark_clean_stop()  # 例外を出さないこと


if __name__ == "__main__":
    unittest.main()
