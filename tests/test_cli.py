import argparse
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from loki_protection.cli import _cmd_status


class StatusCommandTest(unittest.TestCase):
    def _run_status(self, config_path):
        args = argparse.Namespace(config=str(config_path))
        return _cmd_status(args)

    def test_missing_pid_file_reports_stopped(self):
        with TemporaryDirectory() as d:
            config_path = Path(d) / "config.json"
            pid_path = Path(d) / "loki-protection.pid"
            config_path.write_text(json.dumps({"pid_file": str(pid_path)}), encoding="utf-8")
            self.assertEqual(self._run_status(config_path), 1)

    def test_stale_pid_file_reports_stopped(self):
        with TemporaryDirectory() as d:
            config_path = Path(d) / "config.json"
            pid_path = Path(d) / "loki-protection.pid"
            # 実在しないであろう大きなPIDを使い、ProcessLookupErrorを誘発する
            pid_path.write_text("999999", encoding="utf-8")
            config_path.write_text(json.dumps({"pid_file": str(pid_path)}), encoding="utf-8")
            with mock.patch("loki_protection.cli.os.kill", side_effect=ProcessLookupError):
                self.assertEqual(self._run_status(config_path), 1)

    def test_running_pid_reports_running(self):
        with TemporaryDirectory() as d:
            config_path = Path(d) / "config.json"
            pid_path = Path(d) / "loki-protection.pid"
            pid_path.write_text(str(os.getpid()), encoding="utf-8")
            config_path.write_text(json.dumps({"pid_file": str(pid_path)}), encoding="utf-8")
            self.assertEqual(self._run_status(config_path), 0)

    def test_unreadable_pid_file_reports_running_instead_of_crashing(self):
        # PIDファイルはroot専用(600)で作成されることが多く、非rootユーザーには読めない。
        # read_text() が PermissionError を送出しても未処理の例外で落ちず、
        # 「稼働中の可能性がある」旨を報告して終了コード0を返すべき。
        with TemporaryDirectory() as d:
            config_path = Path(d) / "config.json"
            pid_path = Path(d) / "loki-protection.pid"
            pid_path.write_text("123", encoding="utf-8")
            config_path.write_text(json.dumps({"pid_file": str(pid_path)}), encoding="utf-8")
            with mock.patch(
                "loki_protection.cli.Path.read_text",
                side_effect=PermissionError,
            ):
                self.assertEqual(self._run_status(config_path), 0)


if __name__ == "__main__":
    unittest.main()
