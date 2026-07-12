import json
import logging
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from loki_protection.logging_utils import LOGGER_NAME, log_event, setup_event_logger

# パッチ前に実物を退避しておく。setUp内でモック化した後にモック自身から読むと
# アサーションがモックの自己比較になり検証として無意味になるため。
_REAL_LOG_DAEMON = logging.handlers.SysLogHandler.LOG_DAEMON


class LoggingUtilsTest(unittest.TestCase):
    def setUp(self):
        # 同名ロガーはプロセス内で共有されるため、テストごとにハンドラを初期化する
        logging.getLogger(LOGGER_NAME).handlers.clear()
        # 実際の /dev/log ソケットに接続してホストのjournalを汚さないよう、
        # テストでは常にSysLogHandlerをモック化する（戻り値は無害な実Handlerに差し替え）
        patcher = patch("logging.handlers.SysLogHandler")
        self.addCleanup(patcher.stop)
        self.mock_syslog_handler_cls = patcher.start()
        self.mock_syslog_handler_cls.LOG_DAEMON = _REAL_LOG_DAEMON
        self.mock_syslog_handler_cls.return_value = logging.NullHandler()

    def test_log_file_is_pure_json_lines(self):
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            logger = setup_event_logger(str(log_path))

            # 構造化イベントと運用ログ（プレーンテキスト）を混在させる
            log_event(logger, "unknown_inbound_connection", "critical", {"remote_ip": "198.51.100.1"})
            logger.warning("root権限で実行されていません。")
            logger.info("Loki Protection を起動しました")

            for handler in logger.handlers:
                handler.flush()

            lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 3)
            # 全行が JSON として parse でき、必須キーを持つこと（JSON Lines契約）
            for line in lines:
                record = json.loads(line)
                self.assertIn("event_type", record)
                self.assertIn("severity", record)

    def test_operational_log_wrapped_with_event_type(self):
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            logger = setup_event_logger(str(log_path))
            logger.warning("権限がありません")
            for handler in logger.handlers:
                handler.flush()

            record = json.loads(log_path.read_text(encoding="utf-8").strip())
            self.assertEqual(record["event_type"], "operational")
            self.assertEqual(record["severity"], "warning")
            self.assertEqual(record["details"]["message"], "権限がありません")

    def test_syslog_handler_is_added_for_log_multiplexing(self):
        # T1-3: ファイルへの書き込みが何らかの理由で欠落しても追跡できるよう、
        # syslog/journald (/dev/log) へも常時多重化されること
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            logger = setup_event_logger(str(log_path))

        self.mock_syslog_handler_cls.assert_called_once_with(address="/dev/log", facility=_REAL_LOG_DAEMON)
        self.assertIn(self.mock_syslog_handler_cls.return_value, logger.handlers)

    def test_syslog_unavailable_falls_back_silently_and_file_stays_pure_json_lines(self):
        # /dev/log が存在しない環境（コンテナ・非Linux等）でもデーモンの起動を妨げず、
        # かつファイルへのJSON Lines出力は影響を受けないこと
        self.mock_syslog_handler_cls.side_effect = OSError("no /dev/log")
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            logger = setup_event_logger(str(log_path))

            log_event(logger, "unknown_inbound_connection", "critical", {"remote_ip": "198.51.100.1"})
            for handler in logger.handlers:
                handler.flush()

            lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 1)
            record = json.loads(lines[0])
            self.assertEqual(record["event_type"], "unknown_inbound_connection")


if __name__ == "__main__":
    unittest.main()
