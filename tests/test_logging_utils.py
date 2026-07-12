import json
import logging
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from loki_protection.logging_utils import LOGGER_NAME, log_event, setup_event_logger


class LoggingUtilsTest(unittest.TestCase):
    def setUp(self):
        # 同名ロガーはプロセス内で共有されるため、テストごとにハンドラを初期化する
        logging.getLogger(LOGGER_NAME).handlers.clear()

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


if __name__ == "__main__":
    unittest.main()
