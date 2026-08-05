import json
import logging
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from loki_protection.logging_utils import (
    LOGGER_NAME,
    _AppendOnlyRotatingFileHandler,
    _GroupReadableRotatingFileHandler,
    log_event,
    setup_event_logger,
)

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


class AppendOnlyLogHandlerTest(unittest.TestCase):
    """T5-3: log_append_only=True でログファイルへ chattr +a を付与し、削除・過去分の改ざんを防ぐ。"""

    def setUp(self):
        logging.getLogger(LOGGER_NAME).handlers.clear()
        patcher = patch("logging.handlers.SysLogHandler")
        self.addCleanup(patcher.stop)
        mock_syslog_handler_cls = patcher.start()
        mock_syslog_handler_cls.LOG_DAEMON = _REAL_LOG_DAEMON
        mock_syslog_handler_cls.return_value = logging.NullHandler()

    def test_apply_calls_chattr_plus_a_on_creation(self):
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            with patch("loki_protection.logging_utils.subprocess.run") as mock_run, patch(
                "loki_protection.logging_utils.os.geteuid", return_value=0
            ):
                mock_run.return_value = MagicMock(returncode=0)
                handler = _AppendOnlyRotatingFileHandler(
                    str(log_path), maxBytes=10, backupCount=1, encoding="utf-8", chattr_path="/usr/bin/chattr"
                )
                mock_run.assert_called_once_with(
                    ["/usr/bin/chattr", "+a", str(log_path)],
                    check=False,
                    timeout=10,
                    capture_output=True,
                    text=True,
                )
            handler.close()

    def test_rollover_removes_append_only_before_rename_and_reapplies_after(self):
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            with patch("loki_protection.logging_utils.subprocess.run") as mock_run, patch(
                "loki_protection.logging_utils.os.geteuid", return_value=0
            ):
                mock_run.return_value = MagicMock(returncode=0)
                handler = _AppendOnlyRotatingFileHandler(
                    str(log_path), maxBytes=10, backupCount=1, encoding="utf-8", chattr_path="/usr/bin/chattr"
                )
                mock_run.reset_mock()
                handler.doRollover()

                calls = [c.args[0] for c in mock_run.call_args_list]
                # rename前に-aを外さないと、append-only属性がrename自体を拒否してしまう
                self.assertEqual(calls[0], ["/usr/bin/chattr", "-a", str(log_path)])
                # 新しいアクティブファイルだけでなく、ローテーションで生まれた旧世代
                # (loki.log.1)にも+aを再付与し、過去ログも保護対象に含める
                self.assertIn(["/usr/bin/chattr", "+a", str(log_path)], calls[1:])
                self.assertIn(["/usr/bin/chattr", "+a", f"{log_path}.1"], calls[1:])
            handler.close()

    def test_second_rollover_removes_append_only_from_existing_backups_before_rename(self):
        # 実際の chattr +a はrenameだけでなくunlink(世代シフトでの上書き削除)も拒否するため、
        # 2回目以降のローテーションでは "アクティブファイル" だけでなく "既存の.1" も
        # 事前に -a を解除しておかないと、.1 -> .2 のrenameがEPERMで失敗する
        # （このガードが無いと2回目のローテーションから恒久的に壊れるリグレッション）。
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            with patch("loki_protection.logging_utils.subprocess.run") as mock_run, patch(
                "loki_protection.logging_utils.os.geteuid", return_value=0
            ):
                mock_run.return_value = MagicMock(returncode=0)
                handler = _AppendOnlyRotatingFileHandler(
                    str(log_path), maxBytes=10, backupCount=2, encoding="utf-8", chattr_path="/usr/bin/chattr"
                )
                handler.doRollover()  # loki.log -> loki.log.1
                mock_run.reset_mock()

                handler.doRollover()  # loki.log.1 -> loki.log.2, loki.log -> loki.log.1

                calls = [c.args[0] for c in mock_run.call_args_list]
                minus_a_calls = [c for c in calls if c[1] == "-a"]
                rename_call_index = calls.index(minus_a_calls[-1])
                # renameより前に、アクティブファイルと既存の.1の両方から-aが外れていること
                self.assertIn(["/usr/bin/chattr", "-a", str(log_path)], calls[: rename_call_index + 1])
                self.assertIn(["/usr/bin/chattr", "-a", f"{log_path}.1"], calls[: rename_call_index + 1])
                # ローテーション後は新世代(.1, .2)双方に+aが再付与されていること
                self.assertIn(["/usr/bin/chattr", "+a", f"{log_path}.1"], calls)
                self.assertIn(["/usr/bin/chattr", "+a", f"{log_path}.2"], calls)
            handler.close()

    def test_unavailable_chattr_warns_but_does_not_raise(self):
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            handler = _AppendOnlyRotatingFileHandler(
                str(log_path), maxBytes=10, backupCount=1, encoding="utf-8", chattr_path=None
            )
            handler.close()  # 例外を出さないこと

    def test_setup_event_logger_uses_append_only_handler_when_enabled(self):
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            with patch("loki_protection.logging_utils.shutil.which", return_value=None):
                logger = setup_event_logger(str(log_path), append_only=True)

            file_handlers = [h for h in logger.handlers if isinstance(h, logging.handlers.RotatingFileHandler)]
            self.assertEqual(len(file_handlers), 1)
            self.assertIsInstance(file_handlers[0], _AppendOnlyRotatingFileHandler)

    def test_setup_event_logger_uses_plain_handler_when_disabled(self):
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            logger = setup_event_logger(str(log_path), append_only=False)

            file_handlers = [h for h in logger.handlers if isinstance(h, logging.handlers.RotatingFileHandler)]
            self.assertEqual(len(file_handlers), 1)
            self.assertNotIsInstance(file_handlers[0], _AppendOnlyRotatingFileHandler)


class GroupReadableLogHandlerTest(unittest.TestCase):
    """ログファイルを指定グループから読み取り可能にする(所有グループ変更 + 0640)、
    Watchtower等の外部読み取り専用ツール向けのopt-in対応。"""

    def setUp(self):
        logging.getLogger(LOGGER_NAME).handlers.clear()
        patcher = patch("logging.handlers.SysLogHandler")
        self.addCleanup(patcher.stop)
        mock_syslog_handler_cls = patcher.start()
        mock_syslog_handler_cls.LOG_DAEMON = _REAL_LOG_DAEMON
        mock_syslog_handler_cls.return_value = logging.NullHandler()

    def test_applies_chown_and_chmod_when_group_exists(self):
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            with patch("loki_protection.logging_utils.grp.getgrnam") as mock_getgrnam, patch(
                "loki_protection.logging_utils.os.chown"
            ) as mock_chown, patch("loki_protection.logging_utils.os.chmod") as mock_chmod:
                mock_getgrnam.return_value = MagicMock(gr_gid=1234)
                handler = _GroupReadableRotatingFileHandler(
                    str(log_path),
                    maxBytes=10,
                    backupCount=1,
                    encoding="utf-8",
                    group_readable_group="loki-protection",
                )
                mock_getgrnam.assert_called_once_with("loki-protection")
                mock_chown.assert_called_once_with(str(log_path), -1, 1234)
                mock_chmod.assert_called_once_with(str(log_path), 0o640)
            handler.close()

    def test_skips_and_warns_when_group_missing(self):
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            with patch(
                "loki_protection.logging_utils.grp.getgrnam", side_effect=KeyError
            ), patch("loki_protection.logging_utils.os.chown") as mock_chown, patch(
                "loki_protection.logging_utils.os.chmod"
            ) as mock_chmod:
                handler = _GroupReadableRotatingFileHandler(
                    str(log_path),
                    maxBytes=10,
                    backupCount=1,
                    encoding="utf-8",
                    group_readable_group="no-such-group",
                )
                mock_chown.assert_not_called()
                mock_chmod.assert_not_called()
            handler.close()

    def test_no_group_specified_skips_permission_changes(self):
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            with patch("loki_protection.logging_utils.grp.getgrnam") as mock_getgrnam:
                handler = _GroupReadableRotatingFileHandler(
                    str(log_path), maxBytes=10, backupCount=1, encoding="utf-8"
                )
                mock_getgrnam.assert_not_called()
            handler.close()

    def test_permissions_reapplied_after_rollover(self):
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            with patch("loki_protection.logging_utils.grp.getgrnam") as mock_getgrnam, patch(
                "loki_protection.logging_utils.os.chown"
            ) as mock_chown, patch("loki_protection.logging_utils.os.chmod") as mock_chmod:
                mock_getgrnam.return_value = MagicMock(gr_gid=1234)
                handler = _GroupReadableRotatingFileHandler(
                    str(log_path),
                    maxBytes=10,
                    backupCount=1,
                    encoding="utf-8",
                    group_readable_group="loki-protection",
                )
                mock_chown.reset_mock()
                mock_chmod.reset_mock()

                handler.doRollover()

                mock_chown.assert_called_once_with(str(log_path), -1, 1234)
                mock_chmod.assert_called_once_with(str(log_path), 0o640)
            handler.close()

    def test_setup_event_logger_passes_group_readable_group_through(self):
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            with patch("loki_protection.logging_utils.grp.getgrnam") as mock_getgrnam, patch(
                "loki_protection.logging_utils.os.chown"
            ), patch("loki_protection.logging_utils.os.chmod"):
                mock_getgrnam.return_value = MagicMock(gr_gid=1234)
                setup_event_logger(str(log_path), group_readable_group="loki-protection")

                mock_getgrnam.assert_called_once_with("loki-protection")

    def test_append_only_handler_also_applies_group_permissions(self):
        # _AppendOnlyRotatingFileHandlerは_GroupReadableRotatingFileHandlerを継承しており、
        # append_only=Trueでもグループ読み取り権限は併用できる。
        with TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "loki.log"
            with patch("loki_protection.logging_utils.grp.getgrnam") as mock_getgrnam, patch(
                "loki_protection.logging_utils.os.chown"
            ) as mock_chown, patch("loki_protection.logging_utils.os.chmod") as mock_chmod, patch(
                "loki_protection.logging_utils.shutil.which", return_value=None
            ):
                mock_getgrnam.return_value = MagicMock(gr_gid=1234)
                handler = _AppendOnlyRotatingFileHandler(
                    str(log_path),
                    maxBytes=10,
                    backupCount=1,
                    encoding="utf-8",
                    group_readable_group="loki-protection",
                )
                mock_chown.assert_called_once_with(str(log_path), -1, 1234)
                mock_chmod.assert_called_once_with(str(log_path), 0o640)
            handler.close()


if __name__ == "__main__":
    unittest.main()
