"""構造化(JSON Lines)ログの出力。/var/log への書き込み権限が無い場合はフォールバックする。"""

from __future__ import annotations

import json
import logging
import logging.handlers
import sys
from pathlib import Path
from typing import Any

LOGGER_NAME = "loki_protection"


class _JsonLinesFormatter(logging.Formatter):
    """ログファイルを純粋な JSON Lines に保つためのフォーマッタ。

    log_event() 経由の検知イベントは既に JSON 文字列なのでそのまま出力し、
    それ以外の運用ログ（起動メッセージ・権限警告など）も JSON オブジェクトに
    包んで出力する。これによりファイルの全行が JSON として parse 可能になる。
    """

    def format(self, record: logging.LogRecord) -> str:
        if getattr(record, "loki_json", False):
            return record.getMessage()
        return json.dumps(
            {
                "timestamp": _now_iso(),
                "event_type": "operational",
                "severity": record.levelname.lower(),
                "details": {"message": record.getMessage()},
            },
            ensure_ascii=False,
        )


def setup_event_logger(log_path: str) -> logging.Logger:
    """検知・遮断イベントを JSON Lines 形式で書き出す専用ロガーを構築する。

    指定パスに書き込めない場合（権限不足など）はカレントディレクトリ配下に
    フォールバックし、標準エラーにも警告を出す。セキュリティソフト自体が
    ログ書き込み失敗で停止することがないようにする。
    """
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if logger.handlers:
        return logger

    target_path = Path(log_path)
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        handler: logging.Handler = logging.handlers.RotatingFileHandler(
            target_path, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
        )
    except OSError as exc:
        fallback_path = Path.cwd() / "loki-protection.log"
        print(
            f"[loki-protection] 警告: {target_path} に書き込めません ({exc})。"
            f" 代わりに {fallback_path} を使用します。",
            file=sys.stderr,
        )
        handler = logging.handlers.RotatingFileHandler(
            fallback_path, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
        )

    # ファイルは JSON Lines を厳守（運用ログも JSON に包む）。
    handler.setFormatter(_JsonLinesFormatter())
    logger.addHandler(handler)

    # 標準出力はフォアグラウンド実行時の人間可読性を優先し、素のメッセージを出す。
    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(stream_handler)

    _add_syslog_handler(logger)

    return logger


def _add_syslog_handler(logger: logging.Logger) -> None:
    """syslog/journald へもログを多重化する（ベストエフォート、常時有効）。

    RotatingFileHandler は書き込み失敗時にデフォルトで例外を握りつぶし stderr に
    警告を出すのみでログ自体は失われる。/dev/log への同時出力を常時有効にしておくことで、
    ファイルへの書き込みが何らかの理由（ディスク容量枯渇、権限変更など）で失敗・欠落
    した場合でも journalctl 等からイベントを追跡できるようにする（T1-3: ログ欠損耐性）。
    /dev/log が存在しない環境（コンテナ・非Linux等）では静かにスキップし、
    デーモンの起動を妨げない。
    """
    try:
        syslog_handler: logging.Handler = logging.handlers.SysLogHandler(
            address="/dev/log", facility=logging.handlers.SysLogHandler.LOG_DAEMON
        )
    except OSError:
        return
    syslog_handler.setFormatter(logging.Formatter("loki-protection: %(message)s"))
    logger.addHandler(syslog_handler)


def log_event(logger: logging.Logger, event_type: str, severity: str, details: dict[str, Any]) -> None:
    """検知イベントを JSON 1行として記録する。"""
    record = {
        "timestamp": _now_iso(),
        "event_type": event_type,
        "severity": severity,
        "details": details,
    }
    try:
        # loki_json=True で「この行は既に JSON 済み」とフォーマッタに伝える。
        logger.info(json.dumps(record, ensure_ascii=False), extra={"loki_json": True})
    except Exception:
        # ログ出力自体の失敗でデーモンを落とさない
        pass


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
