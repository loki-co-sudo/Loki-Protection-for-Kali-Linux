"""構造化(JSON Lines)ログの出力。/var/log への書き込み権限が無い場合はフォールバックする。"""

from __future__ import annotations

import json
import logging
import logging.handlers
import sys
from pathlib import Path
from typing import Any

LOGGER_NAME = "loki_protection"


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

    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(stream_handler)

    return logger


def log_event(logger: logging.Logger, event_type: str, severity: str, details: dict[str, Any]) -> None:
    """検知イベントを JSON 1行として記録する。"""
    record = {
        "timestamp": _now_iso(),
        "event_type": event_type,
        "severity": severity,
        "details": details,
    }
    try:
        logger.info(json.dumps(record, ensure_ascii=False))
    except Exception:
        # ログ出力自体の失敗でデーモンを落とさない
        pass


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
