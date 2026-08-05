"""構造化(JSON Lines)ログの出力。/var/log への書き込み権限が無い場合はフォールバックする。"""

from __future__ import annotations

import grp
import json
import logging
import logging.handlers
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

LOGGER_NAME = "loki_protection"
_AUTODETECT = object()
_GROUP_READABLE_MODE = 0o640


def _apply_group_readable_permissions(path: str, group_name: str) -> None:
    """ログファイルを`group_name`から読み取り可能にする(所有グループ変更 + 0640)。

    Watchtowerのような読み取り専用の外部ツールに、root権限を持たせずログを渡すための
    opt-in対応(config.jsonの`log_group_readable_group`で有効化。既定None=無効)。
    グループが存在しない環境では権限変更をスキップし警告のみ出す(デーモンの起動や
    ログ出力自体は妨げない。他の権限系機能と同じ「ベストエフォート」の方針)。
    """
    try:
        gid = grp.getgrnam(group_name).gr_gid
    except KeyError:
        print(
            f"[loki-protection] 警告: グループ '{group_name}' が見つからないため、"
            f" {path} のグループ読み取り権限を設定できません。"
            f" 先に `sudo groupadd {group_name}` 等でグループを作成してください。",
            file=sys.stderr,
        )
        return
    try:
        os.chown(path, -1, gid)
        os.chmod(path, _GROUP_READABLE_MODE)
    except OSError as exc:
        print(
            f"[loki-protection] 警告: {path} のグループ権限設定に失敗しました ({exc})。",
            file=sys.stderr,
        )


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


def _run_chattr(flag: str, path: str, chattr_path: str) -> bool:
    cmd = [chattr_path, flag, path]
    if os.geteuid() != 0:
        cmd = ["sudo", *cmd]
    try:
        result = subprocess.run(cmd, check=False, timeout=10, capture_output=True, text=True)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return result.returncode == 0


class _GroupReadableRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """指定グループからログファイルを読み取り可能にする(所有グループ変更 + 0640)。

    `group_readable_group`が指定されている場合のみ動作する(既定None=無効、従来通り)。
    ローテーションでアクティブファイルが新しく作り直されるたびに権限を再適用しないと、
    ローテーション直後だけ既定パーミッション(root専有)に戻ってしまうため、
    `doRollover`後にも再適用する。
    """

    def __init__(
        self, *args: Any, group_readable_group: str | None = None, **kwargs: Any
    ) -> None:
        super().__init__(*args, **kwargs)
        self._group_readable_group = group_readable_group
        if self._group_readable_group:
            _apply_group_readable_permissions(self.baseFilename, self._group_readable_group)

    def doRollover(self) -> None:
        super().doRollover()
        if self._group_readable_group:
            _apply_group_readable_permissions(self.baseFilename, self._group_readable_group)


class _AppendOnlyRotatingFileHandler(_GroupReadableRotatingFileHandler):
    """T5-3: ログファイルへ chattr +a (append-only) を付与し、削除・過去分の改ざんを防ぐ。

    RotatingFileHandler のローテーションはファイルの rename を伴うが、append-only属性が
    付いたファイルはカーネルが rename/unlink 自体を拒否する（IS_APPEND(inode)チェック）。
    そのためローテーション直前に一時的に -a を外し、ローテーション後の新ファイル・
    既存の世代ファイル（.1〜.backupCount）双方へ +a を再付与することで、tail -f的な
    追記と定期ローテーションを両立させつつ、過去分（ローテーション済み）のログも
    保護対象に含める（さもないとローテーション直後の旧世代ファイルだけ無防備になる）。
    グループ読み取り権限(_GroupReadableRotatingFileHandler)はappend-only属性の有無に
    関わらず併用できる(chattr +aはchmod/chownのrename/unlink拒否とは別物のため)。
    """

    def __init__(
        self, *args: Any, chattr_path: str | None = _AUTODETECT, **kwargs: Any
    ) -> None:
        super().__init__(*args, **kwargs)
        # chattr_path省略時のみ自動検出。明示的にNoneを渡した場合は
        # 「chattr利用不可」を強制するテスト用の経路として扱う（他モジュールと同じ規約）。
        self._chattr_path = shutil.which("chattr") if chattr_path is _AUTODETECT else chattr_path
        self._apply_append_only(self.baseFilename)

    def doRollover(self) -> None:
        # RotatingFileHandlerの世代シフト（.1→.2, .2→.3, ...）はrenameだけでなく、
        # 最古の世代を上書きする際のos.removeも伴う。+a (append-only)が付いたままだと
        # カーネルがIS_APPEND(inode)によりrename/unlinkの両方をEPERMで拒否するため、
        # アクティブファイルだけでなく既存の世代ファイル全てを事前に解除する必要がある
        # （2回目以降のローテーションが必ず失敗するバグの修正）。
        if self._chattr_path:
            for target in [self.baseFilename, *self._existing_backup_paths()]:
                _run_chattr("-a", target, self._chattr_path)
        super().doRollover()  # _GroupReadableRotatingFileHandler.doRollover(グループ権限の再適用を含む)
        self._apply_append_only(self.baseFilename)
        if self._chattr_path:
            for backup_path in self._existing_backup_paths():
                _run_chattr("+a", backup_path, self._chattr_path)

    def _existing_backup_paths(self) -> list[str]:
        if not self.backupCount:
            return []
        return [
            f"{self.baseFilename}.{i}"
            for i in range(1, self.backupCount + 1)
            if os.path.exists(f"{self.baseFilename}.{i}")
        ]

    def _apply_append_only(self, path: str) -> None:
        if not self._chattr_path:
            print(
                "[loki-protection] 警告: chattr コマンドが見つからないため"
                f" ログの append-only 保護 (+a) を適用できません: {path}",
                file=sys.stderr,
            )
            return
        if not _run_chattr("+a", path, self._chattr_path):
            print(
                f"[loki-protection] 警告: {path} への chattr +a 付与に失敗しました"
                "（対応していないファイルシステムの可能性があります）。",
                file=sys.stderr,
            )


def setup_event_logger(
    log_path: str, append_only: bool = False, group_readable_group: str | None = None
) -> logging.Logger:
    """検知・遮断イベントを JSON Lines 形式で書き出す専用ロガーを構築する。

    指定パスに書き込めない場合（権限不足など）はカレントディレクトリ配下に
    フォールバックし、標準エラーにも警告を出す。セキュリティソフト自体が
    ログ書き込み失敗で停止することがないようにする。

    append_only=True の場合（T5-3、既定false）、ログファイルへ chattr +a を
    付与し、攻撃者による過去ログの削除・上書きを防ぐ。

    group_readable_group にグループ名を指定した場合（既定None=無効）、ログファイルの
    所有グループをそのグループに変更し0640(グループ読み取り可)にする。Watchtowerのような
    読み取り専用の外部ツールに、root権限を持たせずログを渡すためのopt-in対応
    （事前にそのグループをOS側で作成しておく必要がある。詳細はREADME参照）。
    """
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if logger.handlers:
        return logger

    handler_cls = _AppendOnlyRotatingFileHandler if append_only else _GroupReadableRotatingFileHandler

    target_path = Path(log_path)
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        handler: logging.Handler = handler_cls(
            target_path,
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
            group_readable_group=group_readable_group,
        )
    except OSError as exc:
        fallback_path = Path.cwd() / "loki-protection.log"
        print(
            f"[loki-protection] 警告: {target_path} に書き込めません ({exc})。"
            f" 代わりに {fallback_path} を使用します。",
            file=sys.stderr,
        )
        handler = handler_cls(
            fallback_path,
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
            group_readable_group=group_readable_group,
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
