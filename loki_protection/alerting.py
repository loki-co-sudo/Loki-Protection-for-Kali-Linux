"""デスクトップ通知(notify-send)とローカルログ出力を統括するアラートモジュール。"""

from __future__ import annotations

import html
import logging
import secrets
import subprocess
from typing import Any

from .event_export import EventExporter
from .logging_utils import log_event

# severity -> notify-send の urgency / アイコン
_URGENCY_MAP = {
    "info": ("low", "dialog-information"),
    "low": ("normal", "dialog-information"),
    "warning": ("normal", "dialog-warning"),
    "critical": ("critical", "dialog-error"),
}

# 通知とログを結び付ける番号。口頭や手入力で伝えるため、見間違えやすい文字（0/O、1/I/L）を除く
_REPORT_ID_CHARS = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
_REPORT_ID_LENGTH = 5


class AlertManager:
    """検知イベントの通知（デスクトップ通知＋JSONログ）を一元管理する。"""

    def __init__(
        self,
        logger: logging.Logger,
        notification_enabled: bool = True,
        event_exporter: EventExporter | None = None,
    ) -> None:
        self._logger = logger
        self._notification_enabled = notification_enabled
        # T4-2: 外部ツール（ai-edr等）向けのオプトイン出力先。既定None（無効）で、
        # 既存の挙動（メインログ・デスクトップ通知）には一切影響しない。
        self._event_exporter = event_exporter
        self._graphical_target: tuple[int, str, str] | None = None
        self._graphical_target_resolved = False

    def alert(
        self,
        event_type: str,
        severity: str,
        title: str,
        message: str,
        details: dict[str, Any] | None = None,
        notify: bool = True,
    ) -> None:
        """イベントをログに記録し、必要であればデスクトップ通知を送る。

        severity: "info" | "low" | "warning" | "critical"
        notify: False にすると、ログ記録・イベント連携出力は従来通り行うが
            デスクトップ通知だけを抑制する（例: 普段使いのデスクトップで
            egressのCritical通知が頻発しノイズになる場合の
            `network.egress.notify` 設定から使われる）。
        """
        full_details = dict(details or {})
        full_details.setdefault("title", title)
        full_details.setdefault("message", message)
        shows_notification = notify and self._notification_enabled and severity != "info"
        if shows_notification:
            report_id = "".join(secrets.choice(_REPORT_ID_CHARS) for _ in range(_REPORT_ID_LENGTH))
            full_details["report_id"] = report_id

        try:
            log_event(self._logger, event_type, severity, full_details)
        except Exception:
            pass

        if self._event_exporter is not None:
            try:
                self._event_exporter.export(event_type, severity, full_details)
            except Exception:
                # 連携出力の失敗でデーモンを落とさない（メインログへの記録は既に完了している）
                pass

        if shows_notification:
            try:
                self._desktop_notify(title, f"{message}\n相談用の番号: {report_id}", severity)
            except Exception:
                # 通知の失敗はデーモンの停止理由にしない
                pass

    def _desktop_notify(self, title: str, message: str, severity: str) -> None:
        urgency, icon = _URGENCY_MAP.get(severity, _URGENCY_MAP["warning"])
        target = self._resolve_graphical_session()

        # 本文は通知の画面でタグとして解釈される。コマンドラインの `&&` や `<` で表示が崩れたり、
        # 検知した側の文字列で表示を細工されたりしないように、文字として渡す。
        # notify-sendは本文の `\\n` 等を改行などへ戻すので、バックスラッシュも文字のまま残す。
        body = html.escape(message, quote=False).replace("\\", "\\\\")
        base_cmd = ["notify-send", "-u", urgency, "-i", icon, "-a", "Loki Protection", title, body]

        if target is None:
            # グラフィカルセッションが見つからない場合（ヘッドレス等）は現在のユーザーで直接試みる
            subprocess.run(base_cmd, check=False, timeout=5, capture_output=True)
            return

        uid, user, display = target
        # sudo ではなく runuser を使う: sudo はsetuidビット経由での権限取得に依存しており、
        # systemdユニットの NoNewPrivileges=true 下では setuid が無効化されるため
        # "unable to open /etc/sudoers" 等で失敗し、通知が静かに送信されなくなる
        # （実機のsystemd管理下での起動で確認済み）。runuserはsetuidではなく、
        # 呼び出し元が既に持つroot権限（CAP_SETUID/CAP_SETGID）だけで動作するため影響を受けない。
        cmd = ["runuser", "-u", user, "--", "env", f"DISPLAY={display}",
               f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus", *base_cmd]
        result = subprocess.run(cmd, check=False, timeout=5, capture_output=True)
        if result.returncode != 0 and self._logger:
            # 通知の失敗自体はデーモンを止めないが（呼び出し元でexceptを握りつぶす設計）、
            # 原因調査ができるようreturncode/stderrだけは警告ログに残す。
            stderr = result.stderr.decode(errors="replace").strip() if result.stderr else ""
            self._logger.warning(
                f"デスクトップ通知コマンドが失敗しました (returncode={result.returncode}): {stderr}"
            )

    def _resolve_graphical_session(self) -> tuple[int, str, str] | None:
        """root デーモンから、ログイン中のデスクトップユーザーのセッション情報を推定する。

        loginctl でアクティブなグラフィカルセッションを探し、(uid, ユーザー名, DISPLAY) を返す。
        見つからない/失敗した場合は None（結果はプロセス寿命中キャッシュする）。
        """
        if self._graphical_target_resolved:
            return self._graphical_target

        self._graphical_target_resolved = True
        try:
            result = subprocess.run(
                ["loginctl", "list-sessions", "--no-legend"],
                check=False, timeout=5, capture_output=True, text=True,
            )
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) < 3:
                    continue
                session_id = parts[0]
                user = parts[2]

                show = subprocess.run(
                    ["loginctl", "show-session", session_id, "-p", "Type", "-p", "Active", "-p", "Display"],
                    check=False, timeout=5, capture_output=True, text=True,
                )
                props = dict(
                    line.split("=", 1) for line in show.stdout.splitlines() if "=" in line
                )
                if props.get("Active") != "yes":
                    continue
                session_type = props.get("Type", "")
                if session_type not in ("x11", "wayland"):
                    continue

                uid_result = subprocess.run(
                    ["id", "-u", user], check=False, timeout=5, capture_output=True, text=True
                )
                if uid_result.returncode != 0:
                    continue
                uid = int(uid_result.stdout.strip())
                display = props.get("Display") or ":0"
                self._graphical_target = (uid, user, display)
                return self._graphical_target
        except Exception:
            pass

        self._graphical_target = None
        return None
