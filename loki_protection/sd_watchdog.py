"""T5-1: デーモンの死活監視と自動復帰。

systemd の `Restart=always` + `WatchdogSec` と連携するための最小限の
sd_notify クライアントと、SIGKILL等の異常終了を検知するクラッシュマーカー。

`systemd-python` 等の追加依存を避けるため、sd_notify プロトコル
（`$NOTIFY_SOCKET` への AF_UNIX データグラム送信）を素の `socket` で直接実装する。
systemd管理下でない環境（開発・CLIからの直接起動・テスト時）では
`$NOTIFY_SOCKET` が設定されていないため、notify() は安全に何もせず戻る。
"""

from __future__ import annotations

import os
import socket
from pathlib import Path

_DEFAULT_MARKER_PATH = Path("/run/loki-protection.alive")


def notify(state: str) -> bool:
    """systemdへ状態を通知する（例: "READY=1", "WATCHDOG=1", "STOPPING=1"）。

    systemd管理下でない場合（$NOTIFY_SOCKET未設定）は何もせずFalseを返す。
    """
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return False
    # systemdは抽象ソケット名前空間を使うことがあり、その場合先頭が"@"になる
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect(addr)
            sock.sendall(state.encode("utf-8"))
        return True
    except OSError:
        return False


def watchdog_interval_sec() -> float | None:
    """systemdが要求するwatchdog ping間隔（安全マージンとして半分の値）を秒で返す。

    `WatchdogSec=` が設定されていない場合はNoneを返す。
    """
    usec = os.environ.get("WATCHDOG_USEC")
    if not usec:
        return None
    try:
        return int(usec) / 1_000_000 / 2
    except ValueError:
        return None


class CrashMarker:
    """クリーンな停止(stop())かどうかをディスク上のマーカーで追跡する。

    起動時にマーカーが既に存在すれば、前回の実行が正常終了しなかった
    （SIGKILL・OOM-kill・systemd watchdogによる強制終了等）ことを意味する
    （正常停止時は mark_clean_stop() でマーカーを削除するため）。
    """

    def __init__(self, marker_path: str | Path | None = None) -> None:
        self._marker_path = Path(marker_path) if marker_path is not None else _DEFAULT_MARKER_PATH

    def check_unclean_shutdown(self) -> bool:
        return self._marker_path.exists()

    def mark_running(self) -> None:
        try:
            self._marker_path.parent.mkdir(parents=True, exist_ok=True)
            self._marker_path.write_text(str(os.getpid()), encoding="utf-8")
        except OSError:
            pass

    def mark_clean_stop(self) -> None:
        self._marker_path.unlink(missing_ok=True)
