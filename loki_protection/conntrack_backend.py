"""T1-2: `conntrack -E` のイベントストリームを購読するオプションのESTABLISHED検出バックエンド。

psutilの毎秒ポーリングでは、接続してすぐ閉じる短命な接続（瞬間的なリバースシェル
接続テストなど）をポーリング間隔の間に取りこぼす。conntrackが利用可能な環境では
イベント購読によってこの穴を塞ぐ。利用できない環境では NetworkMonitor 側が
自動的に psutil ポーリングにフォールバックする（このモジュールは単体で使わず、
NetworkMonitor から利用される前提）。

LISTENポートの検出はconntrackの対象外（リスニングソケットはconntrackに現れない）
のため、引き続き psutil が担当する。
"""

from __future__ import annotations

import logging
import re
import shutil
import socket
import subprocess
import threading
import time
from collections import OrderedDict
from types import SimpleNamespace
from typing import Optional

import psutil

_NEW_EVENT_RE = re.compile(r"^\s*\[NEW\]")
_MAX_TRACKED = 4096
_AUTODETECT = object()
# VPN(tun0)接続やDHCP更新で自ホストのIPは起動後にも変わるため、定期的に取り直す
# （固定のままだと新IP発のトラフィックがsrc/dstどちらもローカル外と判定され全て素通りする）
_LOCAL_IPS_REFRESH_SEC = 60.0


def parse_conntrack_line(line: str, local_ips: set[str]) -> Optional[tuple[str, str, int, int]]:
    """conntrack -E の1行を解析する。

    `[NEW]` イベントでない、必要なフィールド（src/dst/sport/dport）が揃っていない、
    あるいは src/dst のどちらも local_ips に含まれない（＝自ホストに無関係な通信）
    場合は None を返す。

    行内に現れる最初の src=/dst=/sport=/dport= の組を採用する。conntrackの拡張出力は
    `[UNREPLIED]` 以降に応答方向の2つ目のタプルを含むことがあるため、最初のタプル
    （＝接続を開始した側の情報）だけを見て発信元(発信=outbound)/宛先(着信=inbound)を判定する。

    戻り値は (direction, raddr_ip, raddr_port, laddr_port)。
    direction は "inbound"（自ホストが着信）または "outbound"（自ホストが発信）。
    """
    if not _NEW_EVENT_RE.match(line):
        return None

    fields: dict[str, str] = {}
    for token in line.split():
        if "=" not in token:
            continue
        key, _, value = token.partition("=")
        if key in ("src", "dst", "sport", "dport") and key not in fields:
            fields[key] = value

    if not {"src", "dst", "sport", "dport"} <= fields.keys():
        return None

    try:
        sport = int(fields["sport"])
        dport = int(fields["dport"])
    except ValueError:
        return None

    src_ip, dst_ip = fields["src"], fields["dst"]
    src_local = src_ip in local_ips
    dst_local = dst_ip in local_ips

    if src_local and not dst_local:
        return ("outbound", dst_ip, dport, sport)
    if dst_local and not src_local:
        return ("inbound", src_ip, sport, dport)
    return None


class ConntrackEventSource:
    """`conntrack -E` を購読し、ESTABLISHED接続の出現をイベント駆動で捕捉するバックエンド。"""

    def __init__(self, logger: logging.Logger | None = None, conntrack_path: str | None = _AUTODETECT) -> None:
        self._logger = logger
        # conntrack_path省略時のみ自動検出する。明示的にNoneを渡した場合は
        # 「conntrack利用不可」を強制するテスト用の経路として扱う。
        self._conntrack_path = shutil.which("conntrack") if conntrack_path is _AUTODETECT else conntrack_path
        self._proc: subprocess.Popen | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._established: "OrderedDict[tuple[str, int, int], SimpleNamespace]" = OrderedDict()
        self._local_ips: set[str] = set()
        self._local_ips_refreshed_at = 0.0

    def is_available(self) -> bool:
        return self._conntrack_path is not None

    def start(self) -> bool:
        """イベント購読を開始する。起動に失敗した場合は False を返す（呼び出し側でフォールバックすること）。"""
        if not self.is_available():
            return False
        self._local_ips = self._collect_local_ips()
        self._local_ips_refreshed_at = time.monotonic()
        try:
            self._proc = subprocess.Popen(
                [self._conntrack_path, "-E", "-p", "tcp"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            if self._logger:
                self._logger.warning(
                    f"conntrackイベントストリームの起動に失敗しました。psutilポーリングにフォールバックします: {exc}"
                )
            self._conntrack_path = None
            return False

        self._thread = threading.Thread(target=self._read_loop, name="ConntrackEventReader", daemon=True)
        self._thread.start()
        if self._logger:
            self._logger.info("conntrackイベントバックエンドでESTABLISHED接続を監視します。")
        return True

    def stop(self) -> None:
        self._stop_event.set()
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()

    def snapshot(self) -> list[SimpleNamespace]:
        """これまでに観測したESTABLISHED接続の一覧を返す（psutilのconnのサブセット互換形状）。"""
        with self._lock:
            return list(self._established.values())

    def handle_line(self, line: str) -> None:
        self._maybe_refresh_local_ips()
        parsed = parse_conntrack_line(line, self._local_ips)
        if parsed is None:
            return
        direction, raddr_ip, raddr_port, laddr_port = parsed
        key = (raddr_ip, raddr_port, laddr_port)
        # direction: conntrackイベントの最初のタプル（接続を開始した側）から確定した
        # 方向。NetworkMonitor側の「LISTENポートかどうか」による推定は、リッスンして
        # いないポートへのinbound SYN（ポートスキャン等）をoutboundと誤分類するため、
        # conntrack由来の接続ではこちらを正として使う。
        conn = SimpleNamespace(
            status=psutil.CONN_ESTABLISHED,
            laddr=SimpleNamespace(ip="", port=laddr_port),
            raddr=SimpleNamespace(ip=raddr_ip, port=raddr_port),
            pid=None,
            direction=direction,
        )
        with self._lock:
            self._established[key] = conn
            self._established.move_to_end(key)
            while len(self._established) > _MAX_TRACKED:
                self._established.popitem(last=False)

    def _maybe_refresh_local_ips(self) -> None:
        # start()経由で稼働中のときのみ更新する（テスト等で_local_ipsを注入した場合は保持）
        if self._proc is None:
            return
        now = time.monotonic()
        if now - self._local_ips_refreshed_at < _LOCAL_IPS_REFRESH_SEC:
            return
        self._local_ips_refreshed_at = now
        self._local_ips = self._collect_local_ips()

    def _collect_local_ips(self) -> set[str]:
        ips = {"127.0.0.1", "::1"}
        try:
            for addrs in psutil.net_if_addrs().values():
                for addr in addrs:
                    if addr.family in (socket.AF_INET, socket.AF_INET6):
                        ips.add(addr.address.split("%")[0])
        except (psutil.Error, OSError):
            pass
        return ips

    def _read_loop(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        try:
            for line in self._proc.stdout:
                if self._stop_event.is_set():
                    break
                self.handle_line(line)
        except Exception as exc:  # イベント読み取りスレッドはどんな例外でも落ちない
            if self._logger:
                self._logger.warning(f"conntrackイベント読み取り中にエラーが発生しました: {exc}")
