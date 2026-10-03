"""許可フロー（Authorized Flow）: 明示的に許可した「送信元IP + ローカルポート」だけを、
自動遮断の対象から外す仕組み。

背景（2026-10-02の誤遮断）: UFWにSurface(192.168.40.39)→8765/tcpのALLOWを入れても、
自動遮断が送信元IP全体のDENYを先頭に挿入し、ALLOWが効かなかった。IP全体を
`whitelist_ips` で信頼すると他のポートまで無条件に信頼してしまうため、信頼の単位を
「単一の送信元IP + 単一のローカルポート + プロトコル(tcp) + 有効期限」に絞る。

安全設計:
- 許可は単一IP・単一ポート・TTL必須（既定1時間、上限24時間）。CIDR・範囲・全許可は拒否する。
- 許可フロー以外の通信は従来の検知ポリシーのまま評価する（許可フローの存在は他の通信の
  扱いを変えない）。
- 期限は状態ファイル上の時刻で判定する。UFWルールが残っていても、期限切れの許可は信頼しない。
- UFWルールは再起動後も残るため、デーモンの生死に依存しない回収系（systemd timerから
  呼ぶ `allow-flow reap`）が期限切れルールとタグ付き孤児ルールを閉じる。デーモン内の
  回収スレッドは補助で、起動時・停止時にも回収する。
- 状態ファイルが壊れている・安全でない権限の場合は何も信頼しない（フェイルクローズ）。
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

from .firewall import FirewallController, FirewallError
from .net_utils import normalize_ip

DEFAULT_STATE_PATH = "/var/lib/loki-protection/authorized-flows.json"
DEFAULT_TTL_SEC = 3600
# 設定で緩められないハードな上限（24時間）。設定値はこれ以下にしか設定できない。
MAX_TTL_SEC = 86400
FLOW_RULE_TAG_PREFIX = "loki-protection:flow:"
STATE_VERSION = 1

# 独立した回収timer（loki_protection/systemd/loki-protection-flow-reaper.timer）の周期。ユニットの
# OnUnitActiveSec / AccuracySec と一致させる（tests/test_authorized_flows.py が突き合わせる）。
REAPER_INTERVAL_SEC = 60
REAPER_ACCURACY_SEC = 5
# デーモン停止中に期限が切れた場合、UFWの許可ルールが残りうる最大の目安（秒）。
# = 周期 + 精度のずれ + 1回の実行時間の余裕（ufwの呼び出しは1回10秒でタイムアウト）。
REAPER_MAX_EXPOSURE_SEC = REAPER_INTERVAL_SEC + REAPER_ACCURACY_SEC + 10
# heartbeat がこの秒数更新されない（=timerが回っていない）ときに停止とみなす。周期の3倍。
REAPER_STALE_SEC = 3 * REAPER_INTERVAL_SEC
HEARTBEAT_SUFFIX = ".reaper-heartbeat"

_TTL_RE = re.compile(r"^(\d+)([smhd]?)$")
_TTL_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


class FlowError(Exception):
    """許可フローの入力・操作エラー。"""


class FlowStateError(FlowError):
    """状態ファイルが読めない・壊れている・権限が安全でない。"""


def validate_src(value: str) -> str:
    """単一の送信元IPだけを受け付け、IPv4射影表記はIPv4へ正規化して返す。"""
    text = str(value).strip()
    if "/" in text:
        raise FlowError(f"許可フローには単一IPのみ指定できます（CIDR・範囲は不可）: {value!r}")
    try:
        addr = ipaddress.ip_address(text)
    except ValueError as exc:
        raise FlowError(f"不正なIPアドレスです: {value!r}") from exc
    addr = ipaddress.ip_address(normalize_ip(str(addr)))
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback or str(addr) == "255.255.255.255":
        raise FlowError(f"許可フローに指定できないアドレスです: {value!r}")
    return str(addr)


def validate_port(value: Any) -> int:
    if isinstance(value, bool):
        raise FlowError(f"不正なポートです: {value!r}")
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise FlowError(f"不正なポートです: {value!r}") from exc
    if not 1 <= port <= 65535:
        raise FlowError(f"ポートは1〜65535で指定してください: {value!r}")
    return port


def parse_ttl(text: str) -> int:
    """`90`, `30m`, `1h`, `1d` 形式のTTLを秒に変換する（範囲チェックは resolve_ttl）。"""
    match = _TTL_RE.match(str(text).strip().lower())
    if not match:
        raise FlowError(f"TTLの形式が不正です（例: 30m, 1h, 3600）: {text!r}")
    return int(match.group(1)) * _TTL_UNITS[match.group(2)]


def resolve_ttl(ttl_sec: int | None, default_sec: int = DEFAULT_TTL_SEC, max_sec: int = MAX_TTL_SEC) -> int:
    maximum = min(int(max_sec), MAX_TTL_SEC)
    ttl = min(int(default_sec), maximum) if ttl_sec is None else int(ttl_sec)
    if ttl <= 0:
        raise FlowError("TTLは1秒以上で指定してください")
    if ttl > maximum:
        raise FlowError(f"TTLの上限は{maximum}秒（{maximum // 3600}時間）です: {ttl}秒は指定できません")
    return ttl


def flow_id(src: str, port: int) -> str:
    """(src, port) から決まる短いID。同じ許可を延長しても同じIDになり、UFWルールのコメント
    （タグ）と状態ファイルの対応が崩れない。"""
    return hashlib.sha256(f"{src}|{port}|tcp".encode()).hexdigest()[:8]


@dataclass(frozen=True)
class AuthorizedFlow:
    id: str
    src: str
    port: int
    created_at: float
    expires_at: float
    proto: str = "tcp"
    comment: str = ""

    def is_active(self, now: float) -> bool:
        return self.expires_at > now

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "src": self.src,
            "port": self.port,
            "proto": self.proto,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "comment": self.comment,
        }

    @staticmethod
    def from_dict(raw: Any) -> "AuthorizedFlow":
        if not isinstance(raw, dict):
            raise FlowError("許可フローの形式が不正です")
        src = validate_src(raw.get("src", ""))
        port = validate_port(raw.get("port"))
        if raw.get("proto", "tcp") != "tcp":
            raise FlowError("tcp以外は許可フローに使えません")
        try:
            created_at = float(raw["created_at"])
            expires_at = float(raw["expires_at"])
        except (KeyError, TypeError, ValueError) as exc:
            raise FlowError("許可フローの時刻が不正です") from exc
        return AuthorizedFlow(
            id=flow_id(src, port),
            src=src,
            port=port,
            created_at=created_at,
            expires_at=expires_at,
            comment=str(raw.get("comment", ""))[:100],
        )


class FlowStore:
    """許可フローの状態ファイル。読み取りは常にフェイルクローズ（異常時は何も信頼しない）。

    CLIとデーモン・回収器が別プロセスで同時に変更しうるため、変更は専用ロックファイルの
    flockで直列化し、原子的な置換（os.replace）で書き込む。
    """

    def __init__(
        self,
        path: str | os.PathLike[str] = DEFAULT_STATE_PATH,
        logger: logging.Logger | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.path = Path(path)
        self._logger = logger
        self._clock = clock
        self._cache_sig: tuple[int, int, int] | None = None
        self._cache: list[AuthorizedFlow] = []
        self._warned: set[str] = set()
        self.last_error: str | None = None

    # -- 読み取り ---------------------------------------------------------
    def _check_secure(self, st: os.stat_result) -> None:
        # rootまたは実行ユーザー所有、かつ他者が書き込めないこと。そうでないファイルは
        # 第三者に許可を書き込まれうるため信頼しない。
        if st.st_uid not in (0, os.geteuid()):
            raise FlowStateError(f"状態ファイルの所有者が安全ではありません: {self.path}")
        if st.st_mode & 0o022:
            raise FlowStateError(f"状態ファイルが他のユーザーから書き込み可能です: {self.path}")

    def read(self) -> list[AuthorizedFlow]:
        """全エントリ（期限切れを含む）を返す。読めない場合は FlowStateError。"""
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise FlowStateError(f"状態ファイルを読めません: {self.path} ({exc})") from exc
        self._check_secure(st)
        sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        if sig == self._cache_sig:
            return list(self._cache)
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise FlowStateError(f"状態ファイルが壊れています: {self.path} ({exc})") from exc
        if not isinstance(data, dict) or not isinstance(data.get("flows"), list):
            raise FlowStateError(f"状態ファイルの形式が不正です: {self.path}")
        flows: dict[str, AuthorizedFlow] = {}
        for raw in data["flows"]:
            try:
                flow = AuthorizedFlow.from_dict(raw)
            except FlowError as exc:
                # 不正なエントリは信頼せず読み飛ばす（そのエントリのUFWルールは孤児として回収される）
                self._warn(f"不正な許可フローのエントリを無視しました: {exc}")
                continue
            flows[flow.id] = flow
        self._cache_sig, self._cache = sig, list(flows.values())
        return list(self._cache)

    def load(self) -> list[AuthorizedFlow]:
        """フェイルクローズ版: 読めない・壊れている場合は空（何も信頼しない）を返す。"""
        try:
            flows = self.read()
        except FlowStateError as exc:
            self.last_error = str(exc)
            self._warn(f"{exc} — 許可フローを一切信頼しません（フェイルクローズ）")
            return []
        self.last_error = None
        return flows

    def active(self, now: float | None = None) -> list[AuthorizedFlow]:
        now = self._clock() if now is None else now
        return [f for f in self.load() if f.is_active(now)]

    def match(self, ip: str, port: int, now: float | None = None) -> AuthorizedFlow | None:
        """期限内で、送信元IPとローカルポートが**両方**一致する許可フローを返す。"""
        src = normalize_ip(ip)
        for flow in self.active(now):
            if flow.src == src and flow.port == port:
                return flow
        return None

    def is_authorized(self, ip: str, port: int, now: float | None = None) -> bool:
        return self.match(ip, port, now) is not None

    # -- 変更 ---------------------------------------------------------------
    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock_path = self.path.with_name(self.path.name + ".lock")
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _write(self, flows: list[AuthorizedFlow]) -> None:
        payload = {"version": STATE_VERSION, "flows": [f.to_dict() for f in flows]}
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".flows-", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        self._cache_sig = None

    def mutate(self, fn: Callable[[list[AuthorizedFlow]], list[AuthorizedFlow]]) -> list[AuthorizedFlow]:
        """状態を読み、fnで変換して書き戻す。壊れた状態ファイルは上書きせず FlowStateError。"""
        with self._locked():
            current = self.read()
            updated = fn(list(current))
            if updated != current:
                self._write(updated)
            return updated

    def _warn(self, message: str) -> None:
        if self._logger and message not in self._warned:
            self._warned.add(message)
            self._logger.warning(message)


# -- 独立回収timer（reaper）の死活 -----------------------------------------------------


def heartbeat_path(state_path: str | os.PathLike[str]) -> Path:
    return Path(str(state_path) + HEARTBEAT_SUFFIX)


def write_heartbeat(state_path: str | os.PathLike[str], ok: bool, now: float | None = None) -> None:
    """reaperが1回回るたびに最終実行時刻を残す。回収の成否に関わらず書く（timerが生きている証拠）。"""
    path = heartbeat_path(state_path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".heartbeat-", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"last_run": time.time() if now is None else now, "ok": bool(ok)}, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def read_heartbeat(state_path: str | os.PathLike[str]) -> dict[str, Any] | None:
    try:
        data = json.loads(heartbeat_path(state_path).read_text(encoding="utf-8"))
        float(data["last_run"])
        return data
    except (OSError, ValueError, KeyError, TypeError):
        return None


@dataclass
class ReaperHealth:
    problems: list[str] = field(default_factory=list)
    pending: int = 0  # 状態にある許可の件数（期限切れで回収待ちのものを含む）
    last_run: float | None = None

    @property
    def ok(self) -> bool:
        return not self.problems


def check_reaper(store: FlowStore, now: float, stale_after_sec: float = REAPER_STALE_SEC) -> ReaperHealth:
    """独立回収timerが回っているかを、heartbeat と「回収されずに残った期限切れ」で判定する。

    回収する許可が無ければ（pending=0）何も問題としない。許可がある間にheartbeatが途絶えれば、
    期限が来る前でも停止を検知できる。期限切れが一定時間残っていれば、回収自体が失敗している。
    """
    flows = store.load()
    health = ReaperHealth(pending=len(flows))
    beat = read_heartbeat(store.path)
    if beat is not None:
        health.last_run = float(beat["last_run"])
    if not flows:
        return health
    # heartbeatがまだ無い（add直後でtimerの初回実行待ち）場合は、最も古い許可の作成時刻から数える
    baseline = max(health.last_run or 0.0, min(f.created_at for f in flows))
    if now - baseline > stale_after_sec:
        health.problems.append(
            f"回収timerのheartbeatが{int(now - baseline)}秒更新されていません（timer停止・サービス失敗の疑い）"
        )
    elif beat is not None and beat.get("ok") is False:
        health.problems.append("直近の回収で、閉じられなかったルールがありました")
    lingering = [f for f in flows if now - f.expires_at > stale_after_sec]
    if lingering:
        health.problems.append(
            f"期限が切れて{int(stale_after_sec)}秒以上たつ許可が{len(lingering)}件残っています（UFWルールが開いたままの疑い）"
        )
    return health


# -- UFW状態の解釈 -----------------------------------------------------------

_FLOW_RULE_RE = re.compile(
    r"^\s*(?:\[\s*\d+\]\s*)?(\d+)/tcp(?:\s+\(v6\))?\s+ALLOW(?:\s+IN)?\s+(\S+)\s+#\s*"
    + re.escape(FLOW_RULE_TAG_PREFIX)
    + r"([0-9a-f]+)\s*$"
)
_DENY_RE = re.compile(r"^\s*(?:\[\s*\d+\]\s*)?.*?\s+DENY(?:\s+IN)?\s+(\S+)(?:\s+#.*)?\s*$")


@dataclass(frozen=True)
class TaggedFlowRule:
    port: int
    src: str
    flow_id: str


def parse_flow_rules(lines: list[str]) -> list[TaggedFlowRule]:
    """`ufw status` の出力から、この機能が作ったタグ付きALLOWルールを抽出する。"""
    rules: list[TaggedFlowRule] = []
    for line in lines:
        match = _FLOW_RULE_RE.match(line)
        if match:
            rules.append(TaggedFlowRule(int(match.group(1)), normalize_ip(match.group(2)), match.group(3)))
    return rules


def find_deny_rules(lines: list[str], src: str) -> list[str]:
    """同じ送信元IP全体に対するDENYルール（許可より先に評価されうる）を抽出する。"""
    target = normalize_ip(src)
    found = []
    for line in lines:
        match = _DENY_RE.match(line)
        if match and normalize_ip(match.group(1)) == target:
            found.append(line.strip())
    return found


@dataclass
class ReapResult:
    expired_removed: list[AuthorizedFlow] = field(default_factory=list)
    expired_failed: list[AuthorizedFlow] = field(default_factory=list)
    orphans_removed: list[TaggedFlowRule] = field(default_factory=list)
    orphans_failed: list[TaggedFlowRule] = field(default_factory=list)
    state_error: str | None = None

    @property
    def ok(self) -> bool:
        return not (self.expired_failed or self.orphans_failed or self.state_error)

    @property
    def changed(self) -> bool:
        return bool(self.expired_removed or self.orphans_removed)


class FlowManager:
    """許可フローの追加・削除・期限切れ回収。状態ファイルとUFWルールを一緒に管理する。"""

    def __init__(
        self,
        store: FlowStore,
        firewall: FirewallController,
        logger: logging.Logger | None = None,
        clock: Callable[[], float] = time.time,
        default_ttl_sec: int = DEFAULT_TTL_SEC,
        max_ttl_sec: int = MAX_TTL_SEC,
    ) -> None:
        self._store = store
        self._fw = firewall
        self._logger = logger
        self._clock = clock
        self._default_ttl = default_ttl_sec
        self._max_ttl = min(max_ttl_sec, MAX_TTL_SEC)

    def add(self, src: str, port: Any, ttl_sec: int | None = None, comment: str = "") -> AuthorizedFlow:
        norm_src = validate_src(src)
        norm_port = validate_port(port)
        ttl = resolve_ttl(ttl_sec, self._default_ttl, self._max_ttl)
        now = self._clock()
        flow = AuthorizedFlow(
            id=flow_id(norm_src, norm_port),
            src=norm_src,
            port=norm_port,
            created_at=now,
            expires_at=now + ttl,
            comment=str(comment)[:100],
        )
        # 順序が重要: 状態ファイル→UFWルールの順に作る。途中で落ちても「ルールだけ残って
        # 回収できない」状態にならない（ルール無しの状態エントリは無害で、回収器が片付ける）。
        self._store.mutate(lambda flows: [f for f in flows if f.id != flow.id] + [flow])
        try:
            ok = self._fw.allow_flow(norm_src, norm_port, comment=FLOW_RULE_TAG_PREFIX + flow.id)
        except FirewallError as exc:
            self._drop_entry(flow.id)
            raise FlowError(f"UFWルールを追加できませんでした: {exc}") from exc
        if not ok:
            self._drop_entry(flow.id)
            raise FlowError("UFWルールを追加できませんでした（ログを確認してください）")
        return flow

    def _close(self, src: str, port: int) -> bool:
        """許可ルールを閉じ、**実際に消えたことを再読み込みで確認**してから成功とする。

        `ufw delete` は一致するルールが無くても「Could not delete non-existent rule」と表示して
        終了コード0で終わるため、戻り値だけでは「閉じた」と「何も消えていない」を区別できない
        （仕様違いで消えなかった場合に、状態だけ消して開いたままにする事故を防ぐ）。
        `ufw status numbered` を取得できない場合は、確認できないだけで失敗とはしない
        （孤児回収が次回以降に拾う）。
        """
        try:
            if not self._fw.delete_flow(src, port):
                return False
        except FirewallError:
            return False
        lines = self._fw.list_rules()
        if lines is None:
            return True
        return not any(r.src == src and r.port == port for r in parse_flow_rules(lines))

    def _drop_entry(self, flow_id_: str) -> None:
        """ルール作成に失敗したときの巻き戻し。既存の許可を延長しようとして失敗した場合も、
        エントリごと消す（残ったUFWルールがあれば次の回収で孤児として閉じられる＝安全側）。"""
        self._store.mutate(lambda flows: [f for f in flows if f.id != flow_id_])

    def remove(self, src: str, port: Any) -> list[AuthorizedFlow]:
        """許可を取り消し、UFWルールも閉じる。ルールを閉じられなかった場合は、状態を
        「期限切れ」に倒して回収器に再試行させ（信頼は即時に失効）、FlowError を送出する。"""
        norm_src = validate_src(src)
        norm_port = validate_port(port)
        targets = [f for f in self._store.read() if f.src == norm_src and f.port == norm_port]
        if not targets:
            return []
        closed = self._close(norm_src, norm_port)
        ids = {f.id for f in targets}
        if not closed:
            now = self._clock()
            self._store.mutate(
                lambda flows: [
                    AuthorizedFlow(f.id, f.src, f.port, f.created_at, min(f.expires_at, now), f.proto, f.comment)
                    if f.id in ids
                    else f
                    for f in flows
                ]
            )
            raise FlowError("UFWルールを削除できませんでした。許可は失効済みで、回収器が再試行します")
        self._store.mutate(lambda flows: [f for f in flows if f.id not in ids])
        return targets

    def list(self) -> list[AuthorizedFlow]:
        return self._store.read()

    def shadowing_denies(self, src: str) -> list[str]:
        """同じ送信元IP全体への既存DENY（許可より優先されうる）を返す。自動では消さない。"""
        lines = self._fw.list_rules()
        return find_deny_rules(lines, src) if lines else []

    def reap(self, now: float | None = None, scan_orphans: bool = True) -> ReapResult:
        """期限切れの許可と、状態に対応しないタグ付きUFWルールを閉じる。冪等。"""
        now = self._clock() if now is None else now
        result = ReapResult()
        try:
            entries = self._store.read()
        except FlowStateError as exc:
            # 状態が読めない=どの許可も有効と確認できない。タグ付きルールは全て孤児として閉じる。
            result.state_error = str(exc)
            entries = []
        active_ids = {f.id for f in entries if f.is_active(now)}

        removed_ids: set[str] = set()
        for flow in (f for f in entries if not f.is_active(now)):
            if self._close(flow.src, flow.port):
                result.expired_removed.append(flow)
                removed_ids.add(flow.id)
            else:
                result.expired_failed.append(flow)
        if removed_ids and result.state_error is None:
            self._store.mutate(lambda flows: [f for f in flows if f.id not in removed_ids])

        if scan_orphans:
            lines = self._fw.list_rules()
            for rule in parse_flow_rules(lines or []):
                if rule.flow_id in active_ids:
                    continue
                closed = self._close(rule.src, rule.port)
                (result.orphans_removed if closed else result.orphans_failed).append(rule)
        return result


class FlowReaper(threading.Thread):
    """デーモン内の補助回収スレッド。独立した回収系（systemd timer）の代わりではなく併用。"""

    def __init__(
        self,
        manager: FlowManager,
        alert_manager: Any,
        stop_event: threading.Event,
        interval_sec: float = 30.0,
        orphan_scan_interval_sec: float = 300.0,
        logger: logging.Logger | None = None,
    ) -> None:
        super().__init__(name="FlowReaper", daemon=True)
        self._manager = manager
        self._alert = alert_manager
        self._stop_event = stop_event
        self._interval = max(5.0, float(interval_sec))
        self._orphan_interval = orphan_scan_interval_sec
        self._logger = logger
        self._last_orphan_scan = float("-inf")
        self._reported_failures: set[str] = set()
        self._reaper_unhealthy = False

    def run(self) -> None:
        while not self._stop_event.is_set():
            self.reap_once()
            self._stop_event.wait(self._interval)

    def reap_once(self) -> ReapResult | None:
        now_mono = time.monotonic()
        scan = now_mono - self._last_orphan_scan >= self._orphan_interval
        try:
            result = self._manager.reap(scan_orphans=scan)
        except Exception as exc:  # 回収スレッドはどんな例外でも継続する
            if self._logger:
                self._logger.warning(f"許可フローの回収中にエラーが発生しましたが継続します: {exc}")
            return None
        if scan:
            self._last_orphan_scan = now_mono
        self.report(self._alert, result, self._reported_failures)
        self._check_independent_reaper()
        return result

    def _check_independent_reaper(self) -> None:
        """デーモンが生きている間は、独立回収timer（最後の砦）が止まっていないかも見張る。"""
        try:
            health = check_reaper(self._manager._store, time.time())
        except Exception as exc:  # noqa: BLE001
            if self._logger:
                self._logger.warning(f"回収timerの死活確認に失敗しました: {exc}")
            return
        if not health.ok and not self._reaper_unhealthy:
            self._reaper_unhealthy = True
            self._alert.alert(
                event_type="authorized_flow_reaper_stalled",
                severity="critical",
                title="🚨 許可フローの回収timerが停止している疑いがあります",
                message=(
                    " / ".join(health.problems)
                    + "。デーモン停止中に期限が切れた許可が残るおそれがあります。"
                    "確認: systemctl status loki-protection-flow-reaper.timer / "
                    "sudo loki-protection allow-flow status ／ 復旧: "
                    "sudo systemctl start loki-protection-flow-reaper.timer"
                ),
                details={"problems": health.problems, "pending": health.pending},
            )
        elif health.ok and self._reaper_unhealthy:
            self._reaper_unhealthy = False
            self._alert.alert(
                event_type="authorized_flow_reaper_recovered",
                severity="info",
                title="許可フローの回収timerが回復しました",
                message="heartbeatが更新されています",
                notify=False,
            )

    @staticmethod
    def report(alert: Any, result: ReapResult, reported_failures: set[str]) -> None:
        for flow in result.expired_removed:
            alert.alert(
                event_type="authorized_flow_expired",
                severity="info",
                title="許可フローの期限が切れ、UFWルールを閉じました",
                message=f"{flow.src} → ポート {flow.port}/tcp の許可を回収しました",
                details={"flow_id": flow.id, "src": flow.src, "port": flow.port},
                notify=False,
            )
        for rule in result.orphans_removed:
            alert.alert(
                event_type="authorized_flow_orphan_closed",
                severity="warning",
                title="状態に無い許可フローのUFWルールを閉じました",
                message=f"{rule.src} → ポート {rule.port}/tcp（タグ {FLOW_RULE_TAG_PREFIX}{rule.flow_id}）",
                details={"flow_id": rule.flow_id, "src": rule.src, "port": rule.port},
            )
        failed_keys = {f"expired:{f.id}" for f in result.expired_failed} | {
            f"orphan:{r.flow_id}" for r in result.orphans_failed
        }
        new_failures = failed_keys - reported_failures
        if result.state_error and "state" not in reported_failures:
            new_failures.add("state")
            failed_keys.add("state")
        if new_failures:
            alert.alert(
                event_type="authorized_flow_reap_failed",
                severity="critical",
                title="🚨 期限切れの許可フローを閉じられませんでした",
                message=(
                    "UFWの許可ルールが残っている可能性があります。手動で確認してください: "
                    "sudo ufw status numbered / sudo loki-protection allow-flow reap"
                    + (f"（状態ファイル: {result.state_error}）" if result.state_error else "")
                ),
                details={"failed": sorted(failed_keys)},
            )
        reported_failures.intersection_update(failed_keys)
        reported_failures.update(failed_keys)
