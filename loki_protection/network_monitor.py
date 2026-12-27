"""モジュールA: リスニングポート監視と、未知IPからのInbound接続への能動防御。"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from typing import Any, Union

import psutil

from .alerting import AlertManager
from .authorized_flows import DEFAULT_STATE_PATH, FlowStore
from .conntrack_backend import ConntrackEventSource
from .firewall import FirewallController, FirewallError
from .net_utils import normalize_ip

# NOTE: `X | Y` はモジュール読み込み時に評価されるため Python 3.10+ が必要になる。
# requires-python = ">=3.9" を満たすため、実行時評価される型エイリアスは Union で書く。
_IpOrNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

_PROC_NET_TCP_FILES = ("/proc/net/tcp", "/proc/net/tcp6")


class NetworkMonitor(threading.Thread):
    def __init__(
        self,
        config: dict[str, Any],
        alert_manager: AlertManager,
        firewall: FirewallController,
        stop_event: threading.Event,
        logger: logging.Logger | None = None,
        flow_store: FlowStore | None = None,
    ) -> None:
        super().__init__(name="NetworkMonitor", daemon=True)
        self._cfg = config.get("network", {})
        self._interval = config.get("scan_interval_sec", 1)
        self._alert = alert_manager
        self._firewall = firewall
        self._stop_event = stop_event
        self._logger = logger

        self._exclude_ports = set(self._cfg.get("monitored_ports_exclude", []))
        self._trusted_networks: list[_IpOrNetwork] = self._build_networks(
            list(self._cfg.get("whitelist_ips", [])) + list(self._cfg.get("trusted_networks", []))
        )
        self._protected_ips: set[str] = set()

        self._prev_listen_ports: set[int] = set()
        self._handled_established: set[tuple[str, int, int]] = set()
        self._last_action_time: dict[str, float] = {}
        self._block_cooldown = self._cfg.get("block_cooldown_sec", 300)
        self._auto_block = self._cfg.get("auto_block", True)
        self._baseline_done = False
        self._psutil_warned = False

        # 許可フロー: 設定がある（=load_configでデフォルトがマージされた本番経路）場合のみ有効。
        # 設定キーが無いdictを直接渡すテスト等では無効のまま（実機の状態ファイルを読まない）。
        flows_cfg = self._cfg.get("authorized_flows", {})
        self._flows: FlowStore | None = flow_store
        if self._flows is None and flows_cfg.get("enabled", False):
            self._flows = FlowStore(flows_cfg.get("state_path", DEFAULT_STATE_PATH), logger=logger)
        self._flow_last_log: dict[tuple[str, int], float] = {}

        egress_cfg = self._cfg.get("egress", {})
        self._egress_enabled = egress_cfg.get("enabled", True)
        self._egress_whitelist_networks: list[_IpOrNetwork] = self._build_networks(
            list(egress_cfg.get("whitelist_ips", []))
        )
        self._egress_auto_block = egress_cfg.get("auto_block", False)
        # 普段使いのデスクトップ等、ブラウザ等が頻繁に新規宛先へ接続する環境では
        # egressのCritical通知が鳴り続けアラート疲れを招くため、ログ・イベント連携出力は
        # 維持したままデスクトップ通知だけを止められるようにする（検知能力は変えない）。
        self._egress_notify = egress_cfg.get("notify", True)
        # 開発ツール・テストランナー等が毎回ランダムなポートで立てる localhost 限定の
        # 待受は、外部から到達できないためデスクトップ通知だけを抑える（ログ・event_export
        # は常に記録する）。root所有・所有者不明・外部に開く待受は、この設定に関わらず通知する。
        self._notify_loopback_listen = self._cfg.get("notify_loopback_listen", True)
        self._egress_last_action_time: dict[str, float] = {}

        self._backend_mode = self._cfg.get("backend", "auto")  # "auto" | "psutil" | "conntrack"
        self._conntrack_source: ConntrackEventSource | None = None
        if self._backend_mode in ("auto", "conntrack"):
            candidate = ConntrackEventSource(logger=self._logger)
            if candidate.is_available():
                self._conntrack_source = candidate
            elif self._backend_mode == "conntrack" and self._logger:
                self._logger.warning(
                    "conntrackコマンドが見つからないため、psutilポーリングにフォールバックします。"
                )

    @staticmethod
    def _build_networks(entries: list[str]) -> list[_IpOrNetwork]:
        networks: list[_IpOrNetwork] = []
        for entry in entries:
            try:
                networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                continue
        return networks

    def _is_trusted(self, ip: str) -> bool:
        # IPv4射影IPv6(::ffff:a.b.c.d)はIPv4へ正規化してから判定する。しないと
        # ipaddressのバージョン違い比較が常にFalseになり、127.0.0.0/8等の信頼済みの相手や
        # SSHセッション元まで「未知のIP」として遮断される。
        normalized = normalize_ip(ip)
        if ip in self._protected_ips or normalized in self._protected_ips:
            return True
        try:
            addr = ipaddress.ip_address(normalized)
        except ValueError:
            return False
        return any(addr in net for net in self._trusted_networks)

    def _is_egress_trusted(self, ip: str) -> bool:
        # trusted_networks/whitelist_ips（inbound用）に加え、egress専用のwhitelist_ipsも許可対象とする
        if self._is_trusted(ip):
            return True
        try:
            addr = ipaddress.ip_address(normalize_ip(ip))
        except ValueError:
            return False
        return any(addr in net for net in self._egress_whitelist_networks)

    def _protect_active_ssh_sessions(self) -> None:
        if not self._cfg.get("protect_active_ssh_sessions_on_start", True):
            return
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status == psutil.CONN_ESTABLISHED and conn.laddr and conn.raddr:
                    if conn.laddr.port == 22:
                        self._protected_ips.add(normalize_ip(conn.raddr.ip))
        except (psutil.AccessDenied, PermissionError):
            pass
        if self._protected_ips and self._logger:
            self._logger.info(
                f"起動時のアクティブSSHセッション元IPを保護対象に追加しました: {sorted(self._protected_ips)}"
            )

    def run(self) -> None:
        self._protect_active_ssh_sessions()
        if self._conntrack_source is not None and not self._conntrack_source.start():
            # 起動失敗（権限不足・起動直後のプロセス生成エラー等）時はpsutilポーリングにフォールバック
            self._conntrack_source = None
        try:
            while not self._stop_event.is_set():
                try:
                    self._scan()
                except (psutil.AccessDenied, PermissionError):
                    if not self._psutil_warned:
                        self._psutil_warned = True
                        if self._logger:
                            self._logger.warning(
                                "ネットワーク接続情報の取得に必要な権限がありません。root権限で実行してください。"
                            )
                except Exception as exc:  # 監視ループはどんな例外でも継続する
                    if self._logger:
                        self._logger.warning(f"NetworkMonitor でエラーが発生しましたが継続します: {exc}")
                self._stop_event.wait(self._interval)
        finally:
            if self._conntrack_source is not None:
                self._conntrack_source.stop()

    def _scan(self) -> None:
        # 待受の所有者は、psutilが調べる前後のソケット一覧からも補う（下の new_ports を参照）
        socket_uids = self._read_listen_socket_uids()
        conns = psutil.net_connections(kind="inet")

        current_listen_ports: set[int] = set()
        # port -> そのポートでLISTENしている全bindアドレス（inbound/outbound判定には使わない）
        listen_binds: dict[int, set[str]] = {}
        for conn in conns:
            if conn.status == psutil.CONN_LISTEN and conn.laddr:
                current_listen_ports.add(conn.laddr.port)
                listen_binds.setdefault(conn.laddr.port, set()).add(conn.laddr.ip)

        established_conns = [c for c in conns if c.status == psutil.CONN_ESTABLISHED and c.laddr and c.raddr]
        current_established: set[tuple[str, int, int]] = {
            (c.raddr.ip, c.raddr.port, c.laddr.port) for c in established_conns
        }
        conntrack_directions: dict[tuple[str, int, int], str] = {}
        if self._conntrack_source is not None:
            # conntrackイベントバックエンドはpsutilのスナップショットを置き換えるのではなく
            # 「加算」する。conntrackプロセスが権限不足等で実際にはイベントを流せていない
            # 場合でも（-E起動自体は成功しうる）、psutilを検知の下限として必ず維持することで
            # ESTABLISHED接続を一切検知できなくなる事態（inbound自動遮断の無効化）を防ぐ。
            # 接続してすぐ閉じる短命な接続は、conntrackのイベント購読が正しく機能していれば
            # ここに加算分として現れる。
            for c in self._conntrack_source.snapshot():
                key = (c.raddr.ip, c.raddr.port, c.laddr.port)
                current_established.add(key)
                conntrack_directions[key] = c.direction

        if not self._baseline_done:
            # 起動直後に既に開いているポート/接続は正常な既存状態として扱い、通知しない
            self._prev_listen_ports = current_listen_ports
            self._handled_established = set(current_established)
            self._baseline_done = True
            return

        new_ports = current_listen_ports - self._prev_listen_ports
        # psutilの1回の取得には数百msかかることがあり、その間に現れた待受はpidが分からず、
        # 終わったプロセスは所有者を調べられない。ソケット自体が持つ所有者UIDで補う。
        # 1件ごとに読むと、通知を送っている間に後ろの待受が消えるため、ここで1回だけ読む。
        if new_ports:
            for port, uids in self._read_listen_socket_uids().items():
                socket_uids.setdefault(port, set()).update(uids)
        for port in new_ports:
            if port in self._exclude_ports:
                continue
            self._on_new_listen_port(port, conns, listen_binds.get(port, set()), socket_uids.get(port))
        self._prev_listen_ports = current_listen_ports

        new_established = current_established - self._handled_established
        for key in new_established:
            raddr_ip, raddr_port, laddr_port = key
            # conntrack由来の接続はイベントに含まれる確定した方向を使う。LISTENポートに
            # よる推定だと、リッスンしていないポートへのinbound SYN（ポートスキャン等も
            # conntrackの[NEW]として現れる）をoutboundと誤分類し、攻撃元への誤った
            # egress遮断・「リバースシェルの可能性」の誤報につながるため。
            direction = conntrack_directions.get(key)
            if direction is None:
                # psutil由来: 自ホストが待ち受けているポートでなければ Outbound (egress) とみなす
                direction = (
                    "outbound"
                    if laddr_port not in current_listen_ports and laddr_port not in self._prev_listen_ports
                    else "inbound"
                )
            if direction == "outbound":
                self._on_outbound_connection(raddr_ip, raddr_port, laddr_port, conns)
            else:
                self._on_inbound_connection(raddr_ip, raddr_port, laddr_port, conns)
        # 消えた接続はメモリ節約のため追跡対象から外す
        self._handled_established = current_established
        # クールダウンが切れたIPの記録も破棄する（長期稼働での無限成長を防ぐ）
        self._prune_expired_action_times()

    def _prune_expired_action_times(self) -> None:
        now = time.monotonic()
        for table in (self._last_action_time, self._egress_last_action_time):
            expired = [ip for ip, t in table.items() if now - t >= self._block_cooldown]
            for ip in expired:
                del table[ip]
        for key in [k for k, t in self._flow_last_log.items() if now - t >= self._block_cooldown]:
            del self._flow_last_log[key]

    def _on_new_listen_port(
        self,
        port: int,
        conns: list,
        bind_addrs: set[str] | None = None,
        socket_uids: set[int] | None = None,
    ) -> None:
        proc_name = "unknown"
        pid = None
        for c in conns:
            if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port == port and c.pid:
                pid = c.pid
                proc_name = self._safe_proc_name(c.pid)
                break
        owner_uid = self._safe_proc_uid(pid)
        owner_source = "process" if owner_uid is not None else None
        if owner_uid is None:
            owner_uid = self._single_owner(socket_uids)
            owner_source = "socket" if owner_uid is not None else None
        binds = sorted(bind_addrs or ())
        notify = True
        if not self._notify_loopback_listen and self._is_loopback_only(binds):
            # 通知を抑えてよいのは「localhost限定」かつ「root以外の所有者が確認できた」場合だけ。
            # 所有者が不明（短命プロセスで既に消えた等）なら安全側に倒して通知する。
            notify = owner_uid is None or owner_uid == 0
        self._alert.alert(
            event_type="new_listen_port",
            severity="low",
            title="新規リスニングポート検知",
            message=f"ポート {port} が新たに開かれました (プロセス: {proc_name}, PID: {pid})",
            details={
                "port": port,
                "pid": pid,
                "process": proc_name,
                "bind_addrs": binds,
                "owner_uid": owner_uid,
                "owner_source": owner_source,
            },
            notify=notify,
        )

    @staticmethod
    def _is_loopback_only(bind_addrs: list[str]) -> bool:
        """そのポートのLISTENソケットが全てloopbackなら True。

        `0.0.0.0` / `::` は全インターフェースで受けるため loopback ではない。同じポートに
        loopback と外向きが混在する場合も False（外から届く待受が1つでもあれば通知対象）。
        bindアドレスが取れない／解釈できない場合も False（安全側）。
        """
        if not bind_addrs:
            return False
        for raw in bind_addrs:
            try:
                addr = ipaddress.ip_address(normalize_ip(raw))
            except ValueError:
                return False
            if not addr.is_loopback:
                return False
        return True

    def _on_inbound_connection(self, ip: str, remote_port: int, local_port: int, conns: list) -> None:
        if self._is_trusted(ip):
            return

        # 明示的に許可された「送信元IP + ローカルポート」の通信は遮断しない。両方が一致した
        # ときだけで、同じIPからの別ポートの通信などは、この下の従来の検知ポリシーで評価される。
        if self._flows is not None:
            flow = self._flows.match(ip, local_port)
            if flow is not None:
                self._record_authorized_flow(ip, remote_port, local_port, flow)
                return

        now = time.monotonic()
        last = self._last_action_time.get(ip)
        if last is not None and (now - last) < self._block_cooldown:
            return
        self._last_action_time[ip] = now

        pid = None
        proc_name = "unknown"
        for c in conns:
            if c.status == psutil.CONN_ESTABLISHED and c.laddr and c.laddr.port == local_port and c.raddr and c.raddr.ip == ip:
                pid = c.pid
                proc_name = self._safe_proc_name(c.pid)
                break

        blocked = False
        block_error = None
        if self._auto_block:
            try:
                blocked = self._firewall.block_ip(ip, comment="loki-protection:auto-block")
            except FirewallError as exc:
                block_error = str(exc)

        if blocked:
            title = "⚠️ 未知の接続を遮断"
            message = f"IP: {ip} からの接続 (ポート {local_port}) を拒否しました"
            recommended_action = f"正当な接続だった場合は解除: sudo loki-protection unblock {ip}"
        elif self._auto_block:
            title = "⚠️ 未知の接続を検知（遮断失敗）"
            message = f"IP: {ip} からの接続 (ポート {local_port}) を検知しましたが遮断に失敗しました" + (
                f" ({block_error})" if block_error else ""
            )
            recommended_action = f"手動で遮断: sudo loki-protection block {ip}"
        else:
            title = "⚠️ 未知の接続を検知"
            message = f"IP: {ip} からの接続 (ポート {local_port}) を検知しました（自動遮断は無効です）"
            recommended_action = (
                f"怪しい場合は遮断: sudo loki-protection block {ip} "
                f"／ 正当な接続なら今後の誤検知を防ぐため: sudo loki-protection whitelist add {ip}"
            )

        self._alert.alert(
            event_type="unknown_inbound_connection",
            severity="critical",
            title=title,
            message=f"{message}\n→ {recommended_action}",
            details={
                "remote_ip": ip,
                "remote_port": remote_port,
                "local_port": local_port,
                "pid": pid,
                "process": proc_name,
                "blocked": blocked,
                "auto_block_enabled": self._auto_block,
                "recommended_action": recommended_action,
            },
        )

    def _record_authorized_flow(self, ip: str, remote_port: int, local_port: int, flow: Any) -> None:
        # 通知は出さず（severity=info・notify=False）、監査用にクールダウンごとに1件だけ記録する
        key = (normalize_ip(ip), local_port)
        now = time.monotonic()
        last = self._flow_last_log.get(key)
        if last is not None and (now - last) < self._block_cooldown:
            return
        self._flow_last_log[key] = now
        self._alert.alert(
            event_type="authorized_flow_connection",
            severity="info",
            title="許可フローの接続を確認",
            message=f"{key[0]} → ポート {local_port}/tcp は許可フロー（期限内）のため遮断しません",
            details={
                "remote_ip": key[0],
                "remote_port": remote_port,
                "local_port": local_port,
                "flow_id": flow.id,
                "expires_at": flow.expires_at,
            },
            notify=False,
        )

    def _on_outbound_connection(self, ip: str, remote_port: int, local_port: int, conns: list) -> None:
        if not self._egress_enabled:
            return
        if self._is_egress_trusted(ip):
            return

        now = time.monotonic()
        last = self._egress_last_action_time.get(ip)
        if last is not None and (now - last) < self._block_cooldown:
            return
        self._egress_last_action_time[ip] = now

        pid = None
        proc_name = "unknown"
        for c in conns:
            if c.status == psutil.CONN_ESTABLISHED and c.laddr and c.laddr.port == local_port and c.raddr and c.raddr.ip == ip:
                pid = c.pid
                proc_name = self._safe_proc_name(c.pid)
                break

        blocked = False
        block_error = None
        if self._egress_auto_block:
            try:
                blocked = self._firewall.block_out_to(ip, comment="loki-protection:egress-auto-block")
            except FirewallError as exc:
                block_error = str(exc)

        if blocked:
            title = "🚨 出口(egress)通信を遮断"
            message = f"未許可の宛先 {ip}:{remote_port} への外向き接続を遮断しました（リバースシェル/C2の可能性）"
            recommended_action = (
                f"正当な通信だった場合は解除: sudo loki-protection unblock {ip} "
                f"（再発防止に config.json の network.egress.whitelist_ips へ {ip} を追加）"
            )
        elif self._egress_auto_block:
            title = "🚨 出口(egress)通信を検知（遮断失敗）"
            message = f"未許可の宛先 {ip}:{remote_port} への外向き接続を検知しましたが遮断に失敗しました" + (
                f" ({block_error})" if block_error else ""
            )
            recommended_action = f"手動で遮断: sudo loki-protection block {ip}"
        else:
            title = "🚨 出口(egress)通信を検知"
            message = f"未許可の宛先 {ip}:{remote_port} への外向き接続を検知しました（リバースシェル/C2の可能性、自動遮断は無効です）"
            recommended_action = (
                f"不審なら接続元プロセスを終了: sudo kill -9 {pid} 、または遮断: sudo loki-protection block {ip} "
                f"／ 正当な通信（pentestツール等）なら config.json の network.egress.whitelist_ips へ {ip} を追加"
                if pid is not None
                else (
                    f"不審なら遮断: sudo loki-protection block {ip} "
                    f"／ 正当な通信（pentestツール等）なら config.json の network.egress.whitelist_ips へ {ip} を追加"
                )
            )

        self._alert.alert(
            event_type="unknown_outbound_connection",
            severity="critical",
            title=title,
            message=f"{message}\n→ {recommended_action}",
            details={
                "remote_ip": ip,
                "remote_port": remote_port,
                "local_port": local_port,
                "pid": pid,
                "process": proc_name,
                "blocked": blocked,
                "auto_block_enabled": self._egress_auto_block,
                "recommended_action": recommended_action,
            },
            notify=self._egress_notify,
        )

    @staticmethod
    def _safe_proc_uid(pid: int | None) -> int | None:
        """プロセスの実UID。pidが無い／既に消えた／権限不足なら None（呼び出し側は不明として扱う）。"""
        if not pid:
            return None
        try:
            return psutil.Process(pid).uids().real
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

    @staticmethod
    def _read_listen_socket_uids() -> dict[int, set[int]]:
        """カーネルのソケット一覧から、待受ポートごとの所有者UIDを得る。読めなければ空。"""
        uids: dict[int, set[int]] = {}
        for path in _PROC_NET_TCP_FILES:
            try:
                with open(path, encoding="ascii") as table:
                    next(table, None)  # 見出し
                    for line in table:
                        fields = line.split()
                        # 1=ローカルのアドレス:ポート（16進）、3=状態（0A=LISTEN）、7=uid
                        if fields[3] != "0A":
                            break  # カーネルは待受を先に並べる。後続の大量のTIME_WAIT等は読まない
                        uids.setdefault(int(fields[1].rsplit(":", 1)[1], 16), set()).add(int(fields[7]))
            except FileNotFoundError:
                continue  # IPv6が無効な環境では tcp6 が無い
            except (OSError, ValueError, IndexError):
                return {}
        return uids

    @staticmethod
    def _single_owner(uids: set[int] | None) -> int | None:
        """rootのソケットが1つでもあれば0。居ない・複数の所有者がいる場合は None（不明）。"""
        if not uids:
            return None
        if 0 in uids:
            return 0
        return next(iter(uids)) if len(uids) == 1 else None

    @staticmethod
    def _safe_proc_name(pid: int | None) -> str:
        if not pid:
            return "unknown"
        try:
            return psutil.Process(pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return "unknown"
