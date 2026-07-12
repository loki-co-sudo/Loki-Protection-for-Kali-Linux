"""T2-1/T2-2: Default-deny inbound/egress ファイアウォールの適用（いずれもopt-in）。

reactive（検知してから遮断）から preventive（そもそも許可したものしか通さない）への
転換。有効化時、事前に許可した送信元/宛先以外の新規inbound/outbound接続をUFWで
拒否するベースラインを適用する。

inbound(T2-1)とegress(T2-2)は同じUFW設定ファイル（/etc/ufw/user.rules等）を
共有するため、1つのコントローラで両方をまとめて管理する。片方ずつ独立した
バックアップ/復元を行うと、後から適用した側が「既に変更済みのファイル」を
バックアップとして保存してしまい、先に適用した側の原状復帰が壊れるため。

セルフロックアウト対策を最優先とする:
- UFWが有効化(enable)されていない環境では適用しない（適用しても何も強制されず、
  「保護されていると誤認する」方が危険なため）。
- 許可対象が1件も無い状態では、該当方向（inbound/egress）の適用を行わない。
- 適用前のUFW設定ファイルを必ずバックアップし、停止時に原状復帰する。
- プロセスが再起動された場合でも、ディスク上のマーカーファイルにより
  「既に適用済み」を検出し、良好なバックアップを不用意に上書きしない
  （config変更を反映するには一度 `restore-firewall` してから再起動すること）。
"""

from __future__ import annotations

import ipaddress
import json
import logging
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from .firewall import FirewallController, FirewallError

_DEFAULT_BACKUP_DIR = Path("/etc/loki-protection/default-deny-backup")
_DEFAULT_UFW_FILES = [
    Path("/etc/ufw/user.rules"),
    Path("/etc/ufw/user6.rules"),
    Path("/etc/default/ufw"),
]
_MARKER_FILENAME = ".applied.json"


class DefaultDenyController:
    def __init__(
        self,
        firewall: FirewallController,
        config: dict[str, Any],
        logger: logging.Logger | None = None,
        dry_run: bool = False,
        backup_dir: str | Path | None = None,
        ufw_files: list[Path] | None = None,
    ) -> None:
        self._firewall = firewall
        self._cfg = config.get("network", {})
        self._egress_cfg = self._cfg.get("egress", {})
        self._logger = logger
        self._dry_run = dry_run
        self._inbound_enabled = bool(self._cfg.get("default_deny_inbound", False))
        self._egress_enabled = bool(self._egress_cfg.get("default_deny_egress", False))
        self._backup_dir = Path(backup_dir) if backup_dir is not None else _DEFAULT_BACKUP_DIR
        self._ufw_files = ufw_files if ufw_files is not None else list(_DEFAULT_UFW_FILES)
        self._applied = False

    def is_enabled(self) -> bool:
        return self._inbound_enabled or self._egress_enabled

    def enabled_directions(self) -> list[str]:
        """有効化されている方向を返す（ログ/アラートの表示用）。"""
        directions = []
        if self._inbound_enabled:
            directions.append("inbound")
        if self._egress_enabled:
            directions.append("egress")
        return directions

    def collect_inbound_allow_ips(self) -> set[str]:
        """inbound許可対象（whitelist_ips・trusted_networks・起動時アクティブSSHセッション元）。"""
        ips: set[str] = set()
        ips.update(self._cfg.get("whitelist_ips", []))
        ips.update(self._cfg.get("trusted_networks", []))
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status == psutil.CONN_ESTABLISHED and conn.laddr and conn.raddr and conn.laddr.port == 22:
                    ips.add(conn.raddr.ip)
        except (psutil.AccessDenied, PermissionError):
            pass
        return self._filter_valid_networks(ips, "inbound許可リスト")

    def collect_egress_allow_ips(self) -> set[str]:
        """egress許可対象（egress.whitelist_ips・whitelist_ips・trusted_networks）。

        NetworkMonitorのegress検知(_is_egress_trusted)と同じ信頼範囲に合わせている。
        """
        ips: set[str] = set()
        ips.update(self._egress_cfg.get("whitelist_ips", []))
        ips.update(self._cfg.get("whitelist_ips", []))
        ips.update(self._cfg.get("trusted_networks", []))
        return self._filter_valid_networks(ips, "egress許可リスト")

    def _filter_valid_networks(self, entries: set[str], context: str) -> set[str]:
        """IP/CIDRとして不正な設定エントリを警告付きでスキップする。

        NetworkMonitor._build_networks() と同じく黙って除外する方針。ここで弾かずに
        firewall.allow_from() へ渡すと FirewallError がデーモン起動処理まで伝播し、
        systemdのRestart=alwaysによる再起動ループを引き起こす。
        """
        valid: set[str] = set()
        for entry in entries:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError:
                if self._logger:
                    self._logger.warning(
                        f"{context} に不正なIP/CIDRエントリがあるため無視します: {entry!r}"
                        "（許可したい場合はIPアドレスまたはCIDR表記で指定してください）"
                    )
                continue
            valid.add(entry)
        return valid

    def preview(self, inbound_ips: set[str] | None = None, egress_ips: set[str] | None = None) -> list[str]:
        """--dry-run 用: 適用予定のufwコマンド一覧を返す（実行しない）。"""
        cmds: list[str] = []
        if self._inbound_enabled:
            inbound_ips = inbound_ips if inbound_ips is not None else self.collect_inbound_allow_ips()
            cmds += [
                f"ufw allow from {ip} to any comment loki-protection:default-deny-allow"
                for ip in sorted(inbound_ips)
            ]
            cmds.append("ufw default deny incoming")
        if self._egress_enabled:
            egress_ips = egress_ips if egress_ips is not None else self.collect_egress_allow_ips()
            cmds += [
                f"ufw allow out to {ip} comment loki-protection:default-deny-egress-allow"
                for ip in sorted(egress_ips)
            ]
            cmds.append("ufw default deny outgoing")
        return cmds

    def apply(self) -> bool:
        """有効化されている方向(inbound/egress)のdefault-denyを適用する。

        適用できた（または既に適用済み）場合True。どちらも無効ならFalse。
        """
        if not self.is_enabled():
            return False

        if self._marker_path().exists():
            # プロセス再起動などで既に適用済みの場合、再バックアップすると
            # 良好な原状復帰用スナップショットを上書きしてしまうため何もしない
            self._applied = True
            if self._logger:
                self._logger.info(
                    "default-deny (inbound/egress) は既に適用済みです（前回のバックアップを維持し、再適用しません）。"
                )
            return True

        if not self._firewall.is_active():
            if self._logger:
                self._logger.warning(
                    "UFWが有効化されていないため default-deny (inbound/egress) を適用しませんでした"
                    "（適用しても実際には何も強制されないため）。先に `sudo ufw enable` を実行してください。"
                )
            return False

        inbound_ips = self.collect_inbound_allow_ips() if self._inbound_enabled else set()
        if self._inbound_enabled and not inbound_ips:
            if self._logger:
                self._logger.warning(
                    "許可IPが1件もないため、セルフロックアウト防止のため default_deny_inbound の適用を"
                    "中止しました。whitelist_ips を設定するか、SSH接続済みの状態で起動してください。"
                )
            return False

        egress_ips = self.collect_egress_allow_ips() if self._egress_enabled else set()
        if self._egress_enabled and not egress_ips:
            if self._logger:
                self._logger.warning(
                    "許可宛先が1件もないため default_deny_egress の適用を中止しました。"
                    "network.egress.whitelist_ips 等に到達先（DNSサーバ・pentestターゲット等）を設定してください。"
                )
            return False

        if self._dry_run:
            if self._logger:
                self._logger.info(
                    "[dry-run] default-deny 適用予定のコマンド:\n"
                    + "\n".join(self.preview(inbound_ips, egress_ips))
                )
            return True

        if not self._backup_current_rules():
            # バックアップ無しで適用すると、失敗時・停止時に原状復帰できない
            # （マーカーも書けない可能性が高く、default-denyが恒久残留する）ため中止する
            if self._logger:
                self._logger.warning(
                    "UFW設定のバックアップに失敗したため、default-deny の適用を中止しました"
                    "（原状復帰できなくなるのを防ぐため）。"
                )
            return False

        ok = True
        try:
            if self._inbound_enabled:
                for ip in sorted(inbound_ips):
                    ok = self._firewall.allow_from(ip, comment="loki-protection:default-deny-allow") and ok
                ok = self._firewall.set_default_deny_incoming(True) and ok
            if self._egress_enabled:
                for ip in sorted(egress_ips):
                    ok = self._firewall.allow_out_to(ip, comment="loki-protection:default-deny-egress-allow") and ok
                ok = self._firewall.set_default_deny_outgoing(True) and ok
        except FirewallError as exc:
            # 許可対象は事前に検証済みだが、万一の例外でもデーモンを落とさずロールバックに回す
            if self._logger:
                self._logger.warning(f"default-deny のルール適用中にエラー: {exc}")
            ok = False

        if not ok:
            if self._logger:
                self._logger.warning("default-deny の適用中にエラーが発生しました。ロールバックします。")
            self._restore_backup()
            return False

        self._write_marker(inbound_ips, egress_ips)
        self._applied = True
        if self._logger:
            self._logger.info(
                f"default-deny を適用しました"
                f"（inbound許可: {sorted(inbound_ips) if self._inbound_enabled else '未適用'}, "
                f"egress許可: {sorted(egress_ips) if self._egress_enabled else '未適用'}）"
            )
        return True

    def restore(self) -> bool:
        """適用前の状態へ復元する。マーカーが無ければ何もしない（未適用/復元済み）。

        復元(ファイルコピー+ufw reload)が失敗した場合はマーカーを削除しない。
        マーカーは「手動復旧(restore-firewall)がまだ必要」であることを示す
        再試行可能なトークンであり、失敗を「復元済み」と偽って消してしまうと
        default-denyが適用されたままロックアウトから復旧する手段を失う。
        """
        if not self._marker_path().exists():
            return False
        if not self._restore_backup():
            if self._logger:
                self._logger.warning(
                    "default-deny の復元に失敗しました。`loki-protection restore-firewall` で再試行してください。"
                )
            return False
        self._marker_path().unlink(missing_ok=True)
        self._applied = False
        if self._logger:
            self._logger.info("default-deny を適用前の状態へ復元しました。")
        return True

    def _marker_path(self) -> Path:
        return self._backup_dir / _MARKER_FILENAME

    def _backup_current_rules(self) -> bool:
        try:
            self._backup_dir.mkdir(parents=True, exist_ok=True)
            for src in self._ufw_files:
                if src.exists():
                    shutil.copy2(src, self._backup_dir / src.name)
        except OSError as exc:
            if self._logger:
                self._logger.warning(f"UFW設定のバックアップに失敗しました: {exc}")
            return False
        return True

    def _restore_backup(self) -> bool:
        try:
            for src in self._ufw_files:
                backup = self._backup_dir / src.name
                if backup.exists():
                    shutil.copy2(backup, src)
        except OSError as exc:
            if self._logger:
                self._logger.warning(f"UFW設定の復元に失敗しました: {exc}")
            return False
        return bool(self._firewall.reload())

    def _write_marker(self, inbound_ips: set[str], egress_ips: set[str]) -> None:
        try:
            self._backup_dir.mkdir(parents=True, exist_ok=True)
            self._marker_path().write_text(
                json.dumps(
                    {
                        "applied_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
                        "inbound_enabled": self._inbound_enabled,
                        "inbound_allow_ips": sorted(inbound_ips),
                        "egress_enabled": self._egress_enabled,
                        "egress_allow_ips": sorted(egress_ips),
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
        except OSError as exc:
            if self._logger:
                self._logger.warning(f"default-deny のマーカーファイル書き込みに失敗しました: {exc}")
