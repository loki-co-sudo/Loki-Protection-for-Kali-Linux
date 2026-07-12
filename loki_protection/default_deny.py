"""T2-1: Default-deny inbound ファイアウォールの適用（opt-in）。

reactive（検知してから遮断）から preventive（そもそも許可したものしか通さない）への
転換。有効化時、事前に許可した送信元（whitelist_ips・trusted_networks・起動時点で
アクティブなSSHセッション元）以外からの新規inbound接続をUFWで拒否するベースラインを
適用する。

セルフロックアウト対策を最優先とする:
- UFWが有効化(enable)されていない環境では適用しない（適用しても何も強制されず、
  「保護されていると誤認する」方が危険なため）。
- 許可IPが1件も無い状態では適用しない。
- 適用前のUFW設定ファイルを必ずバックアップし、停止時に原状復帰する。
- プロセスが再起動された場合でも、ディスク上のマーカーファイルにより
  「既に適用済み」を検出し、良好なバックアップを不用意に上書きしない。
"""

from __future__ import annotations

import json
import logging
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from .firewall import FirewallController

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
        self._logger = logger
        self._dry_run = dry_run
        self._enabled = bool(self._cfg.get("default_deny_inbound", False))
        self._backup_dir = Path(backup_dir) if backup_dir is not None else _DEFAULT_BACKUP_DIR
        self._ufw_files = ufw_files if ufw_files is not None else list(_DEFAULT_UFW_FILES)
        self._applied = False

    def is_enabled(self) -> bool:
        return self._enabled

    def collect_allow_ips(self) -> set[str]:
        """許可対象（whitelist_ips・trusted_networks・起動時点のアクティブSSHセッション元）を集める。"""
        ips: set[str] = set()
        ips.update(self._cfg.get("whitelist_ips", []))
        ips.update(self._cfg.get("trusted_networks", []))
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status == psutil.CONN_ESTABLISHED and conn.laddr and conn.raddr and conn.laddr.port == 22:
                    ips.add(conn.raddr.ip)
        except (psutil.AccessDenied, PermissionError):
            pass
        return ips

    def preview(self, allow_ips: set[str] | None = None) -> list[str]:
        """--dry-run 用: 適用予定のufwコマンド一覧を返す（実行しない）。"""
        allow_ips = allow_ips if allow_ips is not None else self.collect_allow_ips()
        cmds = [f"ufw allow from {ip} to any comment loki-protection:default-deny-allow" for ip in sorted(allow_ips)]
        cmds.append("ufw default deny incoming")
        return cmds

    def apply(self) -> bool:
        """default-deny inboundを適用する。適用できた（または既に適用済み）場合True。"""
        if not self._enabled:
            return False

        if self._marker_path().exists():
            # プロセス再起動などで既に適用済みの場合、再バックアップすると
            # 良好な原状復帰用スナップショットを上書きしてしまうため何もしない
            self._applied = True
            if self._logger:
                self._logger.info(
                    "default_deny_inbound は既に適用済みです（前回のバックアップを維持し、再適用しません）。"
                )
            return True

        if not self._firewall.is_active():
            if self._logger:
                self._logger.warning(
                    "UFWが有効化されていないため default_deny_inbound を適用しませんでした"
                    "（適用しても実際には何も強制されないため）。先に `sudo ufw enable` を実行してください。"
                )
            return False

        allow_ips = self.collect_allow_ips()
        if not allow_ips:
            if self._logger:
                self._logger.warning(
                    "許可IPが1件もないため、セルフロックアウト防止のため default_deny_inbound の適用を"
                    "中止しました。whitelist_ips を設定するか、SSH接続済みの状態で起動してください。"
                )
            return False

        if self._dry_run:
            if self._logger:
                self._logger.info(
                    "[dry-run] default_deny_inbound 適用予定のコマンド:\n" + "\n".join(self.preview(allow_ips))
                )
            return True

        self._backup_current_rules()
        ok = True
        for ip in sorted(allow_ips):
            ok = self._firewall.allow_from(ip, comment="loki-protection:default-deny-allow") and ok
        ok = self._firewall.set_default_deny_incoming(True) and ok

        if not ok:
            if self._logger:
                self._logger.warning("default_deny_inbound の適用中にエラーが発生しました。ロールバックします。")
            self._restore_backup()
            return False

        self._write_marker(allow_ips)
        self._applied = True
        if self._logger:
            self._logger.info(f"default_deny_inbound を適用しました（許可IP: {sorted(allow_ips)}）")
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
                    "default_deny_inbound の復元に失敗しました。`loki-protection restore-firewall` で再試行してください。"
                )
            return False
        self._marker_path().unlink(missing_ok=True)
        self._applied = False
        if self._logger:
            self._logger.info("default_deny_inbound を適用前の状態へ復元しました。")
        return True

    def _marker_path(self) -> Path:
        return self._backup_dir / _MARKER_FILENAME

    def _backup_current_rules(self) -> None:
        try:
            self._backup_dir.mkdir(parents=True, exist_ok=True)
            for src in self._ufw_files:
                if src.exists():
                    shutil.copy2(src, self._backup_dir / src.name)
        except OSError as exc:
            if self._logger:
                self._logger.warning(f"UFW設定のバックアップに失敗しました: {exc}")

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

    def _write_marker(self, allow_ips: set[str]) -> None:
        try:
            self._backup_dir.mkdir(parents=True, exist_ok=True)
            self._marker_path().write_text(
                json.dumps(
                    {
                        "applied_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
                        "allow_ips": sorted(allow_ips),
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
        except OSError as exc:
            if self._logger:
                self._logger.warning(f"default_deny_inbound のマーカーファイル書き込みに失敗しました: {exc}")
