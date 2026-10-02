"""UFW (Uncomplicated Firewall) と連携し、不正なIPを遮断/解除するコントローラー。"""

from __future__ import annotations

import ipaddress
import logging
import os
import shutil
import subprocess


class FirewallError(Exception):
    pass


class FirewallController:
    """UFW を操作して IP アドレスのブロック/アンブロックを行う。

    dry_run=True の場合、実際にはコマンドを実行せずログ記録のみ行う
    （root権限が無い環境でのテスト・検証用）。
    """

    def __init__(self, logger: logging.Logger | None = None, dry_run: bool = False) -> None:
        self._logger = logger
        self._dry_run = dry_run
        self._ufw_path = shutil.which("ufw")

    def is_available(self) -> bool:
        return self._ufw_path is not None

    def block_ip(self, ip: str, comment: str = "loki-protection") -> bool:
        """指定IPからの通信を最優先ルールで拒否する。成功したら True。

        IPアドレスとして不正な文字列は ipaddress.ip_address() の検証で弾かれ、
        シェルインジェクションの余地なく subprocess にリスト引数として渡される。
        """
        validated = self._validate_ip(ip)
        cmd = self._build_cmd(["insert", "1", "deny", "from", validated, "to", "any", "comment", comment])
        if self._run(cmd):
            return True
        # ufwは既存ルールが0件だと `insert 1` を "Invalid position" で拒否する
        # （enable直後のルール未追加環境で自動遮断が全滅するのを防ぐフォールバック）
        return self._run_append_fallback(["deny", "from", validated, "to", "any", "comment", comment])

    def unblock_ip(self, ip: str) -> bool:
        """指定IPに対する deny ルールを削除する。"""
        validated = self._validate_ip(ip)
        cmd = self._build_cmd(["delete", "deny", "from", validated, "to", "any"])
        return self._run(cmd)

    def block_out_to(self, ip: str, comment: str = "loki-protection") -> bool:
        """指定IP宛の通信を最優先ルールで拒否する（egress/outbound遮断用）。

        block_ip() は inbound方向（`from <ip> to any`）のルールを作るため、
        自ホストから外部への outbound 接続（リバースシェル/C2ビーコン等）は
        遮断できない。egressを実際に遮断するには out方向のルールが必要。
        """
        validated = self._validate_ip(ip)
        cmd = self._build_cmd(["insert", "1", "deny", "out", "to", validated, "comment", comment])
        if self._run(cmd):
            return True
        # block_ip()と同じ理由のフォールバック（ルール0件では insert 1 が使えない）
        return self._run_append_fallback(["deny", "out", "to", validated, "comment", comment])

    def unblock_out_to(self, ip: str) -> bool:
        """指定IP宛の deny outルールを削除する。"""
        validated = self._validate_ip(ip)
        cmd = self._build_cmd(["delete", "deny", "out", "to", validated])
        return self._run(cmd)

    def allow_from(self, ip_or_cidr: str, comment: str = "loki-protection") -> bool:
        """指定IP/CIDRからの通信を許可する（default-deny適用時のホワイトリスト用）。"""
        validated = self._validate_ip_or_network(ip_or_cidr)
        cmd = self._build_cmd(["allow", "from", validated, "to", "any", "comment", comment])
        return self._run(cmd)

    def allow_flow(self, src: str, port: int, comment: str) -> bool:
        """許可フロー用: 単一の送信元IPから自ホストの単一TCPポートへのinboundだけを許可する。

        `allow_from()` と違い、ポートとプロトコルを必ず限定する（送信元IP全体の許可にはしない）。
        """
        validated = self._validate_ip(src)
        cmd = self._build_cmd(
            ["allow", "in", "proto", "tcp", "from", validated, "to", "any", "port", str(self._validate_port(port)),
             "comment", comment]
        )
        return self._run(cmd)

    def delete_flow(self, src: str, port: int) -> bool:
        """許可フローのALLOWルールを削除する。ルールが既に無い場合もufwは正常終了する（冪等）。"""
        validated = self._validate_ip(src)
        cmd = self._build_cmd(
            ["delete", "allow", "in", "proto", "tcp", "from", validated, "to", "any", "port",
             str(self._validate_port(port))]
        )
        return self._run(cmd)

    def list_rules(self) -> list[str] | None:
        """`ufw status` の行を返す（読み取り専用）。取得できなければ None。

        dry_run では何も実行せず None を返す（`--dry-run` はUFWに一切触れない約束のため。
        is_active() と違い、これは起動時の回収・テストから呼ばれるため）。
        """
        if self._ufw_path is None or self._dry_run:
            return None
        # `numbered` が必須: 通常の `ufw status` は incoming ルールの方向(IN)を省略して
        # `ALLOW` とだけ表示する（ufw/backend_iptables.py の get_status。numbered/verbose の
        # ときだけ `ALLOW IN`）。許可フローの孤児回収・遮断ルール警告のパーサは numbered 形式
        # （実機の出力で確認済み）を前提にしている。
        cmd = [self._ufw_path, "status", "numbered"]
        if os.geteuid() != 0:
            cmd = ["sudo", *cmd]
        try:
            result = subprocess.run(cmd, check=False, timeout=10, capture_output=True, text=True)
        except (subprocess.TimeoutExpired, OSError):
            return None
        if result.returncode != 0:
            return None
        return result.stdout.splitlines()

    def set_default_deny_incoming(self, deny: bool) -> bool:
        """UFWのデフォルトinboundポリシーを変更する（deny=Trueでdefault-deny incoming）。"""
        policy = "deny" if deny else "allow"
        cmd = self._build_cmd(["default", policy, "incoming"])
        return self._run(cmd)

    def allow_out_to(self, ip_or_cidr: str, comment: str = "loki-protection") -> bool:
        """指定IP/CIDR宛の通信を許可する（default-deny-egress適用時のホワイトリスト用）。"""
        validated = self._validate_ip_or_network(ip_or_cidr)
        cmd = self._build_cmd(["allow", "out", "to", validated, "comment", comment])
        return self._run(cmd)

    def set_default_deny_outgoing(self, deny: bool) -> bool:
        """UFWのデフォルトoutboundポリシーを変更する（deny=Trueでdefault-deny outgoing）。"""
        policy = "deny" if deny else "allow"
        cmd = self._build_cmd(["default", policy, "outgoing"])
        return self._run(cmd)

    def reload(self) -> bool:
        """UFWにルールファイルの変更を再読込させる。"""
        cmd = self._build_cmd(["reload"])
        return self._run(cmd)

    def is_active(self) -> bool:
        """UFWが有効化(enable)されているかを確認する（読み取り専用、dry_runでも実行する）。

        UFW未インストール・状態取得失敗の場合は安全側でFalseを返す。
        """
        if self._ufw_path is None:
            return False
        cmd = [self._ufw_path, "status"]
        if os.geteuid() != 0:
            cmd = ["sudo", *cmd]
        try:
            result = subprocess.run(cmd, check=False, timeout=10, capture_output=True, text=True)
        except (subprocess.TimeoutExpired, OSError):
            return False
        if result.returncode != 0:
            return False
        return result.stdout.strip().lower().startswith("status: active")

    def _validate_ip_or_network(self, value: str) -> str:
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError as exc:
            raise FirewallError(f"不正なIP/CIDRです: {value!r}") from exc

    @staticmethod
    def _validate_port(port: int) -> int:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise FirewallError(f"不正なポートです: {port!r}")
        return port

    def _validate_ip(self, ip: str) -> str:
        try:
            return str(ipaddress.ip_address(ip))
        except ValueError as exc:
            raise FirewallError(f"不正なIPアドレスです: {ip!r}") from exc

    def _build_cmd(self, args: list[str]) -> list[str]:
        if self._ufw_path is None and not self._dry_run:
            raise FirewallError("ufw コマンドが見つかりません。インストールされているか確認してください。")
        base = [self._ufw_path or "ufw", *args]
        if os.geteuid() != 0:
            return ["sudo", *base]
        return base

    def _run_append_fallback(self, args: list[str]) -> bool:
        self._log_info("ufw insert 1 が失敗したため、末尾追加のdenyルールで再試行します。")
        return self._run(self._build_cmd(args))

    def _run(self, cmd: list[str]) -> bool:
        if self._dry_run:
            self._log_info(f"[dry-run] コマンドを実行せずスキップ: {' '.join(cmd)}")
            return True
        try:
            result = subprocess.run(cmd, check=False, timeout=10, capture_output=True, text=True)
            if result.returncode != 0:
                self._log_warning(f"ufw コマンドが失敗しました: {' '.join(cmd)} -> {result.stderr.strip()}")
                return False
            return True
        except (subprocess.TimeoutExpired, OSError) as exc:
            self._log_warning(f"ufw コマンドの実行中にエラー: {exc}")
            return False

    def _log_info(self, msg: str) -> None:
        if self._logger:
            self._logger.info(msg)

    def _log_warning(self, msg: str) -> None:
        if self._logger:
            self._logger.warning(msg)
