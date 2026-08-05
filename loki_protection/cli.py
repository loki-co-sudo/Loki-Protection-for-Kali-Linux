"""Loki Protection CLI エントリポイント。"""

from __future__ import annotations

import argparse
import ipaddress
import os
import subprocess
import sys
from pathlib import Path

from . import __version__
from .config import DEFAULT_CONFIG_PATH, init_default_config, load_config, save_config
from .daemon import LokiProtectionDaemon
from .firewall import FirewallController, FirewallError

_SYSTEMD_UNIT_NAME = "loki-protection.service"
_PACKAGE_ROOT = Path(__file__).resolve().parent.parent


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="loki-protection", description="Loki Protection for Kali Linux")
    parser.add_argument("--version", action="version", version=f"loki-protection {__version__}")
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="設定ファイルのパス")

    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="デーモンをフォアグラウンドで起動する")
    p_run.add_argument("--dry-run", action="store_true", help="UFWコマンドを実行せずログのみ出力する")

    sub.add_parser("init-config", help="デフォルト設定ファイルを作成する")

    sub.add_parser("status", help="デーモンの稼働状況を表示する")

    p_block = sub.add_parser("block", help="指定IPを即座にUFWで遮断する")
    p_block.add_argument("ip")
    p_block.add_argument("--dry-run", action="store_true")

    p_unblock = sub.add_parser("unblock", help="指定IPの遮断を解除する")
    p_unblock.add_argument("ip")
    p_unblock.add_argument("--dry-run", action="store_true")

    p_wl = sub.add_parser("whitelist", help="ホワイトリストIPを管理する")
    wl_sub = p_wl.add_subparsers(dest="wl_command", required=True)
    p_wl_add = wl_sub.add_parser("add")
    p_wl_add.add_argument("ip")
    p_wl_rm = wl_sub.add_parser("remove")
    p_wl_rm.add_argument("ip")
    wl_sub.add_parser("list")

    sub.add_parser("test-notify", help="デスクトップ通知の動作確認を行う")

    sub.add_parser("install-service", help="systemdサービスとして登録する（要root）")
    sub.add_parser("uninstall-service", help="systemdサービス登録を解除する（要root）")

    sub.add_parser(
        "restore-firewall",
        help="default-deny (inbound/egress) 適用中の異常終了からの手動復旧（UFW設定をバックアップから復元）",
    )

    sub.add_parser(
        "unlock-files",
        help="immutable保護(protection_mode: immutable)適用中の異常終了からの手動復旧（chattr -iを解除）",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "init-config":
            return _cmd_init_config(args)
        if args.command == "run":
            return _cmd_run(args)
        if args.command == "status":
            return _cmd_status(args)
        if args.command == "block":
            return _cmd_block(args)
        if args.command == "unblock":
            return _cmd_unblock(args)
        if args.command == "whitelist":
            return _cmd_whitelist(args)
        if args.command == "test-notify":
            return _cmd_test_notify(args)
        if args.command == "install-service":
            return _cmd_install_service(args)
        if args.command == "uninstall-service":
            return _cmd_uninstall_service(args)
        if args.command == "restore-firewall":
            return _cmd_restore_firewall(args)
        if args.command == "unlock-files":
            return _cmd_unlock_files(args)
    except ValueError as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 1


def _cmd_init_config(args: argparse.Namespace) -> int:
    path = init_default_config(args.config)
    print(f"設定ファイルを作成しました: {path}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    daemon = LokiProtectionDaemon(config, dry_run=args.dry_run, config_path=args.config)
    daemon.start(foreground=True)
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    pid_path = Path(config.get("pid_file", "/run/loki-protection.pid"))
    if not pid_path.exists():
        print("Loki Protection は停止しています（PIDファイルが見つかりません）")
        return 1

    try:
        pid_text = pid_path.read_text(encoding="utf-8").strip()
    except PermissionError:
        print("Loki Protection は稼働中の可能性があります（権限不足のためPIDファイルを読み取れません。sudoで再実行してください）")
        return 0

    try:
        pid = int(pid_text)
    except ValueError:
        print(f"PIDファイルの内容が不正です: {pid_text}")
        return 1

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        print(f"Loki Protection は停止しています（PID {pid} は存在しません。PIDファイルが残留しています）")
        return 1
    except PermissionError:
        print(f"Loki Protection は稼働中です (PID {pid})")
        return 0

    print(f"Loki Protection は稼働中です (PID {pid})")
    return 0


def _cmd_block(args: argparse.Namespace) -> int:
    fw = FirewallController(dry_run=args.dry_run)
    try:
        ok = fw.block_ip(args.ip, comment="loki-protection:manual")
    except FirewallError as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 1
    print(f"{args.ip} を遮断しました" if ok else f"{args.ip} の遮断に失敗しました")
    return 0 if ok else 1


def _cmd_unblock(args: argparse.Namespace) -> int:
    fw = FirewallController(dry_run=args.dry_run)
    try:
        # inbound(block_ip)・egress(block_out_to)どちらで遮断されたIPかを利用者が
        # 意識しなくて済むよう、両方向のルール削除を試みる（存在しない方は無害に失敗する）。
        inbound_ok = fw.unblock_ip(args.ip)
        egress_ok = fw.unblock_out_to(args.ip)
    except FirewallError as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 1
    ok = inbound_ok or egress_ok
    print(f"{args.ip} の遮断を解除しました" if ok else f"{args.ip} の解除に失敗しました")
    return 0 if ok else 1


def _cmd_whitelist(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    whitelist: list[str] = config.setdefault("network", {}).setdefault("whitelist_ips", [])

    if args.wl_command == "list":
        if not whitelist:
            print("ホワイトリストは空です")
        for ip in whitelist:
            print(ip)
        return 0

    if args.wl_command == "add":
        try:
            ipaddress.ip_network(args.ip, strict=False)
        except ValueError as exc:
            raise ValueError(f"不正なIP/CIDRです: {args.ip}") from exc
        if args.ip not in whitelist:
            whitelist.append(args.ip)
            save_config(args.config, config)
            _print_config_change_note()
        print(f"{args.ip} をホワイトリストに追加しました")
        return 0

    if args.wl_command == "remove":
        if args.ip in whitelist:
            whitelist.remove(args.ip)
            save_config(args.config, config)
            _print_config_change_note()
            print(f"{args.ip} をホワイトリストから削除しました")
        else:
            print(f"{args.ip} はホワイトリストにありません")
        return 0

    return 1


def _print_config_change_note() -> None:
    """設定ファイルをCLIが書き換えた際の注意（反映タイミングと改ざん検知アラート）。"""
    print(
        "注意: 変更を稼働中のデーモンへ反映するには再起動が必要です"
        "（例: sudo systemctl restart loki-protection）。\n"
        "また、デーモン稼働中は設定ファイル自体が改ざん検知の監視対象のため、"
        "この正当な変更に対しても「重要ファイルの変更を検知」アラートが1件発報されます。"
    )


def _cmd_test_notify(args: argparse.Namespace) -> int:
    from .alerting import AlertManager
    from .logging_utils import setup_event_logger

    config = load_config(args.config)
    logger = setup_event_logger(
        config.get("log_path", "/var/log/loki-protection.log"),
        group_readable_group=config.get("log_group_readable_group"),
    )
    alert = AlertManager(logger, notification_enabled=True)
    alert.alert(
        event_type="test_notify",
        severity="critical",
        title="Loki Protection テスト通知",
        message="この通知が表示されれば、デスクトップ通知は正常に動作しています。",
    )
    print("テスト通知を送信しました（ログも確認してください）")
    return 0


def _cmd_install_service(args: argparse.Namespace) -> int:
    if os.geteuid() != 0:
        print("root権限で実行してください（例: sudo loki-protection install-service）", file=sys.stderr)
        return 1

    init_default_config(args.config)

    unit_src = _PACKAGE_ROOT / "systemd" / _SYSTEMD_UNIT_NAME
    unit_dst = Path("/etc/systemd/system") / _SYSTEMD_UNIT_NAME
    if not unit_src.exists():
        print(f"systemdユニットファイルが見つかりません: {unit_src}", file=sys.stderr)
        return 1

    unit_dst.write_text(unit_src.read_text(encoding="utf-8"), encoding="utf-8")

    subprocess.run(["systemctl", "daemon-reload"], check=False)
    subprocess.run(["systemctl", "enable", _SYSTEMD_UNIT_NAME], check=False)
    print(f"{_SYSTEMD_UNIT_NAME} を登録しました。起動するには: sudo systemctl start {_SYSTEMD_UNIT_NAME}")
    return 0


def _cmd_uninstall_service(args: argparse.Namespace) -> int:
    if os.geteuid() != 0:
        print("root権限で実行してください（例: sudo loki-protection uninstall-service）", file=sys.stderr)
        return 1

    subprocess.run(["systemctl", "stop", _SYSTEMD_UNIT_NAME], check=False)
    subprocess.run(["systemctl", "disable", _SYSTEMD_UNIT_NAME], check=False)
    unit_dst = Path("/etc/systemd/system") / _SYSTEMD_UNIT_NAME
    unit_dst.unlink(missing_ok=True)
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    print(f"{_SYSTEMD_UNIT_NAME} の登録を解除しました")
    return 0


def _cmd_restore_firewall(args: argparse.Namespace) -> int:
    from .default_deny import DefaultDenyController

    if os.geteuid() != 0:
        print("root権限で実行してください（例: sudo loki-protection restore-firewall）", file=sys.stderr)
        return 1

    config = load_config(args.config)
    fw = FirewallController(dry_run=False)
    controller = DefaultDenyController(fw, config)
    if controller.restore():
        print("default-deny (inbound/egress) のUFW設定をバックアップから復元しました。")
        return 0
    print("復元対象がありません（default-deny は未適用か、既に復元済みです）。")
    return 1


def _cmd_unlock_files(args: argparse.Namespace) -> int:
    from .file_protection import ImmutableProtector

    if os.geteuid() != 0:
        print("root権限で実行してください（例: sudo loki-protection unlock-files）", file=sys.stderr)
        return 1

    protector = ImmutableProtector([])
    if protector.remove():
        print("immutable保護(chattr +i)を解除しました。")
        return 0
    print("解除対象がありません（protection_mode: immutable は未適用か、既に解除済みです）。")
    return 1


if __name__ == "__main__":
    sys.exit(main())
