"""Loki Protection CLI エントリポイント。"""

from __future__ import annotations

import argparse
import ipaddress
import os
import subprocess
import sys
from pathlib import Path

from . import __version__
from .authorized_flows import (
    DEFAULT_STATE_PATH,
    MAX_TTL_SEC,
    FlowError,
    FlowManager,
    FlowReaper,
    FlowStore,
    check_reaper,
    parse_ttl,
    write_heartbeat,
)
from .config import DEFAULT_CONFIG_PATH, init_default_config, load_config, save_config
from .daemon import LokiProtectionDaemon
from .firewall import FirewallController, FirewallError

_SYSTEMD_UNIT_NAME = "loki-protection.service"
_FLOW_REAPER_UNITS = ("loki-protection-flow-reaper.service", "loki-protection-flow-reaper.timer")
_FLOW_REAPER_TIMER = "loki-protection-flow-reaper.timer"
# systemdユニットはパッケージデータとして同梱する（wheelの非editableインストールでも見つかるように、
# プロジェクトルートではなくこのパッケージ内を参照する）
_UNIT_DIR = Path(__file__).resolve().parent / "systemd"
_SYSTEMD_SYSTEM_DIR = Path("/etc/systemd/system")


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

    p_flow = sub.add_parser(
        "allow-flow",
        help="許可フロー（単一の送信元IP + 単一のTCPポートを期限付きで自動遮断の対象外にする）を管理する",
    )
    flow_sub = p_flow.add_subparsers(dest="flow_command", required=True)
    p_flow_add = flow_sub.add_parser("add", help="許可フローを追加する（UFWの許可ルールも追加する）")
    p_flow_add.add_argument("ip", help="送信元IP（単一IPのみ。CIDRは不可）")
    p_flow_add.add_argument("port", help="自ホスト側のTCPポート（単一）")
    p_flow_add.add_argument("--ttl", default=None, help="有効期間（例: 30m, 1h。既定1時間、上限24時間）")
    p_flow_add.add_argument("--comment", default="", help="メモ（状態ファイルにのみ記録）")
    p_flow_add.add_argument("--dry-run", action="store_true")
    p_flow_rm = flow_sub.add_parser("remove", help="許可フローを取り消す（UFWの許可ルールも削除する）")
    p_flow_rm.add_argument("ip")
    p_flow_rm.add_argument("port")
    p_flow_rm.add_argument("--dry-run", action="store_true")
    flow_sub.add_parser("list", help="許可フローの一覧")
    flow_sub.add_parser(
        "status",
        help="期限切れ回収timerの死活を確認する（問題があれば終了コード1。運用手順の成功判定に使う）",
    )
    p_flow_reap = flow_sub.add_parser(
        "reap", help="期限切れの許可とタグ付き孤児ルールを閉じる（systemd timerから定期実行される）"
    )
    p_flow_reap.add_argument("--dry-run", action="store_true")

    sub.add_parser(
        "install-flow-reaper",
        help="許可フローの期限切れ回収timerをsystemdへ登録する（要root。allow-flow addの前提）",
    )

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
        if args.command == "allow-flow":
            return _cmd_allow_flow(args)
        if args.command == "install-flow-reaper":
            return _cmd_install_flow_reaper(args)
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


def _is_root() -> bool:
    return os.geteuid() == 0


def _flow_reaper_timer_active() -> bool:
    """独立した回収系（systemd timer）が稼働しているか。無ければ許可を作らない。"""
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "--quiet", _FLOW_REAPER_TIMER], check=False, timeout=10
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def _build_flow_manager(args: argparse.Namespace, config: dict, dry_run: bool) -> FlowManager:
    flows_cfg = config.get("network", {}).get("authorized_flows", {})
    firewall = FirewallController(dry_run=dry_run)
    store = FlowStore(flows_cfg.get("state_path", DEFAULT_STATE_PATH))
    return FlowManager(
        store,
        firewall,
        default_ttl_sec=flows_cfg.get("default_ttl_sec", 3600),
        max_ttl_sec=flows_cfg.get("max_ttl_sec", MAX_TTL_SEC),
    )


def _format_time(epoch: float) -> str:
    import datetime

    return datetime.datetime.fromtimestamp(epoch).astimezone().isoformat(timespec="seconds")


def _cmd_allow_flow(args: argparse.Namespace) -> int:
    if not _is_root():
        print("root権限で実行してください（例: sudo loki-protection allow-flow ...）", file=sys.stderr)
        return 1
    config = load_config(args.config)
    dry_run = getattr(args, "dry_run", False)
    manager = _build_flow_manager(args, config, dry_run)

    try:
        if args.flow_command == "list":
            flows = manager.list()
            if not flows:
                print("許可フローはありません")
            import time as _time

            now = _time.time()
            for f in flows:
                state = "有効" if f.is_active(now) else "期限切れ(回収待ち)"
                print(f"{f.src} -> {f.port}/tcp  期限: {_format_time(f.expires_at)}  [{state}]  {f.comment}".rstrip())
            health = check_reaper(manager._store, now)
            for problem in health.problems:
                print(f"警告: {problem}", file=sys.stderr)
            return 0

        if args.flow_command == "status":
            import time as _time

            now = _time.time()
            timer_active = _flow_reaper_timer_active()
            health = check_reaper(manager._store, now)
            print(f"回収timer({_FLOW_REAPER_TIMER}): {'稼働中' if timer_active else '停止中'}")
            if health.last_run is None:
                print("最終実行(heartbeat): まだありません")
            else:
                print(f"最終実行(heartbeat): {_format_time(health.last_run)}（{int(now - health.last_run)}秒前）")
            print(f"状態ファイル内の許可: {health.pending}件")
            problems = list(health.problems)
            if not timer_active:
                problems.append("回収timerが稼働していません（復旧: sudo systemctl start " + _FLOW_REAPER_TIMER + "）")
            for problem in problems:
                print(f"問題: {problem}", file=sys.stderr)
            return 1 if problems else 0

        if args.flow_command == "add":
            if not dry_run and not _flow_reaper_timer_active():
                print(
                    "エラー: 期限切れ回収timerが稼働していないため、許可フローを作成しません"
                    "（デーモンが止まっている間に期限が切れても、ポートが開いたままになるのを防ぐため）。\n"
                    "先に登録してください: sudo loki-protection install-flow-reaper",
                    file=sys.stderr,
                )
                return 1
            ttl = parse_ttl(args.ttl) if args.ttl is not None else None
            flow = manager.add(args.ip, args.port, ttl_sec=ttl, comment=args.comment)
            print(f"許可フローを追加しました: {flow.src} -> {flow.port}/tcp（期限: {_format_time(flow.expires_at)}）")
            denies = manager.shadowing_denies(flow.src)
            if denies:
                print(
                    "注意: この送信元IPへの既存の遮断ルールが残っており、許可より先に評価されるため"
                    "まだ通信できません（自動では削除しません）。\n  "
                    + "\n  ".join(denies)
                    + f"\n  正当な通信だと確認できたら解除: sudo loki-protection unblock {flow.src}"
                )
            return 0

        if args.flow_command == "remove":
            removed = manager.remove(args.ip, args.port)
            if not removed:
                print("該当する許可フローはありません")
                return 1
            print(f"許可フローを取り消しました: {removed[0].src} -> {removed[0].port}/tcp")
            return 0

        if args.flow_command == "reap":
            result = manager.reap()
            if not dry_run:
                # timerが回っている証拠。回収の成否に関わらず残す（失敗は ok=False で区別する）
                try:
                    write_heartbeat(manager._store.path, result.ok)
                except OSError as exc:
                    print(f"警告: heartbeatを書き込めませんでした: {exc}", file=sys.stderr)
            if result.changed or not result.ok:
                _report_reap(config, result)
            print(
                f"期限切れ回収: 許可 {len(result.expired_removed)} 件・孤児ルール {len(result.orphans_removed)} 件を閉じました"
            )
            if not result.ok:
                print(
                    "エラー: 閉じられなかったルールがあります（"
                    f"期限切れ {len(result.expired_failed)} 件・孤児 {len(result.orphans_failed)} 件"
                    + (f"・状態ファイル: {result.state_error}" if result.state_error else "")
                    + "）。sudo ufw status numbered で確認してください。",
                    file=sys.stderr,
                )
                return 1
            return 0
    except FlowError as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 1
    return 1


def _report_reap(config: dict, result) -> None:
    """回収の結果をログ・イベントに残す（失敗はCritical）。ログを書けなくても回収自体は成功扱い。"""
    from .alerting import AlertManager
    from .logging_utils import setup_event_logger

    try:
        logger = setup_event_logger(
            config.get("log_path", "/var/log/loki-protection.log"),
            # デーモンと同じ設定を渡す（chattr +a 済みのログへ別プロセスが書く際に整合させる）
            append_only=config.get("log_append_only", False),
            group_readable_group=config.get("log_group_readable_group"),
        )
        alert = AlertManager(logger, notification_enabled=config.get("notification", {}).get("enabled", True))
        FlowReaper.report(alert, result, set())
    except Exception as exc:  # noqa: BLE001
        print(f"警告: 回収結果をログに記録できませんでした: {exc}", file=sys.stderr)


def _cmd_install_flow_reaper(args: argparse.Namespace) -> int:
    if not _is_root():
        print("root権限で実行してください（例: sudo loki-protection install-flow-reaper）", file=sys.stderr)
        return 1
    for name in _FLOW_REAPER_UNITS:
        src = _UNIT_DIR / name
        if not src.exists():
            print(f"systemdユニットファイルが見つかりません: {src}", file=sys.stderr)
            return 1
    for name in _FLOW_REAPER_UNITS:
        (_SYSTEMD_SYSTEM_DIR / name).write_text(
            (_UNIT_DIR / name).read_text(encoding="utf-8"), encoding="utf-8"
        )
    # systemctlの失敗（サンドボックス・unit構文エラー等）を成功と誤認しない。許可フローの作成は
    # timerの稼働を前提にしているため、起動できなかった場合は非0で終了する。
    for step in (["daemon-reload"], ["enable", "--now", _FLOW_REAPER_TIMER]):
        if subprocess.run(["systemctl", *step], check=False).returncode != 0:
            print(
                f"エラー: systemctl {' '.join(step)} に失敗しました。"
                f"確認: systemctl status {_FLOW_REAPER_TIMER}",
                file=sys.stderr,
            )
            return 1
    print(f"{_FLOW_REAPER_TIMER} を登録して起動しました（1分ごとに期限切れの許可を回収します）")
    return 0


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

    unit_src = _UNIT_DIR / _SYSTEMD_UNIT_NAME
    unit_dst = _SYSTEMD_SYSTEM_DIR / _SYSTEMD_UNIT_NAME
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
    unit_dst = _SYSTEMD_SYSTEM_DIR / _SYSTEMD_UNIT_NAME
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
