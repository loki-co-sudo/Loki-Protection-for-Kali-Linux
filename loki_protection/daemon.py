"""全監視モジュールを統合し、デーモンとしてのライフサイクル（起動/停止/シグナル処理）を管理する。"""

from __future__ import annotations

import os
import signal
import threading
import time
from pathlib import Path
from typing import Any

from .alerting import AlertManager
from .authorized_flows import DEFAULT_STATE_PATH, FlowManager, FlowReaper, FlowStore
from .default_deny import DefaultDenyController
from .event_export import EventExporter
from .firewall import FirewallController
from .integrity_monitor import IntegrityMonitor
from .logging_utils import setup_event_logger
from .network_monitor import NetworkMonitor
from .process_monitor import ProcessMonitor
from .sd_watchdog import CrashMarker
from .sd_watchdog import notify as sd_notify
from .sd_watchdog import watchdog_interval_sec


class LokiProtectionDaemon:
    def __init__(
        self,
        config: dict[str, Any],
        dry_run: bool = False,
        crash_marker_path: str | Path | None = None,
        config_path: str | Path | None = None,
    ) -> None:
        self._config = config
        self._dry_run = dry_run
        # T5-3: IntegrityMonitorへ渡し、config.json自体の改ざん検知に使う
        self._config_path = config_path
        self._stop_event = threading.Event()
        # stop() の二重実行防止。_stop_event はSIGTERMハンドラも立てるため、ガードには使えない
        self._stopped = False
        self._threads: list[threading.Thread] = []

        self._logger = setup_event_logger(
            config.get("log_path", "/var/log/loki-protection.log"),
            append_only=config.get("log_append_only", False),
            group_readable_group=config.get("log_group_readable_group"),
        )
        self._alert_manager = AlertManager(
            self._logger,
            notification_enabled=config.get("notification", {}).get("enabled", True),
            event_exporter=self._build_event_exporter(config, self._logger),
        )
        self._firewall = FirewallController(logger=self._logger, dry_run=dry_run)
        self._default_deny = DefaultDenyController(
            self._firewall, self._config, logger=self._logger, dry_run=dry_run
        )
        self._flow_manager = self._build_flow_manager(config, self._firewall, self._logger)
        # T5-1: systemd Restart=always/WatchdogSec と連携し、SIGKILL・ハング後の
        # 自動再起動をCriticalログに残す（詳細は sd_watchdog.py 参照）
        self._crash_marker = CrashMarker(marker_path=crash_marker_path)

    def start(self, foreground: bool = True) -> None:
        if os.geteuid() != 0:
            self._logger.warning(
                "root権限で実行されていません。一部の監視機能（ネットワーク接続情報の取得、"
                "UFW操作、/etc/shadow の監視等）が正しく動作しない可能性があります。"
            )

        # NOTE: start() 内で例外が起きるバグが将来混入した場合、Restart=always により
        # 再起動ループとなり、このCriticalアラートも再起動のたびに発報され続ける
        # （意図した挙動。systemdのStartLimitBurstで最終的にunitがfailedへ落ちるため無限ではない）。
        if self._crash_marker.check_unclean_shutdown():
            self._alert_manager.alert(
                event_type="daemon_unclean_restart",
                severity="critical",
                title="⚠️ Loki Protection が異常終了から自動復帰しました",
                message=(
                    "前回の起動は正常に終了していません（SIGKILL・OOM-kill・"
                    "systemd watchdogによる強制終了等の可能性）。Restart=always設定により自動復帰しました。"
                ),
            )
        self._crash_marker.mark_running()

        self._write_pid_file()

        if self._default_deny.is_enabled():
            try:
                applied = self._default_deny.apply()
            except Exception as exc:
                # ここで例外を伝播させるとRestart=alwaysによる再起動ループになるため、
                # 適用失敗（critical通知）として扱いデーモン自体は起動を継続する
                self._logger.warning(f"default-deny の適用中に予期しないエラーが発生しました: {exc}")
                applied = False
            directions_label = "・".join(self._default_deny.enabled_directions())
            self._alert_manager.alert(
                event_type="default_deny",
                severity="low" if applied else "critical",
                title=(
                    f"Default-deny ({directions_label}) を適用しました"
                    if applied
                    else f"Default-deny ({directions_label}) の適用をスキップしました"
                ),
                message=(
                    "許可された送信元/宛先以外の新規接続を拒否するベースラインを適用しました"
                    if applied
                    else "セルフロックアウト防止のため適用をスキップしました（ログを確認してください）"
                ),
            )

        if self._flow_manager is not None:
            # 起動時に期限切れの許可と孤児ルールを回収する（停止中に期限が切れた許可が、
            # 再起動後もUFWに残り続けないようにする）。以後は補助スレッドが定期的に回収する。
            flows_cfg = self._config.get("network", {}).get("authorized_flows", {})
            reaper = FlowReaper(
                self._flow_manager,
                self._alert_manager,
                self._stop_event,
                interval_sec=flows_cfg.get("reap_interval_sec", 30),
                logger=self._logger,
            )
            reaper.reap_once()
            self._threads.append(reaper)
            # 新コードが実際に読み込まれたことを、実機適用時にログで判定できるようにする
            self._logger.info(
                f"許可フロー(Authorized Flow)を有効化しました (state_path={self._flow_manager._store.path}, "
                f"補助回収間隔={flows_cfg.get('reap_interval_sec', 30)}秒)"
            )

        if self._config.get("network", {}).get("enabled", True):
            self._threads.append(
                NetworkMonitor(self._config, self._alert_manager, self._firewall, self._stop_event, self._logger)
            )
        if self._config.get("integrity", {}).get("enabled", True):
            self._threads.append(
                IntegrityMonitor(
                    self._config,
                    self._alert_manager,
                    self._stop_event,
                    self._logger,
                    dry_run=self._dry_run,
                    config_path=self._config_path,
                )
            )
        if self._config.get("process", {}).get("enabled", True):
            self._threads.append(
                ProcessMonitor(self._config, self._alert_manager, self._stop_event, self._logger)
            )

        for t in self._threads:
            t.start()

        self._logger.info(
            f"Loki Protection を起動しました (dry_run={self._dry_run}, 起動スレッド数={len(self._threads)})"
        )
        self._alert_manager.alert(
            event_type="daemon_start",
            severity="low",
            title="Loki Protection 起動",
            message="監視を開始しました",
        )
        # systemd管理下（Type=notify）でなければ何もせず戻る
        sd_notify("READY=1")

        if foreground:
            self._install_signal_handlers()
            watchdog_interval = watchdog_interval_sec()
            last_watchdog_ping = time.monotonic()
            try:
                while not self._stop_event.is_set():
                    time.sleep(0.5)
                    if watchdog_interval is not None:
                        now = time.monotonic()
                        if now - last_watchdog_ping >= watchdog_interval:
                            sd_notify("WATCHDOG=1")
                            last_watchdog_ping = now
            except KeyboardInterrupt:
                pass
            self.stop()

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        self._stop_event.set()
        sd_notify("STOPPING=1")
        for t in self._threads:
            t.join(timeout=10)
        self._default_deny.restore()
        if self._flow_manager is not None:
            # 停止時にも期限切れを回収する。停止中・異常終了中の回収は、デーモンから独立した
            # systemd timer（loki-protection-flow-reaper.timer）が担う。
            try:
                result = self._flow_manager.reap()
                FlowReaper.report(self._alert_manager, result, set())
            except Exception as exc:
                self._logger.warning(f"停止時の許可フロー回収に失敗しました: {exc}")
        self._alert_manager.alert(
            event_type="daemon_stop",
            severity="low",
            title="Loki Protection 停止",
            message="監視を停止しました",
        )
        self._remove_pid_file()
        self._crash_marker.mark_clean_stop()

    @staticmethod
    def _build_flow_manager(config: dict[str, Any], firewall: FirewallController, logger: Any) -> FlowManager | None:
        flows_cfg = config.get("network", {}).get("authorized_flows", {})
        if not flows_cfg.get("enabled", False):
            return None
        store = FlowStore(flows_cfg.get("state_path", DEFAULT_STATE_PATH), logger=logger)
        return FlowManager(
            store,
            firewall,
            logger=logger,
            default_ttl_sec=flows_cfg.get("default_ttl_sec", 3600),
            max_ttl_sec=flows_cfg.get("max_ttl_sec", 86400),
        )

    @staticmethod
    def _build_event_exporter(config: dict[str, Any], logger: Any = None) -> EventExporter | None:
        # T4-2: 既定off。外部ツール（ai-edr等）向けのオプトイン出力アダプタ。
        export_cfg = config.get("event_export", {})
        if not export_cfg.get("enabled", False):
            return None
        return EventExporter(
            output_path=export_cfg.get("output_path", "/var/log/loki-protection-events.jsonl"),
            min_severity=export_cfg.get("min_severity", "critical"),
            logger=logger,
        )

    def _install_signal_handlers(self) -> None:
        def _handler(signum: int, frame: Any) -> None:
            self._logger.info(f"シグナル {signum} を受信しました。停止処理を開始します。")
            self._stop_event.set()

        signal.signal(signal.SIGTERM, _handler)
        signal.signal(signal.SIGINT, _handler)

    def _write_pid_file(self) -> None:
        pid_path = Path(self._config.get("pid_file", "/run/loki-protection.pid"))
        try:
            pid_path.parent.mkdir(parents=True, exist_ok=True)
            pid_path.write_text(str(os.getpid()), encoding="utf-8")
        except OSError as exc:
            self._logger.warning(f"PIDファイルを書き込めません: {pid_path} ({exc})")

    def _remove_pid_file(self) -> None:
        pid_path = Path(self._config.get("pid_file", "/run/loki-protection.pid"))
        try:
            pid_path.unlink(missing_ok=True)
        except OSError:
            pass
