"""全監視モジュールを統合し、デーモンとしてのライフサイクル（起動/停止/シグナル処理）を管理する。"""

from __future__ import annotations

import os
import signal
import threading
import time
from pathlib import Path
from typing import Any

from .alerting import AlertManager
from .default_deny import DefaultDenyController
from .firewall import FirewallController
from .integrity_monitor import IntegrityMonitor
from .logging_utils import setup_event_logger
from .network_monitor import NetworkMonitor
from .process_monitor import ProcessMonitor


class LokiProtectionDaemon:
    def __init__(self, config: dict[str, Any], dry_run: bool = False) -> None:
        self._config = config
        self._dry_run = dry_run
        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []

        self._logger = setup_event_logger(config.get("log_path", "/var/log/loki-protection.log"))
        self._alert_manager = AlertManager(
            self._logger, notification_enabled=config.get("notification", {}).get("enabled", True)
        )
        self._firewall = FirewallController(logger=self._logger, dry_run=dry_run)
        self._default_deny = DefaultDenyController(
            self._firewall, self._config, logger=self._logger, dry_run=dry_run
        )

    def start(self, foreground: bool = True) -> None:
        if os.geteuid() != 0:
            self._logger.warning(
                "root権限で実行されていません。一部の監視機能（ネットワーク接続情報の取得、"
                "UFW操作、/etc/shadow の監視等）が正しく動作しない可能性があります。"
            )

        self._write_pid_file()

        if self._default_deny.is_enabled():
            applied = self._default_deny.apply()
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

        if self._config.get("network", {}).get("enabled", True):
            self._threads.append(
                NetworkMonitor(self._config, self._alert_manager, self._firewall, self._stop_event, self._logger)
            )
        if self._config.get("integrity", {}).get("enabled", True):
            self._threads.append(
                IntegrityMonitor(
                    self._config, self._alert_manager, self._stop_event, self._logger, dry_run=self._dry_run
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

        if foreground:
            self._install_signal_handlers()
            try:
                while not self._stop_event.is_set():
                    time.sleep(0.5)
            except KeyboardInterrupt:
                pass
            self.stop()

    def stop(self) -> None:
        if self._stop_event.is_set():
            return
        self._stop_event.set()
        for t in self._threads:
            t.join(timeout=10)
        self._default_deny.restore()
        self._alert_manager.alert(
            event_type="daemon_stop",
            severity="low",
            title="Loki Protection 停止",
            message="監視を停止しました",
        )
        self._remove_pid_file()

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
