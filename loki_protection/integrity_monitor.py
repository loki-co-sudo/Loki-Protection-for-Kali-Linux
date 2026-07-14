"""モジュールB-1: 重要ファイル(/etc/passwd, /etc/shadow, /root/.ssh 等)のリアルタイム整合性監視。"""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Any

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .alerting import AlertManager
from .file_protection import ImmutableProtector, RestoreSnapshotManager

_EVENT_LABELS = {
    "created": "作成",
    "modified": "変更",
    "deleted": "削除",
    "moved": "移動",
}


class _TargetPathHandler(FileSystemEventHandler):
    """監視ディレクトリ内のイベントのうち、実際の監視対象パスに一致するものだけ処理する。"""

    def __init__(
        self,
        target_paths: set[str],
        alert_manager: AlertManager,
        restore_manager: RestoreSnapshotManager | None = None,
        ignore_paths: list[str] | None = None,
    ) -> None:
        super().__init__()
        self._targets = target_paths
        self._alert = alert_manager
        self._restore_manager = restore_manager
        # T4-1: ai-edrの隔離(quarantine)先等、正当なツールによる既知の変更を除外する
        self._ignore_paths = list(ignore_paths or [])

    # 監視対象は「内容の変更」のみ。watchdog>=3 が発行する opened/closed_no_write 等の
    # 読み取りイベントまで拾うと、通常の `ls`/`sudo`/PAM 等によるUID解決だけで
    # 大量の誤検知（Critical通知の連発）が発生するため、意図的に購読しない。
    def on_created(self, event: FileSystemEvent) -> None:
        self._handle(event)

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._handle(event)

    def on_deleted(self, event: FileSystemEvent) -> None:
        self._handle(event)

    def on_moved(self, event: FileSystemEvent) -> None:
        self._handle(event)

    def _handle(self, event: FileSystemEvent) -> None:
        paths_to_check = [event.src_path]
        dest_path = getattr(event, "dest_path", None)
        if dest_path:
            paths_to_check.append(dest_path)

        for path in paths_to_check:
            if self._is_ignored(path):
                continue
            if self._matches_target(path):
                self._report(event.event_type, path)

    def _matches_target(self, path: str) -> bool:
        if path in self._targets:
            return True
        # 監視対象ディレクトリ配下（例: /root/.ssh/authorized_keys）
        return any(path.startswith(t.rstrip("/") + "/") for t in self._targets)

    def _is_ignored(self, path: str) -> bool:
        return any(path == p or path.startswith(p.rstrip("/") + "/") for p in self._ignore_paths)

    def _report(self, event_type: str, path: str) -> None:
        auto_restored: bool | None = None
        if self._restore_manager is not None and self._restore_manager.is_tracked(path):
            result = self._restore_manager.attempt_restore(path)
            if not result.deviated:
                # restore()自身の書き戻しによるecho、またはスナップショット対象外の
                # 無関係な変更。二重アラートを防ぐため何もしない。
                return
            auto_restored = result.restored

        label = _EVENT_LABELS.get(event_type, event_type)
        message = f"{path} に対する変更 ({label}) を検知しました"
        if auto_restored is True:
            message += "。起動時スナップショットから自動復元しました"
            recommended_action = "自動復元済みです。想定した変更（useradd/passwd等）であれば対応不要です"
        elif auto_restored is False:
            message += "。自動復元を試みましたが失敗しました"
            recommended_action = f"至急内容を確認してください: sudo cat {path}"
        else:
            recommended_action = (
                f"想定した変更（useradd/passwd/ssh-copy-id等）でなければ至急内容を確認: sudo cat {path} "
                f"／ 予防を強化するなら config.json の integrity.protection_mode を \"restore\" か \"immutable\" に"
            )

        self._alert.alert(
            event_type="file_integrity_change",
            severity="critical",
            title="🔒 重要ファイルの変更を検知",
            message=f"{message}\n→ {recommended_action}",
            details={
                "path": path,
                "change_type": event_type,
                "auto_restored": auto_restored,
                "recommended_action": recommended_action,
            },
        )


class IntegrityMonitor(threading.Thread):
    """watchdog を用いて重要ファイル/ディレクトリの変更をリアルタイムに監視する。"""

    def __init__(
        self,
        config: dict[str, Any],
        alert_manager: AlertManager,
        stop_event: threading.Event,
        logger: logging.Logger | None = None,
        dry_run: bool = False,
        config_path: str | Path | None = None,
    ) -> None:
        super().__init__(name="IntegrityMonitor", daemon=True)
        self._cfg = config.get("integrity", {})
        self._watch_paths: list[str] = list(self._cfg.get("watch_paths", []))
        # T5-3: 実際に読み込まれた設定ファイル自体も改ざん検知対象に加える
        # （watch_config_file、既定true）。
        if config_path is not None and self._cfg.get("watch_config_file", True):
            config_path_str = str(config_path)
            if config_path_str not in self._watch_paths:
                self._watch_paths.append(config_path_str)
        self._alert = alert_manager
        self._stop_event = stop_event
        self._logger = logger
        self._dry_run = dry_run
        self._observer: Observer | None = None
        # "off"(既定) | "immutable" | "restore"。T2-3参照。
        self._protection_mode: str = self._cfg.get("protection_mode", "off")
        self._immutable_protector: ImmutableProtector | None = None
        self._ignore_paths: list[str] = list(self._cfg.get("ignore_paths", []))

    def run(self) -> None:
        target_set = set(self._watch_paths)

        restore_manager: RestoreSnapshotManager | None = None
        if self._protection_mode == "restore":
            restore_manager = RestoreSnapshotManager(self._watch_paths, logger=self._logger)
            restore_manager.load_or_create_baselines()
        elif self._protection_mode == "immutable":
            self._immutable_protector = ImmutableProtector(
                self._watch_paths, logger=self._logger, dry_run=self._dry_run
            )
            self._immutable_protector.apply()

        handler = _TargetPathHandler(target_set, self._alert, restore_manager, self._ignore_paths)
        observer = Observer()

        watched_dirs: set[str] = set()
        for target in self._watch_paths:
            try:
                p = Path(target)
                is_dir = p.is_dir()
                watch_dir = p if is_dir else p.parent
                if not watch_dir.exists():
                    if self._logger:
                        self._logger.warning(f"監視対象パスが存在しません: {target}")
                    continue
                key = f"{watch_dir}:{is_dir}"
                if key in watched_dirs:
                    continue
                watched_dirs.add(key)
                observer.schedule(handler, str(watch_dir), recursive=is_dir)
            except (OSError, PermissionError) as exc:
                # 権限不足等でも監視ループ自体は継続する（root権限が無い環境での動作確認等）
                if self._logger:
                    self._logger.warning(f"{target} の監視を開始できません: {exc}")

        self._observer = observer
        try:
            try:
                observer.start()
            except OSError as exc:
                if self._logger:
                    self._logger.warning(f"ファイル監視オブザーバーを起動できません: {exc}")
                return

            try:
                while not self._stop_event.is_set():
                    time.sleep(0.5)
            except Exception as exc:
                if self._logger:
                    self._logger.warning(f"IntegrityMonitor でエラーが発生しましたが継続します: {exc}")
            finally:
                observer.stop()
                observer.join(timeout=5)
        finally:
            # observerの起動失敗も含め、immutable保護は必ず解除する
            # （さもないとデーモンが動いていない間もchattr +iが残留し続けてしまう）
            if self._immutable_protector is not None:
                self._immutable_protector.remove()
