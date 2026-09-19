"""モジュールB-2: root権限で新規に起動したプロセスの監査・不審プロセス検知。"""

from __future__ import annotations

import logging
import os
import threading
from typing import Any

import psutil

from .alerting import AlertManager

# systemd自身が管理する短命ワーカープールの親プロセス名。これらの子(systemd-userwork:,
# (udev-worker)等)はroot権限で1秒間隔のスキャンのたびに大量生成・消滅するため、
# 新規root権限プロセスとして通知するとノイズになる。子のexeは(root権限なら)実在する
# 正当なバイナリを指すため「exeの有無」では判別できず、親の正体で判定する必要がある
# (2026-09-19、実機でsudo実行時のみexeが見えることを確認して特定)。
_NOISY_PARENT_NAMES = {"systemd-udevd", "systemd-userdbd"}


class ProcessMonitor(threading.Thread):
    def __init__(
        self,
        config: dict[str, Any],
        alert_manager: AlertManager,
        stop_event: threading.Event,
        logger: logging.Logger | None = None,
    ) -> None:
        super().__init__(name="ProcessMonitor", daemon=True)
        self._cfg = config.get("process", {})
        self._interval = config.get("scan_interval_sec", 1)
        self._alert = alert_manager
        self._stop_event = stop_event
        self._logger = logger

        self._suspicious_names = {n.lower() for n in self._cfg.get("suspicious_names", [])}
        self._log_all_root_spawns = self._cfg.get("log_all_root_spawns", True)
        self._alert_on_suspicious_only = self._cfg.get("alert_on_suspicious_only", True)
        # T4-1: Loki Hearing (ai-edr) 等、正当なroot権限ツールとの相互誤検知を避けるための除外設定
        self._ignore_paths = list(self._cfg.get("ignore_paths", []))
        self._ignore_cmdline_substrings = list(self._cfg.get("ignore_cmdline_substrings", []))

        self._known_pids: set[int] = set()
        self._baseline_done = False

    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._scan()
            except Exception as exc:
                if self._logger:
                    self._logger.warning(f"ProcessMonitor でエラーが発生しましたが継続します: {exc}")
            self._stop_event.wait(self._interval)

    def _scan(self) -> None:
        current_root_pids: set[int] = set()

        for proc in psutil.process_iter(["pid", "name", "uids", "cmdline", "ppid", "exe"]):
            try:
                info = proc.info
                uids = info.get("uids")
                # real UIDだけを見るとsuidバイナリ経由の昇格（ruid=一般ユーザーのまま
                # euid=0）を見逃すため、realとeffectiveのどちらかがrootなら監査対象とする
                if uids is None or (uids.real != 0 and uids.effective != 0):
                    continue
                # カーネルスレッド(kthreadd[PID 2]の子)、またはバッキングとなる実行ファイルを
                # 持たないプロセス(kworker・udev-worker・systemd-userwork等の短命なワーカー)は
                # 監視対象から除外する。これらは通常運用でも常時大量に生成・消滅するため、
                # 全件を「新規root権限プロセス」として通知すると実質的なノイズにしかならず、
                # 本来検知したい不審プロセスの通知が埋もれてしまう(2026-09-19、実機で確認)。
                if info.get("ppid") == 2 or not info.get("exe"):
                    continue

                pid = info["pid"]
                current_root_pids.add(pid)

                if not self._baseline_done or pid in self._known_pids:
                    continue

                if self._has_noisy_parent(info.get("ppid")):
                    # 通知はしないが、既知pidには入れて以降のスキャンで親を
                    # 再確認し続けないようにする(このプロセス自身は短命ですぐ消える)。
                    self._known_pids.add(pid)
                    continue

                self._known_pids.add(pid)
                self._handle_new_root_process(pid, info)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        if not self._baseline_done:
            self._known_pids = current_root_pids
            self._baseline_done = True
            return

        # 消えたPIDを追跡対象から外し、メモリ使用量を抑える
        self._known_pids &= current_root_pids

    def _handle_new_root_process(self, pid: int, info: dict[str, Any]) -> None:
        name = info.get("name") or "unknown"
        cmdline = info.get("cmdline") or []
        exe = info.get("exe")
        ppid = info.get("ppid")
        cmd_str = " ".join(cmdline) if cmdline else name

        # T4-1: ai-edr等、既知の正当なroot権限ツールはCritical判定から除外する
        # （root起動ログ自体は無害なので log_all_root_spawns による通常記録は継続する）
        is_suspicious = not self._is_ignored(cmd_str, exe) and self._is_suspicious(name, cmdline)

        if self._log_all_root_spawns:
            self._alert.alert(
                event_type="root_process_spawn",
                severity="info",
                title="root権限プロセス起動",
                message=f"{name} (PID {pid}, PPID {ppid}) がroot権限で起動しました",
                details={"pid": pid, "ppid": ppid, "name": name, "cmdline": cmd_str},
            )

        if is_suspicious:
            recommended_action = (
                f"不審なら終了: sudo kill -9 {pid} "
                f"／ 正当なツール（ai-edr等）なら誤検知防止に config.json の "
                f"process.ignore_cmdline_substrings へ実行ファイルの絶対パスを追加"
            )
            self._alert.alert(
                event_type="suspicious_root_process",
                severity="critical",
                title="🚨 不審なroot権限プロセスを検知",
                message=f"不審なプロセス '{cmd_str}' (PID {pid}) がroot権限で起動しました\n→ {recommended_action}",
                details={
                    "pid": pid,
                    "ppid": ppid,
                    "name": name,
                    "cmdline": cmd_str,
                    "recommended_action": recommended_action,
                },
            )
        elif not self._alert_on_suspicious_only:
            # 詳細モード: 不審リスト以外のroot権限プロセス起動もデスクトップ通知する
            self._alert.alert(
                event_type="root_process_spawn_notice",
                severity="warning",
                title="root権限プロセス起動（詳細通知）",
                message=f"{cmd_str} (PID {pid}) がroot権限で起動しました",
                details={"pid": pid, "ppid": ppid, "name": name, "cmdline": cmd_str},
            )

    def _has_noisy_parent(self, ppid: int | None) -> bool:
        if ppid is None:
            return False
        try:
            return psutil.Process(ppid).name() in _NOISY_PARENT_NAMES
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return False

    def _is_suspicious(self, name: str, cmdline: list[str]) -> bool:
        if name.lower() in self._suspicious_names:
            return True
        if cmdline:
            base = os.path.basename(cmdline[0]).lower()
            if base in self._suspicious_names:
                return True
        return False

    def _is_ignored(self, cmd_str: str, exe: str | None) -> bool:
        if any(sub in cmd_str for sub in self._ignore_cmdline_substrings):
            return True
        if exe and any(exe == p or exe.startswith(p.rstrip("/") + "/") for p in self._ignore_paths):
            return True
        return False
