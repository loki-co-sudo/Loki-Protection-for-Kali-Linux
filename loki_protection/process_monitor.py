"""モジュールB-2: root権限で新規に起動したプロセスの監査・不審プロセス検知。"""

from __future__ import annotations

import logging
import os
import threading
from typing import Any

import psutil

from .alerting import AlertManager
from .process_context import ProcessContext, collect_context, describe, display_text

# systemd自身が管理する短命ワーカープールの親プロセス名。これらの子(systemd-userwork:,
# (udev-worker)等)はroot権限で1秒間隔のスキャンのたびに大量生成・消滅するため、
# 新規root権限プロセスとして通知するとノイズになる。子のexeは(root権限なら)実在する
# 正当なバイナリを指すため「exeの有無」では判別できず、親の正体で判定する必要がある
# (2026-09-19、実機でsudo実行時のみexeが見えることを確認して特定)。
_NOISY_PARENT_NAMES = {"systemd-udevd", "systemd-userdbd"}


# Loki Protection自身が実行する読み取り専用コマンド（完全一致のみ。`_is_ignored` を参照）
_BUILTIN_IGNORED_CMDLINES = frozenset(
    {
        "/usr/bin/python3 /usr/sbin/ufw status numbered",
        "/usr/sbin/ufw status numbered",
    }
)


# OS標準のパッケージ管理（apt/dpkg/自動更新）。更新中は、メンテナンススクリプトが py3compile・
# grub-mkconfig・mktexlsr・cnf-update-db 等、無数のシェル/python3をroot権限で起動する。個別の
# コマンドを除外してもパッケージが増えるたびに再発する（INC-20260921-001、2026-10-05に再発）ため、
# 「信頼できる更新プロセスの子孫か」で判定する。判定は厳格にする（`_is_trusted_package_process`）。
_TRUSTED_PACKAGE_EXES = frozenset(
    {"/usr/bin/dpkg", "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/aptitude"}
)
# 実行ファイルではなく「スクリプト」として動くもの。インタプリタ + このパスで起動し、かつ
# スクリプト自身がrootの所有で他者に書き込めない場合だけ信頼する。
_TRUSTED_PACKAGE_SCRIPTS = frozenset(
    {
        "/usr/lib/apt/apt.systemd.daily",
        "/usr/lib/php/sessionclean",
        "/usr/local/sbin/kali-auto-update.sh",
        "/usr/bin/unattended-upgrade",
    }
)
_TRUSTED_INTERPRETERS = frozenset(
    {"/bin/sh", "/usr/bin/sh", "/bin/dash", "/usr/bin/dash", "/bin/bash", "/usr/bin/bash", "/usr/bin/python3"}
)
_MAX_ANCESTOR_DEPTH = 12
_MAX_SEEN_COUNTS = 1000


def _script_is_root_protected(script: str) -> bool:
    """スクリプトが実在し、rootの所有で、グループ/その他から書き込めず、シンボリックリンク経由で
    /usr 外へ向いていないこと。一般ユーザーが同じパス名のスクリプトを差し替えて信頼を得るのを防ぐ。"""
    try:
        real = os.path.realpath(script)
        st = os.stat(real)
    except OSError:
        return False
    return st.st_uid == 0 and not (st.st_mode & 0o022) and real.startswith("/usr/")


def _is_trusted_package_process(cmdline: list[str], exe: str | None) -> bool:
    if exe is not None and exe in _TRUSTED_PACKAGE_EXES:
        return True
    if not cmdline or cmdline[0] not in _TRUSTED_INTERPRETERS:
        return False
    script = next((a for a in cmdline[1:] if not a.startswith("-")), None)
    return script in _TRUSTED_PACKAGE_SCRIPTS and _script_is_root_protected(script)


def _is_expected_ufw_exe(exe: str) -> bool:
    return exe == "/usr/sbin/ufw" or exe.startswith("/usr/bin/python3")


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
        # (コマンドライン, 場所) -> 監視を始めてから検知した回数。通知に載せるだけで、判定には使わない
        self._seen_counts: dict[tuple[str, str], int] = {}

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
        looks_suspicious = not self._is_ignored(cmd_str, exe) and self._is_suspicious(name, cmdline)
        # 短命なプロセスが消える前に、ログの書き込みや他の判定より先に調べる
        context = self._collect_context(pid, ppid) if looks_suspicious else ProcessContext()
        is_suspicious = (
            looks_suspicious
            and not self._is_package_management_activity(pid, cmdline, exe, ppid)
        )

        if self._log_all_root_spawns:
            self._alert.alert(
                event_type="root_process_spawn",
                severity="info",
                title="root権限プロセス起動",
                message=f"{name} (PID {pid}, PPID {ppid}) がroot権限で起動しました",
                details={"pid": pid, "ppid": ppid, "name": name, "cmdline": cmd_str},
            )

        if is_suspicious:
            self._alert_suspicious(pid, ppid, name, cmdline, cmd_str, context)
        elif not self._alert_on_suspicious_only:
            # 詳細モード: 不審リスト以外のroot権限プロセス起動もデスクトップ通知する
            self._alert.alert(
                event_type="root_process_spawn_notice",
                severity="warning",
                title="root権限プロセス起動（詳細通知）",
                message=f"{cmd_str} (PID {pid}) がroot権限で起動しました",
                details={"pid": pid, "ppid": ppid, "name": name, "cmdline": cmd_str},
            )

    def _collect_context(self, pid: int, ppid: int | None) -> ProcessContext:
        try:
            return collect_context(pid, ppid)
        except Exception as exc:  # 補足情報が取れないことを理由に、検知そのものを失わない
            if self._logger:
                self._logger.warning(f"プロセスの補足情報を取得できませんでした (PID {pid}): {exc}")
            return ProcessContext()

    def _count(self, key: tuple[str, str]) -> int:
        count = self._seen_counts.pop(key, 0) + 1
        if len(self._seen_counts) >= _MAX_SEEN_COUNTS:
            del self._seen_counts[next(iter(self._seen_counts))]  # 最も長く見ていないものから忘れる
        self._seen_counts[key] = count
        return count

    def _alert_suspicious(
        self, pid: int, ppid: int | None, name: str, cmdline: list[str], cmd_str: str, context: ProcessContext
    ) -> None:
        count = self._count((cmd_str, context.place))
        times = "監視を始めてから初めて" if count == 1 else f"監視を始めてから{count}回目"
        matched = name if name.lower() in self._suspicious_names else os.path.basename(cmdline[0])
        if context.running:
            # 番号は終了後に別のプロセスへ使い回されるため、止める前に同じものかを確かめてもらう
            recommended_action = (
                f"心当たりがなければ、まず確認: ps -fp {pid} "
                f"／ 内容が同じで不審なら終了: sudo kill -9 {pid}"
            )
        else:
            recommended_action = "すでに終了しています。心当たりがなければ、起動元と実行内容を調べてください"
        self._alert.alert(
            event_type="suspicious_root_process",
            severity="critical",
            title=f"🚨 rootで {display_text(matched)} が動きました（{context.place}）",
            message=(
                # 実行内容は起動した側が自由に書けるため、調べた事実（起動元）を先に置き、範囲を囲んで示す
                f"起動元: {context.parent_text}\n"
                f"実行内容: 「{display_text(cmd_str)}」\n"
                f"理由: {describe(matched)}\n"
                f"回数: {times}\n"
                f"→ {recommended_action}"
            ),
            details={
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "cmdline": cmd_str,
                "place": context.place,
                "container": context.container,
                "service": context.service,
                "parents": context.parents,
                "seen_count": count,
                "running": context.running,
                "recommended_action": recommended_action,
                "ignore_hint": (
                    "正当なツールの誤検知を除外する場合は config.json の "
                    "process.ignore_cmdline_substrings へ実行ファイルの絶対パスを追加"
                ),
            },
        )

    def _is_package_management_activity(self, pid: int, cmdline: list[str], exe: str | None, ppid: int | None) -> bool:
        """自分自身、または祖先のどれかが、rootで動くOS標準のパッケージ管理プロセスか。

        祖先を辿れない（親が既に終了して孤児化した等）場合は信頼せず、従来どおり検知する
        （見逃しより誤検知を選ぶ側に倒す）。祖先もrootのeuidであることを要求する。"""
        if _is_trusted_package_process(cmdline, exe):
            return True
        current = ppid
        for _ in range(_MAX_ANCESTOR_DEPTH):
            if current is None or current <= 1:
                return False
            try:
                parent = psutil.Process(current)
                uids = parent.uids()
                if uids.effective != 0:
                    return False
                if _is_trusted_package_process(parent.cmdline(), parent.exe()):
                    return True
                current = parent.ppid()
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                return False
        return False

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
        # 許可フローの回収（独立timerが毎分、デーモンも定期的に）が実行する読み取り専用の
        # `ufw status numbered` は、設定に依らず除外する。ufwはpython3経由で起動するため
        # suspicious_names の python3 に自己一致し、毎分Critical通知が出る（2026-10-04、実機で
        # 発生）。設定の ignore_cmdline_substrings は実機のconfigが既定値を置き換えるため、
        # 既定値の追記だけでは効かない。部分一致だと `bash -c "... ufw status numbered"` のような
        # 偽装も通るので、**コマンドライン全体が完全一致**し、実行ファイルも想定どおりの場合に限る。
        if cmd_str in _BUILTIN_IGNORED_CMDLINES and exe is not None and _is_expected_ufw_exe(exe):
            return True
        if any(sub in cmd_str for sub in self._ignore_cmdline_substrings):
            return True
        if exe and any(exe == p or exe.startswith(p.rstrip("/") + "/") for p in self._ignore_paths):
            return True
        return False
