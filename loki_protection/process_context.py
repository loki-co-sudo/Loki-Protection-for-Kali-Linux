"""検知したroot権限プロセスについて、人が判断するための材料（起動元・場所・理由）を集める。

判定には使わない。ここで集めた内容を理由に通知を省いたり「安全」と表示したりしない。
"""

from __future__ import annotations

import json
import os
import pwd
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

_PROC_DIR = Path("/proc")
_DOCKER_CONTAINERS_DIR = Path("/var/lib/docker/containers")
_MAX_PARENTS = 4
_MAX_DISPLAY_LENGTH = 200

_CONTAINER_ID = re.compile(r"(?:docker-|/docker/)([0-9a-f]{64})(?:\.scope)?(?:/|$)")
_SERVICE = re.compile(r"/([^/]+)\.service(?:/|$)")

# プロセス名は誰でも名乗れるため、実行ファイルの場所が一致するときだけ分かりやすい名前で表示する
_KNOWN_EXES = {
    "/usr/bin/containerd-shim-runc-v2": "Docker（コンテナの実行係）",
    "/usr/bin/dockerd": "Docker",
    "/usr/lib/systemd/systemd": "systemd（サービスの管理役）",
    "/usr/bin/sudo": "sudo",
    "/usr/bin/su": "su",
    "/usr/bin/pkexec": "pkexec（管理者権限の確認画面）",
    "/usr/sbin/cron": "cron（定期実行）",
    "/usr/sbin/sshd": "sshd（リモート接続）",
}
_SHIM_EXE = "/usr/bin/containerd-shim-runc-v2"

_SHELLS = {"sh", "bash", "dash", "zsh"}
_NETWORK_TOOLS = {"nc", "ncat", "netcat", "socat", "telnet"}


@dataclass
class ProcessContext:
    place: str = "不明"
    parent_text: str = "不明（すでに終了しています）"
    running: bool = False
    container: str | None = None
    service: str | None = None
    parents: list[dict[str, Any]] = field(default_factory=list)


def display_text(text: str) -> str:
    """通知に載せる文字列。改行・制御文字・文字の向きを変える記号は見える形に直し、長ければ切る。

    コマンドラインは起動した側が自由に決められるため、偽の行を足したり内容を隠したりできないようにする。
    """
    shown = "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text)
    if len(shown) > _MAX_DISPLAY_LENGTH:
        return shown[:_MAX_DISPLAY_LENGTH] + "…（続きはログ）"
    return shown


def describe(name: str) -> str:
    """名前の一覧に載っているプログラムが、何をするものか。"""
    base = name.lower()
    if base in _SHELLS:
        kind = "命令をまとめて実行するシェル"
    elif base in _NETWORK_TOOLS:
        kind = "外部との通信に使える道具"
    else:
        kind = "プログラムを実行できる言語"
    return f"{display_text(name)}（{kind}）がroot権限で動いたため"


def collect_context(pid: int, ppid: int | None) -> ProcessContext:
    """起動元・場所・動作中かどうかを調べる。短命なプロセスは、分かる範囲だけを埋める。"""
    context = ProcessContext()
    started: float | None = None
    try:
        started = psutil.Process(pid).create_time()
        context.running = True
    except psutil.Error:
        pass

    parents = _parents(ppid, started)
    context.parents = [{k: p[k] for k in ("pid", "name", "exe", "user")} for p in parents]
    if parents:
        context.parent_text = " ← ".join(_parent_label(p) for p in parents)

    cgroup = _read_cgroup(pid)
    match = _CONTAINER_ID.search(cgroup)
    container_id = match.group(1) if match else _container_id_from_shim(parents)
    if container_id:
        context.container = _container_name(container_id)
        context.place = f"コンテナ {context.container}"
    elif cgroup:
        service = _SERVICE.search(cgroup)
        # user@1000.service はログイン中の利用者のまとまりで、特定のサービスではない
        if service and not service.group(1).startswith("user@"):
            context.service = display_text(service.group(1))
        context.place = f"このPC（サービス {context.service}）" if context.service else "このPC"
    return context


def _parents(ppid: int | None, child_started: float | None) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    while ppid and len(found) < _MAX_PARENTS:
        try:
            proc = psutil.Process(ppid)
            started = proc.create_time()
            if child_started is not None and started > child_started:
                break  # 親より後に始まっている。番号を使い回した無関係なプロセス
            entry = {
                "pid": ppid,
                "name": proc.name(),
                "exe": _read_exe(ppid),
                "cmdline": proc.cmdline(),
                "user": _user_name(proc.uids().real),
            }
            next_ppid = proc.ppid()
        except psutil.Error:
            break
        if ppid == 1 and found:
            break  # 大元のsystemdは、直接の起動元のときだけ載せる
        found.append(entry)
        ppid, child_started = next_ppid, started
    return found


def _parent_label(parent: dict[str, Any]) -> str:
    known = _KNOWN_EXES.get(parent["exe"])
    if known:
        return known
    label = display_text(parent["name"])
    exe = parent["exe"]
    if not exe:
        label += " [実行ファイル不明]"
    elif not exe.startswith("/usr/") or exe.endswith(" (deleted)"):
        label += f" [{display_text(exe)}]"  # 標準の場所以外・削除済みのファイルから動いているもの
    return label if parent["user"] == "root" else f"{label}（{parent['user']}）"


def _user_name(uid: int) -> str:
    if uid == 0:
        return "root"
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return f"uid {uid}"


def _read_exe(pid: int) -> str:
    # psutilの exe() は、読めないときにコマンドラインの先頭（自由に名乗れる）から推測するため使わない
    try:
        return os.readlink(_PROC_DIR / str(pid) / "exe")
    except OSError:
        return ""


def _read_cgroup(pid: int) -> str:
    try:
        return (_PROC_DIR / str(pid) / "cgroup").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _container_id_from_shim(parents: list[dict[str, Any]]) -> str | None:
    """本体が終了していても、直接の起動元がDockerなら、その引数からコンテナが分かる。"""
    if not parents or parents[0]["exe"] != _SHIM_EXE:
        return None
    args = parents[0]["cmdline"]
    for flag, value in zip(args, args[1:]):
        if flag == "-id" and re.fullmatch(r"[0-9a-f]{64}", value):
            return value
    return None


def _container_name(container_id: str) -> str:
    # 設定ファイルには環境変数（パスワード等）も含まれるため、名前以外は取り出さない
    try:
        raw = (_DOCKER_CONTAINERS_DIR / container_id / "config.v2.json").read_text(encoding="utf-8")
        name = json.loads(raw)["Name"].lstrip("/")
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        name = ""
    return display_text(name) if name else container_id[:12]
