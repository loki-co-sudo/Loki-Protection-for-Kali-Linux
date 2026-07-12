"""T2-3: 重要ファイルの「予防」オプション（immutable / restore-on-change、いずれもopt-in）。

現状の IntegrityMonitor は変更を*検知*するだけ。予防に格上げする2モードを提供する:

- immutable: 監視対象へ `chattr +i` を付与し、書き換え自体を弾く。停止時に必ず解除する。
  `/root/.ssh` をimmutableにすると鍵の追加ができなくなる等の副作用があるためREADME必読。
- restore: 起動時スナップショット（内容のバックアップ）から、変更検知時に自動復元する。
  ディレクトリではなくファイル種別の watch_paths のみ対象（ディレクトリ配下の新規ファイル
  追加まで扱うと「何を元の状態とするか」が曖昧になり、Phase 4で ai-edr に委譲する
  永続化対応（authorized_keys追記等）と役割が重複するため）。

いずれも既定off。SIGKILL等でデーモンが異常終了した場合に備え、immutableモードは
適用済みパスをディスク上のマーカーに記録し、`loki-protection unlock-files` で
手動復旧できるようにしている。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import NamedTuple

_DEFAULT_IMMUTABLE_MARKER = Path("/etc/loki-protection/immutable-marker.json")
_DEFAULT_RESTORE_BACKUP_DIR = Path("/etc/loki-protection/integrity-backup")
_AUTODETECT = object()


class RestoreResult(NamedTuple):
    """restoreモードでの1回の変更検知に対する結果。"""

    deviated: bool  # スナップショットと内容が異なっていたか（Falseなら自分自身の書き戻しのecho等）
    restored: bool  # 実際に復元(書き戻し)できたか


class ImmutableProtector:
    """監視対象パスに `chattr +i` を付与/解除する。"""

    def __init__(
        self,
        paths: list[str],
        logger: logging.Logger | None = None,
        dry_run: bool = False,
        marker_path: str | Path | None = None,
        chattr_path: str | None = _AUTODETECT,
    ) -> None:
        self._paths = list(paths)
        self._logger = logger
        self._dry_run = dry_run
        self._marker_path = Path(marker_path) if marker_path is not None else _DEFAULT_IMMUTABLE_MARKER
        # chattr_path省略時のみ自動検出する。明示的にNoneを渡した場合は
        # 「chattr利用不可」を強制するテスト用の経路として扱う。
        self._chattr_path = shutil.which("chattr") if chattr_path is _AUTODETECT else chattr_path
        self._applied_paths: list[str] = []

    def is_available(self) -> bool:
        return self._chattr_path is not None

    def apply(self) -> list[str]:
        """chattr +i を適用できたパスのリストを返す。"""
        if not self.is_available():
            if self._logger:
                self._logger.warning(
                    "chattr コマンドが見つからないため immutable 保護を適用できませんでした。"
                )
            return []

        applied: list[str] = []
        for path in self._paths:
            if not Path(path).exists():
                continue
            if self._dry_run:
                if self._logger:
                    self._logger.info(f"[dry-run] chattr +i {path}")
                applied.append(path)
                continue
            if self._run_chattr("+i", path):
                applied.append(path)
            elif self._logger:
                self._logger.warning(
                    f"{path} への chattr +i 付与に失敗しました（対応していないファイルシステムの可能性があります）。"
                )

        self._applied_paths = applied
        if applied and not self._dry_run:
            self._write_marker(applied)
        if applied and self._logger:
            self._logger.info(f"immutable保護を適用しました: {applied}")
        return applied

    def remove(self) -> bool:
        """適用済みの chattr +i を解除する。マーカーがあればプロセス再起動後でも復旧できる。

        一部でも解除に失敗した場合はマーカーを残し、`loki-protection unlock-files`
        での再試行を可能にする（「解除済み」と偽って復旧手段を失わせないため）。
        """
        paths = self._applied_paths or self._read_marker()
        if not paths:
            return False
        ok = True
        for path in paths:
            if not self._dry_run:
                ok = self._run_chattr("-i", path) and ok
        if not ok:
            if self._logger:
                self._logger.warning(
                    "immutable保護の解除に一部失敗しました。`loki-protection unlock-files` で再試行してください。"
                )
            return False
        self._applied_paths = []
        self._marker_path.unlink(missing_ok=True)
        if self._logger:
            self._logger.info("immutable保護を解除しました。")
        return True

    def _run_chattr(self, flag: str, path: str) -> bool:
        cmd = [self._chattr_path, flag, path]
        if os.geteuid() != 0:
            cmd = ["sudo", *cmd]
        try:
            result = subprocess.run(cmd, check=False, timeout=10, capture_output=True, text=True)
        except (subprocess.TimeoutExpired, OSError):
            return False
        return result.returncode == 0

    def _write_marker(self, paths: list[str]) -> None:
        try:
            self._marker_path.parent.mkdir(parents=True, exist_ok=True)
            self._marker_path.write_text(json.dumps(paths, ensure_ascii=False), encoding="utf-8")
        except OSError as exc:
            if self._logger:
                self._logger.warning(f"immutableマーカーの書き込みに失敗しました: {exc}")

    def _read_marker(self) -> list[str]:
        try:
            return json.loads(self._marker_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []


class RestoreSnapshotManager:
    """restoreモード: 起動時スナップショットの管理と、変更検知時の自動復元。"""

    def __init__(
        self,
        paths: list[str],
        logger: logging.Logger | None = None,
        backup_dir: str | Path | None = None,
    ) -> None:
        # ディレクトリは対象外（モジュールdocstring参照）。存在しないパスもスキップする。
        self._paths = [p for p in paths if Path(p).is_file()]
        self._skipped_dirs = [p for p in paths if Path(p).is_dir()]
        self._logger = logger
        self._backup_dir = Path(backup_dir) if backup_dir is not None else _DEFAULT_RESTORE_BACKUP_DIR
        self._snapshots: dict[str, bytes] = {}
        self._modes: dict[str, int] = {}

    def load_or_create_baselines(self) -> dict[str, bytes]:
        """各対象のベースラインを読み込む。バックアップが既に存在すればそれを正として使い、
        （改ざん後の再起動で現在の内容を新たな正解として上書きしてしまわないよう）
        無ければ現在の内容から新規作成する。
        """
        try:
            self._backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self._backup_dir, 0o700)
        except OSError as exc:
            if self._logger:
                self._logger.warning(f"整合性バックアップディレクトリを作成できません: {exc}")
            return {}

        if self._skipped_dirs and self._logger:
            self._logger.info(
                f"restoreモードはディレクトリ対象の自動復元に非対応です（検知のみ継続します）: {self._skipped_dirs}"
            )

        for path in self._paths:
            backup_file = self._backup_file_for(path)
            if backup_file.exists():
                try:
                    content = backup_file.read_bytes()
                except OSError as exc:
                    if self._logger:
                        self._logger.warning(f"{path} のバックアップ読み込みに失敗しました: {exc}")
                    continue
            else:
                try:
                    content = Path(path).read_bytes()
                except OSError as exc:
                    if self._logger:
                        self._logger.warning(f"{path} の初回スナップショット取得に失敗しました: {exc}")
                    continue
                try:
                    backup_file.write_bytes(content)
                    os.chmod(backup_file, 0o600)
                except OSError as exc:
                    if self._logger:
                        self._logger.warning(f"{path} のバックアップ書き込みに失敗しました: {exc}")
                    continue
            self._snapshots[path] = content
            try:
                self._modes[path] = Path(path).stat().st_mode & 0o777
            except OSError:
                pass

        return dict(self._snapshots)

    def modes(self) -> dict[str, int]:
        return dict(self._modes)

    def is_tracked(self, path: str) -> bool:
        """pathがrestoreモードの復元対象（スナップショット保持済みのファイル）かどうか。"""
        return path in self._snapshots

    def attempt_restore(self, path: str) -> RestoreResult:
        """pathがスナップショット対象なら、内容が異なる場合のみ書き戻す。

        戻り値: deviated（内容がスナップショットと異なっていたか）、
        restored（書き戻しに成功したか）。deviated=False は「復元処理自身の
        書き戻しによるecho」または「無関係な変更」を意味し、呼び出し側はアラートを
        抑制してよい。deviated=True かつ restored=False は書き戻し失敗を意味し、
        これは必ずアラートすること（検知できているのに直せていない状態のため）。
        """
        if path not in self._snapshots:
            return RestoreResult(deviated=False, restored=False)

        expected = self._snapshots[path]
        try:
            current = Path(path).read_bytes() if Path(path).exists() else None
        except OSError:
            current = None

        if current == expected:
            return RestoreResult(deviated=False, restored=False)

        try:
            Path(path).write_bytes(expected)
            if path in self._modes:
                os.chmod(path, self._modes[path])
        except OSError as exc:
            if self._logger:
                self._logger.warning(f"{path} の自動復元に失敗しました: {exc}")
            return RestoreResult(deviated=True, restored=False)

        if self._logger:
            self._logger.info(f"{path} を起動時スナップショットから自動復元しました。")
        return RestoreResult(deviated=True, restored=True)

    def _backup_file_for(self, path: str) -> Path:
        digest = hashlib.sha256(path.encode("utf-8")).hexdigest()
        return self._backup_dir / f"{digest}.bak"
