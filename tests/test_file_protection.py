import os
import shutil
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from loki_protection.file_protection import ImmutableProtector, RestoreSnapshotManager


class RestoreSnapshotManagerRealFilesystemTest(unittest.TestCase):
    """T2-3 restoreモードの受け入れ条件: 監視対象ファイルを書き換えると元に戻ること
    （モック無し・実際のファイルシステムで検証）。"""

    def test_modified_file_is_reverted_to_baseline(self):
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "watched.conf"
            target.write_text("original content\n", encoding="utf-8")
            backup_dir = Path(tmp) / "backup"

            manager = RestoreSnapshotManager([str(target)], backup_dir=backup_dir)
            manager.load_or_create_baselines()

            target.write_text("tampered by attacker\n", encoding="utf-8")
            result = manager.attempt_restore(str(target))

            self.assertTrue(result.deviated)
            self.assertTrue(result.restored)
            self.assertEqual(target.read_text(encoding="utf-8"), "original content\n")

    def test_no_op_when_content_unchanged_does_not_report_deviation(self):
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "watched.conf"
            target.write_text("original content\n", encoding="utf-8")
            backup_dir = Path(tmp) / "backup"

            manager = RestoreSnapshotManager([str(target)], backup_dir=backup_dir)
            manager.load_or_create_baselines()

            # 内容を変えていない状態でのイベント（echo等）はdeviated=Falseとして扱われる
            result = manager.attempt_restore(str(target))
            self.assertFalse(result.deviated)
            self.assertFalse(result.restored)

    def test_restart_reuses_existing_baseline_instead_of_current_tampered_content(self):
        # プロセス再起動時、既に改ざんされている可能性のある「現在の内容」を新たな
        # 正解として上書きしてはいけない（T2-1のバックアップクロバー問題と同じ理由）
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "watched.conf"
            target.write_text("good baseline\n", encoding="utf-8")
            backup_dir = Path(tmp) / "backup"

            manager1 = RestoreSnapshotManager([str(target)], backup_dir=backup_dir)
            manager1.load_or_create_baselines()

            # デーモン再起動前に攻撃者が改ざん
            target.write_text("tampered before restart\n", encoding="utf-8")

            manager2 = RestoreSnapshotManager([str(target)], backup_dir=backup_dir)
            snapshots = manager2.load_or_create_baselines()
            self.assertEqual(snapshots[str(target)], b"good baseline\n")

            result = manager2.attempt_restore(str(target))
            self.assertTrue(result.restored)
            self.assertEqual(target.read_text(encoding="utf-8"), "good baseline\n")

    def test_directory_targets_are_skipped_not_tracked(self):
        with TemporaryDirectory() as tmp:
            watched_dir = Path(tmp) / "watched_dir"
            watched_dir.mkdir()
            backup_dir = Path(tmp) / "backup"

            manager = RestoreSnapshotManager([str(watched_dir)], backup_dir=backup_dir)
            manager.load_or_create_baselines()
            self.assertFalse(manager.is_tracked(str(watched_dir)))

    def test_restore_failure_is_reported_not_silenced(self):
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "watched.conf"
            target.write_text("original\n", encoding="utf-8")
            backup_dir = Path(tmp) / "backup"

            manager = RestoreSnapshotManager([str(target)], backup_dir=backup_dir)
            manager.load_or_create_baselines()
            target.write_text("tampered\n", encoding="utf-8")

            with patch("loki_protection.file_protection.Path.write_bytes", side_effect=OSError("disk full")):
                result = manager.attempt_restore(str(target))
            self.assertTrue(result.deviated)
            self.assertFalse(result.restored)

    def test_backup_dir_and_files_are_not_world_readable(self):
        # /etc/shadow のハッシュ等がバックアップ経由で漏れないよう、パーミッションを絞る
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "shadow-like"
            target.write_text("root:$6$hash:...\n", encoding="utf-8")
            target.chmod(0o640)
            backup_dir = Path(tmp) / "backup"

            manager = RestoreSnapshotManager([str(target)], backup_dir=backup_dir)
            manager.load_or_create_baselines()

            self.assertEqual(stat.S_IMODE(backup_dir.stat().st_mode), 0o700)
            backup_files = [p for p in backup_dir.iterdir() if p.is_file()]
            self.assertEqual(len(backup_files), 1)
            self.assertEqual(stat.S_IMODE(backup_files[0].stat().st_mode), 0o600)


class TargetPathHandlerRestoreIntegrationTest(unittest.TestCase):
    """restoreモードでの二重アラート抑制・復元失敗時の必須アラートを確認する。"""

    def test_single_real_modification_produces_exactly_one_alert(self):
        from loki_protection.integrity_monitor import _TargetPathHandler

        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "watched.conf"
            target.write_text("original\n", encoding="utf-8")
            backup_dir = Path(tmp) / "backup"
            manager = RestoreSnapshotManager([str(target)], backup_dir=backup_dir)
            manager.load_or_create_baselines()

            alert_manager = MagicMock()
            handler = _TargetPathHandler({str(target)}, alert_manager, manager)

            target.write_text("tampered\n", encoding="utf-8")
            handler._report("modified", str(target))  # 1回目: 実際の改ざん検知 -> 復元される
            # 復元によりtarget内容はoriginalに一致した状態。この書き戻し自身が発生させる
            # echoイベントに対してattempt_restore()はdeviated=Falseを返すため、
            # 2回目の呼び出しは二重アラートを起こさない
            handler._report("modified", str(target))  # 2回目: echo相当

            self.assertEqual(alert_manager.alert.call_count, 1)

    def test_restore_failure_still_alerts(self):
        from loki_protection.integrity_monitor import _TargetPathHandler

        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "watched.conf"
            target.write_text("original\n", encoding="utf-8")
            backup_dir = Path(tmp) / "backup"
            manager = RestoreSnapshotManager([str(target)], backup_dir=backup_dir)
            manager.load_or_create_baselines()
            target.write_text("tampered\n", encoding="utf-8")

            alert_manager = MagicMock()
            handler = _TargetPathHandler({str(target)}, alert_manager, manager)

            with patch("loki_protection.file_protection.Path.write_bytes", side_effect=OSError("disk full")):
                handler._report("modified", str(target))

            alert_manager.alert.assert_called_once()
            self.assertFalse(alert_manager.alert.call_args.kwargs["details"]["auto_restored"])

    def test_directory_target_still_alerts_without_restore_manager_lookup_error(self):
        from loki_protection.integrity_monitor import _TargetPathHandler

        with TemporaryDirectory() as tmp:
            watched_dir = Path(tmp) / "watched_dir"
            watched_dir.mkdir()
            backup_dir = Path(tmp) / "backup"
            manager = RestoreSnapshotManager([str(watched_dir)], backup_dir=backup_dir)
            manager.load_or_create_baselines()

            alert_manager = MagicMock()
            handler = _TargetPathHandler({str(watched_dir)}, alert_manager, manager)
            new_file = watched_dir / "authorized_keys"
            new_file.write_text("ssh-rsa AAAA...\n", encoding="utf-8")

            handler._report("created", str(new_file))
            alert_manager.alert.assert_called_once()
            self.assertIsNone(alert_manager.alert.call_args.kwargs["details"]["auto_restored"])


class ImmutableProtectorTest(unittest.TestCase):
    def test_is_available_reflects_chattr_path(self):
        self.assertTrue(ImmutableProtector([], chattr_path="/usr/bin/chattr").is_available())
        self.assertFalse(ImmutableProtector([], chattr_path=None).is_available())

    def test_apply_unavailable_returns_empty_and_warns(self):
        logger = MagicMock()
        protector = ImmutableProtector(["/etc/passwd"], chattr_path=None, logger=logger)
        self.assertEqual(protector.apply(), [])
        logger.warning.assert_called_once()

    def test_apply_and_remove_use_chattr_with_expected_flags(self):
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "watched"
            target.write_text("x", encoding="utf-8")
            marker = Path(tmp) / "marker.json"

            protector = ImmutableProtector(
                [str(target)], chattr_path="/usr/bin/chattr", marker_path=marker
            )
            with patch("loki_protection.file_protection.os.geteuid", return_value=0):
                with patch("loki_protection.file_protection.subprocess.run") as mock_run:
                    mock_run.return_value = MagicMock(returncode=0)
                    applied = protector.apply()
                    self.assertEqual(applied, [str(target)])
                    self.assertEqual(mock_run.call_args[0][0], ["/usr/bin/chattr", "+i", str(target)])
                    self.assertTrue(marker.exists())

                    ok = protector.remove()
                    self.assertTrue(ok)
                    self.assertEqual(mock_run.call_args[0][0], ["/usr/bin/chattr", "-i", str(target)])
                    self.assertFalse(marker.exists())

    def test_remove_recovers_from_marker_after_process_restart(self):
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "watched"
            target.write_text("x", encoding="utf-8")
            marker = Path(tmp) / "marker.json"

            protector1 = ImmutableProtector([str(target)], chattr_path="/usr/bin/chattr", marker_path=marker)
            with patch("loki_protection.file_protection.os.geteuid", return_value=0):
                with patch("loki_protection.file_protection.subprocess.run") as mock_run:
                    mock_run.return_value = MagicMock(returncode=0)
                    protector1.apply()

            # プロセス再起動を模擬: 新しいインスタンス、_applied_pathsは空
            protector2 = ImmutableProtector([], chattr_path="/usr/bin/chattr", marker_path=marker)
            with patch("loki_protection.file_protection.os.geteuid", return_value=0):
                with patch("loki_protection.file_protection.subprocess.run") as mock_run:
                    mock_run.return_value = MagicMock(returncode=0)
                    self.assertTrue(protector2.remove())
                    self.assertEqual(mock_run.call_args[0][0], ["/usr/bin/chattr", "-i", str(target)])
            self.assertFalse(marker.exists())

    def test_remove_keeps_marker_when_chattr_fails(self):
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "watched"
            target.write_text("x", encoding="utf-8")
            marker = Path(tmp) / "marker.json"

            protector = ImmutableProtector([str(target)], chattr_path="/usr/bin/chattr", marker_path=marker)
            with patch("loki_protection.file_protection.os.geteuid", return_value=0):
                with patch("loki_protection.file_protection.subprocess.run") as mock_run:
                    mock_run.return_value = MagicMock(returncode=0)
                    protector.apply()

                    mock_run.return_value = MagicMock(returncode=1)
                    self.assertFalse(protector.remove())
            self.assertTrue(marker.exists())

    def test_dry_run_does_not_invoke_subprocess(self):
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "watched"
            target.write_text("x", encoding="utf-8")
            marker = Path(tmp) / "marker.json"
            protector = ImmutableProtector(
                [str(target)], chattr_path="/usr/bin/chattr", marker_path=marker, dry_run=True
            )
            with patch("loki_protection.file_protection.subprocess.run") as mock_run:
                applied = protector.apply()
                self.assertEqual(applied, [str(target)])
                mock_run.assert_not_called()
                # dry-runではマーカーも書かれない（実際には何も適用していないため）
                self.assertFalse(marker.exists())
                # remove()もFirewallControllerのdry_run同様、実行はせず「成功」を返す一貫した挙動
                self.assertTrue(protector.remove())
                mock_run.assert_not_called()


@unittest.skipUnless(shutil.which("chattr"), "chattr コマンドが見つかりません")
class ImmutableProtectorRealChattrTest(unittest.TestCase):
    """実際の chattr +i/-i を使った統合確認（rootでなければ+iは失敗するが、
    その場合でも例外を出さず安全にFalseへ倒れることを確認する）。"""

    def test_apply_without_root_fails_gracefully(self):
        if os.geteuid() == 0:
            self.skipTest("root権限では chattr +i が成功してしまうため非root専用のテスト")
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "watched"
            target.write_text("x", encoding="utf-8")
            marker = Path(tmp) / "marker.json"
            protector = ImmutableProtector([str(target)], marker_path=marker)
            applied = protector.apply()
            self.assertEqual(applied, [])


if __name__ == "__main__":
    unittest.main()
