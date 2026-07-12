import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from loki_protection.default_deny import DefaultDenyController


def _make_controller(tmp_dir, firewall=None, dry_run=False, egress_overrides=None, **network_overrides):
    firewall = firewall or MagicMock()
    firewall.is_active.return_value = True
    firewall.allow_from.return_value = True
    firewall.set_default_deny_incoming.return_value = True
    firewall.allow_out_to.return_value = True
    firewall.set_default_deny_outgoing.return_value = True

    config = {
        "network": {
            "whitelist_ips": ["203.0.113.10"],
            "trusted_networks": ["127.0.0.0/8"],
            "default_deny_inbound": True,
            "egress": {"whitelist_ips": [], "default_deny_egress": False, **(egress_overrides or {})},
            **network_overrides,
        }
    }
    backup_dir = Path(tmp_dir) / "backup"
    ufw_files = [Path(tmp_dir) / "user.rules", Path(tmp_dir) / "user6.rules", Path(tmp_dir) / "ufw.default"]
    for f, content in zip(ufw_files, ["# original user.rules\n", "# original user6.rules\n", "DEFAULT_INPUT_POLICY=\"ACCEPT\"\n"]):
        f.write_text(content, encoding="utf-8")

    controller = DefaultDenyController(
        firewall, config, logger=None, dry_run=dry_run, backup_dir=backup_dir, ufw_files=ufw_files
    )
    return controller, firewall, backup_dir, ufw_files


class DefaultDenyDisabledTest(unittest.TestCase):
    def test_disabled_by_default_apply_returns_false(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, _, _ = _make_controller(tmp, default_deny_inbound=False)
            self.assertFalse(controller.is_enabled())
            self.assertFalse(controller.apply())
            firewall.allow_from.assert_not_called()
            firewall.set_default_deny_incoming.assert_not_called()


class DefaultDenyEnabledDirectionsTest(unittest.TestCase):
    def test_reports_inbound_only(self):
        with TemporaryDirectory() as tmp:
            controller, _, _, _ = _make_controller(tmp, default_deny_inbound=True)
            self.assertEqual(controller.enabled_directions(), ["inbound"])

    def test_reports_egress_only(self):
        with TemporaryDirectory() as tmp:
            controller, _, _, _ = _make_controller(
                tmp, default_deny_inbound=False, egress_overrides={"default_deny_egress": True}
            )
            self.assertEqual(controller.enabled_directions(), ["egress"])

    def test_reports_both(self):
        with TemporaryDirectory() as tmp:
            controller, _, _, _ = _make_controller(
                tmp, default_deny_inbound=True, egress_overrides={"default_deny_egress": True}
            )
            self.assertEqual(controller.enabled_directions(), ["inbound", "egress"])

    def test_reports_neither_when_disabled(self):
        with TemporaryDirectory() as tmp:
            controller, _, _, _ = _make_controller(tmp, default_deny_inbound=False)
            self.assertEqual(controller.enabled_directions(), [])


class DefaultDenySelfLockoutGuardTest(unittest.TestCase):
    def test_apply_refuses_when_ufw_inactive(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, _, _ = _make_controller(tmp)
            firewall.is_active.return_value = False
            self.assertFalse(controller.apply())
            firewall.allow_from.assert_not_called()
            firewall.set_default_deny_incoming.assert_not_called()

    def test_apply_refuses_when_no_allow_ips(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, _, _ = _make_controller(
                tmp, whitelist_ips=[], trusted_networks=[]
            )
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertFalse(controller.apply())
            firewall.allow_from.assert_not_called()
            firewall.set_default_deny_incoming.assert_not_called()


class DefaultDenyDryRunTest(unittest.TestCase):
    def test_dry_run_previews_without_applying(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, backup_dir, ufw_files = _make_controller(tmp, dry_run=True)
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                result = controller.apply()
            self.assertTrue(result)
            firewall.allow_from.assert_not_called()
            firewall.set_default_deny_incoming.assert_not_called()
            self.assertFalse(backup_dir.exists())

            # dry-run後のrestore()は何もしない（適用していないため）
            self.assertFalse(controller.restore())
            firewall.reload.assert_not_called()

    def test_preview_lists_expected_commands(self):
        with TemporaryDirectory() as tmp:
            controller, _, _, _ = _make_controller(tmp)
            cmds = controller.preview({"203.0.113.10"})
            self.assertIn("ufw allow from 203.0.113.10 to any comment loki-protection:default-deny-allow", cmds)
            self.assertEqual(cmds[-1], "ufw default deny incoming")


class DefaultDenyApplyRestoreTest(unittest.TestCase):
    def test_apply_backs_up_and_applies_rules(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, backup_dir, ufw_files = _make_controller(tmp)
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertTrue(controller.apply())

            # whitelist_ips + trusted_networks の両方が許可された
            allowed = {c.args[0] for c in firewall.allow_from.call_args_list}
            self.assertEqual(allowed, {"203.0.113.10", "127.0.0.0/8"})
            firewall.set_default_deny_incoming.assert_called_once_with(True)

            # 元のファイル内容がバックアップされている
            for f in ufw_files:
                backup_content = (backup_dir / f.name).read_text(encoding="utf-8")
                self.assertEqual(backup_content, f.read_text(encoding="utf-8"))

            # マーカーファイルが書き込まれる
            self.assertTrue((backup_dir / ".applied.json").exists())

    def test_apply_includes_active_ssh_session_ip(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, _, _ = _make_controller(tmp, whitelist_ips=[], trusted_networks=[])
            conn = MagicMock()
            conn.status = __import__("psutil").CONN_ESTABLISHED
            conn.laddr = MagicMock(port=22)
            conn.raddr = MagicMock(ip="198.51.100.5")
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[conn]):
                self.assertTrue(controller.apply())
            allowed = {c.args[0] for c in firewall.allow_from.call_args_list}
            self.assertEqual(allowed, {"198.51.100.5"})

    def test_restore_reverts_files_and_reloads(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, backup_dir, ufw_files = _make_controller(tmp)
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertTrue(controller.apply())

            # 実際のufwコマンドがファイルを書き換えたことを模擬する
            for f in ufw_files:
                f.write_text("# modified by ufw\n", encoding="utf-8")

            self.assertTrue(controller.restore())
            firewall.reload.assert_called_once()
            for f, original in zip(
                ufw_files, ["# original user.rules\n", "# original user6.rules\n", 'DEFAULT_INPUT_POLICY="ACCEPT"\n']
            ):
                self.assertEqual(f.read_text(encoding="utf-8"), original)
            self.assertFalse((backup_dir / ".applied.json").exists())

    def test_restore_without_prior_apply_is_noop(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, _, _ = _make_controller(tmp)
            self.assertFalse(controller.restore())
            firewall.reload.assert_not_called()

    def test_restore_keeps_marker_and_reports_failure_when_reload_fails(self):
        # 復元(ufw reload)が失敗した場合、マーカーを消して「復元済み」と偽ってはいけない。
        # マーカーは再試行可能な復旧トークンとして残り、restore()はFalseを返す。
        with TemporaryDirectory() as tmp:
            controller, firewall, backup_dir, _ = _make_controller(tmp)
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertTrue(controller.apply())

            firewall.reload.return_value = False
            self.assertFalse(controller.restore())
            self.assertTrue((backup_dir / ".applied.json").exists())

            # 再試行で成功すれば正しくマーカーが消える
            firewall.reload.return_value = True
            self.assertTrue(controller.restore())
            self.assertFalse((backup_dir / ".applied.json").exists())

    def test_apply_is_idempotent_across_process_restart(self):
        # apply -> (プロセス再起動を模擬: 新しいcontrollerインスタンス) -> apply
        with TemporaryDirectory() as tmp:
            controller1, firewall1, backup_dir, ufw_files = _make_controller(tmp)
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertTrue(controller1.apply())

            original_backup_content = (backup_dir / ufw_files[0].name).read_text(encoding="utf-8")

            # default-denyが既に有効な状態でufwがファイルを書き換えたと仮定
            ufw_files[0].write_text("# now under default-deny\n", encoding="utf-8")

            firewall2 = MagicMock()
            firewall2.is_active.return_value = True
            controller2, _, _, _ = _make_controller(tmp, firewall=firewall2)
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertTrue(controller2.apply())

            # 2回目のapply()は再バックアップも再適用もしない
            firewall2.allow_from.assert_not_called()
            firewall2.set_default_deny_incoming.assert_not_called()
            # 良好なオリジナルのバックアップが上書きされていないこと
            self.assertEqual((backup_dir / ufw_files[0].name).read_text(encoding="utf-8"), original_backup_content)

    def test_apply_rolls_back_automatically_on_partial_failure(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, backup_dir, ufw_files = _make_controller(tmp)
            firewall.set_default_deny_incoming.return_value = False
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertFalse(controller.apply())
            firewall.reload.assert_called_once()
            self.assertFalse((backup_dir / ".applied.json").exists())


class DefaultDenyInvalidEntryTest(unittest.TestCase):
    """設定に不正なIP/CIDRエントリが混ざっていても、デーモンを落とさずスキップする。

    以前はFirewallErrorが未捕捉のままデーモン起動処理へ伝播し、
    systemdのRestart=alwaysによる再起動ループを引き起こしていた。
    """

    def test_invalid_whitelist_entry_is_skipped_without_raising(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, _, _ = _make_controller(
                tmp, whitelist_ips=["203.0.113.10", "not-an-ip.example.com"]
            )
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertTrue(controller.apply())
            allowed = {c.args[0] for c in firewall.allow_from.call_args_list}
            self.assertEqual(allowed, {"203.0.113.10", "127.0.0.0/8"})

    def test_all_entries_invalid_refuses_apply_as_lockout_guard(self):
        # 不正エントリを除外した結果、許可IPが0件になる場合は
        # 「許可IPなし」と同じセルフロックアウト防止の経路で適用を中止する
        with TemporaryDirectory() as tmp:
            controller, firewall, _, _ = _make_controller(
                tmp, whitelist_ips=["bad-entry"], trusted_networks=["also/bad"]
            )
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertFalse(controller.apply())
            firewall.allow_from.assert_not_called()
            firewall.set_default_deny_incoming.assert_not_called()

    def test_unexpected_firewall_error_rolls_back_instead_of_raising(self):
        from loki_protection.firewall import FirewallError

        with TemporaryDirectory() as tmp:
            controller, firewall, backup_dir, _ = _make_controller(tmp)
            firewall.allow_from.side_effect = FirewallError("boom")
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertFalse(controller.apply())  # 例外を伝播させない
            firewall.reload.assert_called_once()
            self.assertFalse((backup_dir / ".applied.json").exists())


class DefaultDenyBackupFailureTest(unittest.TestCase):
    def test_apply_aborts_when_backup_cannot_be_written(self):
        # バックアップ無しで適用すると原状復帰の手段を失う（マーカーも書けず
        # restore()がno-opになり、default-denyが恒久残留する）ため中止すること。
        with TemporaryDirectory() as tmp:
            controller, firewall, _, _ = _make_controller(tmp)
            # backup_dirの親をファイルにして mkdir を必ず失敗させる
            blocker = Path(tmp) / "blocker"
            blocker.write_text("", encoding="utf-8")
            controller._backup_dir = blocker / "backup"
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertFalse(controller.apply())
            firewall.allow_from.assert_not_called()
            firewall.set_default_deny_incoming.assert_not_called()


class DefaultDenyEgressTest(unittest.TestCase):
    def test_egress_disabled_by_default(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, _, _ = _make_controller(
                tmp, default_deny_inbound=False, egress_overrides={"default_deny_egress": False}
            )
            self.assertFalse(controller.is_enabled())

    def test_egress_only_apply_does_not_touch_inbound(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, backup_dir, _ = _make_controller(
                tmp,
                default_deny_inbound=False,
                egress_overrides={"whitelist_ips": ["198.51.100.53"], "default_deny_egress": True},
            )
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertTrue(controller.apply())

            firewall.allow_from.assert_not_called()
            firewall.set_default_deny_incoming.assert_not_called()
            allowed = {c.args[0] for c in firewall.allow_out_to.call_args_list}
            # egress.whitelist_ips + whitelist_ips(203.0.113.10) + trusted_networks(127.0.0.0/8)
            self.assertEqual(allowed, {"198.51.100.53", "203.0.113.10", "127.0.0.0/8"})
            firewall.set_default_deny_outgoing.assert_called_once_with(True)
            self.assertTrue((backup_dir / ".applied.json").exists())

    def test_egress_refuses_when_no_allow_destinations(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, _, _ = _make_controller(
                tmp,
                default_deny_inbound=False,
                whitelist_ips=[],
                trusted_networks=[],
                egress_overrides={"whitelist_ips": [], "default_deny_egress": True},
            )
            self.assertFalse(controller.apply())
            firewall.allow_out_to.assert_not_called()
            firewall.set_default_deny_outgoing.assert_not_called()

    def test_both_inbound_and_egress_apply_share_single_backup(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, backup_dir, ufw_files = _make_controller(
                tmp,
                default_deny_inbound=True,
                egress_overrides={"whitelist_ips": ["198.51.100.53"], "default_deny_egress": True},
            )
            with patch("loki_protection.default_deny.psutil.net_connections", return_value=[]):
                self.assertTrue(controller.apply())

            firewall.set_default_deny_incoming.assert_called_once_with(True)
            firewall.set_default_deny_outgoing.assert_called_once_with(True)
            # 単一のバックアップ/マーカーで両方向を管理する
            self.assertTrue((backup_dir / ".applied.json").exists())
            for f in ufw_files:
                self.assertTrue((backup_dir / f.name).exists())

            # 復元も1回で両方向のバックアップを元に戻す
            for f in ufw_files:
                f.write_text("# modified\n", encoding="utf-8")
            self.assertTrue(controller.restore())
            firewall.reload.assert_called_once()
            self.assertFalse((backup_dir / ".applied.json").exists())

    def test_preview_includes_egress_commands_when_enabled(self):
        with TemporaryDirectory() as tmp:
            controller, _, _, _ = _make_controller(
                tmp,
                default_deny_inbound=False,
                egress_overrides={"default_deny_egress": True},
            )
            cmds = controller.preview(egress_ips={"198.51.100.53"})
            self.assertIn("ufw allow out to 198.51.100.53 comment loki-protection:default-deny-egress-allow", cmds)
            self.assertEqual(cmds[-1], "ufw default deny outgoing")
            # inbound無効時はinboundコマンドを含まない
            self.assertFalse(any("deny incoming" in c for c in cmds))

    def test_dry_run_does_not_apply_egress(self):
        with TemporaryDirectory() as tmp:
            controller, firewall, backup_dir, _ = _make_controller(
                tmp,
                dry_run=True,
                default_deny_inbound=False,
                egress_overrides={"whitelist_ips": ["198.51.100.53"], "default_deny_egress": True},
            )
            self.assertTrue(controller.apply())
            firewall.allow_out_to.assert_not_called()
            firewall.set_default_deny_outgoing.assert_not_called()
            self.assertFalse(backup_dir.exists())


if __name__ == "__main__":
    unittest.main()
