"""許可フロー（Authorized Flow）: 入力検証・状態ファイル・UFWルールの開閉・期限切れ回収。

UFWの状態は FakeFirewall で模す（実機のUFWには一切触れない）。ルールが「開いたまま残る」
ことの検出が目的なので、FakeFirewall は許可ルールの集合を保持して list_rules() で
`ufw status` 相当の行を返す。
"""

import json
import os
import stat
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock

from loki_protection.authorized_flows import (
    FLOW_RULE_TAG_PREFIX,
    MAX_TTL_SEC,
    AuthorizedFlow,
    FlowError,
    FlowManager,
    FlowReaper,
    FlowStateError,
    FlowStore,
    find_deny_rules,
    flow_id,
    parse_flow_rules,
    parse_ttl,
    resolve_ttl,
    validate_port,
    validate_src,
)
from loki_protection.firewall import FirewallError

# 2026-10-02 の実機の `ufw status numbered`（誤遮断の再現元）から抜粋
REAL_UFW_LINES = [
    "Status: active",
    "",
    "     To                         Action      From",
    "     --                         ------      ----",
    "[ 1] Anywhere                   DENY IN     192.168.40.39              # loki-protection:auto-block",
    "[ 2] Anywhere                   DENY IN     10.48.154.54               # loki-protection:auto-block",
    "[ 4] Anywhere on tun0           ALLOW IN    Anywhere                  ",
    "[ 7] 192.168.40.118 8765/tcp    ALLOW IN    192.168.40.39              # temporary-vod-transfer",
    "[12] Anywhere (v6)              DENY IN     ::ffff:192.168.40.117      # loki-protection:auto-block",
]


def ufw_line(to, action, frm, comment="", number=None, plain=False):
    """ufw 自身の `ufw status` の行組み立てを再現する。

    ufw/backend_iptables.py の get_status より:
        tmp_str += "[%2d] " % (count)                       # numbered のときだけ
        dir_str = r.direction.upper()                       # "IN"
        if r.direction == "in" and not forward and not verbose and not show_count:
            dir_str = ""                                    # 通常の `ufw status` では IN を省略する
        tmp_str += "%-26s %-12s%-26s%s%s\n" % (dst, " ".join([action, dir_str]), src, attrib, comment)
    """
    dir_str = "" if plain else "IN"
    prefix = "" if (plain or number is None) else "[%2d] " % number
    comment_str = f" # {comment}" if comment else ""
    return (prefix + "%-26s %-12s%-26s%s%s" % (to, " ".join([action, dir_str]), frm, "", comment_str)).rstrip("\n")


class FakeFirewall:
    """許可フロー用ルールを保持するUFWの代役。失敗も注入できる。"""

    def __init__(self):
        self.rules: dict[tuple[str, int], str] = {}  # (src, port) -> comment
        self.extra_lines: list[str] = []
        self.fail_allow = False
        self.fail_delete = False
        self.lies_about_delete = False  # delete は成功(rc=0)を返すが、ルールは消えない
        self.status_available = True
        self.calls: list[tuple] = []

    def allow_flow(self, src, port, comment):
        self.calls.append(("allow", src, port, comment))
        if self.fail_allow:
            return False
        self.rules[(src, port)] = comment
        return True

    def delete_flow(self, src, port):
        self.calls.append(("delete", src, port))
        if self.fail_delete:
            return False
        if self.lies_about_delete:
            # 実機のufwは、仕様が一致しないと "Could not delete non-existent rule" を出して
            # 終了コード0で終わる。戻り値だけを信じると「閉じた」と誤認する。
            return True
        self.rules.pop((src, port), None)  # 既に無くても成功（ufwと同じく冪等）
        return True

    def list_rules(self):
        if not self.status_available:
            return None
        lines = ["Status: active", ""]
        for n, ((src, port), comment) in enumerate(self.rules.items(), start=1):
            lines.append(ufw_line(f"{port}/tcp", "ALLOW", src, comment, number=n))
        return lines + self.extra_lines

    def is_open(self, src, port):
        return (src, port) in self.rules


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.state_path = self.dir / "state" / "authorized-flows.json"
        self.clock = Clock()
        self.fw = FakeFirewall()
        self.store = FlowStore(self.state_path, clock=self.clock)
        self.manager = FlowManager(self.store, self.fw, clock=self.clock)


class ValidationTest(unittest.TestCase):
    def test_single_ip_accepted_and_ipv4_mapped_normalized(self):
        self.assertEqual(validate_src("192.168.40.39"), "192.168.40.39")
        self.assertEqual(validate_src("::ffff:192.168.40.39"), "192.168.40.39")
        self.assertEqual(validate_src("2001:db8::1"), "2001:db8::1")

    def test_cidr_ranges_and_blanket_addresses_rejected(self):
        for bad in ("192.168.40.0/24", "192.168.40.39/32", "10.0.0.0/8", "0.0.0.0", "::", "224.0.0.1",
                    "127.0.0.1", "::1", "255.255.255.255", "192.168.40.1-192.168.40.50", "any", "", "x; rm -rf /"):
            with self.assertRaises(FlowError, msg=bad):
                validate_src(bad)

    def test_port_must_be_a_single_valid_port(self):
        self.assertEqual(validate_port(8765), 8765)
        self.assertEqual(validate_port("8765"), 8765)
        for bad in (0, 65536, -1, "80-90", "http", None, True, "8.5"):
            with self.assertRaises(FlowError, msg=repr(bad)):
                validate_port(bad)

    def test_ttl_default_one_hour_and_hard_cap_24_hours(self):
        self.assertEqual(resolve_ttl(None), 3600)
        self.assertEqual(resolve_ttl(86400), 86400)
        for bad in (0, -5, 86401, 90000):
            with self.assertRaises(FlowError, msg=str(bad)):
                resolve_ttl(bad)

    def test_config_cannot_raise_the_cap_above_24_hours(self):
        with self.assertRaises(FlowError):
            resolve_ttl(86401, default_sec=3600, max_sec=10 * 86400)
        self.assertEqual(resolve_ttl(None, default_sec=10 * 86400, max_sec=10 * 86400), MAX_TTL_SEC)
        with self.assertRaises(FlowError):
            resolve_ttl(7200, default_sec=3600, max_sec=3600)  # 設定で下げることはできる

    def test_parse_ttl_formats(self):
        self.assertEqual(parse_ttl("90"), 90)
        self.assertEqual(parse_ttl("30m"), 1800)
        self.assertEqual(parse_ttl("1h"), 3600)
        self.assertEqual(parse_ttl("1d"), 86400)
        for bad in ("", "h", "1w", "-1h", "1.5h", "forever"):
            with self.assertRaises(FlowError, msg=bad):
                parse_ttl(bad)


class StoreTest(Base):
    def _add(self, src="192.168.40.39", port=8765, ttl=3600):
        return self.manager.add(src, port, ttl_sec=ttl)

    def test_match_requires_both_source_ip_and_local_port(self):
        self._add()
        self.assertTrue(self.store.is_authorized("192.168.40.39", 8765))
        self.assertFalse(self.store.is_authorized("192.168.40.39", 4444), "同じIPの別ポートは許可されない")
        self.assertFalse(self.store.is_authorized("192.168.40.40", 8765), "別IPの同じポートは許可されない")
        self.assertFalse(self.store.is_authorized("192.168.40.0", 8765))

    def test_ipv4_mapped_peer_matches_the_ipv4_flow(self):
        self._add()
        self.assertTrue(self.store.is_authorized("::ffff:192.168.40.39", 8765))

    def test_flow_stops_matching_when_it_expires_even_if_the_rule_is_still_open(self):
        self._add(ttl=60)
        self.clock.advance(59)
        self.assertTrue(self.store.is_authorized("192.168.40.39", 8765))
        self.clock.advance(2)
        self.assertFalse(self.store.is_authorized("192.168.40.39", 8765))
        self.assertTrue(self.fw.is_open("192.168.40.39", 8765), "回収前でも信頼は失効している")

    def test_missing_state_file_means_nothing_is_authorized(self):
        self.assertEqual(self.store.load(), [])
        self.assertIsNone(self.store.last_error)

    def test_corrupt_state_fails_closed_and_is_never_overwritten(self):
        self._add()
        self.state_path.write_text("{not json", encoding="utf-8")
        os.chmod(self.state_path, 0o600)
        store = FlowStore(self.state_path, clock=self.clock)
        self.assertFalse(store.is_authorized("192.168.40.39", 8765))
        self.assertIn("壊れています", store.last_error)
        with self.assertRaises(FlowStateError):
            store.mutate(lambda flows: flows)
        self.assertEqual(self.state_path.read_text(encoding="utf-8"), "{not json")

    def test_wrong_shape_fails_closed(self):
        self.state_path.parent.mkdir(parents=True)
        self.state_path.write_text(json.dumps({"flows": "all"}), encoding="utf-8")
        os.chmod(self.state_path, 0o600)
        self.assertFalse(FlowStore(self.state_path, clock=self.clock).is_authorized("192.168.40.39", 8765))

    def test_state_file_writable_by_others_is_not_trusted(self):
        self._add()
        os.chmod(self.state_path, 0o666)
        store = FlowStore(self.state_path, clock=self.clock)
        self.assertFalse(store.is_authorized("192.168.40.39", 8765))
        self.assertIn("書き込み可能", store.last_error)

    def test_invalid_entries_are_ignored_but_valid_ones_survive(self):
        self.state_path.parent.mkdir(parents=True)
        good = AuthorizedFlow(flow_id("192.168.40.39", 8765), "192.168.40.39", 8765, 0.0, self.clock.now + 60)
        bad_cidr = dict(good.to_dict(), src="192.168.40.0/24")
        bad_port = dict(good.to_dict(), port=0)
        self.state_path.write_text(
            json.dumps({"version": 1, "flows": [bad_cidr, bad_port, good.to_dict()]}), encoding="utf-8"
        )
        os.chmod(self.state_path, 0o600)
        store = FlowStore(self.state_path, clock=self.clock)
        self.assertEqual([f.src for f in store.load()], ["192.168.40.39"])
        self.assertFalse(store.is_authorized("192.168.40.0", 8765))

    def test_state_file_is_private_and_leaves_no_temp_files(self):
        self._add()
        mode = stat.S_IMODE(os.stat(self.state_path).st_mode)
        self.assertEqual(mode, 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.state_path.parent).st_mode), 0o700)
        leftovers = [p.name for p in self.state_path.parent.iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    def test_external_change_is_picked_up_without_restart(self):
        reader = FlowStore(self.state_path, clock=self.clock)
        self.assertFalse(reader.is_authorized("192.168.40.39", 8765))
        self._add()
        self.assertTrue(reader.is_authorized("192.168.40.39", 8765))
        self.manager.remove("192.168.40.39", 8765)
        self.assertFalse(reader.is_authorized("192.168.40.39", 8765))

    def test_concurrent_mutations_do_not_lose_entries(self):
        def worker(n):
            self.manager.add("10.0.0.%d" % n, 9000 + n, ttl_sec=600)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(1, 21)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(self.store.read()), 20)
        self.assertEqual(len(self.fw.rules), 20)


class ManagerTest(Base):
    def test_add_creates_state_and_a_single_ip_single_port_rule_with_a_tag(self):
        flow = self.manager.add("192.168.40.39", 8765)
        self.assertEqual(flow.expires_at - flow.created_at, 3600)
        self.assertEqual(
            self.fw.calls[0], ("allow", "192.168.40.39", 8765, FLOW_RULE_TAG_PREFIX + flow_id("192.168.40.39", 8765))
        )
        self.assertEqual(len(self.store.read()), 1)

    def test_add_rejects_blanket_requests_and_creates_nothing(self):
        for src, port, ttl in (
            ("192.168.40.0/24", 8765, None),
            ("0.0.0.0", 8765, None),
            ("192.168.40.39", "1-65535", None),
            ("192.168.40.39", 8765, 86401),
            ("192.168.40.39", 8765, 0),
        ):
            with self.assertRaises(FlowError, msg=(src, port, ttl)):
                self.manager.add(src, port, ttl_sec=ttl)
        self.assertEqual(self.fw.calls, [])
        self.assertFalse(self.state_path.exists())

    def test_failed_rule_creation_rolls_the_state_back(self):
        self.fw.fail_allow = True
        with self.assertRaises(FlowError):
            self.manager.add("192.168.40.39", 8765)
        self.assertEqual(self.store.read(), [])
        self.assertFalse(self.store.is_authorized("192.168.40.39", 8765))

    def test_firewall_error_also_rolls_back(self):
        self.fw.allow_flow = MagicMock(side_effect=FirewallError("boom"))
        with self.assertRaises(FlowError):
            self.manager.add("192.168.40.39", 8765)
        self.assertEqual(self.store.read(), [])

    def test_state_is_written_before_the_rule_so_a_crash_cannot_leave_an_unreapable_rule(self):
        observed = {}

        def allow(src, port, comment):
            observed["state_had_entry"] = self.store.read() != []
            return True

        self.fw.allow_flow = allow
        self.manager.add("192.168.40.39", 8765)
        self.assertTrue(observed["state_had_entry"])

    def test_adding_again_extends_the_same_flow(self):
        first = self.manager.add("192.168.40.39", 8765, ttl_sec=600)
        self.clock.advance(300)
        second = self.manager.add("192.168.40.39", 8765, ttl_sec=600)
        self.assertEqual(first.id, second.id)
        self.assertEqual(len(self.store.read()), 1)
        self.assertEqual(self.store.read()[0].expires_at, second.expires_at)
        self.assertEqual(self.manager.reap().orphans_removed, [], "延長しても自分のルールを孤児として閉じない")
        self.assertTrue(self.fw.is_open("192.168.40.39", 8765))

    def test_remove_closes_rule_and_revokes_trust(self):
        self.manager.add("192.168.40.39", 8765)
        removed = self.manager.remove("192.168.40.39", 8765)
        self.assertEqual(len(removed), 1)
        self.assertFalse(self.fw.is_open("192.168.40.39", 8765))
        self.assertFalse(self.store.is_authorized("192.168.40.39", 8765))
        self.assertEqual(self.manager.remove("192.168.40.39", 8765), [])

    def test_failed_remove_revokes_trust_immediately_and_the_reaper_finishes_the_job(self):
        self.manager.add("192.168.40.39", 8765)
        self.fw.fail_delete = True
        with self.assertRaises(FlowError):
            self.manager.remove("192.168.40.39", 8765)
        self.assertFalse(self.store.is_authorized("192.168.40.39", 8765), "ルールが残っていても信頼しない")
        self.assertTrue(self.fw.is_open("192.168.40.39", 8765))
        self.fw.fail_delete = False
        result = self.manager.reap()
        self.assertEqual(len(result.expired_removed), 1)
        self.assertFalse(self.fw.is_open("192.168.40.39", 8765))

    def test_shadowing_deny_is_reported_and_never_deleted(self):
        self.fw.extra_lines = REAL_UFW_LINES[4:5] + REAL_UFW_LINES[-1:]
        self.manager.add("192.168.40.39", 8765)
        denies = self.manager.shadowing_denies("192.168.40.39")
        self.assertEqual(len(denies), 1)
        self.assertIn("DENY IN", denies[0])
        self.assertNotIn(("delete", "192.168.40.39", 8765), [c for c in self.fw.calls if c[0] == "delete"])
        self.assertEqual(self.manager.shadowing_denies("192.168.40.99"), [])


class ReapTest(Base):
    def test_expired_flow_closes_its_rule_even_when_no_daemon_is_running(self):
        """デーモン停止中に期限が切れても、独立した回収（timer→allow-flow reap）が閉じる。"""
        self.manager.add("192.168.40.39", 8765, ttl_sec=600)
        self.clock.advance(601)  # この間、誰も回収していない（=デーモン停止中）
        self.assertTrue(self.fw.is_open("192.168.40.39", 8765))
        fresh = FlowManager(FlowStore(self.state_path, clock=self.clock), self.fw, clock=self.clock)  # 別プロセス相当
        result = fresh.reap()
        self.assertEqual([f.port for f in result.expired_removed], [8765])
        self.assertFalse(self.fw.is_open("192.168.40.39", 8765))
        self.assertEqual(fresh.list(), [])

    def test_active_flows_are_left_alone(self):
        self.manager.add("192.168.40.39", 8765, ttl_sec=600)
        self.manager.add("192.168.40.40", 9000, ttl_sec=60)
        self.clock.advance(120)
        result = self.manager.reap()
        self.assertEqual([f.src for f in result.expired_removed], ["192.168.40.40"])
        self.assertTrue(self.fw.is_open("192.168.40.39", 8765))
        self.assertFalse(self.fw.is_open("192.168.40.40", 9000))
        self.assertTrue(self.store.is_authorized("192.168.40.39", 8765))

    def test_reap_failure_keeps_the_entry_and_is_retried(self):
        self.manager.add("192.168.40.39", 8765, ttl_sec=60)
        self.clock.advance(61)
        self.fw.fail_delete = True
        failed = self.manager.reap()
        self.assertFalse(failed.ok)
        self.assertEqual(len(failed.expired_failed), 1)
        self.assertEqual(len(self.store.read()), 1, "閉じられなかったエントリは残して再試行する")
        self.assertFalse(self.store.is_authorized("192.168.40.39", 8765), "その間も信頼しない")
        self.fw.fail_delete = False
        self.assertTrue(self.manager.reap().ok)
        self.assertFalse(self.fw.is_open("192.168.40.39", 8765))

    def test_delete_that_reports_success_but_leaves_the_rule_is_a_failure_not_a_success(self):
        """`ufw delete` は一致しないと rc=0 で何も消さない。再読み込みで確認し、残っていれば
        状態を消さずに失敗として扱う（状態だけ消えて開いたまま、を防ぐ）。"""
        self.manager.add("192.168.40.39", 8765, ttl_sec=60)
        self.clock.advance(61)
        self.fw.lies_about_delete = True
        result = self.manager.reap()
        self.assertFalse(result.ok)
        self.assertEqual(len(result.expired_failed), 1)
        self.assertEqual(result.expired_removed, [])
        self.assertEqual(len(self.store.read()), 1, "閉じたと確認できるまで状態を残す")
        self.assertTrue(self.fw.is_open("192.168.40.39", 8765))
        self.fw.lies_about_delete = False
        self.assertTrue(self.manager.reap().ok)
        self.assertFalse(self.fw.is_open("192.168.40.39", 8765))

    def test_orphan_delete_that_leaves_the_rule_is_reported_as_failed(self):
        self.fw.rules[("192.168.40.39", 8765)] = FLOW_RULE_TAG_PREFIX + "0badf00d"
        self.fw.lies_about_delete = True
        result = self.manager.reap()
        self.assertEqual(result.orphans_removed, [])
        self.assertEqual([r.port for r in result.orphans_failed], [8765])

    def test_remove_with_a_delete_that_leaves_the_rule_revokes_trust_and_raises(self):
        self.manager.add("192.168.40.39", 8765)
        self.fw.lies_about_delete = True
        with self.assertRaises(FlowError):
            self.manager.remove("192.168.40.39", 8765)
        self.assertFalse(self.store.is_authorized("192.168.40.39", 8765))
        self.assertEqual(len(self.store.read()), 1, "ルールが残っている間は状態も残し、回収器が再試行する")

    def test_unreadable_ufw_status_does_not_turn_a_successful_delete_into_a_failure(self):
        self.manager.add("192.168.40.39", 8765, ttl_sec=60)
        self.clock.advance(61)
        self.fw.status_available = False
        self.assertEqual(len(self.manager.reap().expired_removed), 1)

    def test_reap_is_idempotent(self):
        self.manager.add("192.168.40.39", 8765, ttl_sec=60)
        self.clock.advance(61)
        self.assertTrue(self.manager.reap().changed)
        again = self.manager.reap()
        self.assertTrue(again.ok)
        self.assertFalse(again.changed)

    def test_tagged_rule_without_state_is_closed_as_an_orphan(self):
        self.fw.rules[("192.168.40.39", 8765)] = FLOW_RULE_TAG_PREFIX + flow_id("192.168.40.39", 8765)
        result = self.manager.reap()
        self.assertEqual([r.port for r in result.orphans_removed], [8765])
        self.assertFalse(self.fw.is_open("192.168.40.39", 8765))

    def test_rules_of_active_flows_are_not_treated_as_orphans(self):
        self.manager.add("192.168.40.39", 8765)
        self.assertEqual(self.manager.reap().orphans_removed, [])
        self.assertTrue(self.fw.is_open("192.168.40.39", 8765))

    def test_untagged_manual_rules_are_never_touched(self):
        self.fw.rules[("192.168.40.39", 8765)] = "temporary-vod-transfer"
        result = self.manager.reap()
        self.assertEqual(result.orphans_removed, [])
        self.assertTrue(self.fw.is_open("192.168.40.39", 8765))

    def test_corrupt_state_closes_every_tagged_rule_and_leaves_the_file_alone(self):
        flow = self.manager.add("192.168.40.39", 8765)
        self.state_path.write_text("{broken", encoding="utf-8")
        os.chmod(self.state_path, 0o600)
        fresh = FlowManager(FlowStore(self.state_path, clock=self.clock), self.fw, clock=self.clock)
        result = fresh.reap()
        self.assertIn("壊れています", result.state_error)
        self.assertFalse(result.ok)
        self.assertEqual([r.flow_id for r in result.orphans_removed], [flow.id])
        self.assertFalse(self.fw.is_open("192.168.40.39", 8765), "状態が信用できないときはルールを閉じる")
        self.assertEqual(self.state_path.read_text(encoding="utf-8"), "{broken")

    def test_ufw_status_unavailable_skips_the_orphan_scan_but_still_reaps_expiry(self):
        self.manager.add("192.168.40.39", 8765, ttl_sec=60)
        self.clock.advance(61)
        self.fw.status_available = False
        result = self.manager.reap()
        self.assertEqual(len(result.expired_removed), 1)
        self.assertEqual(result.orphans_removed, [])


class UfwParsingTest(unittest.TestCase):
    def test_parse_flow_rules_reads_only_tagged_allow_rules(self):
        lines = REAL_UFW_LINES + [
            "[ 9] 8765/tcp                  ALLOW IN    192.168.40.39              # loki-protection:flow:ab12cd34",
            "10001/tcp (v6)                 ALLOW IN    2001:db8::1                # loki-protection:flow:00ff00ff",
        ]
        rules = parse_flow_rules(lines)
        self.assertEqual([(r.src, r.port, r.flow_id) for r in rules],
                         [("192.168.40.39", 8765, "ab12cd34"), ("2001:db8::1", 10001, "00ff00ff")])

    def test_real_manual_rule_and_auto_block_rules_are_not_flow_rules(self):
        self.assertEqual(parse_flow_rules(REAL_UFW_LINES), [])

    def test_parser_reads_ufws_own_numbered_and_plain_formats(self):
        """ufw status は numbered では `ALLOW IN`、通常は `ALLOW`（IN省略）と表示する。
        list_rules() は numbered を使うが、パーサは両方を読めなければならない。"""
        tag = FLOW_RULE_TAG_PREFIX + "ab12cd34"
        for plain in (False, True):
            lines = [
                ufw_line("8765/tcp", "ALLOW", "192.168.40.39", tag, number=9, plain=plain),
                ufw_line("Anywhere", "DENY", "192.168.40.39", "loki-protection:auto-block", number=1, plain=plain),
            ]
            self.assertEqual(
                [(r.src, r.port, r.flow_id) for r in parse_flow_rules(lines)],
                [("192.168.40.39", 8765, "ab12cd34")],
                f"plain={plain}",
            )
            self.assertEqual(len(find_deny_rules(lines, "192.168.40.39")), 1, f"plain={plain}")

    def test_find_deny_rules_matches_the_source_ip_including_mapped_form(self):
        self.assertEqual(len(find_deny_rules(REAL_UFW_LINES, "192.168.40.39")), 1)
        self.assertEqual(len(find_deny_rules(REAL_UFW_LINES, "192.168.40.117")), 1)
        self.assertEqual(find_deny_rules(REAL_UFW_LINES, "192.168.40.200"), [])


class ReaperReportTest(unittest.TestCase):
    def _result(self, **kw):
        from loki_protection.authorized_flows import ReapResult

        return ReapResult(**kw)

    def _flow(self):
        return AuthorizedFlow(flow_id("192.168.40.39", 8765), "192.168.40.39", 8765, 0.0, 1.0)

    def test_expiry_is_logged_quietly(self):
        alert = MagicMock()
        FlowReaper.report(alert, self._result(expired_removed=[self._flow()]), set())
        kw = alert.alert.call_args.kwargs
        self.assertEqual((kw["event_type"], kw["severity"], kw["notify"]), ("authorized_flow_expired", "info", False))

    def test_failure_to_close_is_critical_and_reported_once(self):
        alert = MagicMock()
        seen: set[str] = set()
        result = self._result(expired_failed=[self._flow()])
        FlowReaper.report(alert, result, seen)
        FlowReaper.report(alert, result, seen)
        criticals = [c for c in alert.alert.call_args_list if c.kwargs["severity"] == "critical"]
        self.assertEqual(len(criticals), 1)
        self.assertEqual(criticals[0].kwargs["event_type"], "authorized_flow_reap_failed")

    def test_recovered_failure_can_alert_again_later(self):
        alert = MagicMock()
        seen: set[str] = set()
        failing = self._result(expired_failed=[self._flow()])
        FlowReaper.report(alert, failing, seen)
        FlowReaper.report(alert, self._result(), seen)  # 回復
        FlowReaper.report(alert, failing, seen)
        criticals = [c for c in alert.alert.call_args_list if c.kwargs["severity"] == "critical"]
        self.assertEqual(len(criticals), 2)

    def test_reaper_thread_survives_a_manager_exception(self):
        manager = MagicMock()
        manager.reap.side_effect = RuntimeError("ufw exploded")
        reaper = FlowReaper(manager, MagicMock(), threading.Event(), interval_sec=5)
        self.assertIsNone(reaper.reap_once())  # 例外を外へ出さない


class SystemdUnitsTest(unittest.TestCase):
    ROOT = Path(__file__).resolve().parent.parent / "systemd"

    def test_reaper_is_independent_of_the_daemon_and_runs_every_minute(self):
        service = (self.ROOT / "loki-protection-flow-reaper.service").read_text(encoding="utf-8")
        timer = (self.ROOT / "loki-protection-flow-reaper.timer").read_text(encoding="utf-8")
        self.assertIn("Type=oneshot", service)
        self.assertIn("allow-flow reap", service)
        self.assertNotIn("Requires=loki-protection.service", service)
        self.assertNotIn("BindsTo", service)
        self.assertIn("OnBootSec=", timer, "再起動後もUFWルールは残るため、起動時にも回収する")
        self.assertIn("OnUnitActiveSec=1min", timer)
        self.assertIn("WantedBy=timers.target", timer)


if __name__ == "__main__":
    unittest.main()
