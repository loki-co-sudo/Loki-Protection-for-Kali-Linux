import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from loki_protection.config import DEFAULT_CONFIG, init_default_config, load_config, save_config


class ConfigTest(unittest.TestCase):
    def test_load_missing_file_returns_default(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "missing.json"
            config = load_config(path)
            self.assertEqual(config, DEFAULT_CONFIG)
            # デフォルトを書き換えても load_config の返り値がミュータブルに共有されないこと
            config["network"]["whitelist_ips"].append("1.2.3.4")
            self.assertEqual(DEFAULT_CONFIG["network"]["whitelist_ips"], [])

    def test_deep_merge_preserves_defaults(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "config.json"
            path.write_text(json.dumps({"network": {"whitelist_ips": ["203.0.113.5"]}}), encoding="utf-8")
            config = load_config(path)
            self.assertEqual(config["network"]["whitelist_ips"], ["203.0.113.5"])
            # マージされていない他のキー（monitored_ports_exclude等）はデフォルトのまま残る
            self.assertEqual(config["network"]["monitored_ports_exclude"], [22])
            self.assertEqual(config["scan_interval_sec"], 1)

    def test_invalid_json_raises_value_error(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "bad.json"
            path.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(path)

    def test_save_and_reload_roundtrip(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "config.json"
            save_config(path, {"network": {"whitelist_ips": ["9.9.9.9"]}})
            reloaded = load_config(path)
            self.assertEqual(reloaded["network"]["whitelist_ips"], ["9.9.9.9"])

    def test_init_default_config_does_not_overwrite_without_force(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "config.json"
            save_config(path, {"network": {"whitelist_ips": ["1.1.1.1"]}})
            init_default_config(path, force=False)
            reloaded = load_config(path)
            self.assertEqual(reloaded["network"]["whitelist_ips"], ["1.1.1.1"])


if __name__ == "__main__":
    unittest.main()
