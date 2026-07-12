import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from loki_protection.event_export import EventExporter


class EventExporterTest(unittest.TestCase):
    def test_export_writes_json_line_with_expected_fields(self):
        with TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "events.jsonl"
            exporter = EventExporter(out_path, min_severity="critical")
            exporter.export("unknown_inbound_connection", "critical", {"remote_ip": "203.0.113.1"})

            lines = out_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            record = json.loads(lines[0])
            self.assertEqual(record["event_type"], "unknown_inbound_connection")
            self.assertEqual(record["severity"], "critical")
            self.assertEqual(record["details"]["remote_ip"], "203.0.113.1")
            self.assertIn("timestamp", record)

    def test_events_below_min_severity_are_not_written(self):
        with TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "events.jsonl"
            exporter = EventExporter(out_path, min_severity="critical")
            exporter.export("new_listen_port", "low", {"port": 4444})

            self.assertFalse(out_path.exists())

    def test_min_severity_warning_includes_warning_and_critical_but_not_low(self):
        with TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "events.jsonl"
            exporter = EventExporter(out_path, min_severity="warning")
            exporter.export("a", "low", {})
            exporter.export("b", "warning", {})
            exporter.export("c", "critical", {})

            lines = out_path.read_text(encoding="utf-8").splitlines()
            severities = [json.loads(ln)["severity"] for ln in lines]
            self.assertEqual(severities, ["warning", "critical"])

    def test_output_is_pure_json_lines_across_multiple_events(self):
        with TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "events.jsonl"
            exporter = EventExporter(out_path, min_severity="critical")
            exporter.export("event_a", "critical", {"n": 1})
            exporter.export("event_b", "critical", {"n": 2})

            lines = [ln for ln in out_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 2)
            for line in lines:
                record = json.loads(line)
                self.assertIn("event_type", record)
                self.assertIn("severity", record)

    def test_write_failure_warns_but_does_not_raise(self):
        with TemporaryDirectory() as tmp:
            logger = MagicMock()
            out_path = Path(tmp) / "events.jsonl"
            exporter = EventExporter(out_path, min_severity="critical", logger=logger)
            with patch("loki_protection.event_export.Path.open", side_effect=OSError("disk full")):
                exporter.export("event_a", "critical", {})  # 例外を出さないこと
            logger.warning.assert_called_once()


if __name__ == "__main__":
    unittest.main()
