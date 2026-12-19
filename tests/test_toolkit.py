import contextlib
import importlib.util
import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from opensoc.cli import main
from opensoc.fim import snapshot, compare
from opensoc.ioc import normalize, enrich
from opensoc.io import read_json, read_jsonl
from opensoc.logs import analyze
from opensoc.report import render
from opensoc.scanner import scan

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class IntegrityTests(unittest.TestCase):
    def test_create_modify_delete(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("old")
            (root / "b.txt").write_text("delete")
            old = snapshot(root)
            (root / "a.txt").write_text("new")
            (root / "b.txt").unlink()
            (root / "c.txt").write_text("create")
            changes = compare(old, snapshot(root))
            self.assertEqual({item["path"]: item["kind"] for item in changes},
                             {"a.txt": "modified", "b.txt": "deleted", "c.txt": "created"})

    def test_unchanged(self):
        with TemporaryDirectory() as tmp:
            snap = snapshot(tmp)
            self.assertEqual(compare(snap, snap), [])

    def test_invalid_baseline(self):
        with self.assertRaises(ValueError):
            compare({}, {})

    def test_cli_protects_output(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "lab"
            root.mkdir()
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["baseline", str(root), "--out", str(root / "bad.json")]), 2)
                output = Path(tmp) / "snapshot.json"
                self.assertEqual(main(["baseline", str(root), "--out", str(output)]), 0)
                self.assertEqual(main(["baseline", str(root), "--out", str(output)]), 2)


class IOCTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(normalize(" SUSPICIOUS.Example. "), ("domain", "suspicious.example"))
        self.assertEqual(normalize("2001:0db8::1"), ("ip", "2001:db8::1"))
        self.assertEqual(normalize("A" * 64), ("sha256", "a" * 64))

    def test_local_lookup(self):
        dataset = read_json(EXAMPLES / "indicators.json")
        self.assertEqual(enrich("192.0.2.10", dataset)["status"], "match")
        self.assertEqual(enrich("192.0.2.11", dataset)["status"], "unknown")

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            normalize("https://example.com/path")
        with self.assertRaises(ValueError):
            enrich("example.com", {})


class LogsTests(unittest.TestCase):
    def test_lab_and_order(self):
        events = list(read_jsonl(EXAMPLES / "events.jsonl"))
        alerts = analyze(reversed(events))
        self.assertEqual([a["rule"] for a in alerts],
                         ["repeated_auth_failures", "success_after_failures", "firewall_block"])
        self.assertEqual(alerts[0]["count"], 5)

    def test_fails_outside_window(self):
        events = list(read_jsonl(EXAMPLES / "events.jsonl"))[:2]
        events[1]["timestamp"] = "2026-01-02T10:01:00Z"
        self.assertEqual(analyze(events, threshold=2), [])

    def test_success_after_different_accounts(self):
        events = list(read_jsonl(EXAMPLES / "events.jsonl"))[:6]
        events[-1]["user"] = "another-user"
        self.assertEqual([item["rule"] for item in analyze(events)], ["repeated_auth_failures"])

    def test_malformed_event(self):
        with self.assertRaises(ValueError):
            analyze([{"event_id": 4625, "timestamp": "invalid"}])
        with self.assertRaises(ValueError):
            analyze([], threshold=1)

    def test_invalid_jsonl(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.jsonl"
            path.write_text("[]")
            with self.assertRaises(ValueError):
                list(read_jsonl(path))


class ReportTests(unittest.TestCase):
    def test_escaping(self):
        report = render([{"severity": "<script>", "rule": "<img>", "source_ip": "192.0.2.1"}])
        self.assertNotIn("<script>", report)
        self.assertNotIn("<img>", report)
        self.assertIn("&lt;script&gt;", report)

    def test_empty_and_invalid(self):
        self.assertIn("No alerts", render([]))
        with self.assertRaises(ValueError):
            render({})

    def test_cli_end_to_end(self):
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / "alerts.json"
            report = Path(tmp) / "report.html"
            self.assertEqual(main(["logs", str(EXAMPLES / "events.jsonl"), "--out", str(output)]), 0)
            self.assertEqual(len(read_json(output)), 3)
            self.assertEqual(main(["report", str(output), "--out", str(report)]), 0)
            self.assertIn("success_after_failures", report.read_text(encoding="utf-8"))


class YaraTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("yara"), "optional yara-python not installed")
    def test_harmless_marker(self):
        rules = EXAMPLES.parent / "detection_rules/yara/training_marker.yar"
        result = scan(EXAMPLES / "test-marker.txt", rules)
        self.assertEqual(result[0]["rule"], "OpenSOC_Training_Marker")
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "benign.txt"
            path.write_text("unrelated content")
            self.assertEqual(scan(path, rules), [])


if __name__ == "__main__":
    unittest.main()
