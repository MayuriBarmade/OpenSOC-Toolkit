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

    def test_ipv6_expanded_and_uppercase_forms(self):
        expanded = "2001:0DB8:0000:0000:0000:0000:0000:0001"
        self.assertEqual(normalize(expanded), ("ip", "2001:db8::1"))
        self.assertEqual(normalize(" 2001:DB8::1 "), normalize(expanded))

    def test_mixed_case_domain_with_trailing_dot(self):
        self.assertEqual(
            normalize("  Alerts.Example.COM. "),
            ("domain", "alerts.example.com"),
        )
        self.assertEqual(
            normalize("SOC-Lab.Example"),
            ("domain", "soc-lab.example"),
        )

    def test_hash_case_normalization(self):
        self.assertEqual(normalize("A" * 32), ("md5", "a" * 32))
        self.assertEqual(normalize("B" * 40), ("sha1", "b" * 40))

    def test_malformed_inputs(self):
        malformed = [
            "",
            "   ",
            "not a domain.example",
            "-bad.example",
            "bad-.example",
            "bad_domain.example",
            "example..com",
            "999.999.999.999",
            "2001:db8:::1",
            "g" * 32,
            None,
            123,
        ]
        for value in malformed:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    normalize(value)

    def test_multiple_matching_records(self):
        dataset = [
            {"id": "expanded-ipv6",
             "indicator": "2001:0db8:0000:0000:0000:0000:0000:0001"},
            {"id": "other-ipv6", "indicator": "2001:db8::2"},
            {"id": "compressed-ipv6", "indicator": "2001:DB8::1"},
            {"id": "domain", "indicator": "alerts.example.com"},
        ]
        result = enrich("2001:db8::1", dataset)
        self.assertEqual(result["indicator"], "2001:db8::1")
        self.assertEqual(result["type"], "ip")
        self.assertEqual(result["status"], "match")
        self.assertEqual(
            [record["id"] for record in result["matches"]],
            ["expanded-ipv6", "compressed-ipv6"],
        )

    def test_multiple_matching_domain_records(self):
        dataset = [
            {"id": "upper", "indicator": "ALERTS.EXAMPLE.COM."},
            {"id": "lower", "indicator": "alerts.example.com"},
            {"id": "other", "indicator": "other.example.com"},
        ]
        result = enrich("Alerts.Example.Com", dataset)
        self.assertEqual(result["status"], "match")
        self.assertEqual(
            [record["id"] for record in result["matches"]],
            ["upper", "lower"],
        )

    def test_malformed_reference_records(self):
        with self.assertRaises(ValueError):
            enrich("alerts.example.com", [{"source": "missing-indicator"}])
        with self.assertRaises(ValueError):
            enrich("alerts.example.com", [{"indicator": "not a domain.example"}])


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
