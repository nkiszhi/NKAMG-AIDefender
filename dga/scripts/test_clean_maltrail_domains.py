import csv
import gzip
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("clean_maltrail_domains.py")
spec = importlib.util.spec_from_file_location("clean_maltrail_domains", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class DomainIndicatorTests(unittest.TestCase):
    def test_plain_domain_and_normalization(self):
        self.assertEqual(module.parse_domain_indicator("Example.COM.")[:2], ("example.com", "fqdn"))
    def test_url_strips_path_query_and_port(self):
        self.assertEqual(module.parse_domain_indicator("https://Example.com:8443/a?q=1")[0], "example.com")
    def test_idn_normalizes_to_ascii(self):
        self.assertEqual(module.parse_domain_indicator("例子.测试")[0], "xn--fsqu00a.xn--0zwm56d")
    def test_defanged_domain_keeps_kind(self):
        self.assertEqual(module.parse_domain_indicator("bad[.]example.com")[:2], ("bad.example.com", "defanged_fqdn"))
    def test_wildcard_is_marked(self):
        self.assertEqual(module.parse_domain_indicator("*.bad.example.com")[:2], ("bad.example.com", "wildcard_fqdn"))
    def test_ip_and_network_are_excluded(self):
        self.assertEqual(module.parse_domain_indicator("192.0.2.4")[2], "ip_or_network")
        self.assertEqual(module.parse_domain_indicator("192.0.2.0/24")[2], "ip_or_network")
    def test_invalid_or_single_label_rejected(self):
        self.assertEqual(module.parse_domain_indicator("localhost")[2], "non_public_hostname")
        self.assertIsNotNone(module.parse_domain_indicator("bad..example.com")[2])
    def test_tags_are_not_binary_truth_labels(self):
        self.assertEqual(module.classify_tag("bad history (suspicious)"), "suspicious_intel")
        self.assertEqual(module.classify_tag("APT family (malware)"), "malicious_intel_tag")
        self.assertEqual(module.classify_tag("unknown"), "unclassified_tag")

    def test_end_to_end_filters_year_preserves_evidence_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "input"
            root.mkdir()
            (root / "2025-01-01.csv").write_text(
                'Example.COM.,malware,feed-a\nhttps://Example.com/a,malware,feed-a\nbad[.]example.net,"bad history (suspicious)","feed,b"\n192.0.2.4,malware,feed-a\n*.wild.example.org,unknown,feed-c\n',
                encoding="utf-8",
            )
            (root / "2026-01-01.csv").write_text("ignored.example,malware,feed\n", encoding="utf-8")
            output = Path(temp) / "cleaned"
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--input", str(root), "--output", str(output), "--limit-files", "1"],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("files_processed", result.stdout)
            with gzip.open(output / "domain_candidates_2025.csv.gz", "rt", encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 4)
            self.assertEqual({row["domain_ascii"] for row in rows}, {"example.com", "bad.example.net", "wild.example.org"})
            self.assertTrue(any(row["tag_class"] == "suspicious_intel" for row in rows))
            self.assertTrue(any(row["indicator_kind"] == "wildcard_fqdn" for row in rows))
            summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["files_processed"], 1)
            self.assertEqual(summary["totals"]["excluded_ip_or_network"], 1)
            self.assertIn("not verified DGA ground truth", summary["label_warning"])
            refused = subprocess.run(
                [sys.executable, str(SCRIPT), "--input", str(root), "--output", str(output), "--limit-files", "1"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("Refusing to overwrite", refused.stderr)

    def test_file_selector_returns_only_requested_year(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "2025-01-01.csv").touch()
            (root / "2026-01-01.csv").touch()
            (root / "notes.csv").touch()
            selected = module.dated_files(root, 2025)
            self.assertEqual([path.name for _, path in selected], ["2025-01-01.csv"])

if __name__ == "__main__":
    unittest.main()
