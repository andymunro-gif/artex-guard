"""Unit tests for ARTEX Guard. Run: python3 -m unittest discover -s tests -v"""
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from artex_guard.cli import main  # noqa: E402
from artex_guard.scanner import Scanner, load_rules, parse_timestamp  # noqa: E402

FIX = os.path.join(HERE, "fixtures")
SUS = os.path.join(FIX, "suspicious")
BEN = os.path.join(FIX, "benign")


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


def scan(path, **kw):
    s = Scanner(load_rules(), **kw)
    return s.scan([path]), s


def rule_ids(findings):
    return {f.rule_id for f in findings}


class TestRulesFile(unittest.TestCase):
    def test_every_rule_is_tagged_and_sourced(self):
        rules = load_rules()
        for r in rules["indicators"] + rules["heuristics"]:
            self.assertIn(r["kind"], ("verified_public_ioc", "behavioural_heuristic"), r["id"])
            self.assertTrue(r["source_url"].startswith("https://"), r["id"])
            self.assertIn(r["severity"], ("low", "medium", "high"), r["id"])
        self.assertEqual(len(rules["sha256"]), 27)
        for h in rules["sha256"]:
            self.assertRegex(h["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(h["source_url"].startswith("https://"))

    def test_hashes_match_public_csv(self):
        import csv
        csv_path = os.path.join(ROOT, "sources", "td_indicators.csv")
        if not os.path.exists(csv_path):
            self.skipTest("reference CSV not present")
        with open(csv_path, newline="", encoding="utf-8") as fh:
            public = {x["value"].lower() for x in csv.DictReader(fh) if x["type"] == "sha256" and "artex" in x["framework"]}
        self.assertEqual({h["sha256"] for h in load_rules()["sha256"]}, public)


class TestIOCMatching(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings, cls.scanner = scan(SUS)
        cls.ids = rule_ids(cls.findings)

    def by_rule(self, rid):
        return [f for f in self.findings if f.rule_id == rid]

    def test_marker_file_names(self):
        for rid in ["IOC-NAME-001", "IOC-NAME-002", "IOC-NAME-003", "IOC-NAME-004", "IOC-NAME-005",
                    "IOC-NAME-006", "IOC-NAME-007", "IOC-NAME-008", "IOC-NAME-013"]:
            self.assertIn(rid, self.ids, rid)

    def test_content_strings(self):
        for rid in ["IOC-STR-002", "IOC-STR-005", "IOC-STR-006", "IOC-STR-009", "IOC-STR-011"]:
            self.assertIn(rid, self.ids, rid)

    def test_log_indicators_and_ports(self):
        for rid in ["IOC-UA-001", "IOC-NET-001", "IOC-NET-002", "IOC-PORT-001", "IOC-PORT-002"]:
            self.assertIn(rid, self.ids, rid)

    def test_line_numbers_reported(self):
        f = self.by_rule("IOC-UA-001")[0]
        self.assertEqual(f.line, 1)
        self.assertIn("artex-enrich", f.evidence)

    def test_sha256_matching(self):
        # Use a synthetic hash of a harmless fixture to test the hash path without real malware.
        sample = os.path.join(SUS, "hash_sample.bin")
        with open(sample, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        rules = load_rules()
        rules["_hashes"] = {digest: dict(sha256=digest, severity="high", kind="verified_public_ioc",
                                         description="test entry", source="test", source_url="https://example.invalid")}
        s = Scanner(rules)
        hits = [f for f in s.scan([sample]) if f.rule_id == "IOC-HASH"]
        self.assertEqual(len(hits), 1)
        self.assertIn(digest, hits[0].evidence)


class TestHeuristics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings, _ = scan(SUS)
        cls.ids = rule_ids(cls.findings)

    def test_brief_scenarios(self):
        self.assertIn("HEU-CRED-001", self.ids, "credential harvesting")
        self.assertIn("HEU-GW-001", self.ids, "LLM gateway credential harvesting")
        self.assertIn("HEU-CLOUD-001", self.ids, "rapid cloud identity abuse")
        self.assertIn("HEU-BURST-001", self.ids, "behavioural bursts")

    def test_other_heuristics(self):
        self.assertIn("HEU-ECHO-001", self.ids)
        self.assertIn("HEU-WEB-001", self.ids)
        self.assertIn("HEU-MCP-001", self.ids)

    def test_burst_threshold_is_tunable(self):
        path = os.path.join(SUS, ".zsh_history")
        self.assertTrue(os.path.exists(path))
        findings, _ = scan(path)
        self.assertIn("HEU-BURST-001", rule_ids(findings))
        findings, _ = scan(path, burst_lines=100)
        self.assertNotIn("HEU-BURST-001", rule_ids(findings))

    def test_timestamp_formats(self):
        self.assertIsNotNone(parse_timestamp("2026-11-26T10:00:00 x"))
        self.assertIsNotNone(parse_timestamp('1.2.3.4 - - [26/Nov/2026:10:01:02 +0000] "GET /"'))
        self.assertIsNotNone(parse_timestamp("Nov 26 10:15:30 host sshd[1]: x"))
        self.assertIsNotNone(parse_timestamp(": 1795600000:0;ls"))
        self.assertIsNone(parse_timestamp("no timestamp here"))


class TestBenign(unittest.TestCase):
    def test_benign_folder_is_clean(self):
        findings, _ = scan(BEN)
        self.assertEqual(findings, [], [f.rule_id + " " + f.path for f in findings])

    def test_history_named_source_files_are_not_shell_histories(self):
        tmp = tempfile.mkdtemp()
        try:
            with open(os.path.join(tmp, "History.pm"), "w") as fh:
                fh.write("x\n" * 300)
            findings, _ = scan(tmp)
            self.assertNotIn("HEU-BURST-002", rule_ids(findings))
        finally:
            shutil.rmtree(tmp)

    def test_benign_cli_exit_zero(self):
        code, out, _ = run_cli(BEN)
        self.assertEqual(code, 0)
        self.assertIn("No findings", out)


class TestSafetyLimits(unittest.TestCase):
    def test_symlink_loop_is_skipped(self):
        findings, s = scan(SUS, follow_symlinks=True)
        self.assertGreaterEqual(s.stats.skipped_symlinks, 1)
        self.assertLess(s.stats.dirs_seen, 20)

    def test_max_files_limit(self):
        _, s = scan(SUS, max_files=3)
        self.assertTrue(s.stats.limit_hit)
        self.assertLessEqual(s.stats.files_seen, 4)

    def test_max_depth_limit(self):
        _, s = scan(SUS, max_depth=0)
        self.assertTrue(any("max depth" in w for w in s.stats.warnings))

    def test_max_bytes_truncates(self):
        findings, s = scan(os.path.join(SUS, "access.log"), max_bytes=10)
        self.assertEqual(s.stats.truncated_files, 1)

    @unittest.skipIf(os.name == "nt", "chmod cannot make a file unreadable on Windows")
    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root ignores file permissions")
    def test_permission_error_is_a_warning(self):
        tmp = tempfile.mkdtemp()
        try:
            locked = os.path.join(tmp, "locked.txt")
            with open(locked, "w") as fh:
                fh.write("secret")
            os.chmod(locked, 0)
            _, s = scan(tmp)
            self.assertTrue(any(("cannot read" in w or "cannot open" in w) for w in s.stats.warnings))
        finally:
            os.chmod(locked, 0o644)
            shutil.rmtree(tmp)


class TestCLI(unittest.TestCase):
    def test_json_output(self):
        code, out, _ = run_cli(SUS, "--json")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["tool"], "artex-guard")
        self.assertEqual(data["finding_count"], len(data["findings"]))
        self.assertGreater(data["finding_count"], 10)
        for f in data["findings"]:
            for key in ("rule_id", "severity", "kind", "path", "source_url"):
                self.assertIn(key, f)

    def test_severity_filter(self):
        _, out, _ = run_cli(SUS, "--json", "--severity", "high")
        data = json.loads(out)
        self.assertTrue(data["findings"])
        self.assertTrue(all(f["severity"] == "high" for f in data["findings"]))
        _, out_low, _ = run_cli(os.path.join(SUS, "i34211_check.sh"), "--json", "--severity", "medium")
        self.assertEqual(json.loads(out_low)["finding_count"], 0)

    def test_exit_codes(self):
        self.assertEqual(run_cli(SUS)[0], 1)
        self.assertEqual(run_cli(BEN)[0], 0)
        self.assertEqual(run_cli("/nonexistent/path/for/artex")[0], 2)
        self.assertEqual(run_cli()[0], 2)
        self.assertEqual(run_cli(BEN, "--rules", "/nonexistent/rules.json")[0], 2)

    def test_module_entry_point(self):
        import subprocess
        p = subprocess.run([sys.executable, "-m", "artex_guard", BEN, "--json"], cwd=ROOT,
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        json.loads(p.stdout)


class TestOffline(unittest.TestCase):
    def test_no_network_modules_imported(self):
        import artex_guard.scanner as sc
        import artex_guard.cli as cl
        for mod in (sc, cl):
            names = set(vars(mod))
            for banned in ("socket", "urllib", "http", "requests", "ssl"):
                self.assertNotIn(banned, names)


if __name__ == "__main__":
    unittest.main()
