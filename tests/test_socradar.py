"""Tests for the SOCRadar ARTEX indicators published on 23 Dec 2026.
Source: https://socradar.io/research/artex-agents-us-government-networks/
Run: python3 -W error -m unittest discover -s tests -v"""
import gzip
import os
import shutil
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from artex_guard.scanner import Scanner, load_rules  # noqa: E402

sys.path.insert(0, HERE)
from test_live import FakeProc  # noqa: E402

SOCRADAR = "https://socradar.io/research/artex-agents-us-government-networks/"

# (sample, content rule, file name rule)
CASES = [
    ("artex-shodan-skill/1.0", "IOC-UA-003", None),
    ("artex-fofa-skill/1.0", "IOC-UA-003", None),
    ("artx877v.ashx", "IOC-STR-015", "IOC-NAME-014"),
    ("artx877.aspx", "IOC-STR-015", "IOC-NAME-014"),
    ("artx877s.aspx", "IOC-STR-015", "IOC-NAME-014"),
    ("artex4954-a", "IOC-STR-016", "IOC-NAME-015"),
    ("artex4954-Probe_1.txt", "IOC-STR-016", "IOC-NAME-015"),
    ("artex29282.aspx", "IOC-STR-017", "IOC-NAME-016"),
    ("artex29282_v1-A.aspx", "IOC-STR-017", "IOC-NAME-016"),
    ("ROLE_ZZPENTEST", "IOC-STR-018", None),
    ("ROLE_ZZPENTEST930", "IOC-STR-018", None),
    ("zzpentest", "IOC-STR-019", None),
    ("zzpentest930", "IOC-STR-019", None),
    ("zzpentest_admin-2", "IOC-STR-019", None),
    ("pentest-i930", "IOC-STR-020", None),
    ("artexi930", "IOC-STR-021", None),
    ("artexrune8437f3", "IOC-STR-022", "IOC-NAME-017"),
]

NEW = {c[1] for c in CASES} | {c[2] for c in CASES if c[2]}

BENIGN = [
    "pentest",
    "pentest-internal",
    "pentest-i",
    "shodan",
    "shodan/1.0",
    "fofa",
    "ARTEX documentation describes an agentic framework.",
    "artex internal notes",
    "artexi",
    "SHRIKE",
    "ARTEX MX",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "/wp-content/plugins/akismet/akismet.php",
    "GET /default.aspx HTTP/1.1",
    "ROLE_ADMIN",
]

NEAR_MISSES = [
    "artex-shodan-skill/1x0",
    "artex-shodan-skill/1.1",
    "artex-fofa-skill/1.01",
    "artex-fofa-skill/1.0.1",
    "artex-fofa-skill/2.0",
    "xartex-shodan-skill/1.0",
    "artex-shodan-skill/1.0beta",
    "artx877v.aspx",
    "artx877.ashx",
    "artx877.aspxx",
    "artx877.aspx.bak",
    "xartx877.aspx",
    "artx877Xaspx",
    "artex4954-",
    "artex4954",
    "artex4954_a",
    "artex4954-" + "a" * 65,
    "artex29282" + "a" * 65 + ".aspx",
    "artex29282.php",
    "artex29282.aspxx",
    "ROLE_ZZPENTESTER",
    "ROLE_ZZPENTEST123456789",
    "zzpentest" + "a" * 33,
    "myzzpentest",
    "pentest-i123456789",
    "pentest-i12abc",
    "xpentest-i12",
    "artexi123456789",
    "artexi12abc",
    "xartexi12",
    "artexrune8437f30",
    "xartexrune8437f3",
]


def rules_by_id():
    return {r["id"]: r for r in load_rules()["indicators"]}


class SOCRadarCase(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="artex_socradar_")
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)

    def scan_file(self, text="", name="sample.log"):
        path = os.path.join(self.folder, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        try:
            return Scanner(load_rules()).scan([path])
        finally:
            os.remove(path)

    def ids(self, text="", name="sample.log"):
        return {f.rule_id for f in self.scan_file(text, name)}

    def live_ids(self, samples):
        fp = FakeProc()
        try:
            for i, sample in enumerate(samples):
                fp.proc(600 + i, ["tool", "--value=" + sample], comm="tool")
            findings, _ = fp.scan()
            result = {}
            for f in findings:
                pid = int(f.path.split(":")[1].split()[0])
                result.setdefault(pid - 600, set()).add(f.rule_id)
            return result
        finally:
            fp.cleanup()


class TestSOCRadarRules(SOCRadarCase):
    def test_rules_are_high_severity_and_cite_socradar(self):
        rules = rules_by_id()
        self.assertEqual(len(NEW), 13)
        sourced = {rid for rid, r in rules.items() if r["source_url"] == SOCRADAR}
        self.assertEqual(sourced, NEW)
        for rid in sorted(NEW):
            with self.subTest(rule=rid):
                r = rules[rid]
                self.assertEqual(r["kind"], "verified_public_ioc")
                self.assertEqual(r["severity"], "high")
                self.assertIn("SOCRadar Threat Research Unit", r["source"])
                self.assertIn("23 December 2026", r["source"])
                expected = "filename_regex" if rid.startswith("IOC-NAME-") else "content_regex"
                self.assertEqual(r["match"], expected)
        self.assertEqual(len(rules), 48)

    def test_every_indicator_in_log_content(self):
        for sample, rid, _ in CASES:
            line = '192.0.2.10 - - "GET /%s HTTP/1.1" 200 "%s"\n' % (sample, sample)
            with self.subTest(sample=sample):
                findings = self.scan_file("first line\n" + line)
                hits = [f for f in findings if f.rule_id == rid]
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0].line, 2)
                self.assertEqual(hits[0].severity, "high")

    def test_web_files_and_plugin_detected_by_name_only(self):
        for sample, content_rid, name_rid in CASES:
            if not name_rid:
                continue
            with self.subTest(name=sample):
                findings = self.scan_file("", name=sample)
                hits = [f for f in findings if f.rule_id == name_rid]
                self.assertEqual(len(hits), 1)
                self.assertIsNone(hits[0].line)
                self.assertNotIn(content_rid, {f.rule_id for f in findings})

    def test_directory_scan_finds_files_and_plugin_folder(self):
        plugin = os.path.join(self.folder, "wp-content", "plugins", "artexrune8437f3")
        os.makedirs(plugin)
        with open(os.path.join(plugin, "index.php"), "w", encoding="utf-8") as fh:
            fh.write("synthetic fixture\n")
        for sample, _, name_rid in CASES:
            if name_rid and name_rid != "IOC-NAME-017":
                with open(os.path.join(self.folder, sample), "w", encoding="utf-8") as fh:
                    fh.write("")
        findings = Scanner(load_rules()).scan([self.folder])
        got = {(os.path.basename(f.path), f.rule_id) for f in findings}
        for sample, _, name_rid in CASES:
            if name_rid:
                with self.subTest(name=sample):
                    self.assertIn((sample, name_rid), got)

    def test_windows_paths_and_case_variants(self):
        for sample, content_rid, name_rid in CASES:
            if not name_rid:
                continue
            upper = sample.upper()
            with self.subTest(name=upper):
                self.assertIn(name_rid, self.ids("", name=upper))
                self.assertIn(content_rid, self.ids("C:\\inetpub\\wwwroot\\" + upper + "\n"))

    def test_accounts_and_roles_are_case_insensitive(self):
        for sample, rid, _ in CASES:
            if rid in ("IOC-STR-018", "IOC-STR-019", "IOC-STR-020", "IOC-STR-021", "IOC-STR-022"):
                with self.subTest(sample=sample):
                    self.assertIn(rid, self.ids('{"user": "' + sample.swapcase() + '"}\n'))

    def test_maximum_bounded_lengths_match(self):
        cases = [
            ("artex4954-" + "a" * 64, "IOC-STR-016", "IOC-NAME-015"),
            ("artex29282" + "a" * 64 + ".aspx", "IOC-STR-017", "IOC-NAME-016"),
            ("zzpentest" + "a" * 32, "IOC-STR-019", None),
            ("pentest-i12345678", "IOC-STR-020", None),
            ("artexi12345678", "IOC-STR-021", None),
            ("ROLE_ZZPENTEST12345678", "IOC-STR-018", None),
        ]
        for sample, content_rid, name_rid in cases:
            with self.subTest(sample=sample):
                self.assertIn(content_rid, self.ids(sample + "\n"))
                if name_rid:
                    self.assertIn(name_rid, self.ids("", name=sample))

    def test_every_indicator_in_live_command_line(self):
        result = self.live_ids([c[0] for c in CASES])
        for i, (sample, rid, _) in enumerate(CASES):
            with self.subTest(sample=sample):
                self.assertIn(rid, result.get(i, set()))

    def test_live_file_name_rules(self):
        fp = FakeProc()
        try:
            named = [c for c in CASES if c[2]]
            for i, (sample, _, name_rid) in enumerate(named):
                path = "/srv/" + sample
                if name_rid == "IOC-NAME-017":
                    path += "/index.php"
                fp.proc(700 + i, ["tool", path], comm="tool")
            findings, _ = fp.scan()
            got = {(f.path.split()[0], f.rule_id) for f in findings}
            for i, (sample, _, name_rid) in enumerate(named):
                with self.subTest(sample=sample):
                    self.assertIn(("process:%d" % (700 + i), name_rid), got)
        finally:
            fp.cleanup()

    def test_gzip_log_content(self):
        for sample, rid, _ in CASES:
            path = os.path.join(self.folder, "access.log.1.gz")
            with gzip.open(path, "wt", encoding="utf-8") as fh:
                fh.write("event " + sample + "\n")
            with self.subTest(sample=sample):
                found = {f.rule_id for f in Scanner(load_rules()).scan([path])}
                self.assertIn(rid, found)


class TestSOCRadarFalsePositives(SOCRadarCase):
    def test_benign_content_does_not_trigger_new_rules(self):
        for text in BENIGN:
            with self.subTest(text=text):
                self.assertEqual(self.ids(text + "\n") & NEW, set())

    def test_near_misses_do_not_trigger_new_rules(self):
        for text in NEAR_MISSES:
            with self.subTest(text=text):
                self.assertEqual(self.ids("value " + text + " end\n") & NEW, set())

    def test_benign_file_names_do_not_trigger_new_rules(self):
        names = ["pentest.txt", "pentest-internal.log", "shodan.txt", "artex.md", "SHRIKE",
                 "ARTEX MX", "default.aspx", "artx877.aspx.bak", "xartx877.aspx",
                 "artex4954-", "artex4954-" + "a" * 65,
                 "artex29282" + "a" * 65 + ".aspx", "artexrune8437f30"]
        for name in names:
            with self.subTest(name=name):
                self.assertEqual(self.ids("", name=name) & NEW, set())

    def test_benign_live_command_lines(self):
        samples = BENIGN + NEAR_MISSES
        result = self.live_ids(samples)
        for i, sample in enumerate(samples):
            with self.subTest(sample=sample):
                self.assertEqual(result.get(i, set()) & NEW, set())

    def test_existing_benign_and_noisy_fixtures(self):
        for sub in ("benign", "noisy"):
            with self.subTest(fixtures=sub):
                findings = Scanner(load_rules()).scan([os.path.join(HERE, "fixtures", sub)])
                self.assertEqual({f.rule_id for f in findings} & NEW, set())

    def test_long_repetitive_input_is_bounded(self):
        rules = rules_by_id()
        prefixes = ["artex4954-", "artex29282", "zzpentest", "pentest-i", "artexi",
                    "ROLE_ZZPENTEST", "artx877", "artex-shodan-skill/1.0", "artexrune8437f3"]
        start = time.monotonic()
        for prefix in prefixes:
            text = (prefix + "a" * 80 + "!") * 200 + prefix + "." * 20000
            for rid in NEW:
                rules[rid]["_re"].search(text)
        self.assertLess(time.monotonic() - start, 5.0)


if __name__ == "__main__":
    unittest.main()
