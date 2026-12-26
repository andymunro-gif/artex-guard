"""Tests for the VulnCheck canary artefacts published on 21 Dec 2026.
Source: https://www.vulncheck.com/blog/hunting-for-artex (Patrick Garrity).
Run: python3 -W error -m unittest discover -s tests -v"""
import os
import re
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from artex_guard import live  # noqa: E402
from artex_guard.scanner import Scanner, load_rules  # noqa: E402

sys.path.insert(0, HERE)
from test_live import FakeProc  # noqa: E402

VULNCHECK = "https://www.vulncheck.com/blog/hunting-for-artex"

# The 36 source IPs from the "IP IOCs" table on the VulnCheck page, in table order.
PUBLISHED_IPS = [
    "193.29.139.210", "5.83.129.90", "5.83.129.153", "156.146.38.167", "103.125.233.55", "130.12.6.88",
    "68.115.218.87", "144.31.221.127", "66.42.81.86", "107.175.209.73", "210.0.244.5", "154.64.246.87",
    "18.162.45.98", "18.166.15.165", "43.198.207.208", "8.218.73.74", "43.198.88.220", "192.42.116.64",
    "171.25.193.79", "5.255.125.94", "191.217.210.48", "168.144.161.93", "103.31.210.168", "147.90.205.97",
    "107.170.5.164", "167.99.154.239", "69.33.88.36", "13.143.63.250", "172.69.48.218", "104.23.243.212",
    "104.22.24.146", "156.243.226.127", "13.208.246.26", "64.188.91.99", "51.17.164.127", "77.239.124.140",
]


def scan_text(text, name="sample.log"):
    folder = tempfile.mkdtemp(prefix="artex_vulncheck_")
    try:
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        scanner = Scanner(load_rules())
        return {f.rule_id for f in scanner.scan([path])}
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def rules_by_id():
    return {r["id"]: r for r in load_rules()["indicators"]}


class TestVulnCheckRulesPresent(unittest.TestCase):
    def test_new_rules_exist_and_cite_vulncheck(self):
        rules = rules_by_id()
        for rid in ("IOC-STR-013", "IOC-STR-014", "IOC-NET-004"):
            self.assertIn(rid, rules)
            self.assertEqual(rules[rid]["source_url"], VULNCHECK)
            self.assertEqual(rules[rid]["kind"], "verified_public_ioc")
            self.assertEqual(rules[rid]["match"], "content_regex")
        self.assertEqual(len(rules), 48)

    def test_ip_rule_lists_exactly_the_36_published_ips(self):
        pattern = rules_by_id()["IOC-NET-004"]["pattern"]
        found = re.findall(r"\d{1,3}(?:\\\.\d{1,3}){3}", pattern)
        ips = [x.replace("\\.", ".") for x in found]
        self.assertEqual(len(PUBLISHED_IPS), 36)
        self.assertEqual(len(set(PUBLISHED_IPS)), 36)
        self.assertEqual(ips, PUBLISHED_IPS)


class TestGpuCanaryCommand(unittest.TestCase):
    def test_exact_canary_command_in_log(self):
        ids = scan_text("ray job: nvidia-smi -L || echo NO_NVSMI\n")
        self.assertIn("IOC-STR-013", ids)

    def test_canary_command_with_extra_spaces_and_quotes(self):
        for line in ("nvidia-smi  -L  ||  echo  NO_NVSMI",
                     'nvidia-smi -L || echo "NO_NVSMI"',
                     "nvidia-smi -L || echo 'NO_NVSMI'",
                     "bash -c 'nvidia-smi -L || echo NO_NVSMI'"):
            with self.subTest(line=line):
                self.assertIn("IOC-STR-013", scan_text(line + "\n"))

    def test_plain_nvidia_smi_does_not_match(self):
        for line in ("nvidia-smi",
                     "nvidia-smi -L",
                     "nvidia-smi -L || echo ok",
                     "/usr/bin/nvidia-smi -L",
                     "echo NO_NVSMI",
                     "nvidia-smi --query-gpu=name --format=csv",
                     "GPU 0: NVIDIA A100 (UUID: GPU-1234)"):
            with self.subTest(line=line):
                self.assertNotIn("IOC-STR-013", scan_text(line + "\n"))

    def test_live_process_running_canary_command_is_flagged(self):
        fp = FakeProc()
        try:
            fp.proc(501, ["/bin/bash", "-c", "nvidia-smi -L || echo NO_NVSMI"])
            findings, _ = fp.scan()
            hits = {(f.path.split()[0], f.rule_id) for f in findings}
            self.assertIn(("process:501", "IOC-STR-013"), hits)
        finally:
            fp.cleanup()

    def test_live_plain_nvidia_smi_is_not_flagged(self):
        fp = FakeProc()
        try:
            fp.proc(502, ["/usr/bin/nvidia-smi", "-L"])
            fp.proc(503, ["/bin/bash", "-c", "nvidia-smi"])
            findings, _ = fp.scan()
            self.assertNotIn("IOC-STR-013", {f.rule_id for f in findings})
        finally:
            fp.cleanup()


class TestWordPressPasswordMarker(unittest.TestCase):
    def test_marker_in_log(self):
        ids = scan_text("POST /wp-login.php reset admin password to Artx#2026wp\n")
        self.assertIn("IOC-STR-014", ids)

    def test_marker_case_variants_do_not_match(self):
        for line in ("artx#2026wp", "ARTX#2026WP", "Artx#2026WP", "Artx2026wp", "Artx#2026"):
            with self.subTest(line=line):
                self.assertNotIn("IOC-STR-014", scan_text(line + "\n"))

    def test_live_command_line_with_marker_is_flagged(self):
        fp = FakeProc()
        try:
            fp.proc(601, ["wp", "user", "update", "admin", "--user_pass=Artx#2026wp"])
            findings, _ = fp.scan()
            self.assertIn("IOC-STR-014", {f.rule_id for f in findings})
        finally:
            fp.cleanup()


class TestVulnCheckSourceIps(unittest.TestCase):
    def test_every_published_ip_matches_in_a_log_line(self):
        for ip in PUBLISHED_IPS:
            with self.subTest(ip=ip):
                line = f'{ip} - - [14/Dec/2026:01:02:03 +0000] "GET / HTTP/1.1" 200 12\n'
                self.assertIn("IOC-NET-004", scan_text(line))

    def test_ip_with_port_or_sentence_dot_matches(self):
        for text in ("connect to 156.243.226.127:443 failed",
                     "source was 13.208.246.26.",
                     "peer=[5.83.129.90]",
                     "src=77.239.124.140,dst=10.0.0.1"):
            with self.subTest(text=text):
                self.assertIn("IOC-NET-004", scan_text(text + "\n"))

    def test_partial_or_extended_ip_strings_do_not_match(self):
        for ip in PUBLISHED_IPS:
            variants = [
                "1" + ip,            # extra digit in front, e.g. 11.2.3.4 for 1.2.3.4
                ip + "1",            # extra digit at the end, e.g. 1.2.3.45
                ip + ".5",           # longer dotted number
                "9." + ip,           # extra octet in front
                ip + "0",
            ]
            for v in variants:
                with self.subTest(value=v):
                    self.assertNotIn("IOC-NET-004", scan_text("value " + v + " end\n"))

    def test_unrelated_ips_do_not_match(self):
        for ip in ("203.0.113.10", "192.0.2.1", "198.51.100.7", "10.0.0.1", "127.0.0.1"):
            with self.subTest(ip=ip):
                self.assertNotIn("IOC-NET-004", scan_text(ip + " - - request\n"))

    def test_live_command_line_with_listed_ip_is_flagged(self):
        fp = FakeProc()
        try:
            fp.proc(701, ["curl", "http://156.243.226.127/wp-login.php"])
            findings, _ = fp.scan()
            self.assertIn("IOC-NET-004", {f.rule_id for f in findings})
        finally:
            fp.cleanup()


class TestExistingFixturesStayQuiet(unittest.TestCase):
    def test_benign_and_noisy_fixtures_do_not_hit_new_rules(self):
        new = {"IOC-STR-013", "IOC-STR-014", "IOC-NET-004"}
        for sub in ("benign", "noisy"):
            scanner = Scanner(load_rules())
            findings = scanner.scan([os.path.join(HERE, "fixtures", sub)])
            hit = {f.rule_id for f in findings} & new
            self.assertEqual(hit, set(), sub)


if __name__ == "__main__":
    unittest.main()
