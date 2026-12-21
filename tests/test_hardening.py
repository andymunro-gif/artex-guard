"""Tests for the v0.2 hardening: self-integrity, chunked streaming, limit warnings,
ReDoS safety, terminal escape sanitising, null byte bypass and FIFO safety.
Run: python3 -W error -m unittest discover -s tests -v"""
import codecs
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from artex_guard import integrity  # noqa: E402
from artex_guard.cli import main  # noqa: E402
from artex_guard.scanner import (CHUNK_BYTES, Scanner, load_rules, sanitise_for_terminal)  # noqa: E402
import io  # noqa: E402
from contextlib import redirect_stdout, redirect_stderr  # noqa: E402

MB = 1024 * 1024


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


def scan(path, **kw):
    s = Scanner(load_rules(), **kw)
    return s.scan([path]), s


def ids(findings):
    return {f.rule_id for f in findings}


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.tmp, name)


class TestSelfIntegrity(TempDirCase):
    """Uses a throwaway copy of the project so the real files are never modified."""

    def setUp(self):
        super().setUp()
        self.copy = self.path("proj")
        shutil.copytree(ROOT, self.copy, symlinks=True, ignore=shutil.ignore_patterns("__pycache__", "sources"))
        self.saved_root = integrity.PROJECT_ROOT
        integrity.PROJECT_ROOT = self.copy

    def tearDown(self):
        integrity.PROJECT_ROOT = self.saved_root
        super().tearDown()

    def manifest(self):
        return os.path.join(self.copy, "MANIFEST.sha256")

    def test_verify_self_passes_on_intact_copy(self):
        self.assertEqual(integrity.write_manifest(self.manifest(), self.copy), self.manifest())
        code, out, _ = run_cli("--verify-self")
        self.assertEqual(code, 0, out)
        self.assertIn("Self-integrity OK", out)

    def test_verify_self_detects_modified_file(self):
        integrity.write_manifest(self.manifest(), self.copy)
        with open(os.path.join(self.copy, "artex_guard", "rules", "indicators.json"), "a") as fh:
            fh.write("\n")
        code, out, _ = run_cli("--verify-self")
        self.assertEqual(code, 2)
        self.assertIn("modified: artex_guard/rules/indicators.json", out)

    def test_verify_self_detects_missing_file(self):
        integrity.write_manifest(self.manifest(), self.copy)
        os.remove(os.path.join(self.copy, "artex_guard", "cli.py"))
        code, out, _ = run_cli("--verify-self")
        self.assertEqual(code, 2)
        self.assertIn("missing: artex_guard/cli.py", out)

    def test_verify_self_detects_unlisted_new_module(self):
        integrity.write_manifest(self.manifest(), self.copy)
        with open(os.path.join(self.copy, "artex_guard", "evil.py"), "w") as fh:
            fh.write("# planted\n")
        code, out, _ = run_cli("--verify-self")
        self.assertEqual(code, 2)
        self.assertIn("not listed in manifest: artex_guard/evil.py", out)

    def test_verify_manifest_from_external_copy(self):
        trusted = self.path("usb_manifest.sha256")
        integrity.write_manifest(trusted, self.copy)
        code, out, _ = run_cli("--verify-manifest", trusted, "--json")
        self.assertEqual(code, 0, out)
        self.assertTrue(json.loads(out)["ok"])
        # Attacker edits a core file AND regenerates the local manifest: local check passes,
        # the trusted external copy still catches it.
        with open(os.path.join(self.copy, "artex_guard", "scanner.py"), "a") as fh:
            fh.write("\n# edited\n")
        integrity.write_manifest(self.manifest(), self.copy)
        self.assertEqual(run_cli("--verify-self")[0], 0)
        code, out, _ = run_cli("--verify-manifest", trusted)
        self.assertEqual(code, 2)
        self.assertIn("modified: artex_guard/scanner.py", out)

    def test_missing_manifest_is_an_error(self):
        code, _, _ = run_cli("--verify-manifest", self.path("nope.sha256"))
        self.assertEqual(code, 2)

    def test_manifest_is_deterministic(self):
        a = integrity.build_manifest(self.copy)
        b = integrity.build_manifest(self.copy)
        self.assertEqual(a, b)


class TestChunkedStreaming(TempDirCase):
    def test_payload_hidden_past_5mb_is_caught(self):
        p = self.path("big.log")
        with open(p, "wb") as fh:
            fh.write(b"filler line\n" * (6 * MB // 12))
            fh.write(b"GET / HTTP/1.1 \"artex-enrich/1.0\"\n")
        self.assertGreater(os.path.getsize(p), 5 * MB)
        findings, s = scan(p)
        self.assertIn("IOC-UA-001", ids(findings))
        self.assertEqual(s.stats.limits_hit, [])

    def test_payload_split_across_chunk_boundary_is_caught(self):
        p = self.path("split.log")
        marker = b"X-ARTX-KEY"
        # No newlines at all, so the line logic cannot join anything: only the chunk overlap helps.
        start = CHUNK_BYTES - 5
        with open(p, "wb") as fh:
            fh.write(b"a" * start + marker + b"b" * 1000)
        findings, _ = scan(p)
        self.assertIn("IOC-STR-001", ids(findings))

    def test_pattern_across_boundary_inside_lines(self):
        p = self.path("split2.log")
        marker = b"ARTEX_WRITE_PROBE"
        prefix = b"a" * (CHUNK_BYTES - 8) + b"\n"
        with open(p, "wb") as fh:
            fh.write(prefix + marker + b"\n")
        findings, _ = scan(p)
        self.assertIn("IOC-STR-003", ids(findings))

    def test_heuristic_counts_span_chunks(self):
        p = self.path(".bash_history")
        pad = "echo padding padding padding\n"
        with open(p, "w") as fh:
            fh.write("cat /etc/shadow\n")
            fh.write(pad * (CHUNK_BYTES // len(pad) + 10))
            fh.write("cat /var/www/.env\n")
            fh.write(pad * (CHUNK_BYTES // len(pad) + 10))
            fh.write("cat ~/.ssh/id_rsa\n")
        findings, _ = scan(p)
        self.assertIn("HEU-CRED-001", ids(findings))


class TestLimitWarnings(TempDirCase):
    def test_scan_bytes_cap_warns_in_human_and_json(self):
        p = self.path("capped.log")
        with open(p, "wb") as fh:
            fh.write(b"line\n" * 1000)
        code, out, _ = run_cli(p, "--max-scan-bytes", "100")
        self.assertIn("LIMIT max_scan_bytes", out)
        self.assertIn("WARNING: scan limits reached", out)
        _, out, _ = run_cli(p, "--max-scan-bytes", "100", "--json")
        data = json.loads(out)
        self.assertIn("max_scan_bytes", data["limits_hit"])
        self.assertTrue(any("max_scan_bytes" in w for w in data["warnings"]))

    def test_old_max_bytes_flag_still_works(self):
        p = self.path("capped.log")
        with open(p, "wb") as fh:
            fh.write(b"line\n" * 1000)
        _, out, _ = run_cli(p, "--max-bytes", "100", "--json")
        self.assertIn("max_scan_bytes", json.loads(out)["limits_hit"])

    def test_file_count_and_depth_caps_warn(self):
        os.makedirs(self.path("a/b/c"))
        for i in range(5):
            with open(self.path(f"f{i}.txt"), "w") as fh:
                fh.write("x\n")
        _, out, _ = run_cli(self.tmp, "--max-files", "2", "--json")
        self.assertIn("max_files", json.loads(out)["limits_hit"])
        _, out, _ = run_cli(self.tmp, "--max-depth", "1", "--json")
        self.assertIn("max_depth", json.loads(out)["limits_hit"])

    def test_hash_cap_warns(self):
        p = self.path("h.bin")
        with open(p, "wb") as fh:
            fh.write(b"z" * 2048)
        _, s = scan(p, max_hash_bytes=100)
        self.assertIn("max_hash_bytes", s.stats.limits_hit)


class TestReDoS(unittest.TestCase):
    def adversarial_inputs(self):
        n = 100 * 1024
        return [
            "a" * n, "A" * n, " " * n, "\t" * n, "0" * n, "." * n, "-" * n, "_" * n, "/" * n,
            '"' * n, "'" * n, "=" * n, "\\" * n, ":" * n, "\x00" * n,
            "artex-" * (n // 6), "artx" * (n // 4), "zz9" * (n // 3), "i1" * (n // 2),
            "channel " * (n // 8), "channels " * (n // 9), "gcloud/" * (n // 7),
            "mcp" * (n // 3), "agent" * (n // 5), "curl " * (n // 5), "curl|" * (n // 5),
            "aws " * (n // 4), "sts " * (n // 4), "Write-Output " * (n // 13),
            "echo ==" * (n // 7), "0.0.0.0" * (n // 7), "127.0.0.1:" * (n // 10),
            '"name"' * (n // 6), "ARTEX " * (n // 6), "cat " * (n // 4), ".env" * (n // 4),
            "2026-11-26T" * (n // 11), "Nov 26 " * (n // 7), ": 179560000" * (n // 11),
            "#" + "1" * n, "token" * (n // 5),
        ]

    def all_patterns(self):
        import re
        import artex_guard.scanner as sc
        pats = [r["_re"] for r in load_rules()["indicators"]]
        for name, obj in vars(sc).items():
            if isinstance(obj, re.Pattern):
                pats.append(obj)
            elif isinstance(obj, dict):
                pats.extend(v for v in obj.values() if isinstance(v, re.Pattern))
            elif isinstance(obj, list):
                for item in obj:
                    if isinstance(item, tuple):
                        pats.extend(v for v in item if isinstance(v, re.Pattern))
        return pats

    def test_all_regexes_finish_fast_on_adversarial_input(self):
        pats = self.all_patterns()
        self.assertGreater(len(pats), 50)
        inputs = self.adversarial_inputs()
        worst = 0.0
        start = time.perf_counter()
        for p in pats:
            for text in inputs:
                t0 = time.perf_counter()
                p.search(text)
                p.search(text + "!")
                worst = max(worst, time.perf_counter() - t0)
        total = time.perf_counter() - start
        print(f"\nReDoS audit: {len(pats)} patterns x {len(inputs)} inputs, total {total:.2f}s, worst {worst:.3f}s")
        self.assertLess(worst, 1.0, "a regex took over 1 second on a 100 KB adversarial input")
        self.assertLess(total, 60.0)


class TestTerminalEscapes(TempDirCase):
    def test_sanitise(self):
        dirty = "a\x1b[2Jb\rc\x9bd\x07e\u202ef\tg"
        clean = sanitise_for_terminal(dirty)
        for bad in ("\x1b", "\r", "\x9b", "\x07", "\u202e"):
            self.assertNotIn(bad, clean)
        self.assertIn("\\x1b", clean)
        self.assertIn("\t", clean)  # tabs are harmless and kept

    @unittest.skipIf(os.name == "nt", "Windows does not allow escape or carriage return characters in file names")
    def test_crafted_filename_and_line_do_not_emit_escapes(self):
        evil = self.path("artx_\x1b[2J\x1b[1;1Hhidden\r.txt")
        with open(evil, "w") as fh:
            fh.write("ok\n")
        log = self.path("access.log")
        with open(log, "w") as fh:
            fh.write('\x1b[31m"GET /" "artex-enrich/1.0"\x1b[0m\r\n')
        code, out, err = run_cli(self.tmp)
        self.assertEqual(code, 1)
        self.assertNotIn("\x1b", out + err)
        self.assertNotIn("\r", out + err)
        self.assertIn("\\x1b", out)
        _, jout, _ = run_cli(self.tmp, "--json")
        self.assertNotIn("\x1b", jout)
        json.loads(jout)


class TestNullByteBypass(TempDirCase):
    def test_prepended_null_byte_does_not_hide_payload(self):
        p = self.path("nul.sh")
        with open(p, "wb") as fh:
            fh.write(b"\x00#!/bin/sh\nexport ARTEX_EXEC_BASH=/bin/bash\n")
        findings, s = scan(p)
        self.assertIn("IOC-STR-005", ids(findings))
        self.assertEqual(s.stats.binary_files_scanned, 1)
        self.assertTrue(any("null bytes" in w for w in s.stats.warnings))

    def test_null_bytes_between_characters(self):
        p = self.path("spaced.txt")
        with open(p, "wb") as fh:
            fh.write(b"\x00".join(bytes([c]) for c in b"X-ARTX-KEY") + b"\n")
        findings, _ = scan(p)
        self.assertIn("IOC-STR-001", ids(findings))

    def test_utf16_files_are_decoded(self):
        p1 = self.path("u16_nobom.txt")
        with open(p1, "wb") as fh:
            fh.write("hello\n### ARTX-AGENT\n".encode("utf-16-le"))
        p2 = self.path("u16_bom.txt")
        with open(p2, "wb") as fh:
            fh.write(codecs.BOM_UTF16_BE + "X-ARTX-KEY here\n".encode("utf-16-be"))
        self.assertIn("IOC-STR-002", ids(scan(p1)[0]))
        self.assertIn("IOC-STR-001", ids(scan(p2)[0]))


@unittest.skipUnless(hasattr(os, "mkfifo"), "needs POSIX mkfifo")
class TestNonRegularFiles(TempDirCase):
    def test_fifo_given_directly_does_not_hang(self):
        p = self.path("artx_pipe")
        os.mkfifo(p)
        t0 = time.perf_counter()
        findings, s = scan(p)
        self.assertLess(time.perf_counter() - t0, 5)
        self.assertEqual(s.stats.skipped_special, 1)
        self.assertIn("IOC-NAME-002", ids(findings))  # name rules still apply

    def test_fifo_inside_folder_does_not_hang(self):
        os.mkfifo(self.path("pipe"))
        with open(self.path("ok.txt"), "w") as fh:
            fh.write("fine\n")
        code, out, _ = run_cli(self.tmp)
        self.assertEqual(code, 0)
        self.assertIn("skipped non-regular file", out)

    def test_device_file_is_skipped(self):
        if not os.path.exists("/dev/zero"):
            self.skipTest("no /dev/zero")
        _, s = scan("/dev/zero")
        self.assertEqual(s.stats.skipped_special, 1)

    def test_symlink_to_fifo_is_not_followed(self):
        os.mkfifo(self.path("pipe"))
        os.symlink(self.path("pipe"), self.path("link"))
        _, s = scan(self.path("link"))
        self.assertEqual(s.stats.skipped_symlinks, 1)

    def test_nofollow_blocks_symlink_swap(self):
        target = self.path("real.txt")
        with open(target, "w") as fh:
            fh.write("X-ARTX-KEY\n")
        link = self.path("swap.txt")
        os.symlink(target, link)
        s = Scanner(load_rules())
        fh, st = s._open(link)  # simulates the file becoming a symlink after listing
        self.assertIsNone(fh)
        self.assertEqual(s.stats.skipped_symlinks, 1)
        s2 = Scanner(load_rules(), follow_symlinks=True)
        fh, st = s2._open(link)
        self.assertIsNotNone(fh)
        fh.close()


class TestCwdImportHijack(TempDirCase):
    def test_planted_package_in_cwd_is_not_loaded(self):
        fake = self.path("artex_guard")
        os.makedirs(fake)
        with open(os.path.join(fake, "__init__.py"), "w") as fh:
            fh.write("raise SystemExit('HIJACKED')\n")
        with open(os.path.join(fake, "cli.py"), "w") as fh:
            fh.write("raise SystemExit('HIJACKED')\n")
        p = subprocess.run([sys.executable, os.path.join(ROOT, "artex_guard.py"), "--version"],
                           cwd=self.tmp, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertNotIn("HIJACKED", p.stdout + p.stderr)
        p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "artex_guard.py"), "--version"],
                           cwd=self.tmp, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


class TestNoisyLogsFalsePositives(unittest.TestCase):
    """Synthetic but realistic operational noise must produce zero findings."""
    NOISY = os.path.join(HERE, "fixtures", "noisy")

    def test_noisy_fixtures_exist(self):
        for name in ("nginx_access.log", "ci_build.log", "app.json.log", ".bash_history"):
            self.assertTrue(os.path.exists(os.path.join(self.NOISY, name)), name)

    def test_noisy_logs_have_no_findings(self):
        code, out, _ = run_cli(self.NOISY, "--json")
        data = json.loads(out)
        self.assertEqual(data["finding_count"], 0, [f["rule_id"] + " " + f["path"] for f in data["findings"]])
        self.assertEqual(code, 0)

    def test_each_noisy_file_is_clean(self):
        for name in ("nginx_access.log", "ci_build.log", "app.json.log", ".bash_history"):
            findings, _ = scan(os.path.join(self.NOISY, name))
            self.assertEqual(findings, [], name + ": " + ", ".join(f.rule_id for f in findings))

    def test_long_noisy_history_with_suspicious_commands_still_flags(self):
        tmp = tempfile.mkdtemp()
        try:
            p = os.path.join(tmp, ".bash_history")
            with open(p, "w") as fh:
                fh.write("ls -la\n" * 200)
                fh.write("cat /etc/shadow\ncat /srv/app/.env\ncat ~/.ssh/id_rsa\n")
            findings, _ = scan(p)
            got = ids(findings)
            self.assertIn("HEU-CRED-001", got)
            self.assertIn("HEU-BURST-002", got)
        finally:
            shutil.rmtree(tmp)


class TestBundledRules(unittest.TestCase):
    """The rules ship inside the package, so a copied package works from any folder."""

    def test_rules_live_inside_package(self):
        from artex_guard.scanner import DEFAULT_RULES_PATH
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "artex_guard", "rules", "indicators.json")))
        self.assertEqual(os.path.realpath(DEFAULT_RULES_PATH),
                         os.path.realpath(os.path.join(ROOT, "artex_guard", "rules", "indicators.json")))
        self.assertFalse(os.path.exists(os.path.join(ROOT, "rules")), "old root rules/ folder should be gone")

    def test_package_only_copy_runs_from_tmp(self):
        tmp = tempfile.mkdtemp()
        try:
            shutil.copytree(os.path.join(ROOT, "artex_guard"), os.path.join(tmp, "artex_guard"),
                            ignore=shutil.ignore_patterns("__pycache__"))
            self.assertFalse(os.path.exists(os.path.join(tmp, "rules")))
            env = dict(os.environ, PYTHONPATH=tmp)
            benign = os.path.join(HERE, "fixtures", "benign")
            p = subprocess.run([sys.executable, "-m", "artex_guard", benign, "--json"],
                               cwd=tempfile.gettempdir(), env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            data = json.loads(p.stdout)
            self.assertEqual(data["finding_count"], 0)
            self.assertIsNotNone(data["rules_version"])
            # And it still detects, proving the bundled rules were actually loaded.
            suspicious = os.path.join(HERE, "fixtures", "suspicious")
            p = subprocess.run([sys.executable, "-m", "artex_guard", suspicious, "--json"],
                               cwd=tempfile.gettempdir(), env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertGreater(json.loads(p.stdout)["finding_count"], 10)
            p = subprocess.run([sys.executable, "-m", "artex_guard", "--list-rules"],
                               cwd=tempfile.gettempdir(), env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("IOC-NAME-001", p.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_importlib_resources_fallback(self):
        from artex_guard import scanner
        real_open = open
        def fake_open(path, *a, **kw):
            if path == scanner.DEFAULT_RULES_PATH:
                raise FileNotFoundError(path)
            return real_open(path, *a, **kw)
        import builtins
        saved = builtins.open
        builtins.open = fake_open
        try:
            rules = scanner.load_rules()
        finally:
            builtins.open = saved
        self.assertEqual(len(rules["indicators"]), 32)


if __name__ == "__main__":
    unittest.main()
