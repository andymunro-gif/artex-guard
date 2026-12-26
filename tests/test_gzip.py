"""Tests for safe, bounded scanning of gzip compressed rotated logs.
Run: python3 -W error -m unittest discover -s tests -v"""
import codecs
import gc
import gzip
import hashlib
import io
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import tracemalloc
import unittest
import zlib
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from artex_guard import scanner as scanner_module  # noqa: E402
from artex_guard.cli import main  # noqa: E402
from artex_guard.scanner import CHUNK_BYTES, Scanner, load_rules  # noqa: E402


def ids(findings):
    return {f.rule_id for f in findings}


class TestGzipLogs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="artex_gzip_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def raw(self, name, data):
        p = self.path(name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def gz(self, name, data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        return self.raw(name, gzip.compress(data))

    def scan(self, path, rules=None, **kw):
        s = Scanner(load_rules() if rules is None else rules, **kw)
        return s.scan([path]), s

    def symlink(self, target, link):
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")

    def test_rotated_log_indicators(self):
        p = self.gz("auth.log.1.gz",
                    "normal login\n"
                    "bash i1234.sh\n"
                    "Artx#2026wp\n"
                    "nvidia-smi -L || echo NO_NVSMI\n"
                    "connection from 193.29.139.210\n")
        findings, s = self.scan(self.tmp)
        got = {(f.rule_id, f.line, f.path) for f in findings}
        self.assertIn(("IOC-STR-014", 3, p), got)
        self.assertIn(("IOC-STR-013", 4, p), got)
        self.assertIn(("IOC-NET-004", 5, p), got)
        script = self.gz("i1234.sh.gz", "#!/bin/sh\necho hello\n")
        findings, _ = self.scan(script)
        self.assertIn("IOC-NAME-013", ids(findings))
        self.assertEqual(s.stats.files_scanned, 1)
        self.assertEqual(s.stats.warnings, [])

    def test_compressed_findings_match_plain_log(self):
        data = (b"bash i1234.sh\nArtx#2026wp\n"
                b"nvidia-smi -L || echo NO_NVSMI\n193.29.139.210\n")
        plain, _ = self.scan(self.raw("auth.log", data))
        compressed, _ = self.scan(self.raw("auth.log.2.gz", gzip.compress(data)))
        self.assertTrue(plain)
        self.assertEqual([(f.rule_id, f.line, f.evidence) for f in plain],
                         [(f.rule_id, f.line, f.evidence) for f in compressed])

    def test_case_insensitive_extension(self):
        for name in ("upper.GZ", "mixed.gZ"):
            with self.subTest(name=name):
                findings, s = self.scan(self.gz(name, "Artx#2026wp\n"))
                self.assertIn("IOC-STR-014", ids(findings))
                self.assertEqual(s.stats.warnings, [])

    def test_indicator_spanning_chunk_boundary(self):
        for marker, rule in ((b"Artx#2026wp", "IOC-STR-014"),
                             (b"nvidia-smi -L || echo NO_NVSMI", "IOC-STR-013"),
                             (b"193.29.139.210", "IOC-NET-004")):
            with self.subTest(marker=marker):
                # A long line without newlines exercises the overlapping pieces.
                data = b"a" * (CHUNK_BYTES - 4) + b" " + marker + b" " + b"b" * 1000
                p = self.gz("split.log.gz", data)
                findings, s = self.scan(p)
                self.assertIn(rule, ids(findings))
                self.assertEqual(s.stats.bytes_read, len(data))

        marker = b"Artx#2026wp"
        data = b"a" * (CHUNK_BYTES - 8) + b"\n" + marker + b"\n"
        findings, _ = self.scan(self.gz("lines.log.gz", data))
        self.assertEqual([(f.rule_id, f.line) for f in findings], [("IOC-STR-014", 2)])

    def test_encodings_and_null_bytes(self):
        text = "hello\nArtx#2026wp\n"
        samples = [
            codecs.BOM_UTF8 + text.encode("utf-8"),
            codecs.BOM_UTF16_LE + text.encode("utf-16-le"),
            codecs.BOM_UTF16_BE + text.encode("utf-16-be"),
            text.encode("utf-16-le"),
            codecs.BOM_UTF32_LE + text.encode("utf-32-le"),
        ]
        for i, data in enumerate(samples):
            with self.subTest(encoding=i):
                findings, s = self.scan(self.gz(f"enc{i}.log.gz", data))
                self.assertIn("IOC-STR-014", ids(findings))
                self.assertEqual(s.stats.warnings, [])
        findings, s = self.scan(self.gz("nul.log.gz", b"\x00\x00prefix\nArtx#2026wp\n"))
        self.assertIn("IOC-STR-014", ids(findings))
        self.assertEqual(s.stats.binary_files_scanned, 1)

    def test_concatenated_gzip_members(self):
        data = gzip.compress(b"first line\nArtx#") + gzip.compress(b"2026wp\n")
        findings, s = self.scan(self.raw("multi.log.gz", data))
        self.assertIn("IOC-STR-014", ids(findings))
        self.assertEqual(s.stats.warnings, [])

    def test_gzip_bomb_is_capped(self):
        cap = 64 * 1024
        prefix = b"Artx#2026wp\n"
        data = prefix + b"\n" * (4 * 1024 * 1024) + b"nvidia-smi -L || echo NO_NVSMI\n"
        p = self.gz("bomb.log.gz", data)
        self.assertLess(os.path.getsize(p), 32 * 1024)
        del data

        requests = []
        returned = []
        real_read1 = gzip.GzipFile.read1

        def tracked(gz, size=-1):
            requests.append(size)
            out = real_read1(gz, size)
            returned.append(len(out))
            return out

        tracemalloc.start()
        try:
            with mock.patch.object(gzip.GzipFile, "read1", tracked), \
                    mock.patch.object(gzip.GzipFile, "read", side_effect=AssertionError("unexpected read")):
                findings, s = self.scan(p, max_bytes=cap)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        self.assertEqual(s.stats.bytes_read, cap)
        self.assertEqual(sum(returned), cap)
        self.assertTrue(all(0 < n <= CHUNK_BYTES for n in requests))
        self.assertEqual(s.stats.truncated_files, 1)
        self.assertIn("max_scan_bytes", s.stats.limits_hit)
        self.assertTrue(any("gzip stream" in w and "truncated at the byte cap" in w
                            for w in s.stats.warnings))
        self.assertIn("IOC-STR-014", ids(findings))
        self.assertNotIn("IOC-STR-013", ids(findings))
        self.assertLess(peak, 4 * 1024 * 1024)

    def test_zero_and_tiny_caps(self):
        p = self.gz("tiny.log.gz", "Artx#2026wp\n")
        for cap in (0, 1, 2, 3, 5):
            with self.subTest(cap=cap):
                findings, s = self.scan(p, max_scan_bytes=cap)
                self.assertEqual(findings, [])
                self.assertEqual(s.stats.bytes_read, cap)
                self.assertEqual(s.stats.truncated_files, 1)
                self.assertEqual(len(s.stats.warnings), 1)

    def test_cap_applies_across_concatenated_members(self):
        p = self.raw("members.log.gz", gzip.compress(b"a" * 100) + gzip.compress(b"\nArtx#2026wp\n"))
        findings, s = self.scan(p, max_bytes=105)
        self.assertEqual(findings, [])
        self.assertEqual(s.stats.bytes_read, 105)
        self.assertEqual(s.stats.truncated_files, 1)

    def test_cli_max_bytes_applies_to_gzip(self):
        p = self.gz("cli.log.gz", b"line\n" * 1000)
        out = io.StringIO()
        with redirect_stdout(out):
            code = main([p, "--max-bytes", "100", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["stats"]["bytes_read"], 100)
        self.assertIn("max_scan_bytes", data["limits_hit"])

    def test_corrupt_and_truncated_gzip_warn_and_continue(self):
        good = gzip.compress(b"Artx#2026wp\n" + b"ordinary log line\n" * 20)
        bad_crc = bytearray(good)
        bad_crc[-8] ^= 0xFF
        bad_deflate = good[:10] + b"\xff" * 20
        cases = {
            "empty": b"",
            "notgzip": b"this is not gzip data",
            "header": good[:5],
            "body": good[:20],
            "footer": good[:-4],
            "crc": bytes(bad_crc),
            "deflate": bad_deflate,
        }
        for label, data in cases.items():
            with self.subTest(case=label):
                p = self.raw("a-" + label + ".log.gz", data)
                findings, s = self.scan(p)
                self.assertTrue(any("corrupt or truncated gzip file" in w for w in s.stats.warnings),
                                s.stats.warnings)
                os.remove(p)

        bad = self.raw("a-bad.log.gz", b"not gzip")
        later = self.gz("z-good.log.gz", "Artx#2026wp\n")
        findings, s = self.scan(self.tmp)
        self.assertEqual([f.path for f in findings], [later])
        self.assertTrue(any(bad in w for w in s.stats.warnings))

    def test_partial_content_before_corruption_is_kept(self):
        first = gzip.compress(b"Artx#2026wp\n")
        second = gzip.compress(b"nvidia-smi -L || echo NO_NVSMI\n")
        cases = [
            first[:-4],
            first + second[:-4],
            first + b"garbage",
        ]
        for i, data in enumerate(cases):
            with self.subTest(case=i):
                findings, s = self.scan(self.raw(f"partial{i}.gz", data))
                self.assertIn("IOC-STR-014", ids(findings))
                self.assertTrue(any("corrupt or truncated gzip file" in w for w in s.stats.warnings))

    def test_decompression_errors_are_warnings(self):
        p = self.gz("error.log.gz", "hello\n")
        for error in (OSError("read failed"), EOFError("ended"), zlib.error("bad deflate")):
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(gzip.GzipFile, "read1", side_effect=error):
                    findings, s = self.scan(p)
                self.assertEqual(findings, [])
                self.assertTrue(any(str(error) in w for w in s.stats.warnings))

    def test_symlinked_gzip_is_skipped_by_default(self):
        folder = self.path("logs")
        os.mkdir(folder)
        target = self.gz("target.log.gz", "Artx#2026wp\n")
        link = os.path.join(folder, "link.log.gz")
        self.symlink(target, link)
        for p in (link, folder):
            with self.subTest(path=p):
                findings, s = self.scan(p)
                self.assertEqual(findings, [])
                self.assertEqual(s.stats.skipped_symlinks, 1)
                self.assertEqual(s.stats.files_scanned, 0)
        findings, s = self.scan(link, follow_symlinks=True)
        self.assertIn("IOC-STR-014", ids(findings))
        self.assertEqual(s.stats.files_scanned, 1)

    def test_symlink_swap_is_refused(self):
        if not hasattr(os, "O_NOFOLLOW"):
            self.skipTest("needs O_NOFOLLOW")
        target = self.gz("target.log.gz", "Artx#2026wp\n")
        link = self.path("swap.log.gz")
        self.symlink(target, link)
        target_stat = os.stat(target)
        # Pretend the listing saw a regular file, then the open meets a symlink.
        with mock.patch.object(scanner_module.os, "lstat", return_value=target_stat):
            findings, s = self.scan(link)
        self.assertEqual(findings, [])
        self.assertEqual(s.stats.skipped_symlinks, 1)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs POSIX mkfifo")
    def test_fifo_gzip_is_skipped(self):
        p = self.path("pipe.log.gz")
        os.mkfifo(p)
        for target in (p, self.tmp):
            findings, s = self.scan(target)
            self.assertEqual(findings, [])
            self.assertEqual(s.stats.skipped_special, 1)
            self.assertEqual(s.stats.files_scanned, 0)

        # Simulate a regular file being replaced by a FIFO after the listing.
        regular = self.gz("regular.log.gz", "hello\n")
        with mock.patch.object(scanner_module.os, "lstat", return_value=os.stat(regular)):
            findings, s = self.scan(p)
        self.assertEqual(findings, [])
        self.assertEqual(s.stats.skipped_special, 1)

    def test_tar_gz_archives_are_skipped(self):
        for name in ("bundle.tar.gz", "UPPER.TAR.GZ"):
            with self.subTest(name=name):
                p = self.path(name)
                payload = b"Artx#2026wp\n"
                with tarfile.open(p, "w:gz") as archive:
                    info = tarfile.TarInfo("auth.log")
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
                with mock.patch.object(scanner_module.gzip, "GzipFile",
                                       side_effect=AssertionError("archive must not be unpacked")):
                    findings, s = self.scan(p)
                self.assertEqual(findings, [])
                self.assertEqual(s.stats.files_scanned, 0)
                self.assertEqual(s.stats.bytes_read, 0)
                self.assertTrue(any("skipped archive" in w for w in s.stats.warnings))

    def test_benign_gzip_log_is_clean(self):
        p = self.gz("auth.log.1.gz",
                    "Dec 27 07:00:01 host sshd[123]: Accepted publickey for andy\n"
                    "Dec 27 07:01:00 host systemd[1]: Started daily backup.\n"
                    "nvidia-smi -L\n")
        findings, s = self.scan(p)
        self.assertEqual(findings, [])
        self.assertEqual(s.stats.files_scanned, 1)
        self.assertEqual(s.stats.warnings, [])

    def test_empty_compressed_content_is_clean(self):
        findings, s = self.scan(self.gz("empty.log.gz", b""))
        self.assertEqual(findings, [])
        self.assertEqual(s.stats.warnings, [])

    def test_filename_indicators_still_apply(self):
        p = self.gz("artx_notes.log.gz", "nothing suspicious\n")
        findings, _ = self.scan(p)
        self.assertIn("IOC-NAME-002", ids(findings))
        p2 = self.gz("i1234.sh.gz", "hello\n")
        findings, _ = self.scan(p2)
        self.assertEqual([f.rule_id for f in findings], ["IOC-NAME-013"])
        self.assertEqual(findings[0].evidence, "file i1234.sh.gz")
        archive = self.raw("artx_bundle.tar.gz", b"archive")
        findings, _ = self.scan(archive)
        self.assertIn("IOC-NAME-002", ids(findings))

    def test_heuristics_and_rotated_histories(self):
        lines = [f"#{1700000000 + i}\nls\n" for i in range(60)]
        for name in (".bash_history.gz", ".bash_history.1.gz", ".bash_history-20261227.GZ",
                     ".bash_history-2026-12-27.gz"):
            with self.subTest(name=name):
                findings, _ = self.scan(self.gz(name, "".join(lines)))
                self.assertIn("HEU-BURST-001", ids(findings))

        secrets = "cat /etc/shadow\ncat /var/www/.env\ncat ~/.ssh/id_rsa\n"
        findings, _ = self.scan(self.gz("secrets.log.gz", secrets))
        self.assertIn("HEU-CRED-001", ids(findings))

        mcp = '{"mcpServers": {"x": {"command": "bash"}}}\n'
        findings, _ = self.scan(self.gz("mcp.json.gz", mcp))
        self.assertIn("HEU-MCP-001", ids(findings))

        findings, _ = self.scan(self.gz("ordinary.log.gz", "".join(lines)))
        self.assertNotIn("HEU-BURST-001", ids(findings))

    def test_hash_is_of_raw_compressed_file(self):
        p = self.gz("hash.log.gz", "ordinary content\n")
        with open(p, "rb") as fh:
            compressed = fh.read(1024)
        rules = load_rules()
        digest = hashlib.sha256(compressed).hexdigest()
        rules["_hashes"] = {digest: {"severity": "high", "kind": "verified_public_ioc",
                                    "description": "test gzip hash", "source": "test", "source_url": ""}}
        findings, _ = self.scan(p, rules=rules)
        self.assertEqual(ids(findings), {"IOC-HASH"})
        findings, s = self.scan(p, rules=rules, max_hash_bytes=1)
        self.assertEqual(findings, [])
        self.assertIn("max_hash_bytes", s.stats.limits_hit)

    def test_hardened_open_and_all_handles_close(self):
        paths = [
            self.gz("ok.log.gz", "hello\n"),
            self.raw("bad.log.gz", b"bad gzip"),
            self.gz("cap.log.gz", b"x" * 10000),
        ]
        opened = []
        flags_seen = []
        real_open = os.open
        real_fdopen = os.fdopen

        def track_open(path, flags, *args, **kw):
            flags_seen.append(flags)
            return real_open(path, flags, *args, **kw)

        def track_fdopen(fd, *args, **kw):
            fh = real_fdopen(fd, *args, **kw)
            opened.append(fh)
            return fh

        gzip_objects = []
        real_gzip = gzip.GzipFile

        def track_gzip(*args, **kw):
            gz = real_gzip(*args, **kw)
            gzip_objects.append(gz)
            return gz

        with mock.patch.object(scanner_module.os, "open", track_open), \
                mock.patch.object(scanner_module.os, "fdopen", track_fdopen), \
                mock.patch.object(scanner_module.gzip, "GzipFile", track_gzip):
            self.scan(self.tmp, max_bytes=1000)
        gc.collect()
        self.assertEqual(len(opened), len(paths))
        self.assertEqual(len(gzip_objects), len(paths))
        self.assertTrue(all(fh.closed for fh in opened))
        self.assertTrue(all(gz.closed for gz in gzip_objects))
        expected = os.O_RDONLY
        for flag in ("O_NONBLOCK", "O_CLOEXEC", "O_BINARY", "O_NOFOLLOW"):
            expected |= getattr(os, flag, 0)
        self.assertTrue(all(flags == expected for flags in flags_seen))
        for p in paths:
            self.assertTrue(stat.S_ISREG(os.stat(p).st_mode))

    def test_handles_close_after_unexpected_error(self):
        p = self.gz("interrupt.log.gz", "hello\n")
        opened = []
        real_fdopen = os.fdopen

        def track_fdopen(fd, *args, **kw):
            fh = real_fdopen(fd, *args, **kw)
            opened.append(fh)
            return fh

        with mock.patch.object(scanner_module.os, "fdopen", track_fdopen), \
                mock.patch.object(Scanner, "_scan_stream", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.scan(p)
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0].closed)

    def test_unbounded_gzip_read_is_refused(self):
        s = Scanner(load_rules())
        stream = scanner_module._BoundedGzip(s, "x.gz", io.BytesIO(b"data"))
        with self.assertRaises(ValueError):
            stream.read(-1)


if __name__ == "__main__":
    unittest.main()
