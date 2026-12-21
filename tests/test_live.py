"""Tests for the v0.3 read-only --live process and listening port triage.
Run: python3 -W error -m unittest discover -s tests -v"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from artex_guard import live  # noqa: E402
from artex_guard.cli import main  # noqa: E402
from artex_guard.scanner import load_rules  # noqa: E402

IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def tcp_row(n, local, state, inode):
    return f"  {n}: {local} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0 100 0\n"


class FakeProc:
    """Builds a synthetic /proc tree in a temp folder."""

    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="artex_fake_proc_")
        os.makedirs(os.path.join(self.root, "net"))
        self.tcp("")
        self.tcp6("")

    def proc(self, pid, argv=None, comm=None, exe=None, ppid=1, cmdline_mode=0o644):
        d = os.path.join(self.root, str(pid))
        os.makedirs(os.path.join(d, "fd"), exist_ok=True)
        if argv is not None:
            p = os.path.join(d, "cmdline")
            with open(p, "wb") as fh:
                fh.write(b"\0".join(a.encode("utf-8", "surrogateescape") if isinstance(a, str) else a for a in argv) + (b"\0" if argv else b""))
            os.chmod(p, cmdline_mode)
        if comm is None and argv:
            comm = os.path.basename(argv[0])[:15]
        if comm is not None:
            with open(os.path.join(d, "comm"), "w") as fh:
                fh.write(comm + "\n")
        name = comm or "x"
        with open(os.path.join(d, "stat"), "w") as fh:
            fh.write(f"{pid} ({name}) S {ppid} {pid} {pid} 0 -1 4194560 0 0\n")
        if exe is not None:
            link = os.path.join(d, "exe")
            if os.path.lexists(link):
                os.remove(link)
            os.symlink(exe, link)
        return d

    def socket_fd(self, pid, inode, fd=3):
        os.symlink(f"socket:[{inode}]", os.path.join(self.root, str(pid), "fd", str(fd)))

    def tcp(self, rows):
        with open(os.path.join(self.root, "net", "tcp"), "w") as fh:
            fh.write(TCP_HEADER + rows)

    def tcp6(self, rows):
        with open(os.path.join(self.root, "net", "tcp6"), "w") as fh:
            fh.write(TCP_HEADER + rows)

    def scan(self):
        return live.scan_live(load_rules(), proc_root=self.root)

    def cleanup(self):
        for dirpath, dirnames, _ in os.walk(self.root):
            for d in dirnames:
                try:
                    os.chmod(os.path.join(dirpath, d), 0o755)
                except OSError:
                    pass
        shutil.rmtree(self.root, ignore_errors=True)


class LiveTestCase(unittest.TestCase):
    def setUp(self):
        self.fp = FakeProc()

    def tearDown(self):
        self.fp.cleanup()

    def benign(self):
        self.fp.proc(10, ["/sbin/init"], exe="/sbin/init")
        self.fp.proc(11, ["/usr/bin/python3", "-m", "http.server", "8000"])
        self.fp.proc(12, ["nginx: worker process"])
        self.fp.proc(13, ["/bin/bash", "/home/dev/item_list.sh", "zz_top_lyrics.txt"])
        self.fp.proc(14, ["/usr/bin/ssh", "user@example.com"])
        self.fp.proc(15, [], comm="kworker/0:1")  # kernel thread, empty cmdline


class TestLiveProcesses(LiveTestCase):
    def test_benign_processes_have_no_findings(self):
        self.benign()
        findings, stats = self.fp.scan()
        self.assertEqual(findings, [], findings)
        self.assertEqual(stats.method, "proc")
        self.assertEqual(stats.processes_inspected, 6)
        self.assertEqual(stats.warnings, [])

    def test_artex_indicators_in_cmdline_are_flagged(self):
        self.benign()
        self.fp.proc(101, ["/tmp/artx_runner", "--serve"])
        self.fp.proc(102, ["/bin/bash", "/tmp/i1234_run.sh"])
        self.fp.proc(103, ["/usr/bin/python3", "/tmp/artex-probe-01"])
        findings, _ = self.fp.scan()
        by_pid = {}
        for f in findings:
            by_pid.setdefault(f.path.split()[0], set()).add(f.rule_id)
        self.assertIn("IOC-NAME-002", by_pid.get("process:101", set()))
        self.assertIn("IOC-NAME-013", by_pid.get("process:102", set()))
        self.assertIn("IOC-NAME-001", by_pid.get("process:103", set()))
        self.assertFalse({k for k in by_pid if k in ("process:10", "process:11", "process:12", "process:13")})

    def test_exe_path_and_folder_names_are_checked(self):
        self.fp.proc(201, ["./runner"], comm="runner", exe="/tmp/zz9911probe/artx_collect")
        self.fp.proc(202, ["/opt/artx5v/worker"], comm="worker")
        findings, _ = self.fp.scan()
        ids = {(f.path.split()[0], f.rule_id) for f in findings}
        self.assertIn(("process:201", "IOC-NAME-002"), ids)
        self.assertIn(("process:201", "IOC-NAME-006"), ids)
        self.assertIn(("process:202", "IOC-NAME-008"), ids)

    def test_content_markers_in_cmdline_are_flagged(self):
        self.fp.proc(301, ["curl", "-H", "X-ARTX-KEY: abc", "http://example.com/"])
        findings, _ = self.fp.scan()
        self.assertIn("IOC-STR-001", {f.rule_id for f in findings})

    def test_one_finding_per_rule_per_process(self):
        self.fp.proc(401, ["/tmp/artx_runner", "/tmp/artx_runner", "artx_other"])
        findings, _ = self.fp.scan()
        self.assertEqual([f.rule_id for f in findings].count("IOC-NAME-002"), 1)

    def test_self_pid_is_never_flagged(self):
        self.benign()
        me = os.getpid()
        self.fp.proc(me, ["/tmp/artx_runner", "--live"], comm="artx_runner")
        findings, stats = self.fp.scan()
        self.assertEqual(findings, [])
        self.assertEqual(stats.processes_skipped_self, 1)

    def test_parent_artex_guard_invocation_is_skipped_but_other_parents_are_not(self):
        me = os.getpid()
        parent = me + 100000
        self.fp.proc(me, ["python3", "artex_guard.py", "--live"], ppid=parent)
        self.fp.proc(parent, ["python3", "-m", "artex_guard", "--live", "/tmp/artx_runner"])
        findings, stats = self.fp.scan()
        self.assertEqual(findings, [])
        self.assertEqual(stats.processes_skipped_self, 2)

        self.fp.proc(parent, ["/bin/bash", "-c", "/tmp/artx_runner"])
        findings, stats = self.fp.scan()
        self.assertIn("IOC-NAME-002", {f.rule_id for f in findings})
        self.assertEqual(stats.processes_skipped_self, 1)

    @unittest.skipIf(IS_ROOT, "root can read mode 000 files")
    def test_permission_error_is_counted_not_crashed(self):
        self.benign()
        d = self.fp.proc(501, None, comm=None)
        with open(os.path.join(d, "cmdline"), "wb") as fh:
            fh.write(b"/tmp/artx_runner\0")
        os.chmod(os.path.join(d, "cmdline"), 0)
        findings, stats = self.fp.scan()
        self.assertEqual(findings, [])
        self.assertEqual(stats.processes_unreadable, 1)
        self.assertTrue(any("could not be read" in w for w in stats.warnings), stats.warnings)

    def test_vanished_pid_does_not_crash(self):
        self.benign()
        os.makedirs(os.path.join(self.fp.root, "601"))  # exited: folder with no cmdline, comm or stat
        self.fp.proc(602, ["/tmp/artx_runner"])
        real_read = live._read_bytes

        def vanishing(path, limit):
            if f"{os.sep}10{os.sep}" in path:
                raise ProcessLookupError(path)
            if f"{os.sep}12{os.sep}cmdline" in path:
                raise FileNotFoundError(path)
            return real_read(path, limit)

        with mock.patch.object(live, "_read_bytes", side_effect=vanishing):
            findings, stats = self.fp.scan()
        self.assertIn("IOC-NAME-002", {f.rule_id for f in findings})
        self.assertEqual(stats.processes_unreadable, 0)

    def test_control_characters_in_cmdline_are_sanitised_in_output(self):
        evil = "/tmp/artx_\x1b[2J\x1b[31mrun\rner\u202e"
        self.fp.proc(701, [evil], comm="artx_\x1b[31m")
        findings, _ = self.fp.scan()
        self.assertTrue(findings)
        with mock.patch.object(live, "DEFAULT_PROC_ROOT", self.fp.root):
            code, out, _ = run_cli("--live")
        self.assertEqual(code, 1, out)
        for bad in ("\x1b", "\r", "\u202e"):
            self.assertNotIn(bad, out)
        self.assertIn("\\x1b", out)
        with mock.patch.object(live, "DEFAULT_PROC_ROOT", self.fp.root):
            code, out, _ = run_cli("--live", "--json")
        self.assertEqual(code, 1, out)
        self.assertNotIn("\x1b", out)
        json.loads(out)


class TestLivePorts(LiveTestCase):
    def test_listen_on_artex_ports_is_flagged(self):
        self.benign()
        self.fp.proc(801, ["/usr/bin/artex-console"], comm="console")
        self.fp.socket_fd(801, 55555)
        self.fp.tcp(
            tcp_row(0, "00000000:2253", "0A", 55555) +   # 0.0.0.0:8787 LISTEN
            tcp_row(1, "0100007F:2254", "0A", 55556) +   # 127.0.0.1:8788 LISTEN
            tcp_row(2, "00000000:2256", "0A", 55557))    # 0.0.0.0:8790 LISTEN
        self.fp.tcp6(tcp_row(0, "00000000000000000000000000000000:2253", "0A", 66666))  # [::]:8787
        findings, stats = self.fp.scan()
        ports = sorted((f.path, f.rule_id, f.severity) for f in findings)
        self.assertEqual(len(findings), 4, ports)
        self.assertIn(("listen:tcp 0.0.0.0:8787", "IOC-PORT-001", "medium"), ports)
        self.assertIn(("listen:tcp 127.0.0.1:8788", "IOC-PORT-002", "low"), ports)
        self.assertIn(("listen:tcp 0.0.0.0:8790", "IOC-PORT-001", "medium"), ports)
        self.assertIn(("listen:tcp6 [::]:8787", "IOC-PORT-001", "medium"), ports)
        owner = [f for f in findings if f.path == "listen:tcp 0.0.0.0:8787"][0]
        self.assertIn("pid 801 (console)", owner.evidence)
        self.assertEqual(stats.listening_sockets_checked, 4)
        self.assertEqual(stats.socket_owners_mapped, 1)

    def test_established_or_unrelated_ports_are_ignored(self):
        self.benign()
        self.fp.tcp(
            tcp_row(0, "0100007F:2253", "01", 1) +      # 8787 ESTABLISHED
            tcp_row(1, "00000000:01BB", "0A", 2) +      # 443 LISTEN
            tcp_row(2, "00000000:1F90", "0A", 3) +      # 8080 LISTEN
            tcp_row(3, "0100007F:2256", "06", 4))       # 8790 TIME_WAIT
        self.fp.tcp6(tcp_row(0, "00000000000000000000000001000000:2254", "01", 5))  # ::1:8788 ESTABLISHED
        findings, stats = self.fp.scan()
        self.assertEqual(findings, [])
        self.assertEqual(stats.listening_sockets_checked, 2)

    def test_ipv6_loopback_is_low(self):
        self.fp.tcp6(tcp_row(0, "00000000000000000000000001000000:2256", "0A", 5))  # ::1:8790
        findings, _ = self.fp.scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "IOC-PORT-002")
        self.assertEqual(findings[0].severity, "low")
        self.assertIn("[::1]:8790", findings[0].path)

    def test_missing_tcp_tables_warn(self):
        os.remove(os.path.join(self.fp.root, "net", "tcp"))
        os.remove(os.path.join(self.fp.root, "net", "tcp6"))
        findings, stats = self.fp.scan()
        self.assertEqual(findings, [])
        self.assertTrue(any("listening sockets were not checked" in w for w in stats.warnings), stats.warnings)

    def test_parser_handles_junk_lines(self):
        listeners = live.parse_proc_net(TCP_HEADER + "garbage\n" + tcp_row(0, "zz:qq", "0A", 1) +
                                        tcp_row(1, "00000000:2253", "0A", 2), "tcp")
        self.assertEqual([s.port for s in listeners], [8787])


class TestLiveFallback(LiveTestCase):
    PS = ("    1 /sbin/launchd /sbin/launchd\n"
          "  200 /usr/bin/python3 /usr/bin/python3 -m http.server\n"
          "  201 artx_runner /tmp/artx_runner --serve\n"
          "  202 bash /bin/bash /tmp/i1234_run.sh\n")
    LSOF = ("COMMAND   PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\n"
            "python3   300 andy   5u  IPv4 0x1234      0t0  TCP 127.0.0.1:8787 (LISTEN)\n"
            "nginx     301 andy   6u  IPv6 0x1235      0t0  TCP [::]:8790 (LISTEN)\n"
            "nginx     302 andy   7u  IPv4 0x1236      0t0  TCP *:443 (LISTEN)\n")

    def fake_run(self, ps=None, lsof=None, missing=()):
        calls = []

        def run(argv, **kw):
            calls.append((argv, kw))
            if argv[0] in missing:
                raise FileNotFoundError(argv[0])
            out = ps if argv[0] == "ps" else lsof
            return subprocess.CompletedProcess(argv, 0, out or "", "")
        return run, calls

    def test_ps_and_lsof_fallback(self):
        run, calls = self.fake_run(self.PS, self.LSOF)
        with mock.patch.object(live.subprocess, "run", side_effect=run):
            findings, stats = live.scan_live(load_rules(), proc_root=os.path.join(self.fp.root, "absent"),
                                             platform="darwin")
        self.assertEqual(stats.method, "ps+lsof")
        ids = {(f.path.split()[0], f.rule_id) for f in findings}
        self.assertIn(("process:201", "IOC-NAME-002"), ids)
        self.assertIn(("process:202", "IOC-NAME-013"), ids)
        self.assertIn(("listen:tcp", "IOC-PORT-002"), ids)
        self.assertIn(("listen:tcp6", "IOC-PORT-001"), ids)
        self.assertEqual(len(findings), 4, [f.path for f in findings])
        self.assertEqual(stats.processes_inspected, 4)
        self.assertEqual(stats.listening_sockets_checked, 3)
        for argv, kw in calls:
            self.assertIsInstance(argv, list)
            self.assertNotIn("shell", {k for k, v in kw.items() if v is True})
            self.assertEqual(kw.get("timeout"), 5)
        self.assertEqual(calls[0][0], ["ps", "-eo", "pid=,comm=,args="])
        self.assertEqual(calls[1][0], ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])

    def test_missing_tools_warn_without_crashing(self):
        run, _ = self.fake_run(missing=("ps", "lsof"))
        with mock.patch.object(live.subprocess, "run", side_effect=run):
            findings, stats = live.scan_live(load_rules(), proc_root=os.path.join(self.fp.root, "absent"),
                                             platform="darwin")
        self.assertEqual(findings, [])
        self.assertTrue(any("ps is not installed" in w for w in stats.warnings), stats.warnings)
        self.assertTrue(any("lsof is not installed" in w for w in stats.warnings), stats.warnings)

    def test_denied_tool_warns(self):
        def run(argv, **kw):
            raise PermissionError(argv[0])
        with mock.patch.object(live.subprocess, "run", side_effect=run):
            findings, stats = live.scan_live(load_rules(), proc_root=os.path.join(self.fp.root, "absent"),
                                             platform="darwin")
        self.assertEqual(findings, [])
        self.assertTrue(any("not allowed to run" in w for w in stats.warnings), stats.warnings)


class TestLiveCLI(LiveTestCase):
    def test_live_standalone_clean(self):
        self.benign()
        with mock.patch.object(live, "DEFAULT_PROC_ROOT", self.fp.root):
            code, out, err = run_cli("--live")
            code_j, out_j, _ = run_cli("--live", "--json")
        self.assertEqual(code, 0, out + err)
        self.assertIn("Live check (proc): inspected 6 processes", out)
        self.assertIn("No findings", out)
        self.assertNotIn("Scanned", out)
        self.assertEqual(code_j, 0, out_j)
        data = json.loads(out_j)
        self.assertEqual(data["finding_count"], 0)
        self.assertTrue(data["live"]["enabled"])
        self.assertEqual(data["live"]["processes_inspected"], 6)

    def test_live_standalone_with_findings_and_severity(self):
        self.benign()
        self.fp.proc(901, ["/bin/bash", "/tmp/i1234_run.sh"])
        self.fp.tcp(tcp_row(0, "0100007F:2253", "0A", 77))
        with mock.patch.object(live, "DEFAULT_PROC_ROOT", self.fp.root):
            code, out, _ = run_cli("--live", "--json")
            code_m, out_m, _ = run_cli("--live", "--json", "--severity", "medium")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual({f["rule_id"] for f in data["findings"]}, {"IOC-NAME-013", "IOC-PORT-002"})
        self.assertEqual(data["live"]["listening_sockets_checked"], 1)
        self.assertEqual(code_m, 0)
        self.assertEqual(json.loads(out_m)["finding_count"], 0)

    def test_live_combined_with_file_scan(self):
        self.benign()
        self.fp.proc(902, ["/bin/sh", "/tmp/artex-probe-01"])
        benign = os.path.join(HERE, "fixtures", "benign")
        suspicious = os.path.join(HERE, "fixtures", "suspicious")
        with mock.patch.object(live, "DEFAULT_PROC_ROOT", self.fp.root):
            code, out, _ = run_cli("--live", benign)
            code2, out2, _ = run_cli("--live", suspicious, "--json")
            code3, _, err3 = run_cli("--live", os.path.join(HERE, "does-not-exist"))
        self.assertEqual(code, 1, out)
        self.assertIn("process:902", out)
        self.assertIn("Scanned", out)
        self.assertIn("Live check (proc)", out)
        self.assertEqual(code2, 1)
        data = json.loads(out2)
        self.assertGreater(data["stats"]["files_scanned"], 0)
        self.assertTrue(any(f["path"].startswith("process:") for f in data["findings"]))
        self.assertEqual(code3, 2, err3)

    def test_no_paths_without_live_is_still_an_error(self):
        code, _, err = run_cli()
        self.assertEqual(code, 2)
        self.assertIn("--live", err)

    def test_plain_file_scan_json_has_no_live_section(self):
        code, out, _ = run_cli(os.path.join(HERE, "fixtures", "benign"), "--json")
        self.assertEqual(code, 0)
        self.assertNotIn("live", json.loads(out))

    def test_real_live_run_on_this_machine(self):
        p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "artex_guard.py"), "--live", "--json"],
                           capture_output=True, text=True, timeout=120)
        self.assertIn(p.returncode, (0, 1), p.stdout + p.stderr)
        data = json.loads(p.stdout)
        self.assertIn("live", data)
        self.assertGreaterEqual(data["live"]["processes_inspected"], 1)

    def test_version_is_0_3_0(self):
        from artex_guard import __version__
        self.assertEqual(__version__, "0.3.0")
        code, out, _ = run_cli("--verify-self", "--json")
        self.assertEqual(code, 0, out)
        with open(os.path.join(ROOT, "MANIFEST.sha256"), encoding="utf-8") as fh:
            self.assertIn("artex_guard/live.py", fh.read())


if __name__ == "__main__":
    unittest.main()
