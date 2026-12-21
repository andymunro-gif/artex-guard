"""Read-only live triage for ARTEX Guard: running process command lines and listening TCP ports.

Design notes
------------
* Read only. Nothing is killed, changed or connected to. On Linux the check reads
  /proc directly. On macOS and BSD (no /proc) it runs the fixed commands
  "ps -eo pid=,comm=,args=" and "lsof -nP -iTCP -sTCP:LISTEN" without a shell.
* Offline. No sockets are opened by this module and no network calls are made.
* Not a memory scanner. It looks at process command lines, names, executable
  paths and the kernel's list of listening sockets. It never reads process memory.
* Only existing rules from artex_guard/rules/indicators.json are used. No new
  indicators are introduced here.
"""
from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field

from .scanner import _clip, _make_finding

DEFAULT_PROC_ROOT = "/proc"
MAX_CMDLINE_BYTES = 1024 * 1024     # cap on bytes read from one /proc/<pid>/cmdline
MAX_PROC_FILE_BYTES = 64 * 1024 * 1024  # cap on /proc/net/tcp and /proc/net/tcp6 reads
MAX_TEXT_CHARS = 64 * 1024         # cap on characters matched per process
MAX_TOKENS = 512                   # cap on command line tokens inspected per process
COMMAND_TIMEOUT = 5                # seconds for the macOS and BSD helper commands

# Public ARTEX default ports, taken from the existing port rules IOC-PORT-001 and IOC-PORT-002
# (Censys 8787, ThreatDefence source review 8788, Vectoral 8790).
ARTEX_PORTS = (8787, 8788, 8790)

# Content rules written for logs or files that are too noisy for process command lines:
# the port rules look for bind strings in configs and logs (live sockets are checked directly),
# and the Norma library user agent is a common HTTP client name.
LIVE_SKIP_CONTENT = {"IOC-PORT-001", "IOC-PORT-002", "IOC-UA-002"}

TCP_LISTEN = "0A"
SELF_MARKERS = {"artex_guard", "artex_guard.py", "artex-guard"}


@dataclass
class LiveStats:
    method: str = ""                       # "proc" on Linux, "ps+lsof" on macOS and BSD
    processes_inspected: int = 0
    processes_unreadable: int = 0          # command line or name could not be read (permission or vanished)
    processes_skipped_self: int = 0
    exe_unreadable: int = 0                # executable path not readable (common for other users' processes)
    listening_sockets_checked: int = 0
    socket_owners_mapped: int = 0
    warnings: list = field(default_factory=list)


@dataclass
class ProcessInfo:
    pid: int
    comm: str = ""
    cmdline: str = ""
    exe: str = ""
    argv: list = field(default_factory=list)


@dataclass
class ListenSocket:
    family: str
    address: str
    port: int
    inode: str = ""
    owners: list = field(default_factory=list)   # list of (pid, comm)


# ------------------------------------------------------------------ small helpers
def _read_bytes(path: str, limit: int) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(limit)


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _basename(token: str) -> str:
    token = token.strip().strip("\"'")
    token = token.replace("\\", "/")
    return token.rsplit("/", 1)[-1]


def _path_parts(token: str) -> list:
    token = token.strip().strip("\"'").replace("\\", "/")
    return [p for p in token.split("/") if p and p not in (".", "..")]


def _is_self_invocation(argv: list, comm: str = "") -> bool:
    """True if argv looks like an ARTEX Guard invocation itself."""
    names = [_basename(a) for a in argv[:3]]
    if any(n in SELF_MARKERS for n in names):
        return True
    if len(argv) >= 3 and argv[1] == "-m" and argv[2] in SELF_MARKERS:
        return True
    return comm in SELF_MARKERS


# ------------------------------------------------------------------ Linux /proc readers
def list_proc_pids(proc_root: str, stats: LiveStats) -> list:
    try:
        names = os.listdir(proc_root)
    except OSError as exc:
        stats.warnings.append(f"live: cannot list {proc_root}: {exc.strerror}")
        return []
    return sorted(int(n) for n in names if n.isdigit())


def read_proc_process(proc_root: str, pid: int, stats: LiveStats):
    """Return a ProcessInfo, or None if the process vanished or nothing could be read."""
    base = os.path.join(proc_root, str(pid))
    info = ProcessInfo(pid=pid)
    got_any = False
    denied = False
    try:
        raw = _read_bytes(os.path.join(base, "cmdline"), MAX_CMDLINE_BYTES)
        argv = [_decode(a) for a in raw.split(b"\0")]
        while argv and argv[-1] == "":
            argv.pop()
        info.argv = argv
        info.cmdline = " ".join(argv)
        got_any = True
    except (FileNotFoundError, ProcessLookupError):
        return None
    except PermissionError:
        denied = True
    except OSError:
        denied = True
    try:
        info.comm = _decode(_read_bytes(os.path.join(base, "comm"), 4096)).strip()
        got_any = True
    except (FileNotFoundError, ProcessLookupError):
        pass
    except OSError:
        denied = True
    if not got_any:
        if denied:
            # Still there, but we were not allowed to read it.
            stats.processes_unreadable += 1
            return info
        return None  # vanished, or a folder with no process data
    try:
        exe = os.readlink(os.path.join(base, "exe"))
        info.exe = exe[:-10] if exe.endswith(" (deleted)") else exe
    except (FileNotFoundError, ProcessLookupError):
        pass  # kernel threads have no exe, and a process may have exited
    except OSError:
        stats.exe_unreadable += 1
    if denied and not info.cmdline:
        # The name was readable but the command line was not.
        stats.processes_unreadable += 1
    return info


def read_proc_ppid(proc_root: str, pid: int):
    try:
        text = _decode(_read_bytes(os.path.join(proc_root, str(pid), "stat"), 8192))
    except OSError:
        return None
    # Format: pid (comm) state ppid ...  comm can contain spaces and brackets, so split after the last ')'.
    end = text.rfind(")")
    if end < 0:
        return None
    parts = text[end + 1:].split()
    try:
        return int(parts[1])
    except (IndexError, ValueError):
        return None


def _decode_ipv4(hex_addr: str) -> str:
    try:
        b = bytes.fromhex(hex_addr)
    except ValueError:
        return hex_addr
    return ".".join(str(x) for x in reversed(b))


def _decode_ipv6(hex_addr: str) -> str:
    try:
        b = bytes.fromhex(hex_addr)
    except ValueError:
        return hex_addr
    if len(b) != 16:
        return hex_addr
    return ipaddress.IPv6Address(b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4))).compressed


def parse_proc_net(text: str, family: str) -> list:
    """Parse /proc/net/tcp or /proc/net/tcp6 text. Return ListenSocket entries in LISTEN state."""
    listeners = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 10 or not parts[0].endswith(":"):
            continue  # header or junk
        if parts[3].upper() != TCP_LISTEN:
            continue
        local = parts[1]
        if ":" not in local:
            continue
        addr_hex, port_hex = local.rsplit(":", 1)
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue
        address = _decode_ipv4(addr_hex) if family == "tcp" else _decode_ipv6(addr_hex)
        listeners.append(ListenSocket(family=family, address=address, port=port, inode=parts[9]))
    return listeners


def map_socket_owners(proc_root: str, pids: list) -> dict:
    """Best effort: map socket inode -> list of (pid, comm) through /proc/<pid>/fd readlinks."""
    owners = {}
    for pid in pids:
        fd_dir = os.path.join(proc_root, str(pid), "fd")
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue  # other users' processes are usually not readable, which is fine
        comm = None
        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                inode = target[8:-1]
                if comm is None:
                    try:
                        comm = _decode(_read_bytes(os.path.join(proc_root, str(pid), "comm"), 4096)).strip()
                    except OSError:
                        comm = ""
                owners.setdefault(inode, []).append((pid, comm))
    return owners


# ------------------------------------------------------------------ macOS and BSD fallback
def _run_command(argv: list, stats: LiveStats):
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, errors="replace",
                              timeout=COMMAND_TIMEOUT, check=False)
    except FileNotFoundError:
        stats.warnings.append(f"live: {argv[0]} is not installed, so that live check was skipped")
        return None
    except PermissionError:
        stats.warnings.append(f"live: not allowed to run {argv[0]}, so that live check was skipped")
        return None
    except subprocess.TimeoutExpired:
        stats.warnings.append(f"live: {argv[0]} did not finish within {COMMAND_TIMEOUT} seconds, so that live check was skipped")
        return None
    except OSError as exc:
        stats.warnings.append(f"live: could not run {argv[0]}: {exc.strerror}")
        return None
    if proc.returncode != 0 and not proc.stdout.strip():
        detail = _clip(proc.stderr.strip().splitlines()[0], 120) if proc.stderr.strip() else f"exit code {proc.returncode}"
        stats.warnings.append(f"live: {argv[0]} failed ({detail}), so that live check was skipped")
        return None
    return proc.stdout


PS_LINE = re.compile(r"^\s*(\d+)\s+(.*)$")


def parse_ps(text: str) -> list:
    """Parse 'ps -eo pid=,comm=,args=' output into ProcessInfo entries."""
    out = []
    for line in text.splitlines():
        m = PS_LINE.match(line)
        if not m:
            continue
        pid = int(m.group(1))
        rest = m.group(2).strip()
        if not rest:
            continue
        # comm may be a full path on macOS and may contain spaces, so use args when possible:
        # args starts with the executable, and comm is its tail or a short name.
        first, _, remainder = rest.partition(" ")
        remainder = remainder.strip()
        info = ProcessInfo(pid=pid)
        if remainder:
            # Try to find where args begins. args normally repeats the program.
            idx = _find_args_start(rest)
            if idx is not None:
                info.comm = rest[:idx].strip()
                info.cmdline = rest[idx:].strip()
            else:
                info.comm = first
                info.cmdline = remainder
        else:
            info.comm = rest
            info.cmdline = rest
        info.argv = info.cmdline.split()
        if "/" in info.comm:
            info.exe = info.comm
        out.append(info)
    return out


def _find_args_start(rest: str):
    """Find the split between comm and args in a ps line. Returns an index or None."""
    tokens = [(m.start(), m.group(0)) for m in re.finditer(r"\S+", rest)]
    if len(tokens) < 2:
        return None
    comm_first = tokens[0][1]
    comm_base = _basename(comm_first)
    for start, tok in tokens[1:]:
        tb = _basename(tok)
        # args[0] equals comm, or comm is the kernel's 15 or 16 character truncation of args[0].
        if tok == comm_first or tb == comm_base or (len(comm_base) >= 15 and tb.startswith(comm_base)):
            return start
        if tok.startswith("-"):
            continue
    return tokens[1][0]


LSOF_LISTEN = re.compile(r"\s(\S+):(\d+|\*)\s+\(LISTEN\)\s*$")


def parse_lsof(text: str) -> list:
    """Parse 'lsof -nP -iTCP -sTCP:LISTEN' output into ListenSocket entries."""
    out = []
    for line in text.splitlines():
        if "(LISTEN)" not in line:
            continue
        cols = line.split()
        if len(cols) < 3 or not cols[1].isdigit():
            continue
        m = LSOF_LISTEN.search(line)
        if not m:
            continue
        address, port_text = m.group(1), m.group(2)
        if not port_text.isdigit():
            continue
        family = "tcp6" if "IPv6" in cols else "tcp"
        address = address.strip("[]")
        out.append(ListenSocket(family=family, address=address, port=int(port_text),
                                owners=[(int(cols[1]), cols[0])]))
    return out


# ------------------------------------------------------------------ matching
def _is_loopback(address: str) -> bool:
    a = address.lower()
    return a.startswith("127.") or a in ("::1", "0:0:0:0:0:0:0:1") or a.startswith("::ffff:127.")


def _is_all_interfaces(address: str) -> bool:
    a = address.lower()
    return a in ("0.0.0.0", "::", "0:0:0:0:0:0:0:0", "*") or a.startswith("::ffff:0.0.0.0")


def _live_rules(rules: dict):
    name_rules, any_rules, content_rules = [], [], []
    for rule in rules.get("indicators", []):
        if rule.get("match") == "filename_regex":
            if rule.get("applies_to", "name") == "any":
                any_rules.append(rule)
            else:
                name_rules.append(rule)
        elif rule.get("match") == "content_regex" and rule["id"] not in LIVE_SKIP_CONTENT:
            content_rules.append(rule)
    return name_rules, any_rules, content_rules


def match_process(info: ProcessInfo, rules: dict) -> list:
    """Return findings for one process, at most one per rule."""
    name_rules, any_rules, content_rules = _live_rules(rules)
    label = f"process:{info.pid}" + (f" ({_clip(info.comm, 40)})" if info.comm else "")
    tokens = list(info.argv[:MAX_TOKENS])
    names = set()
    parts = set()
    for t in [info.comm, info.exe] + tokens:
        if not t:
            continue
        names.add(_basename(t))
        parts.update(_path_parts(t))
    names.discard("")
    hits = {}
    for rule in name_rules:
        for n in sorted(names):
            if rule["_re"].search(n):
                hits[rule["id"]] = (rule, f"name {n}")
                break
    for rule in any_rules:
        for n in sorted(parts):
            if rule["_re"].search(n):
                hits[rule["id"]] = (rule, f"name {n}")
                break
    texts = [("command line", info.cmdline[:MAX_TEXT_CHARS]), ("executable", info.exe[:MAX_TEXT_CHARS])]
    for rule in content_rules:
        for what, text in texts:
            if text and rule["_re"].search(text):
                hits.setdefault(rule["id"], (rule, f"{what}: {_clip(text, 120)}"))
                break
    findings = []
    for rid in sorted(hits):
        rule, evidence = hits[rid]
        findings.append(_make_finding(rule, label, None, f"pid {info.pid} {evidence}"))
    return findings


def match_socket(sock: ListenSocket, rules: dict) -> list:
    if sock.port not in ARTEX_PORTS:
        return []
    by_id = {r["id"]: r for r in rules.get("indicators", [])}
    if _is_loopback(sock.address):
        rule = by_id.get("IOC-PORT-002") or by_id.get("IOC-PORT-001")
    else:
        rule = by_id.get("IOC-PORT-001") or by_id.get("IOC-PORT-002")
    if rule is None:
        return []
    if sock.owners:
        owner = ", ".join(f"pid {pid}" + (f" ({_clip(comm, 40)})" if comm else "") for pid, comm in sock.owners[:5])
    else:
        owner = "owning process not visible"
    scope = "loopback" if _is_loopback(sock.address) else ("all interfaces" if _is_all_interfaces(sock.address) else "specific address")
    shown = f"[{sock.address}]" if ":" in sock.address else sock.address
    label = f"listen:{sock.family} {shown}:{sock.port}"
    finding = _make_finding(rule, label, None, f"listening on {sock.family} port {sock.port} ({scope}), {owner}")
    if not _is_loopback(sock.address) and not _is_all_interfaces(sock.address):
        # Bound to one non-loopback address: reachable from the network, like an all-interfaces bind.
        finding.severity = by_id.get("IOC-PORT-001", rule)["severity"]
    return [finding]


# ------------------------------------------------------------------ main entry point
def _self_pids(proc_root: str, processes: dict) -> set:
    """This process, plus its direct parent only when the parent is itself an ARTEX Guard invocation
    (for example a wrapper that re-executes it), so the scanner never flags its own command line."""
    skip = {os.getpid()}
    if proc_root and os.path.isdir(proc_root):
        ppid = read_proc_ppid(proc_root, os.getpid())
        if ppid is None:
            ppid = os.getppid()
    else:
        ppid = os.getppid()
    parent = processes.get(ppid)
    if parent is not None and ppid != os.getpid() and _is_self_invocation(parent.argv, parent.comm):
        skip.add(ppid)
    return skip


def scan_live(rules: dict, proc_root: str = None, platform: str = None):
    """Run the read-only live triage. Returns (findings, LiveStats)."""
    stats = LiveStats()
    findings = []
    platform = platform or sys.platform
    if proc_root is None:
        proc_root = DEFAULT_PROC_ROOT
    use_proc = os.path.isdir(proc_root) and (proc_root != DEFAULT_PROC_ROOT or platform.startswith("linux"))
    processes = {}
    sockets = []

    if use_proc:
        stats.method = "proc"
        pids = list_proc_pids(proc_root, stats)
        for pid in pids:
            info = read_proc_process(proc_root, pid, stats)
            if info is not None:
                processes[pid] = info
        for family in ("tcp", "tcp6"):
            path = os.path.join(proc_root, "net", family)
            try:
                text = _decode(_read_bytes(path, MAX_PROC_FILE_BYTES))
            except FileNotFoundError:
                if family == "tcp":
                    stats.warnings.append(f"live: {path} not found, listening sockets were not checked")
                continue  # tcp6 is absent when IPv6 is disabled
            except OSError as exc:
                stats.warnings.append(f"live: cannot read {path}: {exc.strerror}, listening sockets were not fully checked")
                continue
            listeners = parse_proc_net(text, family)
            stats.listening_sockets_checked += len(listeners)
            sockets.extend(listeners)
        wanted = {s.inode for s in sockets if s.port in ARTEX_PORTS and s.inode}
        if wanted:
            owners = map_socket_owners(proc_root, pids)
            for s in sockets:
                if s.inode in owners:
                    s.owners = owners[s.inode]
                    stats.socket_owners_mapped += 1
        skip = _self_pids(proc_root, processes)
    else:
        stats.method = "ps+lsof"
        if platform.startswith("win"):
            stats.warnings.append("live: --live supports Linux (/proc) and macOS or BSD (ps and lsof); this platform was not checked")
            return findings, stats
        ps_out = _run_command(["ps", "-eo", "pid=,comm=,args="], stats)
        if ps_out is not None:
            for info in parse_ps(ps_out):
                processes[info.pid] = info
        lsof_out = _run_command(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], stats)
        if lsof_out is not None:
            sockets = parse_lsof(lsof_out)
            stats.listening_sockets_checked = len(sockets)
        skip = _self_pids("", processes)

    for pid in sorted(processes):
        info = processes[pid]
        if pid in skip:
            stats.processes_skipped_self += 1
            continue
        stats.processes_inspected += 1
        findings.extend(match_process(info, rules))
    for s in sockets:
        if any(pid in skip for pid, _ in s.owners) and all(pid in skip for pid, _ in s.owners):
            continue
        findings.extend(match_socket(s, rules))

    if stats.processes_unreadable:
        stats.warnings.append(f"live: {stats.processes_unreadable} processes could not be read (permission denied)")
    if stats.processes_inspected == 0:
        stats.warnings.append("live: no processes could be inspected, so the live process check is incomplete")
    return findings, stats
