"""ARTEX Guard scanner: walks local paths and applies rules from the bundled artex_guard/rules/indicators.json.

Design notes
------------
* Strictly offline. This module imports nothing that talks to a network.
* Read only. Files are opened for reading and never modified.
* Safe by default. Limits on file count, depth, bytes read and hash size,
  symlink loop protection, and graceful handling of permission errors.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import stat
import errno
import zlib
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

# Default safety limits. All can be changed from the command line.
DEFAULT_MAX_FILES = 20000
DEFAULT_MAX_DEPTH = 25
DEFAULT_MAX_SCAN_BYTES = 50 * 1024 * 1024  # bytes of text scanned per file (streamed in chunks)
CHUNK_BYTES = 1024 * 1024                  # streaming chunk size
OVERLAP_BYTES = 4 * 1024                   # bytes repeated between chunks so split patterns still match
MAX_PENDING_LINE = 1024 * 1024             # a "line" longer than this is cut into pieces
DEFAULT_MAX_HASH_BYTES = 100 * 1024 * 1024  # files bigger than this are not hashed

# The rules ship inside the package, so they are found from any working directory
# and in pip or pipx installs.
DEFAULT_RULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules", "indicators.json")

# Timestamp shapes we understand for burst detection (behavioural burst scenario).
TIMESTAMP_PATTERNS = [
    # ISO 8601: 2026-11-26T10:15:30 or 2026-11-26 10:15:30
    (re.compile(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})"), "%Y-%m-%d %H:%M:%S"),
    # Web server logs: 26/Nov/2026:10:15:30
    (re.compile(r"(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})"), "%d/%b/%Y:%H:%M:%S"),
    # Syslog: Nov 26 10:15:30 (no year, so the year is assumed and only gaps matter)
    (re.compile(r"\b([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})\b"), "%b %d %H:%M:%S"),
]
# zsh history with EXTENDED_HISTORY: ": 1700000000:0;command"
ZSH_EXTENDED = re.compile(r"^: (\d{9,11}):\d+;")
# bash history with timestamps: a line "#1700000000" before each command
BASH_STAMP = re.compile(r"^#(\d{9,11})\s*$")

# Secret file kinds, based on Microsoft's description of ARTEX agents rapidly
# reading /etc/shadow, .env and configuration files, private keys and cloud
# credential files (Microsoft, 25 Nov 2026).
SECRET_KINDS = {
    "shadow or passwd": re.compile(r"/etc/(shadow|gshadow)\b"),
    "env file": re.compile(r"(^|[\s/'\"])\.env(\.[\w]+)?\b"),
    "ssh private key": re.compile(r"\.ssh/(id_rsa|id_ed25519|id_ecdsa|id_dsa)\b|\bid_rsa\b"),
    "aws credentials": re.compile(r"\.aws/(credentials|config)\b"),
    "azure or kube config": re.compile(r"\.azure/|\.kube/config\b"),
    "gcp credentials": re.compile(r"application_default_credentials\.json|gcloud/\S{0,200}credentials"),
    "web config": re.compile(r"\bweb\.config\b|wp-config\.php|\.git-credentials\b"),
    "shell history": re.compile(r"\.(bash_history|zsh_history)\b"),
}
READ_COMMAND = re.compile(r"\b(cat|type|Get-Content|gc|head|tail|more|less|strings|grep|findstr|Select-String|cp|copy|Copy-Item|base64)\b", re.I)

# LLM gateways and AI app builders named by Amazon Threat Intelligence (13 Nov 2026)
# as targets of ARTEX agents stealing upstream AI provider keys.
LLM_GATEWAYS = re.compile(r"\b(one[- ]api|new[- ]api|veloera|sub2api|litellm|dify|fastgpt|langflow|ragflow|open[- ]webui|lobechat|ollama)\b", re.I)
CREDENTIAL_WORDS = re.compile(r"(api[_ -]?key|secret[_ -]?key|token|credential|password|channels?\b.{0,200}?\bkey|/api/channel|tokens?\b)", re.I)

# Cloud identity and permission checks. AWS says ARTEX agents validated identities
# through each provider's token and identity services and assessed permission scope.
CLOUD_IDENTITY = re.compile(
    r"\b(sts[: ]+get-caller-identity|get-caller-identity|iam[: ]+(list|get|simulate)[\w-]*|"
    r"aws\s+\w+\s+(list|describe|get)[\w-]*|"
    r"az\s+(account|role|ad)\s+\w+|Get-AzRoleAssignment|"
    r"gcloud\s+(auth\s+list|projects\s+get-iam-policy|iam\s+\w+)|"
    r"SimulatePrincipalPolicy|ListAttachedUserPolicies|GetAccountAuthorizationDetails)\b", re.I)

# Huntress: repetitive loud test commands (Write-Output OKQUOTED, Write-Output OKENC)
# and leaked LLM delimiters such as: cmd /c echo ==EC2==
MARKER_ECHO = re.compile(r"(Write-Output\s+[A-Z0-9_]{2,}\b|\becho\s+['\"]?==[A-Z0-9_ ]+==)", re.I)

# Only real shell history file names, so source files like History.pm or history.tcl are not counted.
SHELL_HISTORY_NAME = re.compile(r"^\.?(bash_|zsh_|sh_|ksh_|fish_|python_|node_repl_)?history$", re.I)
WEB_SCRIPT = re.compile(r"\.(php|jsp|jspx|asp|aspx|ashx)$", re.I)
NUMBERED_NAME = re.compile(r"\d")

MCP_CONFIG_NAMES = re.compile(r"(mcp[^/\\]{0,250}\.json|claude_desktop_config\.json|\.mcp\.json|mcp_settings\.json|agent[^/\\]{0,250}\.(json|ya?ml|toml))$", re.I)
SHELL_LAUNCH = re.compile(r'"(command|cmd)"\s*:\s*"(bash|sh|zsh|cmd|cmd\.exe|powershell|pwsh)"', re.I)
REMOTE_CODE = re.compile(r"(curl|wget|iwr|Invoke-WebRequest)[^\"|]{0,2000}\|\s*(bash|sh|iex)|base64\s+(-d|--decode)", re.I)
ARTEX_PORT = re.compile(r":(8787|8788|8790)\b")


def _is_tar_gz(name: str) -> bool:
    return name.lower().endswith(".tar.gz")


def _is_gzip_log(name: str) -> bool:
    return name.lower().endswith(".gz") and not _is_tar_gz(name)


@dataclass
class Finding:
    rule_id: str
    severity: str
    kind: str
    title: str
    path: str
    line: int | None
    evidence: str
    source: str
    source_url: str


@dataclass
class ScanStats:
    files_seen: int = 0
    files_scanned: int = 0
    dirs_seen: int = 0
    bytes_read: int = 0
    skipped_symlinks: int = 0
    skipped_special: int = 0
    truncated_files: int = 0
    limit_hit: bool = False
    limits_hit: list = field(default_factory=list)   # names of caps that were reached
    binary_files_scanned: int = 0                    # files with null bytes that were still text scanned
    undecodable_files: int = 0
    warnings: list = field(default_factory=list)


class RuleError(Exception):
    """Raised when the rules file is missing or malformed."""


def load_rules(path: str = DEFAULT_RULES_PATH) -> dict:
    try:
        try:
            with open(path, encoding="utf-8") as fh:
                rules = json.load(fh)
        except FileNotFoundError:
            if path != DEFAULT_RULES_PATH:
                raise
            # Fallback for unusual installs (for example zipped packages): read via importlib.
            from importlib import resources
            rules = json.loads(resources.files(__package__).joinpath("rules/indicators.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuleError(f"could not load rules from {path}: {exc}") from exc
    flags_map = {"i": re.I}
    for group in ("indicators",):
        for rule in rules.get(group, []):
            flags = 0
            for ch in rule.get("flags", ""):
                flags |= flags_map.get(ch, 0)
            try:
                rule["_re"] = re.compile(rule["pattern"], flags)
            except re.error as exc:
                raise RuleError(f"bad pattern in rule {rule.get('id')}: {exc}") from exc
    rules["_hashes"] = {h["sha256"]: h for h in rules.get("sha256", [])}
    rules["_heuristics"] = {h["id"]: h for h in rules.get("heuristics", [])}
    return rules


def _clip(text: str, width: int = 160) -> str:
    text = text.strip().replace("\t", " ")
    return text if len(text) <= width else text[: width - 3] + "..."


def _make_finding(rule: dict, path: str, line, evidence: str) -> Finding:
    return Finding(rule_id=rule["id"], severity=rule["severity"], kind=rule["kind"], title=rule["title"],
                   path=path, line=line, evidence=_clip(evidence), source=rule.get("source", ""),
                   source_url=rule.get("source_url", ""))


def parse_timestamp(line: str):
    """Return epoch seconds for the first timestamp found in a line, or None."""
    m = ZSH_EXTENDED.match(line)
    if m:
        return float(m.group(1))
    for pattern, fmt in TIMESTAMP_PATTERNS:
        m = pattern.search(line)
        if m:
            text = " ".join(m.groups()) if len(m.groups()) > 1 else m.group(1)
            text = re.sub(r"\s+", " ", text)
            if fmt.startswith("%b"):
                # Syslog lines have no year. Add one so Python does not warn; only gaps between
                # timestamps matter for burst detection, so the chosen year does not change results.
                text, fmt = "2026 " + text, "%Y " + fmt
            try:
                dt = datetime.strptime(text, fmt)
            except ValueError:
                continue
            return dt.timestamp()
    return None


class Scanner:
    def __init__(self, rules: dict, max_files=DEFAULT_MAX_FILES, max_depth=DEFAULT_MAX_DEPTH,
                 max_bytes=None, max_hash_bytes=DEFAULT_MAX_HASH_BYTES,
                 follow_symlinks=False, burst_lines=None, max_scan_bytes=None):
        self.rules = rules
        self.max_files = max_files
        self.max_depth = max_depth
        # max_bytes is the old name, kept so existing callers keep working.
        if max_scan_bytes is None:
            max_scan_bytes = DEFAULT_MAX_SCAN_BYTES if max_bytes is None else max_bytes
        self.max_scan_bytes = self.max_bytes = max_scan_bytes
        self.max_hash_bytes = max_hash_bytes
        self.follow_symlinks = follow_symlinks
        self.burst_lines = burst_lines
        self.stats = ScanStats()
        self.findings: list[Finding] = []
        self._visited_dirs: set = set()
        self._visited_files: set = set()
        self._web_scripts_by_dir: dict = defaultdict(list)

    def _limit(self, name: str, message: str):
        """Record that a cap was reached, so it is never silent."""
        if name not in self.stats.limits_hit:
            self.stats.limits_hit.append(name)
        self.stats.limit_hit = True
        self.stats.warnings.append(f"LIMIT {name}: {message}")

    # ------------------------------------------------------------------ walking
    def scan(self, paths):
        for p in paths:
            if not os.path.lexists(p):
                self.stats.warnings.append(f"path not found: {p}")
                continue
            if os.path.isdir(p) and not (os.path.islink(p) and not self.follow_symlinks):
                self._walk(p, 0)
            else:
                self._handle_file(p)
        self._check_numbered_web_scripts()
        return self.findings

    def _walk(self, root: str, depth: int):
        if depth > self.max_depth:
            self._limit("max_depth", f"max depth {self.max_depth} reached, not scanning inside {root}")
            return
        try:
            st = os.stat(root)
        except OSError as exc:
            self.stats.warnings.append(f"cannot stat {root}: {exc.strerror}")
            return
        key = (st.st_dev, st.st_ino)
        if key in self._visited_dirs:
            # Already seen this directory: a symlink loop or a hard-linked dir.
            self.stats.skipped_symlinks += 1
            return
        self._visited_dirs.add(key)
        self.stats.dirs_seen += 1
        try:
            entries = sorted(os.scandir(root), key=lambda e: e.name)
        except OSError as exc:
            self.stats.warnings.append(f"cannot list {root}: {exc.strerror}")
            return
        for entry in entries:
            if self.stats.files_seen >= self.max_files:
                if "max_files" not in self.stats.limits_hit:
                    self._limit("max_files", f"max files {self.max_files} reached, scan stopped early, "
                                             "remaining files were NOT checked")
                return
            try:
                is_link = entry.is_symlink()
                if is_link and not self.follow_symlinks:
                    # Still check the link's own name against file name rules.
                    self._check_names(entry.path, entry.name, is_dir=False)
                    self.stats.skipped_symlinks += 1
                    continue
                if entry.is_dir(follow_symlinks=self.follow_symlinks):
                    self._check_names(entry.path, entry.name, is_dir=True)
                    self._walk(entry.path, depth + 1)
                elif entry.is_file(follow_symlinks=self.follow_symlinks):
                    self._handle_file(entry.path)
                else:
                    # FIFOs, sockets and devices are never opened for content.
                    self.stats.skipped_special += 1
                    self.stats.warnings.append(f"skipped non-regular file: {entry.path}")
            except OSError as exc:
                self.stats.warnings.append(f"cannot access {entry.path}: {exc.strerror}")

    # ------------------------------------------------------------------ opening
    def _open(self, path: str):
        """Open a regular file safely and return (file object, fstat result) or (None, None).

        O_NONBLOCK stops a named pipe from hanging the open. O_NOFOLLOW (unless
        --follow-symlinks) refuses a symlink swapped in after the directory listing.
        fstat on the open descriptor then confirms it really is a regular file.
        """
        flags = (os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_BINARY", 0))  # O_BINARY keeps Windows reads in binary mode
        if not self.follow_symlinks and hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
                self.stats.skipped_symlinks += 1
                self.stats.warnings.append(f"skipped symlink (or symlink swapped in): {path}")
            else:
                self.stats.warnings.append(f"cannot open {path}: {exc.strerror}")
            return None, None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                os.close(fd)
                self.stats.skipped_special += 1
                self.stats.warnings.append(f"skipped non-regular file: {path}")
                return None, None
            return os.fdopen(fd, "rb"), st
        except OSError as exc:
            os.close(fd)
            self.stats.warnings.append(f"cannot stat {path}: {exc.strerror}")
            return None, None

    def _handle_file(self, path: str):
        self.stats.files_seen += 1
        name = os.path.basename(path)
        self._check_names(path, name, is_dir=False)
        try:
            lst = os.lstat(path)
        except OSError as exc:
            self.stats.warnings.append(f"cannot stat {path}: {exc.strerror}")
            return
        if stat.S_ISLNK(lst.st_mode) and not self.follow_symlinks:
            self.stats.skipped_symlinks += 1
            return
        if not stat.S_ISLNK(lst.st_mode) and not stat.S_ISREG(lst.st_mode):
            self.stats.skipped_special += 1
            self.stats.warnings.append(f"skipped non-regular file: {path}")
            return
        if _is_tar_gz(name):
            self.stats.warnings.append(f"skipped archive: {path} (.tar.gz archives are not unpacked)")
            return
        fh, st = self._open(path)
        if fh is None:
            return
        with fh:
            key = (st.st_dev, st.st_ino)
            if key in self._visited_files:
                return
            self._visited_files.add(key)
            if WEB_SCRIPT.search(name):
                self._web_scripts_by_dir[os.path.dirname(path)].append(name)
            self._check_hash(path, fh, st.st_size)
            try:
                fh.seek(0)
            except OSError:
                return
            self.stats.files_scanned += 1
            if _is_gzip_log(name):
                self._scan_gzip(path, name, fh, st.st_size)
            else:
                self._scan_stream(path, name, fh, st.st_size)

    def _scan_gzip(self, path: str, name: str, fh, size: int):
        """Decompress a single gzip log from the already opened, verified file handle."""
        try:
            # Python's gzip reader treats a completely empty file as an empty stream.
            if not fh.read(1):
                self.stats.warnings.append(f"corrupt or truncated gzip file {path}: file is empty")
                return
            fh.seek(0)
            with gzip.GzipFile(fileobj=fh, mode="rb") as gz:
                stream = _BoundedGzip(self, path, gz)
                self._scan_stream(path, name, stream, size)
        except (OSError, EOFError, zlib.error) as exc:
            self.stats.warnings.append(f"corrupt or truncated gzip file {path}: {exc}")

    # --------------------------------------------------------- streaming decode
    def _scan_stream(self, path: str, name: str, fh, size: int):
        """Read the file in chunks, decode, and feed complete lines to the checks.

        Memory stays small: only one chunk plus a bounded pending line is held.
        """
        state = _LineState(self, path, name)
        decoder = None
        carry = b""          # bytes held back for encoding detection or partial UTF-8 sequences
        head = fh.read(4)
        encoding = _detect_encoding(head)
        rest_head = head
        if encoding in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            bom_len = 4 if encoding.startswith("utf-32") else 2
            rest_head = head[bom_len:]
            state.note_encoding(encoding)
        elif encoding == "utf-8-sig":
            rest_head = head[3:]
        else:
            encoding = None  # decide after seeing the first chunk
        import codecs
        consumed = len(head)
        pending_bytes = rest_head
        first = True
        nul_warned = False
        alt_state = None
        eof = False
        while not eof:
            budget = self.max_scan_bytes - consumed
            if budget <= 0:
                # A gzip cap of one to four bytes can be reached by the initial header read.
                if pending_bytes and isinstance(fh, _BoundedGzip):
                    self.stats.bytes_read += len(pending_bytes)
                    state.feed(pending_bytes.replace(b"\x00", b"").decode("utf-8", errors="replace"))
                    pending_bytes = b""
                # Peek one byte to see whether anything is left unscanned.
                if fh.read(1):
                    self.stats.truncated_files += 1
                    self._limit("max_scan_bytes", f"{path} is larger than {self.max_scan_bytes} bytes, "
                                                  "the rest was NOT scanned")
                break
            chunk = fh.read(min(CHUNK_BYTES, budget))
            if not chunk:
                eof = True
            data = pending_bytes + chunk
            pending_bytes = b""
            consumed += len(chunk)
            self.stats.bytes_read += len(data)
            if first and encoding is None:
                encoding = _guess_utf16(data)
                if encoding:
                    state.note_encoding(encoding)
                else:
                    encoding = "utf-8"
                    if b"\x00" in data:
                        nul_warned = True
                        self.stats.binary_files_scanned += 1
                        self.stats.warnings.append(
                            f"null bytes in {path}: scanned as text with null bytes removed, check it by hand")
            first = False
            if decoder is None:
                decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
            try:
                text = decoder.decode(data, final=eof)
            except Exception:
                text = data.decode("latin-1", errors="replace")
            if encoding.startswith(("utf-16", "utf-32")) and b"\x00" in data:
                # Ambiguous: real UTF-16 text, or ASCII with null bytes stuffed in.
                # Scan the null-stripped bytes as well so neither interpretation hides a marker.
                alt = data.replace(b"\x00", b"").decode("utf-8", errors="replace")
                if alt_state is None:
                    alt_state = _LineState(self, path, name)
                alt_state.feed(alt)
            if "\x00" in text:
                if not nul_warned and encoding == "utf-8":
                    nul_warned = True
                    self.stats.binary_files_scanned += 1
                    self.stats.warnings.append(
                        f"null bytes in {path}: scanned as text with null bytes removed, check it by hand")
                text = text.replace("\x00", "")
            state.feed(text)
        state.finish()
        if alt_state is not None:
            alt_state.finish()
            # Drop duplicate findings from the second interpretation.
            seen = set()
            kept = []
            for f in self.findings:
                key = (f.rule_id, f.path)
                if f.path == path and key in seen:
                    continue
                seen.add(key)
                kept.append(f)
            self.findings = kept

    def _check_hash(self, path: str, fh, size: int):
        hashes = self.rules["_hashes"]
        if not hashes:
            return
        if size > self.max_hash_bytes:
            self._limit("max_hash_bytes", f"{path} is larger than {self.max_hash_bytes} bytes, SHA-256 NOT checked")
            return
        h = hashlib.sha256()
        read = 0
        try:
            fh.seek(0)
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                read += len(chunk)
                if read > self.max_hash_bytes:
                    self._limit("max_hash_bytes", f"{path} grew past {self.max_hash_bytes} bytes, SHA-256 NOT checked")
                    return
                h.update(chunk)
        except OSError as exc:
            self.stats.warnings.append(f"cannot hash {path}: {exc.strerror}")
            return
        hit = hashes.get(h.hexdigest())
        if hit:
            self.findings.append(Finding(
                rule_id="IOC-HASH", severity=hit["severity"], kind=hit["kind"],
                title="SHA-256 matches a reported ARTEX-linked file", path=path, line=None,
                evidence=f"{h.hexdigest()} {hit['description']}", source=hit["source"],
                source_url=hit["source_url"]))

    # ------------------------------------------------------------------- checks
    def _check_names(self, path: str, name: str, is_dir: bool):
        for rule in self.rules["indicators"]:
            if rule["match"] != "filename_regex":
                continue
            applies = rule.get("applies_to", "name")
            if is_dir and applies != "any":
                continue
            matched = rule["_re"].search(name)
            if not matched and not is_dir and _is_gzip_log(name):
                # Also recognise the original name, for example i1234.sh.gz.
                matched = rule["_re"].search(name[:-3])
            if matched:
                self.findings.append(_make_finding(rule, path, None, ("folder " if is_dir else "file ") + name))

    def _heur(self, rule_id):
        return self.rules["_heuristics"].get(rule_id)


    def _check_numbered_web_scripts(self):
        rule = self._heur("HEU-WEB-001")
        if not rule:
            return
        for folder, names in self._web_scripts_by_dir.items():
            numbered = [n for n in names if NUMBERED_NAME.search(n)]
            if len(numbered) >= rule.get("min_files", 3):
                self.findings.append(_make_finding(rule, folder, None,
                                                   f"{len(numbered)} numbered web scripts: " + ", ".join(sorted(numbered)[:6])))


def _detect_encoding(head: bytes):
    """Return an encoding name from a byte order mark, or None."""
    if head.startswith(b"\xff\xfe\x00\x00"):
        return "utf-32-le"
    if head.startswith(b"\x00\x00\xfe\xff"):
        return "utf-32-be"
    if head.startswith(b"\xff\xfe"):
        return "utf-16-le"
    if head.startswith(b"\xfe\xff"):
        return "utf-16-be"
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    return None


def _guess_utf16(data: bytes):
    """Spot UTF-16 without a BOM: ASCII text in UTF-16 has a null byte every other byte."""
    sample = data[:8192]
    if len(sample) < 4 or b"\x00" not in sample:
        return None
    even_nul = sum(1 for b in sample[0::2] if b == 0)
    odd_nul = sum(1 for b in sample[1::2] if b == 0)
    half = len(sample) // 2
    if odd_nul > half * 0.6 and even_nul < half * 0.1:
        return "utf-16-le"
    if even_nul > half * 0.6 and odd_nul < half * 0.1:
        return "utf-16-be"
    return None


class _BoundedGzip:
    """Bounded decompressed reads. The caller owns and closes the underlying files."""

    def __init__(self, scanner: Scanner, path: str, gz):
        self.scanner = scanner
        self.path = path
        self.gz = gz
        self.limit = max(0, scanner.max_scan_bytes)
        self.decompressed_bytes = 0
        self.stopped = False

    def _warn_cap(self):
        self.stopped = True
        self.scanner.stats.truncated_files += 1
        self.scanner._limit(
            "max_scan_bytes",
            f"gzip stream {self.path} truncated at the byte cap of {self.limit} decompressed bytes, "
            "any remaining content was NOT scanned")

    def read(self, size: int) -> bytes:
        if size is None or size < 0:
            raise ValueError("gzip reads require a bounded chunk size")
        if self.stopped or size == 0:
            return b""
        remaining = self.limit - self.decompressed_bytes
        if remaining <= 0:
            self._warn_cap()
            return b""
        wanted = min(size, remaining, CHUNK_BYTES)
        parts = []
        got = 0
        try:
            while got < wanted:
                # read1 returns available data without decompressing past the requested size,
                # and lets us keep earlier data if a later part of the stream is damaged.
                part = self.gz.read1(wanted - got)
                if not part:
                    self.stopped = True
                    break
                parts.append(part)
                got += len(part)
                self.decompressed_bytes += len(part)
        except (OSError, EOFError, zlib.error) as exc:
            self.stopped = True
            self.scanner.stats.warnings.append(
                f"corrupt or truncated gzip file {self.path}: {exc}; "
                "only content decompressed before the error was scanned")
        if not self.stopped and self.decompressed_bytes >= self.limit:
            self._warn_cap()
        return b"".join(parts)


class _LineState:
    """Turns decoded text chunks into lines and runs content rules and heuristics on each line.

    Lines split across chunks are joined. A single line longer than MAX_PENDING_LINE is
    cut into pieces that overlap by OVERLAP_BYTES, so a pattern sitting on the cut still matches.
    Heuristics keep counters only, never the whole file.
    """

    def __init__(self, scanner: "Scanner", path: str, name: str):
        self.sc = scanner
        self.path = path
        self.name = name
        self.buf = ""
        self.lineno = 0
        self.encodings = []
        self.content_rules = [r for r in scanner.rules["indicators"] if r["match"] == "content_regex"]
        self.seen_rules = set()
        # heuristic counters
        self.secret_kinds = {}
        self.gateway_hit = None
        self.cloud_hits = 0
        self.cloud_first = None
        self.cloud_distinct = set()
        self.echo_hits = 0
        self.echo_first = None
        self.echo_example = ""
        self.stamps = []
        self.pending_bash = None
        self.history_cmds = 0
        self.history_suspicious = False
        self.is_history = bool(SHELL_HISTORY_NAME.search(name))
        self.mcp_reasons = []
        self.is_mcp = bool(MCP_CONFIG_NAMES.search(name))
        if _is_gzip_log(name):
            original = name[:-3]
            # Rotated histories such as .bash_history.1.gz or .bash_history-20261227.gz.
            history_name = re.sub(r"(?:\.\d+|-(?:\d{8}|\d{4}-\d{2}-\d{2}))$", "", original)
            self.is_history = self.is_history or bool(
                SHELL_HISTORY_NAME.search(original) or SHELL_HISTORY_NAME.search(history_name))
            self.is_mcp = self.is_mcp or bool(MCP_CONFIG_NAMES.search(original))

    def note_encoding(self, enc):
        self.encodings.append(enc)

    def feed(self, text: str):
        self.buf += text
        while True:
            idx = self._find_break(self.buf)
            if idx < 0:
                break
            line = self.buf[:idx]
            skip = 2 if self.buf[idx:idx + 2] == "\r\n" else 1
            self.buf = self.buf[idx + skip:]
            self.lineno += 1
            self._line(line, self.lineno)
        if len(self.buf) > MAX_PENDING_LINE:
            # Very long line with no break: scan a piece, keep an overlap.
            piece = self.buf[:MAX_PENDING_LINE]
            self.buf = self.buf[MAX_PENDING_LINE - OVERLAP_BYTES:]
            self._line(piece, self.lineno + 1, partial=True)

    @staticmethod
    def _find_break(buf: str) -> int:
        best = -1
        for ch in ("\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"):
            i = buf.find(ch)
            if i >= 0 and (best < 0 or i < best):
                best = i
        # A trailing "\r" might be the first half of "\r\n" split across chunks; wait for more.
        if best >= 0 and buf[best] == "\r" and best == len(buf) - 1:
            return -1
        return best

    def finish(self):
        if self.buf:
            self.lineno += 1
            self._line(self.buf, self.lineno)
            self.buf = ""
        self._finish_heuristics()

    def _line(self, line: str, lineno: int, partial: bool = False):
        sc = self.sc
        for rule in self.content_rules:
            if rule["id"] in self.seen_rules:
                continue  # one finding per rule per file keeps output readable
            if rule["_re"].search(line):
                self.seen_rules.add(rule["id"])
                sc.findings.append(_make_finding(rule, self.path, lineno, line))

        if READ_COMMAND.search(line):
            for kind, pattern in SECRET_KINDS.items():
                if kind not in self.secret_kinds and pattern.search(line):
                    self.secret_kinds[kind] = lineno
        if self.gateway_hit is None and LLM_GATEWAYS.search(line) and CREDENTIAL_WORDS.search(line):
            self.gateway_hit = (lineno, line)
        m = CLOUD_IDENTITY.search(line)
        if m:
            self.cloud_hits += 1
            self.cloud_first = self.cloud_first or lineno
            self.cloud_distinct.add(m.group(0).lower())
        if MARKER_ECHO.search(line):
            self.echo_hits += 1
            if self.echo_first is None:
                self.echo_first, self.echo_example = lineno, line

        # timestamps for burst detection
        bm = BASH_STAMP.match(line)
        if bm:
            self.pending_bash = float(bm.group(1))
        else:
            if self.pending_bash is not None:
                # Only shell histories are command records; other timestamped logs are not.
                if self.is_history:
                    self.stamps.append((self.pending_bash, lineno))
                self.pending_bash = None
            elif self.is_history:
                t = parse_timestamp(line)
                if t is not None:
                    self.stamps.append((t, lineno))
            if line.strip():
                self.history_cmds += 1

        if self.is_mcp:
            if "MCP server launches a shell" not in self.mcp_reasons and SHELL_LAUNCH.search(line):
                self.mcp_reasons.append("MCP server launches a shell")
            if "downloads and runs remote code" not in self.mcp_reasons and REMOTE_CODE.search(line):
                self.mcp_reasons.append("downloads and runs remote code")
            if not any(r.startswith("references") for r in self.mcp_reasons) and ARTEX_PORT.search(line):
                self.mcp_reasons.append("references an ARTEX default port (8787/8788/8790)")

    def _finish_heuristics(self):
        sc, path = self.sc, self.path
        self.history_suspicious = bool(
            len(self.secret_kinds) >= 3 or self.gateway_hit or self.echo_hits >= 3
            or (self.cloud_hits >= 6 and len(self.cloud_distinct) >= 3) or self.seen_rules)

        rule = sc._heur("HEU-CRED-001")
        if rule and len(self.secret_kinds) >= rule.get("min_kinds", 3):
            sc.findings.append(_make_finding(rule, path, min(self.secret_kinds.values()),
                                             "secret kinds read: " + ", ".join(sorted(self.secret_kinds))))
        rule = sc._heur("HEU-GW-001")
        if rule and self.gateway_hit:
            sc.findings.append(_make_finding(rule, path, self.gateway_hit[0], self.gateway_hit[1]))
        rule = sc._heur("HEU-CLOUD-001")
        if rule and self.cloud_hits >= rule.get("min_calls", 6) and len(self.cloud_distinct) >= 3:
            sc.findings.append(_make_finding(rule, path, self.cloud_first,
                                             f"{self.cloud_hits} cloud identity or permission calls, "
                                             f"{len(self.cloud_distinct)} distinct"))
        rule = sc._heur("HEU-BURST-001")
        burst_done = False
        if rule and len(self.stamps) >= 2:
            burst_done = True
            window = rule.get("window_seconds", 600)
            need = sc.burst_lines or rule.get("min_lines", 50)
            stamps = sorted(self.stamps)
            best, best_at, j = 0, None, 0
            for i in range(len(stamps)):
                while stamps[i][0] - stamps[j][0] > window:
                    j += 1
                count = i - j + 1
                if count > best:
                    best, best_at = count, stamps[j][1]
            if best >= need:
                sc.findings.append(_make_finding(rule, path, best_at,
                                                 f"{best} timestamped lines within {window // 60} minutes"))
        rule = sc._heur("HEU-BURST-002")
        if not burst_done and rule and self.is_history:
            # A long history alone is normal for developers, so also require another
            # suspicious signal in the same history before calling it a burst.
            if self.history_cmds >= rule.get("min_commands", 150) and self.history_suspicious:
                sc.findings.append(_make_finding(rule, path, None, f"{self.history_cmds} commands in history"))
        rule = sc._heur("HEU-ECHO-001")
        if rule and self.echo_hits >= rule.get("min_hits", 3):
            sc.findings.append(_make_finding(rule, path, self.echo_first,
                                             f"{self.echo_hits} test output commands, e.g. " + _clip(self.echo_example, 80)))
        rule = sc._heur("HEU-MCP-001")
        if rule and self.is_mcp and self.mcp_reasons:
            sc.findings.append(_make_finding(rule, path, None, "; ".join(self.mcp_reasons)))

_CONTROL_CHARS = None


def sanitise_for_terminal(text) -> str:
    """Make untrusted text safe to print: escape ANSI escapes, carriage returns and other
    C0/C1 control characters, plus Unicode line separators and bidi overrides."""
    global _CONTROL_CHARS
    if _CONTROL_CHARS is None:
        import re as _re
        _CONTROL_CHARS = _re.compile(
            "[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
    text = str(text)
    return _CONTROL_CHARS.sub(lambda m: "\\x%02x" % ord(m.group(0)) if ord(m.group(0)) < 256
                              else "\\u%04x" % ord(m.group(0)), text)


def filter_severity(findings, minimum: str):
    floor = SEVERITY_ORDER[minimum]
    return [f for f in findings if SEVERITY_ORDER[f.severity] >= floor]


def sort_findings(findings):
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.path, f.line or 0, f.rule_id))


def finding_to_dict(f: Finding) -> dict:
    return asdict(f)


def stats_to_dict(s: ScanStats) -> dict:
    return asdict(s)
