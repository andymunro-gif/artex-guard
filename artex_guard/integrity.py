"""Self-integrity checks for ARTEX Guard.

MANIFEST.sha256 lists a SHA-256 for each core file, in the same format as the
sha256sum tool ("<hash>  <relative path>"). Paths are relative to the project
folder (the folder that holds artex_guard.py).

Honest limit: a manifest stored next to the files only catches accidental drift
or sloppy edits. Anyone who can rewrite the files can usually rewrite the
manifest too. To catch that, verify against a manifest kept on trusted
read-only or offline media with --verify-manifest.
"""
from __future__ import annotations

import hashlib
import os
import re

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_MANIFEST = os.path.join(PROJECT_ROOT, "MANIFEST.sha256")

# Core files: the launcher, every module in the package, and the rules file.
CORE_FIXED = ["artex_guard.py", "artex_guard/rules/indicators.json"]
CORE_PACKAGE_DIR = "artex_guard"

MANIFEST_LINE = re.compile(r"^([0-9a-f]{64}) [ *](\S.*)$")


def core_files(root: str = PROJECT_ROOT) -> list:
    files = list(CORE_FIXED)
    pkg = os.path.join(root, CORE_PACKAGE_DIR)
    try:
        for name in os.listdir(pkg):
            if name.endswith(".py"):
                files.append(f"{CORE_PACKAGE_DIR}/{name}")
    except OSError:
        pass
    return sorted(set(files))


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(root: str = PROJECT_ROOT) -> str:
    lines = ["# ARTEX Guard manifest. Regenerate with: python3 artex_guard.py --write-manifest"]
    for rel in core_files(root):
        lines.append(f"{sha256_of(os.path.join(root, rel))}  {rel}")
    return "\n".join(lines) + "\n"


def write_manifest(path: str = DEFAULT_MANIFEST, root: str = PROJECT_ROOT) -> str:
    text = build_manifest(root)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


def verify_manifest(manifest_path: str = DEFAULT_MANIFEST, root: str = PROJECT_ROOT):
    """Return (ok, problems, checked). problems is a list of plain strings."""
    problems = []
    try:
        with open(manifest_path, encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as exc:
        return False, [f"cannot read manifest {manifest_path}: {exc.strerror}"], 0

    entries = {}
    for n, line in enumerate(raw.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        m = MANIFEST_LINE.match(line)
        if not m:
            problems.append(f"manifest line {n} is malformed")
            continue
        rel = m.group(2).strip()
        # Never let a manifest point outside the project folder.
        if os.path.isabs(rel) or ".." in rel.replace("\\", "/").split("/"):
            problems.append(f"manifest line {n} has an unsafe path: {rel}")
            continue
        entries[rel] = m.group(1)

    checked = 0
    for rel in sorted(entries):
        full = os.path.join(root, rel)
        if not os.path.isfile(full):
            problems.append(f"missing: {rel}")
            continue
        try:
            actual = sha256_of(full)
        except OSError as exc:
            problems.append(f"cannot read: {rel}: {exc.strerror}")
            continue
        checked += 1
        if actual != entries[rel]:
            problems.append(f"modified: {rel} (expected {entries[rel][:16]}..., got {actual[:16]}...)")

    # Core files that exist but are not listed would escape the check.
    for rel in core_files(root):
        if rel not in entries:
            problems.append(f"not listed in manifest: {rel}")
    if not entries:
        problems.append("manifest lists no files")
    return not problems, problems, checked
