# Changelog

All notable changes to ARTEX Guard are listed here.

## Unreleased

- Moved the rules file from rules/indicators.json to artex_guard/rules/indicators.json so it is bundled inside the package. pip and pipx installs now find the rules from any working directory, with an importlib.resources fallback for unusual installs.
- Updated scanner.py, tools_build_rules.py, the self-integrity manifest and pyproject.toml package data for the new location, and removed the old root rules/ folder.
- Added a test that runs only the copied artex_guard/ package from /tmp.

## v0.2.0 (21 Dec 2026)

Hardening against evasion and tampering:

- Added self-integrity checks: MANIFEST.sha256, --verify-self, --verify-manifest PATH for a manifest kept on trusted read-only or offline media, and --write-manifest to regenerate it after legitimate updates. tools_build_rules.py also regenerates it.
- Replaced the silent 5 MB read cap with chunked streaming (1 MB chunks, 4 KB overlap) up to --max-scan-bytes (default 50 MB, --max-bytes kept as an alias).
- Every cap that is reached (max files, max depth, max scan bytes, max hash size) now shows LIMIT warnings in human output and limits_hit plus warnings in JSON.
- Files are opened with O_NONBLOCK, plus O_NOFOLLOW unless --follow-symlinks is set, and checked with fstat to be regular files before reading. This avoids named pipe hangs and symlink swap races.
- Null bytes no longer cause a file to be skipped. UTF-16 and UTF-32 files are decoded, other files with null bytes are scanned with nulls removed and a warning is shown.
- Human readable output escapes terminal control characters and bidi overrides from file paths and matched text.
- Tightened regexes that could be slow on long adversarial lines, and added a ReDoS timing test.
- artex_guard.py no longer loads a planted artex_guard package from the current folder. README recommends python3 -I on untrusted machines.
- Reduced false positives: timestamp burst detection now only applies to shell history files, and a large untimestamped history is only flagged when it also contains another suspicious signal.
- Added pyproject.toml with no external dependencies and an artex-guard console script.

## v0.1.0 (20 Dec 2026)

- First version: offline, read-only, standard library CLI with --json, --severity and exit codes 0, 1 and 2.
- 32 indicators and 8 heuristics in rules/indicators.json, each tagged as a verified public IOC or behavioural heuristic with its source URL, plus 27 SHA-256 hashes from the public ThreatDefence indicator list.
- Checks for public ARTEX markers (artex-probe-, artx_, zz names, intent ID style names, ports 8787, 8788 and 8790) and behavioural scenarios (credential harvesting on LLM gateways, rapid cloud identity abuse, exposed consoles, behavioural bursts).
- Safety limits for file count, depth and bytes, symlink loop protection and permission error warnings.
- unittest suite, README and MIT licence.
