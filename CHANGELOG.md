# Changelog

All notable changes to ARTEX Guard are listed here.

## v0.3.4 (27 Dec 2026)

New indicators from SOCRadar:

- Added thirteen high severity indicators from SOCRadar Threat Research Unit's 23 December 2026 report (https://socradar.io/research/artex-agents-us-government-networks/), bringing the total from 35 to 48.
- IOC-UA-003 detects the artex-shodan-skill/1.0 and artex-fofa-skill/1.0 recon user agents.
- IOC-NAME-014, IOC-NAME-015 and IOC-NAME-016 detect the artx877 IIS web shells and the artex4954 and artex29282 probe files by file name. IOC-STR-015, IOC-STR-016 and IOC-STR-017 detect the same files in log content.
- IOC-STR-018, IOC-STR-019, IOC-STR-020 and IOC-STR-021 detect agent-created roles and accounts: ROLE_ZZPENTEST, zzpentest, pentest-i<digits> and artexi<digits>.
- IOC-NAME-017 and IOC-STR-022 detect the malicious WordPress plugin artexrune8437f3 by folder or file name and in content.
- Variable parts of the new patterns have bounded lengths. All new indicators are also checked in --live.
- No rules were added for the bare rebrand names ARTEX MX or SHRIKE, because they are too generic.
- Added tests/test_socradar.py and updated MANIFEST.sha256.

## v0.3.3 (27 Dec 2026)

Safe scanning of rotated gzip logs:

- Added streaming scans for single-file `.gz` logs, with case-insensitive extension matching. Decompressed logs use the same decoding, indicators and behavioural heuristics as plain logs, including rotated shell histories.
- Gzip files use the existing hardened file opening, regular-file checks and raw-file SHA-256 checks.
- Decompressed content is capped per file by `--max-scan-bytes` / `--max-bytes` to protect against gzip bombs. Reaching the cap, or finding a corrupt or truncated gzip file, records a warning.
- `.tar.gz` archives are skipped and never unpacked. Raw binary Windows `.evtx` event logs are still not parsed.
- Added tests/test_gzip.py and updated MANIFEST.sha256.

## v0.3.2 (27 Dec 2026)

New indicators from VulnCheck:

- Added three indicators from VulnCheck's 21 December 2026 report (https://www.vulncheck.com/blog/hunting-for-artex), bringing the total from 32 to 35.
- IOC-STR-013 (high) detects the nvidia-smi -L || echo NO_NVSMI GPU check command. Plain nvidia-smi -L does not trigger it.
- IOC-STR-014 (high) detects the Artx#2026wp WordPress admin password reset marker.
- IOC-NET-004 (medium) detects 36 reported source IP addresses, matched only as whole addresses. Some are shared infrastructure, so an IP match is a lead, not proof.
- All three new indicators are also checked against process command lines in --live.
- Added tests/test_vulncheck.py and updated MANIFEST.sha256.

## v0.3.1 (22 Dec 2026)

Windows support for --live:

- --live now works on Windows. Processes are listed read-only with PowerShell Get-CimInstance Win32_Process (powershell.exe, then pwsh.exe), falling back to tasklist /FO CSV /NH with a warning that full command lines were not checked. Listening TCP sockets are read with netstat -ano -p tcp and netstat -ano -p tcpv6, or netstat -ano if those fail, keeping only LISTENING rows, handling IPv4 and IPv6 addresses such as [::]:8787 and [::1]:8787, removing duplicates and linking each PID to its process.
- Windows helper commands run as fixed argument lists without a shell, with a timeout and bounded output. Missing, denied or timed out commands produce warnings instead of errors.
- Self-exclusion on Windows skips ARTEX Guard's own process, its parent when that parent is an ARTEX Guard invocation, and its own PowerShell, tasklist or netstat helper if one is still listed.
- Files are opened with O_BINARY where it exists, so Windows reads stay in binary mode.
- File and log scanning works on Linux, macOS and Windows. Windows --live is verified by unit tests with simulated Windows output, not yet on a real Windows machine by the maintainer.
- Added tests for the Windows PowerShell JSON list and single object output, null fields, the tasklist fallback, netstat parsing, error and timeout handling, and end-to-end Windows --live runs with mocked commands.

## v0.3.0 (22 Dec 2026)

Read-only live triage:

- Added --live, which checks running process command lines, process names and executable paths against the existing indicators, and checks listening TCP sockets against the public ARTEX ports 8787, 8788 and 8790. It can run on its own (python3 artex_guard.py --live) or together with a file scan.
- Linux reads /proc directly. macOS and BSD use ps and lsof without a shell, with a 5 second timeout and graceful warnings if they are missing or denied.
- --live is read only and offline. It does not read raw process memory, and it skips its own process.
- Unreadable or vanished processes are counted and reported as warnings instead of errors.
- Human output shows live counts (processes inspected, listening TCP sockets checked), and JSON output adds a "live" section. Exit codes stay 0 clean, 1 findings, 2 error.
- artex_guard/live.py is covered by MANIFEST.sha256 and --verify-self.
- Added tests/test_live.py with synthetic /proc trees, port table parsing, fallback command handling and CLI end-to-end checks.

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
