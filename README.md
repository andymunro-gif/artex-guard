# ARTEX Guard v0.3

[![CI](https://github.com/andymunro-gif/artex-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/andymunro-gif/artex-guard/actions/workflows/ci.yml)

A free, local-first, open-source checker for signs of **ARTEX** and similar agentic AI attack frameworks. It reads files, logs, shell histories and agent or MCP configs on your own machine, and with --live it also checks running process command lines and listening TCP ports, and reports anything that matches publicly reported ARTEX indicators or behaviours.

- Standard library Python 3.9 or newer. No pip installs.
- Strictly offline. No network calls, no telemetry, nothing uploaded.
- Read only. It never changes, moves or deletes the files it scans.
- Australian spelling throughout.

## Quickstart

    cd artex-guard

    # Scan a folder (human readable output)
    python3 artex_guard.py /path/to/folder

    # Same thing as a module
    python3 -m artex_guard /path/to/folder

    # JSON output, only medium and high findings
    python3 artex_guard.py /var/log ~/.bash_history --json --severity medium

    # See every rule and where it came from
    python3 artex_guard.py --list-rules

    # Run the tests
    python3 -m unittest discover -s tests -v

    # Live triage only: running process command lines and listening TCP ports
    python3 artex_guard.py --live

    # File scan and live triage together
    python3 artex_guard.py --live /var/log /etc

    # Check the tool itself has not been modified
    python3 artex_guard.py --verify-self

    # On an untrusted machine, use isolated mode (ignores cwd, user site and PYTHON* env vars)
    python3 -I artex_guard.py /path/to/folder

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan finished, nothing found at or above the chosen severity; or --verify-self passed |
| 1 | Scan finished, one or more findings |
| 2 | Error, for example a missing path, bad arguments or an unreadable rules file; or a self-integrity check failed |

### Options

| Option | Default | What it does |
|---|---|---|
| --live | off | Read-only live triage of running process command lines and listening TCP ports. Can be used on its own or with paths |
| --json | off | Machine readable output with findings and scan stats |
| --severity low, medium or high | low | Only show findings at or above this level |
| --rules PATH | artex_guard/rules/indicators.json | Use a different rules file |
| --max-files N | 20000 | Stop walking after this many files |
| --max-depth N | 25 | Maximum folder depth |
| --max-scan-bytes N | 52428800 | Maximum bytes of text scanned per file (decompressed bytes for .gz logs), streamed in 1 MB chunks with a 4 KB overlap (--max-bytes is kept as an alias) |
| --verify-self | | Check core files against MANIFEST.sha256 (exit 0 intact, 2 missing or modified) |
| --verify-manifest PATH | | Check core files against a manifest kept elsewhere, for example on read-only or offline media |
| --write-manifest | | Rewrite MANIFEST.sha256 after a legitimate update (tools_build_rules.py also does this) |
| --max-hash-mb N | 100 | Skip SHA-256 for files bigger than this |
| --follow-symlinks | off | Follow symlinks (loops are still detected and skipped) |
| --burst-lines N | 50 | Timestamped lines within 10 minutes that count as a burst |
| --list-rules | | List rules with their sources |

## Installing with pip or pipx

The rules are bundled inside the artex_guard package, so an installed copy works from any folder:

    pipx install .
    artex-guard /path/to/folder

--verify-self and --write-manifest are meant for a source checkout, where artex_guard.py and MANIFEST.sha256 sit next to the package.

## What it detects

Every rule lives in artex_guard/rules/indicators.json (bundled inside the package) and is tagged as one of:

- verified_public_ioc: a fixed indicator copied from a named public source, with the exact source URL.
- behavioural_heuristic: a pattern based on behaviour described in public reports, not a fixed IOC.

ARTEX Guard v0.3.4 includes 48 public indicators. Three of them come from [VulnCheck's 21 December 2026 report](https://www.vulncheck.com/blog/hunting-for-artex): the nvidia-smi -L || echo NO_NVSMI GPU check command, the Artx#2026wp marker, and a rule covering 36 reported source IP addresses. Some of those addresses are shared infrastructure, so an IP match on its own is only a lead.

Thirteen rules come from [SOCRadar Threat Research Unit's 23 December 2026 report](https://socradar.io/research/artex-agents-us-government-networks/). They cover ARTEX recon user agents, IIS web shells and probe files (by file name and in log content), agent-created roles and accounts, and the malicious WordPress plugin artexrune8437f3 (by folder name and in content).

### Public markers kept from the reports

- File names: artex-probe- (Google Threat Intelligence Group), artx_ and artx*.ps1 (Huntress), zz*.jsp (Huntress), zz plus intent number names and the zz9911probe staging folder (Microsoft, SerDia supply chain report), zz201_136494 style names (Huntress), the artx5v folder (CrowdStrike), and i plus number scripts such as i34211_check.sh, which look like ARTEX intent IDs (Huntress, Wiz).
- Strings: X-ARTX-KEY, the "### ARTX-AGENT" web shell marker and the agent data markers (Eye Security), %ARTEX_PROBE_UNSET% (ReversingLabs), ARTEX shell helpers such as ARTEX_EXEC_BASH and the artex-pace:artex-pace recording proxy credential (ThreatDefence source code review), the ARTEX console title and MCP clientInfo.
- Logs: ARTEX-branded user agents such as artex-enrich/1.0 and spa-api-recon, the /zz9911b/ collector paths, and not-found baseline strings such as zzz-nonexistent.
- Exposed consoles: ports 8787 (Censys), 8788 (the unauthenticated recording proxy, ThreatDefence) and 8790 (Vectoral), flagged at medium when bound on all interfaces and low on loopback.
- 27 SHA-256 hashes of reported ARTEX-linked files, copied straight from the ThreatDefence CSV by tools_build_rules.py.

### Behavioural scenarios

- Credential harvesting on LLM gateways: reads of three or more kinds of secret files (Microsoft hunt threshold), and LLM gateways or AI apps named by Amazon (LiteLLM, One API, Dify, Ollama and others) appearing next to key or credential words.
- Rapid cloud identity abuse: six or more cloud identity or permission calls using at least three distinct commands in one file.
- Exposed consoles: console title, container images and default ports, as listed above.
- Behavioural bursts: 50 or more timestamped lines within 10 minutes (Huntress saw 82 commands in one 10-minute interval), large untimestamped shell histories that also contain another suspicious signal, repetitive test output such as Write-Output OKQUOTED, leaked delimiters such as echo ==EC2==, and several numbered web scripts in one folder (Microsoft).
- MCP and agent configs: a generic low-severity check for MCP servers that launch a shell, download and run remote code, or reference an ARTEX default port. No public ARTEX MCP config IOC was found, so this is a hardening hint only.

## Rotated gzip logs (v0.3.3)

ARTEX Guard automatically scans single-file gzip logs such as `/var/log/auth.log.1.gz`. The `.gz` extension is recognised regardless of case. Decompressed content goes through the same streaming decoder, indicator checks and behavioural heuristics as plain logs, including rotated shell histories. File name indicators check both the compressed file name and the name without `.gz`. SHA-256 checks still use the original compressed file on disk.

- Gzip logs use the same safe file opening and regular-file checks as other files. Symlinks are not followed by default, and named pipes and devices are skipped.
- Gzip-bomb protection: decompression stops at `--max-scan-bytes` (also `--max-bytes`), 50 MB per file by default. Reaching this cap records a warning that the gzip stream was truncated. A file whose decompressed size is exactly the cap also produces this conservative warning.
- Corrupt or truncated gzip files produce a warning. Content already decompressed is still checked, and the scan continues with other files.
- `.tar.gz` archives are skipped with a warning. Multi-file archives are not unpacked, and nothing is extracted to disk.

## Live triage with --live (v0.3)

--live adds a read-only check of what is running right now, so an active ARTEX-style process or listener can still be spotted when logs or files were wiped.

- Processes: each running process's command line, process name and executable path are checked against the existing file name and string indicators in artex_guard/rules/indicators.json. No new indicators are added. The port rules and the low-severity Norma user agent rule are left out of process matching because they are written for logs and configs, or too common on command lines.
- Listening ports: TCP sockets in the LISTEN state are checked against the public ARTEX ports 8787, 8788 and 8790. A listener on all interfaces or a specific non-loopback address is reported at medium (IOC-PORT-001), and a loopback-only listener at low (IOC-PORT-002), matching the file scan. Where the operating system lets your user see it, the owning process ID and name are shown.
- Linux: reads /proc/<pid>/cmdline, /proc/<pid>/comm and /proc/<pid>/exe, plus /proc/net/tcp and /proc/net/tcp6, directly. No helper programs are run.
- macOS and BSD: runs the fixed commands ps -eo pid=,comm=,args= and lsof -nP -iTCP -sTCP:LISTEN without a shell, with a 5 second timeout. If either tool is missing or not allowed, a warning is shown and the rest of the check still runs.
- Windows: lists processes with the built-in PowerShell command Get-CimInstance Win32_Process (trying powershell.exe, then pwsh.exe), without a shell and with a 20 second timeout. If PowerShell is missing, blocked or fails, it falls back to tasklist /FO CSV /NH, which gives process names and PIDs only, and shows a warning that full command lines were not checked. Listening TCP sockets come from netstat -ano -p tcp and netstat -ano -p tcpv6 (or netstat -ano if those fail), keeping only rows in the LISTENING state and removing duplicates. If a Windows command is missing, denied or times out, a warning is shown and the rest of the check still runs.
- Platforms: file and log scanning works on Linux, macOS and Windows (Python 3.9 or newer). --live supports Linux (/proc), macOS and BSD (ps and lsof), and Windows (PowerShell CIM or the tasklist fallback, plus netstat -ano).
- Honest limit for Windows: Windows --live is verified by unit tests that use simulated Windows command output, and has not yet been run on a real Windows machine by the maintainer.
- Self-exclusion: ARTEX Guard skips its own process, and its direct parent only when that parent is itself an ARTEX Guard invocation.
- Permissions: processes you are not allowed to inspect are counted as unreadable and reported in a warning, not treated as an error. Other users' processes often hide their executable path and open files from unprivileged users, so run with suitable permissions if you need full coverage.
- Output: findings use paths such as process:1234 (name) and listen:tcp 0.0.0.0:8787. The summary shows how many processes were inspected and how many listening TCP sockets were checked. JSON output adds a "live" section. Terminal control characters in process data are escaped like the rest of the output.
- Honest limit: --live does not read raw process memory, does not inspect loaded libraries or open files beyond socket owners, and is a snapshot, so short-lived processes can be missed. Ports 8787, 8788 and 8790 can be used by unrelated software, so a port hit is a lead to check, not proof.

## Hardening in v0.2

- Self-integrity: MANIFEST.sha256 holds a SHA-256 for artex_guard.py, every artex_guard/*.py module and artex_guard/rules/indicators.json. --verify-self reports missing, modified or unlisted core files. Honest limit: a manifest stored next to the files only catches accidental drift or sloppy edits. Anyone who can rewrite the files can usually rewrite the manifest too. To catch tampering by someone with write or root access, keep a copy of the manifest on trusted read-only or offline media and run --verify-manifest against that copy.
- No silent caps: text files are streamed in 1 MB chunks with a 4 KB overlap, so a marker hidden past the old 5 MB cut-off, or split across a chunk boundary, is still found, up to --max-scan-bytes (50 MB by default). Whenever any cap is reached (max files, max depth, max scan bytes, max hash size) the output says so: LIMIT warnings and a "WARNING: scan limits reached" line in human output, and limits_hit plus warnings in JSON.
- Safe opens: files are opened with O_NONBLOCK, plus O_NOFOLLOW unless --follow-symlinks is set, then checked with fstat to confirm they are regular files before anything is read. Named pipes, devices and sockets cannot hang the scan, and a file swapped for a symlink after the folder listing is refused.
- Null bytes and encodings: a null byte no longer makes the scanner skip a file. UTF-16 and UTF-32 files with a BOM, and UTF-16 without a BOM, are decoded. Other files with null bytes are scanned as text with the nulls removed, and a warning is shown. UTF-16 guesses are also scanned with nulls stripped, in case nulls were stuffed into ASCII text.
- Terminal safety: human readable output escapes ANSI escapes, carriage returns, other C0 and C1 control characters, and bidi overrides found in file paths or matched text, so crafted names or log lines cannot hide or rewrite findings on screen. JSON output escapes them too.
- Regex safety: patterns with unbounded repeats over long lines were bounded, and a unit test runs every regex against 100 KB adversarial inputs.
- Import safety: artex_guard.py removes the current folder from sys.path and loads the package from its own folder, so a planted artex_guard package in the folder you run from is not loaded. python3 -m artex_guard still searches the current folder first, so on an untrusted machine run python3 -I artex_guard.py.

## Safety limits

- Symlinks are not followed by default. With --follow-symlinks, directories are tracked by device and inode, so symlink loops are skipped.
- File count, depth and bytes read per file are capped.
- Permission errors and unreadable files become warnings, not crashes.
- Special files (sockets, devices, FIFOs) are skipped, and hard-linked duplicates are scanned once.

## Sources

- ThreatDefence, Agentic Attack Detections (MIT), ARTEX folder and iocs/indicators.csv: https://github.com/ThreatDefence/agentic-attack-detections and https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/iocs/indicators.csv
- Huntress, "Fast (Loud) and Furious: ARTEX Intrusions Leave Behind a Noisy Trail" (7 Dec 2026): https://www.huntress.com/blog/detecting-artex-intrusions
- Microsoft, "What defenders need to know about ARTEX" (25 Nov 2026): https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- Microsoft, SerDia updater supply chain attack (14 Dec 2026): https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/
- Amazon Threat Intelligence, ARTEX AI agents (13 Nov 2026): https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/
- Google Threat Intelligence Group: https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks
- Wiz, intent IDs: https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn
- Wiz, ARTEX in the wild: https://www.wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors
- FBI FLASH-20261113-001: https://www.ic3.gov/CSA/2026/261113.pdf
- Eye Security: https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/
- CrowdStrike: https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/
- Censys: https://censys.com/blog/artex-agentic-asbestos/
- Vectoral: https://vectoral.com/blog/inside-artex
- VulnCheck (Patrick Garrity), Hunting for Agentic Offensive Frameworks in VulnCheck Canary Intelligence (21 December 2026): https://www.vulncheck.com/blog/hunting-for-artex
- SOCRadar Threat Research Unit, ARTEX Agents Against U.S. Government Networks (23 December 2026): https://socradar.io/research/artex-agents-us-government-networks/

Several indicators were read through the ThreatDefence CSV, which records the original publisher and URL for each row. Those rules are labelled "via ThreatDefence indicator list". The Google, Wiz, FBI, Eye Security, CrowdStrike and Censys pages were not fetched directly for v0.1.

## What to do if something is flagged

ARTEX Guard only reports what it sees. It never deletes, quarantines or modifies files on its own. If a scan returns findings:

1. **Verify the hit first.** Open the flagged file, check the evidence line and read the linked public report to confirm it is real and not a benign script or test (especially for low-severity heuristics).
2. **Isolate the machine or container.** If a high-severity indicator is confirmed, disconnect the host from the network or stop the container so an active agent cannot keep moving.
3. **Preserve logs and evidence.** Copy logs, shell histories and flagged files off to a clean machine before wiping anything so you can see what was touched.
4. **Rotate exposed credentials.** Public ARTEX reporting highlights LLM gateway key theft and rapid cloud identity abuse. Rotate any LLM API keys, gateway tokens (such as LiteLLM, One API or Dify), cloud IAM keys, SSH keys and `.env` secrets the host could reach.
5. **Rebuild clean.** Redeploy from a known-good image or backup rather than hand-cleaning a compromised host, and scan nearby machines or shared accounts for the same indicators.

## Limitations

- A match is a lead, not a verdict. Security write-ups, detection rules and this project's own artex_guard/rules/ and sources/ folders will match, because they quote the indicators.
- Operators can rename files and change user agents, so a clean result does not prove a system is safe.
- Burst detection only looks at shell history files, and needs timestamps (zsh extended history or bash history timestamps). Command bursts recorded only in EDR, process or web logs are not detected. A large history without timestamps is only flagged when it also contains another suspicious signal.
- Heuristic thresholds are sensible defaults, not tuned on real incidents. Baseline them on your own systems.
- It does not parse raw binary Windows `.evtx` event logs. Export those events to text before scanning. Only single-file `.gz` logs are decompressed; `.tar.gz` and other multi-file archives are not unpacked.
- It does not scan memory. With --live it checks running process command lines, names and executable paths, and listening TCP ports, but not process memory or established connections.

## Project layout

    artex-guard/
      artex_guard.py          launcher
      artex_guard/            package: scanner.py, cli.py, integrity.py, live.py, __main__.py
      artex_guard/rules/indicators.json   indicators, heuristics and SHA-256 hashes (bundled)
      MANIFEST.sha256         SHA-256 of the core files for --verify-self
      tools_build_rules.py    regenerates artex_guard/rules/indicators.json
      tests/                  unittest suite and synthetic fixtures
      sources/                MIT-licenced ThreatDefence indicator CSV (see THIRD_PARTY_NOTICES.md)
      README.md, LICENSE, CHANGELOG.md, pyproject.toml

## Authorised use and disclaimer

ARTEX Guard is a defensive, read-only local checker intended solely for systems, containers and logs that you own or have explicit authorisation to inspect.

To the maximum extent permitted by law, it is provided "as is" under the MIT Licence (see `LICENSE`), without warranty of any kind. Nothing in this disclaimer excludes any rights that cannot be excluded under the Australian Consumer Law. It is not a substitute for professional incident response, security auditing or legal advice, and a clean scan does not guarantee a system is free from compromise.

ARTEX Guard is an independent open-source project and is not affiliated with or endorsed by ThreatDefence or any security vendor or organisation named in the indicator sources.

## Licence

MIT. See `LICENSE` and `THIRD_PARTY_NOTICES.md`.
