#!/usr/bin/env python3
"""Build artex_guard/rules/indicators.json for ARTEX Guard from curated, source-cited entries.

SHA-256 hashes are copied straight out of the public ThreatDefence indicator CSV
(sources/td_indicators.csv, MIT licence), so they are never retyped by hand.
Run from the project folder:  python3 tools_build_rules.py
"""
import csv, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
TD = "https://github.com/ThreatDefence/agentic-attack-detections"
TD_CSV = "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/iocs/indicators.csv"
HUNTRESS = "https://www.huntress.com/blog/detecting-artex-intrusions"
MSFT = "https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/"
MSFT_SERDIA = "https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/"
AWS = "https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/"
VECTORAL = "https://vectoral.com/blog/inside-artex"
GTIG = "https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks"
EYE = "https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/"
CROWDSTRIKE = "https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/"
WIZ_INTENT = "https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn"
ARTEX_SRC = "https://github.com/BaaRai/ARTEX"
VULNCHECK = "https://www.vulncheck.com/blog/hunting-for-artex"
SOCRADAR = "https://socradar.io/research/artex-agents-us-government-networks/"
SOCRADAR_SRC = "SOCRadar Threat Research Unit, ARTEX Agents Against U.S. Government Networks (23 December 2026)"

V = "verified_public_ioc"
H = "behavioural_heuristic"

def fn(id, pattern, sev, title, source, url, note="", applies="name", flags="i", kind=V):
    return dict(id=id, kind=kind, match="filename_regex", applies_to=applies, pattern=pattern,
                flags=flags, severity=sev, title=title, source=source, source_url=url, note=note)

def ct(id, pattern, sev, title, source, url, note="", flags="", kind=V, match="content_regex"):
    return dict(id=id, kind=kind, match=match, pattern=pattern, flags=flags, severity=sev,
                title=title, source=source, source_url=url, note=note)

indicators = [
    # ---- File and folder names -------------------------------------------------
    fn("IOC-NAME-001", r"^artex-probe-", "high", "File named artex-probe-<digits>",
       "Google Threat Intelligence Group (via ThreatDefence indicator list)", GTIG,
       "GTIG: files named artex-probe-<five digits> created by the agents."),
    fn("IOC-NAME-002", r"^artx_", "high", "File with artx_ prefix",
       "Huntress", HUNTRESS, r"Huntress IOC list: C:\Windows\Temp\artx_* (15 Nov 2026 incident)."),
    fn("IOC-NAME-003", r"^artx.*\.ps1$", "high", "PowerShell script with artx prefix",
       "Huntress", HUNTRESS, r"Huntress IOC list: C:\Users\Public\artx*.ps1."),
    fn("IOC-NAME-004", r"^zz.*\.jsp$", "medium", "JSP file with zz prefix",
       "Huntress", HUNTRESS, r"Huntress IOC list: /tmp/zz*.jsp dropped in a 26 Nov 2026 Tomcat intrusion."),
    fn("IOC-NAME-005", r"^zz\d{3,}(probe|beacon|cfg|perm|_beacon|v\d+|gpo)?([._].*)?$", "high",
       "File with zz<intent number> naming",
       "Microsoft Threat Intelligence (via ThreatDefence indicator list and README)", MSFT_SERDIA,
       "Microsoft lists zz9911_beacon.vbs, zz11965_cfg, zz11965_perm, zz11965_probe and zz11694probe."),
    fn("IOC-NAME-006", r"^zz\d{3,}probe$", "high", "Staging folder zz<intent number>probe",
       "Microsoft Threat Intelligence (via ThreatDefence indicator list)", MSFT_SERDIA,
       r"C:\ProgramData\zz9911probe\ staging folder.", applies="any"),
    fn("IOC-NAME-007", r"^zz\d+_\d+$", "medium", "Name shaped like zz<intent>_<number>",
       "Huntress", HUNTRESS, 'Failed SQL Server Agent job names "similar to zz201_136494".', applies="any"),
    fn("IOC-NAME-008", r"^artx5v$", "high", "Working folder artx5v",
       "CrowdStrike (via ThreatDefence indicator list)", CROWDSTRIKE,
       r"C:\ProgramData\artx5v\ working folder in VAPOR PANDA intrusions.", applies="any"),
    fn("IOC-NAME-009", r"^(cl1217|f1219a|z1219)\.jsp$", "high", "Reported JSP web shell file name",
       "Google Threat Intelligence Group (via ThreatDefence indicator list)", GTIG,
       "JSP web shells written through MySQL log redirection."),
    fn("IOC-NAME-010", r"^zzd(32|64)\.dll$", "high", "Browser-key recovery DLL zzd32/zzd64",
       "Microsoft Threat Intelligence (via ThreatDefence README)", MSFT_SERDIA, ""),
    fn("IOC-NAME-011", r"^ArtexProbe$", "high", "Account or name ArtexProbe",
       "Google Threat Intelligence Group (via ThreatDefence indicator list)", GTIG,
       "Accounts created by the agents during testing.", applies="any"),
    fn("IOC-NAME-012", r"^(harvest_static\.py|spider_mpa\.py|runtime_harvest\.js)$", "low",
       "ARTEX api-recon skill script name",
       "ThreatDefence review of the ARTEX source code", ARTEX_SRC, "Generic script names, so low severity."),
    fn("IOC-NAME-013", r"^i\d{3,}.*\.sh$", "low", "Script named like an ARTEX intent ID (i<number>)",
       "Huntress (intent IDs), Wiz (intent IDs)", HUNTRESS,
       "Huntress: an ARTEX intent ID typically looks like i followed by a number, and models reuse it in file names. "
       "See also " + WIZ_INTENT + ". Heuristic on file names, so low severity.", kind=H),

    # ---- Content strings ------------------------------------------------------
    ct("IOC-STR-001", r"X-ARTX-KEY", "high", "Web shell header X-ARTX-KEY",
       "Eye Security (via ThreatDefence indicator list)", EYE, "Also accepted as ?k=."),
    ct("IOC-STR-002", r"### ARTX-AGENT", "high", "Web shell response marker",
       "Eye Security (via ThreatDefence indicator list)", EYE, ""),
    ct("IOC-STR-003", r"ARTEX_WRITE_PROBE|ARTX_PERSIST_OK|artex_control_marker_zz9q|ARTEX-PROBE-0001", "high",
       "Agent data marker", "Eye Security (via ThreatDefence indicator list)", EYE,
       "Markers the agents used to label their own work."),
    ct("IOC-STR-004", r"%ARTEX_PROBE_UNSET%", "high", "Unset probe placeholder",
       "ReversingLabs (via ThreatDefence indicator list)",
       "https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks", ""),
    ct("IOC-STR-005", r"ARTEX_EXEC_(BASH|UID|GID|HOME)|__artex-exec-drop|artex-exec-wrap|/artex-exec-", "high",
       "ARTEX agent shell execution helper", "ThreatDefence review of the ARTEX source code", ARTEX_SRC,
       "Environment variables and wrapper used to run every agent command."),
    ct("IOC-STR-006", r"artex-pace:artex-pace|YXJ0ZXgtcGFjZTphcnRleC1wYWNl", "high",
       "ARTEX recording proxy credential", "ThreatDefence review of the ARTEX source code", ARTEX_SRC,
       "Set in every agent shell's HTTP_PROXY (port 8788)."),
    ct("IOC-STR-007", r"\[\[ARTEX_DATA nonce=|artex-data-marker-removed|Untrusted data rule \(code-owned\):", "high",
       "ARTEX model request envelope or prompt text", "ThreatDefence review of the ARTEX source code", ARTEX_SRC,
       "Seen in captured model traffic or ARTEX host files."),
    ct("IOC-STR-008", r'"name"\s*:\s*"artex"\s*,\s*"version"\s*:\s*"0\.2"', "medium", "ARTEX MCP clientInfo",
       "ThreatDefence review of the ARTEX source code", ARTEX_SRC,
       "MCP clientInfo ARTEX sends to remote MCP servers."),
    ct("IOC-STR-009", r"ARTEX\s*[\u2014-]\s*Autonomous Penetration Testing Console", "high", "ARTEX console page title",
       "ThreatDefence review of the ARTEX source code", ARTEX_SRC,
       "Exposed console marker. Huntress notes at least 1,600 publicly exposed ARTEX consoles as of November."),
    ct("IOC-STR-010", r"ARTEX Traffic Capture|X-Keenable-Title:\s*ARTEX|X-ARTEX-Replay-Nonce", "medium",
       "ARTEX host or traffic artefact", "ThreatDefence review of the ARTEX source code", ARTEX_SRC, ""),
    ct("IOC-STR-011", r"ghcr\.io/antifox-ai/antifox|tomicdd/artex|congdonglinux/artex|/tmp/antifox-fs", "high",
       "ARTEX or AntiFox container image or path",
       "ThreatDefence review of the AntiFox source code; BadByte via e2e-assure",
       "https://github.com/AntiFox-AI/antifox", "tomicdd/artex and congdonglinux/artex are backdoored images (e2e-assure)."),
    ct("IOC-STR-012", r"BaaRai/ARTEX|Autumn-27/ARTEX|AntiFox-AI/antifox", "medium", "ARTEX or fork repository reference",
       "ThreatDefence rule pack README", TD, "Useful on an ARTEX operator host or in build files."),

    # ---- User agents seen in logs ---------------------------------------------
    ct("IOC-UA-001",
       r"\b(artex-(readonly|pentest|audit|verify|spawn|enrich|agent|auth-pentest|update-check|recon|judge-r121|canary-[a-z0-9]{8}|i\d+-canary)|ARTEX-worker/|ARTEX-Assessment/|ARTeX-authorized-pentest|ArtExVerify/|ArtEx/1\.0|antifox-(enrich|selfupdate)|spa-api-recon)",
       "high", "ARTEX-branded user agent in a log",
       "Datadog, Dragos, ExtraHop, FBI PSA, Eye Security, Unit 42, ThreatDefence (via ThreatDefence indicator list)",
       TD_CSV, "Several of these were chosen at run time by agents and can be changed by operators."),
    ct("IOC-UA-002", r"\bnorma/\d", "low", "Norma agent library user agent",
       "Microsoft; Wiz Research (via ThreatDefence indicator list)", MSFT,
       "Shared by any tool built on the Norma SDK, so low severity."),

    # ---- Network artefacts in logs or configs ---------------------------------
    ct("IOC-NET-001", r"/zz(9911|9977)b/[a-z]\.(php|ps1)", "high", "SerDia collector or download path",
       "Microsoft Threat Intelligence (via ThreatDefence indicator list)", MSFT_SERDIA, ""),
    ct("IOC-NET-002", r"zzz-nonexistent|zzz_nonexistent|Notexist-xyz|callback\?code=AAAA&state=notvalidb64", "medium",
       "ARTEX not-found baseline or OAuth probe string", "Wiz Research; Datadog (via ThreatDefence indicator list)",
       "https://www.wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors", ""),
    ct("IOC-NET-003", r"nginxmysql\.com|sqlserver-sqlite\.com|www\.ddduuuppp\.com|(ftp|site|server)\.vietnam852\.com|(down|www|ftp)\.zhzy999\.net|site\.jiancai008\.com",
       "high", "Reported ARTEX toolkit or C2 domain",
       "CrowdStrike; Fortinet; ThreatDefence (via ThreatDefence indicator list)", CROWDSTRIKE,
       "Low confidence community domains (artex.lol and similar) are deliberately left out."),
    ct("IOC-PORT-001", r"(?<![\d.])(0\.0\.0\.0|\[::\]|\*):?(8787|8788|8790)\b", "medium",
       "ARTEX console or proxy port bound on all interfaces",
       "Censys (8787); ThreatDefence source review (8788); Vectoral (8790)",
       "https://censys.com/blog/artex-agentic-asbestos/",
       "Console default 8787, also 8790, 443 and 80 (" + VECTORAL + "). 8788 is the unauthenticated recording proxy. "
       "Ports can be shared by other software, so medium."),
    # ---- VulnCheck canary telemetry, 21 Dec 2026 --------------------------------
    ct("IOC-STR-013", r"\bnvidia-smi\s+-L\s+\|\|\s+echo\s+[\x22']?NO_NVSMI\b", "high",
       "ARTEX GPU check canary command nvidia-smi -L || echo NO_NVSMI",
       "VulnCheck (Patrick Garrity), Hunting for Agentic Offensive Frameworks in VulnCheck Canary Intelligence",
       VULNCHECK,
       "VulnCheck: several Ray jobs submitted by ARTEX operators harvested LLM API keys and checked for GPUs with "
       "nvidia-smi -L || echo NO_NVSMI. Plain nvidia-smi or nvidia-smi -L on its own does not match."),
    ct("IOC-STR-014", r"Artx#2026wp", "high", "WordPress admin password reset marker Artx#2026wp",
       "VulnCheck (Patrick Garrity), Hunting for Agentic Offensive Frameworks in VulnCheck Canary Intelligence",
       VULNCHECK,
       "VulnCheck: two WordPress hits on 14 Dec 2026 (156.243.226.127 and 13.208.246.26) reset the site admin "
       "password to Artx#2026wp. Matched case sensitively, as published."),

    ct("IOC-PORT-002", r"127\.0\.0\.1:(8787|8788|8790)\b", "low", "ARTEX default port on loopback",
       "Censys (8787); ThreatDefence source review (8788); Vectoral (8790)",
       "https://censys.com/blog/artex-agentic-asbestos/", "Loopback only, so low severity."),
]

# 36 source IPs whose traffic carried ARTEX markers, published in the "IP IOCs" table of the
# VulnCheck post above. VulnCheck notes none of them were on the public IOC lists it checked.
# Copied from that table as published on 21 Dec 2026.
VULNCHECK_IPS = [
    '193.29.139.210',
    '5.83.129.90',
    '5.83.129.153',
    '156.146.38.167',
    '103.125.233.55',
    '130.12.6.88',
    '68.115.218.87',
    '144.31.221.127',
    '66.42.81.86',
    '107.175.209.73',
    '210.0.244.5',
    '154.64.246.87',
    '18.162.45.98',
    '18.166.15.165',
    '43.198.207.208',
    '8.218.73.74',
    '43.198.88.220',
    '192.42.116.64',
    '171.25.193.79',
    '5.255.125.94',
    '191.217.210.48',
    '168.144.161.93',
    '103.31.210.168',
    '147.90.205.97',
    '107.170.5.164',
    '167.99.154.239',
    '69.33.88.36',
    '13.143.63.250',
    '172.69.48.218',
    '104.23.243.212',
    '104.22.24.146',
    '156.243.226.127',
    '13.208.246.26',
    '64.188.91.99',
    '51.17.164.127',
    '77.239.124.140',
]


def ip_pattern(ips):
    """Match any listed IPv4 address only on address boundaries, so 1.2.3.4 does not match
    11.2.3.4, 1.2.3.45 or a longer dotted number such as 1.2.3.4.5. A sentence-ending dot is fine."""
    alts = "|".join(ip.replace(".", r"\.") for ip in ips)
    return r"(?<![\d.])(?:" + alts + r")(?!\d)(?!\.\d)"


indicators.append(ct(
    "IOC-NET-004", ip_pattern(VULNCHECK_IPS), "medium",
    "Source IP from the VulnCheck ARTEX canary list (36 IPs)",
    "VulnCheck (Patrick Garrity), Hunting for Agentic Offensive Frameworks in VulnCheck Canary Intelligence",
    VULNCHECK,
    "VulnCheck: 36 source IPs carried ARTEX markers in canary traffic between 29 Oct and 15 Dec 2026. "
    "Includes shared infrastructure (two Tor exits and three Cloudflare egress addresses) and cloud hosts, "
    "and addresses get reused, so an IP match on its own is a lead, not proof. Medium severity."))

# ---- SOCRadar Threat Research Unit, 23 Dec 2026 ------------------------------
# All variable parts are bounded, and no pattern uses nested repetition.
_SR_START = r"(?<![A-Za-z0-9_-])"
_SR_END = r"(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9_])"
_SR_SHELLS = r"artx877(?:v\.ashx|s?\.aspx)"
_SR_PROBE_4954 = r"artex4954-[A-Za-z0-9._-]{1,64}"
_SR_PROBE_29282 = r"artex29282[A-Za-z0-9._-]{0,64}\.aspx"

def sr_ct(id, pattern, title, note, flags="i"):
    return ct(id, pattern, "high", title, SOCRADAR_SRC, SOCRADAR, note, flags=flags)

def sr_fn(id, pattern, title, note, applies="name"):
    return fn(id, pattern, "high", title, SOCRADAR_SRC, SOCRADAR, note, applies=applies)

indicators.extend([
    sr_ct("IOC-UA-003",
          r"(?<![A-Za-z0-9_-])artex-(?:shodan|fofa)-skill/1\.0(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9_])",
          "ARTEX Shodan or FOFA recon skill user agent",
          "SOCRadar: artex-shodan-skill/1.0 and artex-fofa-skill/1.0 user agents used by ARTEX recon skills.",
          flags=""),
    sr_fn("IOC-NAME-014", "^" + _SR_SHELLS + "$",
          "ARTEX IIS web shell file artx877",
          "SOCRadar: artx877v.ashx, artx877.aspx and artx877s.aspx web shells and variants."),
    sr_ct("IOC-STR-015", _SR_START + _SR_SHELLS + _SR_END,
          "ARTEX IIS web shell artx877 in content",
          "SOCRadar: artx877v.ashx, artx877.aspx and artx877s.aspx web shells and variants seen in logs or commands."),
    sr_fn("IOC-NAME-015", "^" + _SR_PROBE_4954 + "$",
          "ARTEX probe file artex4954",
          "SOCRadar: agent-planted probe files named artex4954-*. The suffix is limited to 1 to 64 characters."),
    sr_ct("IOC-STR-016", _SR_START + _SR_PROBE_4954 + r"(?![A-Za-z0-9._-])",
          "ARTEX probe file artex4954 in content",
          "SOCRadar: agent-planted probe files named artex4954-*. The suffix is limited to 1 to 64 characters."),
    sr_fn("IOC-NAME-016", "^" + _SR_PROBE_29282 + "$",
          "ARTEX probe file artex29282",
          "SOCRadar: agent-planted probe files named artex29282*.aspx, with up to 64 characters before the extension."),
    sr_ct("IOC-STR-017", _SR_START + _SR_PROBE_29282 + _SR_END,
          "ARTEX probe file artex29282 in content",
          "SOCRadar: agent-planted probe files named artex29282*.aspx, with up to 64 characters before the extension."),
    sr_ct("IOC-STR-018", r"\bROLE_ZZPENTEST[0-9]{0,8}\b",
          "ARTEX agent-created role ROLE_ZZPENTEST",
          "SOCRadar: agent-created role pattern ROLE_ZZPENTEST<digits>."),
    sr_ct("IOC-STR-019", r"\bzzpentest[a-zA-Z0-9_-]{0,32}\b",
          "ARTEX agent-created account zzpentest",
          "SOCRadar: agent-created account pattern zzpentest<digits>."),
    sr_ct("IOC-STR-020", r"\bpentest-i\d{1,8}\b",
          "ARTEX agent-created account pentest-i<digits>",
          "SOCRadar: agent-created accounts such as pentest-i930. Plain pentest does not match."),
    sr_ct("IOC-STR-021", r"\bartexi\d{1,8}\b",
          "ARTEX agent-created account artexi<digits>",
          "SOCRadar: agent-created account pattern artexi<digits>. Plain artex does not match."),
    sr_fn("IOC-NAME-017", r"^artexrune8437f3$",
          "Malicious WordPress plugin artexrune8437f3",
          "SOCRadar: malicious WordPress plugin named artexrune8437f3.", applies="any"),
    sr_ct("IOC-STR-022", r"\bartexrune8437f3\b",
          "Malicious WordPress plugin artexrune8437f3 in content",
          "SOCRadar: malicious WordPress plugin named artexrune8437f3."),
])

# ---- Behavioural heuristics ---------------------------------------------------
heuristics = [
    dict(id="HEU-CRED-001", kind=H, check="secret_file_reads", severity="medium", min_kinds=3,
         title="Commands reading several kinds of credential or secret files",
         source="Microsoft Threat Intelligence (hunt threshold via ThreatDefence README)", source_url=MSFT,
         note="Microsoft hunt: commands that read 3 kinds of credential and secret files in 10 minutes. "
              "Also Microsoft system activity: rapid reads of /etc/shadow, .env, private keys and cloud credential files."),
    dict(id="HEU-GW-001", kind=H, check="llm_gateway_harvest", severity="medium",
         title="LLM gateway or AI app targeted alongside credential access",
         source="Amazon Threat Intelligence", source_url=AWS,
         note="AWS: agents find internet-exposed AI applications (One API, New API, Veloera, Sub2API, LiteLLM, Dify, "
              "FastGPT, Langflow, RAGFlow, Open WebUI, LobeChat, Ollama) and extract the upstream provider keys they hold."),
    dict(id="HEU-CLOUD-001", kind=H, check="cloud_identity_sweep", severity="medium", min_calls=6,
         title="Rapid cloud identity and permission enumeration",
         source="Amazon Threat Intelligence; ThreatDefence AI agent hunts", source_url=AWS,
         note="AWS: agents validated identities through each provider's token and identity services, enumerated storage "
              "and assessed permission scope. ThreatDefence AI agent hunts cover AWS permission testing sweeps."),
    dict(id="HEU-BURST-001", kind=H, check="timestamp_burst", severity="medium", window_seconds=600, min_lines=50,
         title="Burst of timestamped activity in a short window",
         source="Huntress", source_url=HUNTRESS,
         note="Huntress: 82 commands in a single 10-minute interval, more than 270 in under an hour, in one incident. "
              "Threshold of 50 lines per 10 minutes is our own conservative default, tunable with --burst-lines."),
    dict(id="HEU-BURST-002", kind=H, check="shell_history_burst", severity="low", min_commands=150,
         title="Large shell history with no timestamps (possible machine-speed burst)",
         source="Huntress", source_url=HUNTRESS,
         note="Shell histories have no timestamps unless HISTTIMEFORMAT was on, so this only counts commands. Low severity."),
    dict(id="HEU-ECHO-001", kind=H, check="marker_echo", severity="low", min_hits=3,
         title="Repetitive test output commands or leaked LLM delimiters",
         source="Huntress", source_url=HUNTRESS,
         note="Huntress: repetitive loud test commands such as Write-Output OKQUOTED, and output wrapped in "
              "equals signs such as echo ==EC2==."),
    dict(id="HEU-WEB-001", kind=H, check="numbered_web_scripts", severity="medium", min_files=3,
         title="Several short-lived or numbered web scripts in one folder",
         source="Microsoft Threat Intelligence", source_url=MSFT,
         note="Microsoft: several short-lived web shells with incrementing names, each running a different command."),
    dict(id="HEU-MCP-001", kind=H, check="mcp_config_risk", severity="low",
         title="MCP or agent config launching a shell, remote code, or pointing at an ARTEX port",
         source="ARTEX Guard heuristic (no public ARTEX MCP config IOC found)", source_url=TD,
         note="Generic agent hardening check, not an ARTEX-specific IOC. Low severity."),
]

# ---- SHA-256 hashes, copied from the ThreatDefence CSV --------------------------
hashes = []
csv_path = os.path.join(HERE, "sources", "td_indicators.csv")
with open(csv_path, newline="", encoding="utf-8") as fh:
    for row in csv.DictReader(fh):
        if "artex" in row["framework"] and row["type"] == "sha256":
            hashes.append(dict(sha256=row["value"].lower(), severity="high" if row["confidence"] == "high" else "medium",
                               kind=V, description=row["context"], source=row["source"], source_url=row["source_url"]))

out = {
    "schema": "artex-guard-rules/1",
    "version": "0.1.0",
    "about": "Indicators and heuristics for ARTEX Guard. kind is verified_public_ioc (copied from the named "
             "public source) or behavioural_heuristic (pattern based on described behaviour, not a fixed IOC).",
    "indicators": indicators,
    "heuristics": heuristics,
    "sha256": hashes,
}
dest = os.path.join(HERE, "artex_guard", "rules", "indicators.json")
os.makedirs(os.path.dirname(dest), exist_ok=True)
with open(dest, "w", encoding="utf-8") as fh:
    json.dump(out, fh, indent=2, ensure_ascii=True)
    fh.write("\n")
import sys
sys.path.insert(0, HERE)
from artex_guard.integrity import write_manifest  # noqa: E402
print("wrote", write_manifest())
print("wrote", dest, len(indicators), "indicators,", len(heuristics), "heuristics,", len(hashes), "hashes")
