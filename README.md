# ReconX

A professional active-recon orchestrator that wraps the modern offensive toolkit
behind one CLI. Built for **authorized** assessments, bug bounty, and red-team
prep work.

## What it does

15 phases, each writing to its own subdirectory under a per-target output folder:

| # | Phase | Tools |
|---|-------|-------|
| 01 | passive enum | subfinder, amass, assetfinder, findomain, chaos |
| 02 | DNS resolution | dnsx |
| 03 | HTTP probe | httpx (tech, status, title, IP) |
| 04 | port scan | naabu → nmap (-sV -sC --script vuln) (masscan/rustscan fallback) |
| 05 | fingerprint | whatweb, wafw00f |
| 06 | crawl | katana, gau, waybackurls, hakrawler |
| 07 | content discovery | feroxbuster, ffuf |
| 08 | JS analysis | subjs, LinkFinder, SecretFinder, trufflehog |
| 09 | param discovery | arjun, paramspider |
| 10 | takeover check | subzy, nuclei takeover templates |
| 11 | screenshots | gowitness |
| 12 | SSL/TLS | sslscan, testssl.sh, tlsx |
| 13 | vuln scan | nuclei, nikto, wpscan (auto-detect WP) |
| 14 | OSINT | theHarvester |
| 15 | report | aggregated Markdown + HTML + JSON summary |

## Install

```bash
chmod +x install_tools.sh
./install_tools.sh                    # one-shot setup on Kali / Ubuntu
python3 reconx.py --list-tools        # verify every binary present
```

## Quickstart

```bash
# Full-spectrum recon — web + network
python3 reconx.py -t example.com

# Web only, aggressive timing
python3 reconx.py -t example.com --web --aggressive

# Network only on a CIDR
python3 reconx.py -t 10.0.0.0/24 --net

# Stealth, only specific phases
python3 reconx.py -t example.com --stealth --phases passive,httpx,nuclei

# Resume after interruption — skips phases whose output already exists
python3 reconx.py -t example.com --resume -o recon_example.com_20260515_120000

# Send report to Slack/Discord/Telegram on completion
python3 reconx.py -t example.com --notify slack
```

## Output layout

```
recon_<target>_<timestamp>/
├── REPORT.md                # main report
├── REPORT.html              # browser-friendly version
├── summary.json             # machine-readable summary
├── reconx.log               # full run log
├── 01_passive/              # one folder per phase
├── 02_dns/
├── ...
├── 13_vuln/nuclei.json      # raw findings
└── _tool_logs/              # stdout/stderr of every command
```

## Profiles

| Profile | Threads | Rate | Nmap timing |
|---------|---------|------|-------------|
| `--stealth`    | 5   | 50   | -T2 |
| `--normal`     | 25  | 500  | -T3 (default) |
| `--aggressive` | 100 | 5000 | -T4 |

## Notes

- **Authorization gate** — by default the script will not run until you type
  `I AM AUTHORIZED`. Use `-y` to skip in CI/automation; you accept responsibility.
- **Graceful degradation** — any missing tool is skipped with a warning, never
  crashes the run. Check status with `--list-tools`.
- **Resumability** — phases that have output already are skipped under `--resume`,
  so re-running after a 40-minute nmap doesn't redo it.
- **Per-tool timeouts** — every subprocess has a sensible timeout (5–120 min).
  No more zombie scans.
- **Caps where it matters** — feroxbuster targets the top 25 alive hosts, nikto
  the top 5, wpscan the top 3 WP sites. Edit constants in the phase functions
  if you need different caps.

## Legal

Active recon generates probes that may be illegal without explicit written
authorization. Use only against systems you own or are authorized to test.
