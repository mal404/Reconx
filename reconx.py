#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ReconX — Active Reconnaissance Orchestrator
============================================
Professional, modular active-recon automation for authorized security
assessments. Wraps the modern offensive toolkit (ProjectDiscovery + classics)
behind one CLI with phased execution, parallelism, resumability, structured
output, and a self-contained HTML/Markdown report.

USAGE
-----
  python3 reconx.py -t example.com           # full-spectrum recon
  python3 reconx.py -t example.com --web     # web-only
  python3 reconx.py -t 10.0.0.0/24 --net     # network-only
  python3 reconx.py -t example.com --phases passive,httpx,nuclei
  python3 reconx.py -t example.com --stealth # slow & quiet
  python3 reconx.py --list-tools             # show install status
  python3 reconx.py -t example.com --resume  # skip phases already done

INSTALL TOOLS (Kali / Debian / Ubuntu)
--------------------------------------
  # ProjectDiscovery suite (Go required)
  go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
  go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
  go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
  go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  go install -v github.com/projectdiscovery/katana/cmd/katana@latest
  go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
  go install -v github.com/projectdiscovery/tlsx/cmd/tlsx@latest
  go install -v github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest
  go install -v github.com/projectdiscovery/notify/cmd/notify@latest
  go install -v github.com/tomnomnom/assetfinder@latest
  go install -v github.com/tomnomnom/waybackurls@latest
  go install -v github.com/lc/gau/v2/cmd/gau@latest
  go install -v github.com/lc/subjs@latest
  go install -v github.com/hakluke/hakrawler@latest
  go install -v github.com/jaeles-project/gospider@latest
  go install -v github.com/sensepost/gowitness@latest
  go install -v github.com/PentestPad/subzy@latest
  go install -v github.com/ffuf/ffuf/v2@latest

  # Classics
  sudo apt install -y nmap masscan amass nikto whatweb wafw00f sslscan \
                      theharvester wpscan dirsearch testssl.sh gobuster

  # Rust
  cargo install feroxbuster rustscan x8

  # Python
  pipx install arjun trufflehog3
  pipx install git+https://github.com/m4ll0k/SecretFinder.git
  pipx install git+https://github.com/GerbenJavado/LinkFinder.git
  pipx install git+https://github.com/devanshbatham/ParamSpider.git

  # Templates & wordlists
  nuclei -update-templates
  git clone https://github.com/danielmiessler/SecLists /usr/share/seclists

LEGAL
-----
Use only against systems for which you have explicit written authorization.
The author and Anthropic accept no liability for misuse.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import logging
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

# ─────────────────────────────────────────────────────────────────────────────
# Optional pretty output (graceful fallback to plain print if rich is missing)
# ─────────────────────────────────────────────────────────────────────────────
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich import box
    _RICH = True
    console = Console()
except Exception:  # pragma: no cover
    _RICH = False
    console = None

VERSION = "1.0.0"
BANNER = r"""
  ____                       __  __
 |  _ \ ___  ___ ___  _ __ |  \/  |
 | |_) / _ \/ __/ _ \| '_ \| |\/| |
 |  _ <  __/ (_| (_) | | | | |  | |
 |_| \_\___|\___\___/|_| |_|_|  |_|   v{ver}
   Active Recon Orchestrator — for authorized assessments only
""".format(ver=VERSION)

# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────

DEFAULT_WORDLISTS = {
    "content_small":  "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "content_medium": "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "content_large":  "/usr/share/seclists/Discovery/Web-Content/big.txt",
    "dns":            "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
}

# Profile knobs: rate-limit & threads per intensity level
PROFILES = {
    "stealth":    {"threads": 5,   "rate": 50,   "nmap_timing": "-T2"},
    "normal":     {"threads": 25,  "rate": 500,  "nmap_timing": "-T3"},
    "aggressive": {"threads": 100, "rate": 5000, "nmap_timing": "-T4"},
}

# Tool registry: (cmd, category, install_hint)
TOOLS: Dict[str, Tuple[str, str]] = {
    # passive enum
    "subfinder":   ("Subdomain enum — passive (ProjectDiscovery)", "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    "amass":       ("Subdomain enum — active/passive",             "apt install amass"),
    "assetfinder": ("Subdomain enum — passive",                    "go install github.com/tomnomnom/assetfinder@latest"),
    "findomain":   ("Subdomain enum — passive",                    "https://github.com/Findomain/Findomain"),
    "chaos":       ("Subdomain enum — Chaos dataset (PD)",         "go install github.com/projectdiscovery/chaos-client/cmd/chaos@latest"),
    # dns / http
    "dnsx":        ("DNS resolver & toolkit (PD)",                 "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
    "httpx":       ("HTTP prober & tech fingerprint (PD)",         "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    "tlsx":        ("TLS data collector (PD)",                     "go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest"),
    # ports
    "naabu":       ("Fast port scanner (PD)",                      "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),
    "masscan":     ("Mass port scanner",                           "apt install masscan"),
    "nmap":        ("Service & version detection",                 "apt install nmap"),
    "rustscan":    ("Rust port scanner",                           "cargo install rustscan"),
    # crawl
    "katana":      ("Modern crawler (PD)",                         "go install github.com/projectdiscovery/katana/cmd/katana@latest"),
    "gau":         ("getallurls — passive URL discovery",          "go install github.com/lc/gau/v2/cmd/gau@latest"),
    "waybackurls": ("Wayback Machine URL miner",                   "go install github.com/tomnomnom/waybackurls@latest"),
    "hakrawler":   ("Crawler",                                     "go install github.com/hakluke/hakrawler@latest"),
    "gospider":    ("Crawler",                                     "go install github.com/jaeles-project/gospider@latest"),
    # content discovery
    "ffuf":        ("Fast web fuzzer",                             "go install github.com/ffuf/ffuf/v2@latest"),
    "feroxbuster": ("Rust content discovery",                      "cargo install feroxbuster"),
    "gobuster":    ("Content discovery",                           "apt install gobuster"),
    "dirsearch":   ("Content discovery (Python)",                  "apt install dirsearch"),
    # js & params
    "subjs":       ("JS file extractor",                           "go install github.com/lc/subjs@latest"),
    "linkfinder":  ("Endpoint discovery in JS",                    "pipx install git+https://github.com/GerbenJavado/LinkFinder.git"),
    "secretfinder": ("Secret discovery in JS",                    "pipx install git+https://github.com/m4ll0k/SecretFinder.git"),
    "trufflehog":  ("Secret scanner",                              "pipx install trufflehog3"),
    "arjun":       ("HTTP param discovery",                        "pipx install arjun"),
    "paramspider": ("Param discovery from archives",               "pipx install git+https://github.com/devanshbatham/ParamSpider.git"),
    "x8":          ("Hidden param discovery (Rust)",               "cargo install x8"),
    # takeover & screenshots
    "subzy":       ("Subdomain takeover check",                    "go install github.com/PentestPad/subzy@latest"),
    "gowitness":   ("Screenshots",                                 "go install github.com/sensepost/gowitness@latest"),
    "aquatone":    ("Screenshots / visual recon",                  "https://github.com/michenriksen/aquatone"),
    # fingerprint
    "whatweb":     ("Tech fingerprint",                            "apt install whatweb"),
    "wafw00f":     ("WAF detection",                               "apt install wafw00f"),
    # ssl
    "sslscan":     ("SSL/TLS scanner",                             "apt install sslscan"),
    "testssl.sh":  ("Comprehensive SSL/TLS test",                  "apt install testssl.sh"),
    # vuln
    "nuclei":      ("Template-based vuln scanner (PD)",            "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    "nikto":       ("Web server scanner",                          "apt install nikto"),
    "wpscan":      ("WordPress scanner",                           "apt install wpscan"),
    # osint
    "theHarvester": ("OSINT — emails, names, hosts",               "apt install theharvester"),
    # notifier
    "notify":      ("Webhook notifications (PD)",                  "go install github.com/projectdiscovery/notify/cmd/notify@latest"),
}

# ─────────────────────────────────────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────────────────────────────────────

def setup_logging(outdir: Path, verbose: bool = False) -> logging.Logger:
    log = logging.getLogger("reconx")
    log.setLevel(logging.DEBUG if verbose else logging.INFO)
    log.handlers.clear()

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S")
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    sh.setLevel(logging.DEBUG if verbose else logging.INFO)
    log.addHandler(sh)

    fh = logging.FileHandler(outdir / "reconx.log", mode="a")
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    fh.setLevel(logging.DEBUG)
    log.addHandler(fh)
    return log


# ─────────────────────────────────────────────────────────────────────────────
# Tool runner
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ToolResult:
    tool: str
    cmd: str
    rc: int
    duration: float
    stdout_file: Optional[Path] = None
    stderr_file: Optional[Path] = None
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.rc == 0 and self.error is None


class Runner:
    """Subprocess wrapper with timeout, logging, and output capture."""

    def __init__(self, log: logging.Logger, outdir: Path, dry_run: bool = False):
        self.log = log
        self.outdir = outdir
        self.dry_run = dry_run
        self.results: List[ToolResult] = []

    def run(
        self,
        tool: str,
        cmd: Sequence[str] | str,
        out_file: Optional[Path] = None,
        timeout: int = 1800,
        cwd: Optional[Path] = None,
        env: Optional[Dict[str, str]] = None,
        capture: bool = True,
    ) -> ToolResult:
        if isinstance(cmd, str):
            cmd_list = shlex.split(cmd)
            cmd_str = cmd
        else:
            cmd_list = list(cmd)
            cmd_str = " ".join(shlex.quote(c) for c in cmd_list)

        self.log.info(f"▶ {tool}: {cmd_str}")
        if self.dry_run:
            return ToolResult(tool=tool, cmd=cmd_str, rc=0, duration=0.0)

        # Allocate log files
        log_dir = self.outdir / "_tool_logs"
        log_dir.mkdir(exist_ok=True)
        ts = datetime.now().strftime("%H%M%S")
        safe = re.sub(r"[^a-zA-Z0-9_-]", "_", tool)
        out_path = out_file
        err_path = log_dir / f"{safe}_{ts}.stderr"
        if out_path is None and capture:
            out_path = log_dir / f"{safe}_{ts}.stdout"

        start = time.time()
        try:
            with open(err_path, "wb") as ef:
                stdout_handle = open(out_path, "wb") if (capture and out_path) else subprocess.DEVNULL
                try:
                    proc = subprocess.Popen(
                        cmd_list,
                        stdout=stdout_handle,
                        stderr=ef,
                        cwd=str(cwd) if cwd else None,
                        env={**os.environ, **(env or {})},
                        preexec_fn=os.setsid if os.name == "posix" else None,
                    )
                    try:
                        rc = proc.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        self.log.warning(f"  ⏱ {tool} timed out after {timeout}s — terminating")
                        if os.name == "posix":
                            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                        else:
                            proc.terminate()
                        try:
                            rc = proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            rc = -1
                finally:
                    if capture and out_path:
                        stdout_handle.close()
            dur = time.time() - start
            res = ToolResult(tool=tool, cmd=cmd_str, rc=rc, duration=dur,
                             stdout_file=out_path, stderr_file=err_path)
            self.log.info(f"  ✓ {tool} done in {dur:.1f}s (rc={rc})")
        except FileNotFoundError:
            res = ToolResult(tool=tool, cmd=cmd_str, rc=127, duration=0.0,
                             error=f"binary not found: {cmd_list[0]}")
            self.log.error(f"  ✗ {tool} not installed ({cmd_list[0]})")
        except Exception as e:
            res = ToolResult(tool=tool, cmd=cmd_str, rc=1, duration=time.time() - start,
                             error=str(e))
            self.log.error(f"  ✗ {tool} failed: {e}")

        self.results.append(res)
        return res


def which(binary: str) -> Optional[str]:
    return shutil.which(binary)


def check_tools(required: Sequence[str]) -> Dict[str, bool]:
    return {t: which(t) is not None for t in required}


def print_tool_status() -> None:
    """Show install status of every tool in the registry."""
    if _RICH:
        table = Table(title="ReconX — Tool availability", box=box.SIMPLE_HEAVY)
        table.add_column("Tool", style="bold")
        table.add_column("Status")
        table.add_column("Category")
        table.add_column("Install")
        for t, (cat, hint) in TOOLS.items():
            ok = which(t) is not None
            status = "[green]✓ installed[/green]" if ok else "[red]✗ missing[/red]"
            table.add_row(t, status, cat, hint)
        console.print(table)
    else:
        print(f"{'Tool':<14} {'Status':<11} Category")
        print("-" * 80)
        for t, (cat, hint) in TOOLS.items():
            ok = which(t) is not None
            print(f"{t:<14} {'✓ ok' if ok else '✗ MISSING':<11} {cat}")


# ─────────────────────────────────────────────────────────────────────────────
# Configuration container
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Config:
    target: str
    scope: str                 # web | network | both
    profile: str               # stealth | normal | aggressive
    phases: Set[str]
    outdir: Path
    wordlist: str
    nuclei_severity: str
    nmap_top_ports: int
    resume: bool
    dry_run: bool
    verbose: bool
    skip_auth: bool
    notify_provider: Optional[str]
    extra_nuclei_tags: Optional[str]

    @property
    def threads(self) -> int: return PROFILES[self.profile]["threads"]
    @property
    def rate(self) -> int:    return PROFILES[self.profile]["rate"]
    @property
    def nmap_t(self) -> str:  return PROFILES[self.profile]["nmap_timing"]

    @property
    def is_web(self) -> bool: return self.scope in ("web", "both")
    @property
    def is_net(self) -> bool: return self.scope in ("network", "both")

    @property
    def is_cidr_or_ip(self) -> bool:
        return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$", self.target))


# ─────────────────────────────────────────────────────────────────────────────
# Phase functions
# ─────────────────────────────────────────────────────────────────────────────
#
# Each phase: receives Config + Runner + Logger, writes to its own subdir,
# and contributes to the running aggregate file set in `state`.
#

@dataclass
class State:
    subdomains: Set[str] = field(default_factory=set)
    alive_hosts: Set[str] = field(default_factory=set)   # https://host:port
    open_ports: Dict[str, Set[int]] = field(default_factory=dict)  # host -> ports
    urls: Set[str] = field(default_factory=set)
    js_files: Set[str] = field(default_factory=set)
    findings: List[Dict] = field(default_factory=list)


def _read_lines(p: Path) -> List[str]:
    if not p.exists(): return []
    try:
        return [l.strip() for l in p.read_text(errors="ignore").splitlines() if l.strip()]
    except Exception:
        return []


def _write_lines(p: Path, items) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(sorted(set(items))) + "\n")


def _phase_dir(cfg: Config, name: str) -> Path:
    d = cfg.outdir / name
    d.mkdir(parents=True, exist_ok=True)
    return d


def _should_skip(cfg: Config, marker: Path) -> bool:
    return cfg.resume and marker.exists() and marker.stat().st_size > 0


# ── Phase: passive subdomain enum ────────────────────────────────────────────
def phase_passive(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if not cfg.is_web or cfg.is_cidr_or_ip:
        log.info("⏭ passive: skipped (network-only or IP target)")
        return
    d = _phase_dir(cfg, "01_passive")
    final = d / "subdomains.txt"
    if _should_skip(cfg, final):
        log.info(f"⏭ passive: resume — using {final}")
        state.subdomains.update(_read_lines(final))
        return

    jobs = []
    if which("subfinder"):
        jobs.append(("subfinder", ["subfinder", "-silent", "-all", "-d", cfg.target,
                                   "-o", str(d / "subfinder.txt")]))
    if which("assetfinder"):
        jobs.append(("assetfinder", ["assetfinder", "--subs-only", cfg.target]))
    if which("amass"):
        jobs.append(("amass", ["amass", "enum", "-passive", "-d", cfg.target,
                               "-o", str(d / "amass.txt")]))
    if which("findomain"):
        jobs.append(("findomain", ["findomain", "-t", cfg.target, "-q",
                                   "-u", str(d / "findomain.txt")]))
    if which("chaos") and os.environ.get("CHAOS_KEY"):
        jobs.append(("chaos", ["chaos", "-d", cfg.target, "-silent",
                               "-o", str(d / "chaos.txt")]))

    with cf.ThreadPoolExecutor(max_workers=min(len(jobs), 5) or 1) as ex:
        futs = {}
        for tool, cmd in jobs:
            outf = d / f"{tool}_raw.txt" if tool == "assetfinder" else None
            futs[ex.submit(runner.run, tool, cmd, out_file=outf, timeout=900)] = tool
        for f in cf.as_completed(futs):
            f.result()

    # aggregate
    subs: Set[str] = set()
    for f in d.glob("*.txt"):
        for line in _read_lines(f):
            if re.match(r"^[A-Za-z0-9.\-_*]+$", line) and cfg.target.lower() in line.lower():
                subs.add(line.lower().lstrip("*."))
    subs.add(cfg.target)
    _write_lines(final, subs)
    state.subdomains.update(subs)
    log.info(f"  → {len(subs)} unique subdomains")


# ── Phase: DNS resolution ────────────────────────────────────────────────────
def phase_dns(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if cfg.is_cidr_or_ip or not state.subdomains:
        log.info("⏭ dns: skipped (IP target or no subdomains)")
        return
    d = _phase_dir(cfg, "02_dns")
    src = d / "input.txt"
    final = d / "resolved.txt"
    _write_lines(src, state.subdomains)
    if _should_skip(cfg, final):
        log.info("⏭ dns: resume"); state.subdomains.intersection_update(set(_read_lines(final))); return

    if which("dnsx"):
        runner.run("dnsx", ["dnsx", "-silent", "-a", "-resp",
                            "-l", str(src), "-o", str(final),
                            "-t", str(cfg.threads)], timeout=900)
        resolved = set()
        for line in _read_lines(final):
            host = line.split()[0].rstrip(".")
            resolved.add(host)
        state.subdomains = resolved or state.subdomains
        log.info(f"  → {len(resolved)} resolved")
    else:
        log.warning("dnsx missing — skipping resolution")


# ── Phase: HTTP probe ────────────────────────────────────────────────────────
def phase_httpx(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if not cfg.is_web or cfg.is_cidr_or_ip:
        log.info("⏭ httpx: skipped"); return
    if not which("httpx"):
        log.warning("httpx missing"); return
    d = _phase_dir(cfg, "03_httpx")
    src = d / "input.txt"
    _write_lines(src, state.subdomains or {cfg.target})
    alive = d / "alive.txt"
    full = d / "httpx.json"
    if _should_skip(cfg, alive):
        log.info("⏭ httpx: resume"); state.alive_hosts.update(_read_lines(alive)); return

    cmd = ["httpx", "-silent", "-l", str(src),
           "-status-code", "-title", "-tech-detect", "-server", "-ip",
           "-follow-redirects", "-threads", str(cfg.threads),
           "-rate-limit", str(cfg.rate),
           "-json", "-o", str(full)]
    runner.run("httpx", cmd, timeout=1800)

    hosts = set()
    if full.exists():
        for line in _read_lines(full):
            try:
                obj = json.loads(line)
                if obj.get("url"):
                    hosts.add(obj["url"])
            except Exception:
                pass
    _write_lines(alive, hosts)
    state.alive_hosts.update(hosts)
    log.info(f"  → {len(hosts)} alive HTTP services")


# ── Phase: port scan (naabu → nmap) ──────────────────────────────────────────
def phase_ports(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if not cfg.is_net:
        log.info("⏭ ports: skipped (web-only)"); return
    d = _phase_dir(cfg, "04_ports")
    target_file = d / "targets.txt"

    # build target list
    if cfg.is_cidr_or_ip:
        target_file.write_text(cfg.target + "\n")
    elif state.subdomains:
        _write_lines(target_file, state.subdomains)
    else:
        target_file.write_text(cfg.target + "\n")

    open_ports_file = d / "open_ports.txt"
    if _should_skip(cfg, open_ports_file):
        log.info("⏭ ports: resume")
    else:
        # Phase A — fast sweep with naabu if available, else masscan, else nmap top-ports
        if which("naabu"):
            runner.run("naabu",
                       ["naabu", "-silent", "-l", str(target_file),
                        "-top-ports", str(cfg.nmap_top_ports),
                        "-rate", str(cfg.rate),
                        "-o", str(open_ports_file)],
                       timeout=1800)
        elif which("masscan") and cfg.is_cidr_or_ip:
            runner.run("masscan",
                       ["masscan", cfg.target, "-p1-65535",
                        f"--rate={cfg.rate}",
                        "-oG", str(d / "masscan.gnmap")],
                       timeout=3600)
            # parse masscan output
            ports = []
            for line in _read_lines(d / "masscan.gnmap"):
                m = re.search(r"Host:\s+(\S+).*Ports:\s+([\d/,a-zA-Z\s]+)", line)
                if m:
                    host = m.group(1)
                    for chunk in m.group(2).split(","):
                        pm = re.match(r"\s*(\d+)/", chunk)
                        if pm: ports.append(f"{host}:{pm.group(1)}")
            _write_lines(open_ports_file, ports)
        elif which("nmap"):
            runner.run("nmap",
                       ["nmap", "-Pn", cfg.nmap_t, "--top-ports",
                        str(cfg.nmap_top_ports), "-oG", str(d / "nmap_quick.gnmap"),
                        "-iL", str(target_file)],
                       timeout=3600)

    # Phase B — service/version on found ports
    if which("nmap"):
        runner.run("nmap",
                   ["nmap", "-sV", "-sC", cfg.nmap_t, "-Pn",
                    "--script=default,vuln,banner",
                    "-iL", str(target_file),
                    "-oA", str(d / "nmap_full")],
                   timeout=7200)

    # populate state
    for line in _read_lines(open_ports_file):
        if ":" in line:
            host, port = line.rsplit(":", 1)
            try:
                state.open_ports.setdefault(host, set()).add(int(port))
            except ValueError:
                pass
    log.info(f"  → {sum(len(v) for v in state.open_ports.values())} open ports across "
             f"{len(state.open_ports)} hosts")


# ── Phase: tech fingerprint (whatweb / wafw00f) ──────────────────────────────
def phase_fingerprint(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if not cfg.is_web or not state.alive_hosts:
        log.info("⏭ fingerprint: skipped"); return
    d = _phase_dir(cfg, "05_fingerprint")
    targets = list(state.alive_hosts)[:200]   # cap for sanity
    src = d / "input.txt"; _write_lines(src, targets)

    if which("whatweb"):
        runner.run("whatweb", ["whatweb", "--no-errors", "--log-json",
                               str(d / "whatweb.json"), "-i", str(src)], timeout=1800)
    if which("wafw00f"):
        runner.run("wafw00f", ["wafw00f", "-i", str(src),
                               "-o", str(d / "wafw00f.txt")], timeout=1800)


# ── Phase: crawl (katana + gau + waybackurls) ────────────────────────────────
def phase_crawl(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if not cfg.is_web or not state.alive_hosts:
        log.info("⏭ crawl: skipped"); return
    d = _phase_dir(cfg, "06_crawl")
    final = d / "all_urls.txt"
    if _should_skip(cfg, final):
        log.info("⏭ crawl: resume"); state.urls.update(_read_lines(final)); return

    src = d / "alive.txt"; _write_lines(src, state.alive_hosts)
    jobs = []
    if which("katana"):
        jobs.append(("katana",
                     ["katana", "-list", str(src), "-silent", "-jc", "-kf", "all",
                      "-d", "3", "-c", str(cfg.threads),
                      "-rl", str(cfg.rate),
                      "-o", str(d / "katana.txt")]))
    if which("gau"):
        jobs.append(("gau", ["gau", "--threads", str(cfg.threads),
                             "--subs", cfg.target,
                             "--o", str(d / "gau.txt")]))
    if which("waybackurls"):
        jobs.append(("waybackurls", ["waybackurls", cfg.target]))
    if which("hakrawler"):
        jobs.append(("hakrawler", ["hakrawler", "-d", "3", "-subs"]))

    with cf.ThreadPoolExecutor(max_workers=min(len(jobs), 4) or 1) as ex:
        futs = {}
        for tool, cmd in jobs:
            outf = d / f"{tool}.txt" if tool in ("waybackurls", "hakrawler") else None
            futs[ex.submit(runner.run, tool, cmd, out_file=outf, timeout=1800)] = tool
        for f in cf.as_completed(futs):
            f.result()

    urls: Set[str] = set()
    for f in d.glob("*.txt"):
        if f.name == "alive.txt": continue
        urls.update(u for u in _read_lines(f) if u.startswith("http"))
    _write_lines(final, urls)
    state.urls.update(urls)
    js = {u for u in urls if u.lower().split("?")[0].endswith(".js")}
    _write_lines(d / "js_files.txt", js)
    state.js_files.update(js)
    log.info(f"  → {len(urls)} URLs ({len(js)} JS files)")


# ── Phase: content discovery ─────────────────────────────────────────────────
def phase_content(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if not cfg.is_web or not state.alive_hosts:
        log.info("⏭ content: skipped"); return
    d = _phase_dir(cfg, "07_content")
    wl = cfg.wordlist
    if not Path(wl).exists():
        log.warning(f"wordlist not found ({wl}) — skipping content discovery"); return

    # only ffuf/feroxbuster the top N alive hosts (avoid hours of fuzzing)
    targets = sorted(state.alive_hosts)[:25]

    for url in targets:
        safe = re.sub(r"[^a-zA-Z0-9]", "_", url)[:60]
        out = d / f"{safe}.txt"
        if _should_skip(cfg, out): continue
        if which("feroxbuster"):
            runner.run("feroxbuster",
                       ["feroxbuster", "-u", url, "-w", wl, "-q",
                        "-t", str(cfg.threads), "--rate-limit", str(cfg.rate),
                        "-s", "200,204,301,302,307,401,403",
                        "-o", str(out), "--no-state"], timeout=1800)
        elif which("ffuf"):
            runner.run("ffuf",
                       ["ffuf", "-u", f"{url}/FUZZ", "-w", wl,
                        "-t", str(cfg.threads), "-mc", "200,204,301,302,307,401,403",
                        "-o", str(out), "-of", "csv", "-s"], timeout=1800)


# ── Phase: JS analysis ───────────────────────────────────────────────────────
def phase_js(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if not cfg.is_web or not state.js_files:
        log.info("⏭ js: skipped"); return
    d = _phase_dir(cfg, "08_js")
    src = d / "js.txt"; _write_lines(src, state.js_files)

    if which("subjs"):
        runner.run("subjs", ["subjs", "-i", str(src)],
                   out_file=d / "subjs.txt", timeout=600)
    # SecretFinder / LinkFinder per file is heavy; sample first N
    for i, url in enumerate(list(state.js_files)[:50]):
        if which("linkfinder"):
            runner.run("linkfinder",
                       ["linkfinder", "-i", url, "-o", "cli"],
                       out_file=d / f"links_{i}.txt", timeout=120)
        if which("secretfinder"):
            runner.run("secretfinder",
                       ["secretfinder", "-i", url, "-o", "cli"],
                       out_file=d / f"secrets_{i}.txt", timeout=120)
    if which("trufflehog"):
        runner.run("trufflehog",
                   ["trufflehog", "filesystem", str(d)],
                   out_file=d / "trufflehog.txt", timeout=600)


# ── Phase: parameter discovery ───────────────────────────────────────────────
def phase_params(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if not cfg.is_web: log.info("⏭ params: skipped"); return
    d = _phase_dir(cfg, "09_params")
    if which("paramspider"):
        runner.run("paramspider", ["paramspider", "-d", cfg.target,
                                   "-o", str(d / "paramspider.txt")], timeout=600)
    # arjun against up to 10 alive hosts
    for i, url in enumerate(list(state.alive_hosts)[:10]):
        if which("arjun"):
            runner.run("arjun", ["arjun", "-u", url, "-oT",
                                 str(d / f"arjun_{i}.txt"),
                                 "-t", str(cfg.threads)], timeout=900)


# ── Phase: subdomain takeover check ──────────────────────────────────────────
def phase_takeover(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if not cfg.is_web or not state.subdomains:
        log.info("⏭ takeover: skipped"); return
    d = _phase_dir(cfg, "10_takeover")
    src = d / "subs.txt"; _write_lines(src, state.subdomains)
    if which("subzy"):
        runner.run("subzy", ["subzy", "run", "--targets", str(src),
                             "--concurrency", str(cfg.threads),
                             "--hide_fails", "--verify_ssl"],
                   out_file=d / "subzy.txt", timeout=1800)
    if which("nuclei"):
        runner.run("nuclei-takeover",
                   ["nuclei", "-silent", "-l", str(src),
                    "-tags", "takeover", "-o", str(d / "nuclei_takeover.txt"),
                    "-rl", str(cfg.rate)], timeout=1800)


# ── Phase: screenshots ───────────────────────────────────────────────────────
def phase_screenshot(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if not cfg.is_web or not state.alive_hosts:
        log.info("⏭ screenshot: skipped"); return
    d = _phase_dir(cfg, "11_screenshots")
    src = d / "alive.txt"; _write_lines(src, state.alive_hosts)
    if which("gowitness"):
        runner.run("gowitness",
                   ["gowitness", "scan", "file", "-f", str(src),
                    "--screenshot-path", str(d / "imgs"),
                    "--write-db", "--threads", str(cfg.threads)],
                   timeout=3600, cwd=d)


# ── Phase: SSL/TLS ───────────────────────────────────────────────────────────
def phase_ssl(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if not cfg.is_web or not state.alive_hosts:
        log.info("⏭ ssl: skipped"); return
    d = _phase_dir(cfg, "12_ssl")
    https_hosts = [h for h in state.alive_hosts if h.startswith("https://")][:30]
    for url in https_hosts:
        host = url.replace("https://", "").rstrip("/").split("/")[0]
        if which("sslscan"):
            runner.run("sslscan", ["sslscan", "--no-colour", host],
                       out_file=d / f"sslscan_{host}.txt", timeout=300)
        if which("testssl.sh"):
            runner.run("testssl.sh",
                       ["testssl.sh", "--quiet", "--color", "0",
                        "--logfile", str(d / f"testssl_{host}.log"), host],
                       timeout=900)
    if which("tlsx") and state.subdomains:
        src = d / "hosts.txt"; _write_lines(src, state.subdomains)
        runner.run("tlsx", ["tlsx", "-l", str(src), "-silent",
                            "-json", "-o", str(d / "tlsx.json")], timeout=600)


# ── Phase: vulnerability scanning ────────────────────────────────────────────
def phase_vuln(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if not cfg.is_web or not state.alive_hosts:
        log.info("⏭ vuln: skipped"); return
    d = _phase_dir(cfg, "13_vuln")
    src = d / "alive.txt"; _write_lines(src, state.alive_hosts)

    if which("nuclei"):
        cmd = ["nuclei", "-silent", "-l", str(src),
               "-severity", cfg.nuclei_severity,
               "-rl", str(cfg.rate), "-c", str(cfg.threads),
               "-json-export", str(d / "nuclei.json"),
               "-o", str(d / "nuclei.txt"),
               "-stats", "-eid", "tech-detect"]
        if cfg.extra_nuclei_tags:
            cmd += ["-tags", cfg.extra_nuclei_tags]
        runner.run("nuclei", cmd, timeout=7200)

    if which("nikto"):
        # Sample up to 5 hosts — nikto is slow
        for i, url in enumerate(list(state.alive_hosts)[:5]):
            runner.run(f"nikto", ["nikto", "-h", url, "-o",
                                  str(d / f"nikto_{i}.txt"), "-Format", "txt",
                                  "-ask", "no"], timeout=1800)

    # WordPress scan only if any host fingerprinted as WP
    fp_path = cfg.outdir / "05_fingerprint" / "whatweb.json"
    wp_hosts = set()
    for line in _read_lines(fp_path):
        try:
            obj = json.loads(line)
            plugins = obj.get("plugins", {})
            if "WordPress" in plugins:
                wp_hosts.add(obj.get("target"))
        except Exception:
            pass
    if which("wpscan") and wp_hosts:
        for url in list(wp_hosts)[:3]:
            runner.run("wpscan",
                       ["wpscan", "--url", url, "--no-banner",
                        "--random-user-agent", "--disable-tls-checks",
                        "--format", "json",
                        "-o", str(d / f"wpscan_{re.sub('[^a-z0-9]','_',url.lower())}.json")],
                       timeout=1800)


# ── Phase: OSINT ─────────────────────────────────────────────────────────────
def phase_osint(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    if cfg.is_cidr_or_ip: log.info("⏭ osint: skipped"); return
    d = _phase_dir(cfg, "14_osint")
    if which("theHarvester"):
        runner.run("theHarvester",
                   ["theHarvester", "-d", cfg.target, "-b", "all",
                    "-f", str(d / "harvester")], timeout=900)


# ── Phase: report ────────────────────────────────────────────────────────────
def phase_report(cfg: Config, runner: Runner, log: logging.Logger, state: State) -> None:
    d = cfg.outdir
    report_md = d / "REPORT.md"
    report_html = d / "REPORT.html"
    summary = {
        "target": cfg.target,
        "scope": cfg.scope,
        "profile": cfg.profile,
        "started": datetime.now(timezone.utc).isoformat(),
        "subdomains": len(state.subdomains),
        "alive_hosts": len(state.alive_hosts),
        "open_ports": sum(len(v) for v in state.open_ports.values()),
        "hosts_with_ports": len(state.open_ports),
        "urls": len(state.urls),
        "js_files": len(state.js_files),
    }
    (d / "summary.json").write_text(json.dumps(summary, indent=2))

    # Nuclei findings — pull severity breakdown
    nuclei_json = d / "13_vuln" / "nuclei.json"
    severities = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    findings = []
    if nuclei_json.exists():
        for line in _read_lines(nuclei_json):
            try:
                obj = json.loads(line)
                sev = (obj.get("info") or {}).get("severity", "info").lower()
                severities[sev] = severities.get(sev, 0) + 1
                findings.append(obj)
            except Exception:
                continue

    md = [
        f"# ReconX Report — {cfg.target}",
        f"_Generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} • profile=`{cfg.profile}` • scope=`{cfg.scope}`_",
        "",
        "## Summary",
        f"- **Subdomains discovered:** {summary['subdomains']}",
        f"- **Alive HTTP services:** {summary['alive_hosts']}",
        f"- **Open ports:** {summary['open_ports']} across {summary['hosts_with_ports']} hosts",
        f"- **URLs crawled:** {summary['urls']} ({summary['js_files']} JS files)",
        "",
        "## Vulnerability severity breakdown",
        "| Severity | Count |",
        "|----------|-------|",
        *[f"| {s} | {c} |" for s, c in severities.items() if c],
        "",
        "## Top findings (nuclei)",
    ]
    for f in findings[:50]:
        info = f.get("info", {})
        md.append(f"- **[{info.get('severity','?').upper()}]** {info.get('name','?')} "
                  f"— `{f.get('matched-at') or f.get('host','?')}`  "
                  f"({info.get('tags','')})")
    md += [
        "",
        "## Artifacts",
        "Each phase writes to its own subdirectory:",
        "```",
        "01_passive/        – passive subdomain enum",
        "02_dns/            – DNS resolution",
        "03_httpx/          – HTTP probe + tech",
        "04_ports/          – naabu/masscan + nmap",
        "05_fingerprint/    – whatweb / wafw00f",
        "06_crawl/          – katana / gau / waybackurls",
        "07_content/        – feroxbuster / ffuf",
        "08_js/             – subjs / linkfinder / secrets",
        "09_params/         – arjun / paramspider",
        "10_takeover/       – subzy / nuclei takeover",
        "11_screenshots/    – gowitness",
        "12_ssl/            – sslscan / testssl.sh / tlsx",
        "13_vuln/           – nuclei / nikto / wpscan",
        "14_osint/          – theHarvester",
        "_tool_logs/        – raw stdout/stderr of every command",
        "reconx.log         – full run log",
        "```",
        "",
        "## Run metadata",
        f"- Command: `{' '.join(sys.argv)}`",
        f"- Tools executed: {len(runner.results)}",
        f"- Failed/missing: {sum(1 for r in runner.results if not r.ok)}",
    ]
    report_md.write_text("\n".join(md))

    # Minimal HTML wrapper
    html = f"""<!doctype html><html><head><meta charset="utf-8">
<title>ReconX — {cfg.target}</title>
<style>
 body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:900px;margin:2em auto;padding:0 1em;color:#1a1a1a}}
 h1,h2{{border-bottom:1px solid #ddd;padding-bottom:.3em}}
 code,pre{{background:#f5f5f5;padding:.2em .4em;border-radius:3px;font-family:Menlo,Monaco,monospace}}
 pre{{padding:1em;overflow-x:auto}}
 table{{border-collapse:collapse;margin:1em 0}} td,th{{border:1px solid #ddd;padding:.4em .8em}}
 .crit{{color:#b00020;font-weight:bold}} .high{{color:#e65100}}
 .med{{color:#f57f17}} .low{{color:#558b2f}} .info{{color:#0277bd}}
</style></head><body>
<pre>{report_md.read_text().replace('<','&lt;')}</pre>
</body></html>"""
    report_html.write_text(html)

    log.info(f"📄 Report: {report_md}")
    log.info(f"🌐 HTML:   {report_html}")

    # optional notify
    if cfg.notify_provider and which("notify"):
        runner.run("notify",
                   ["notify", "-data", str(report_md), "-bulk", "-provider",
                    cfg.notify_provider], timeout=60)


# ─────────────────────────────────────────────────────────────────────────────
# Authorization gate
# ─────────────────────────────────────────────────────────────────────────────

LEGAL_PROMPT = """
╭─────────────────────── AUTHORIZATION REQUIRED ───────────────────────╮
│ Active reconnaissance generates probes, scans, and traffic that may  │
│ be illegal without explicit written authorization from the system    │
│ owner. By continuing you confirm:                                    │
│                                                                      │
│  • You have written permission to test the target.                   │
│  • You will respect any scope/rate limits in that authorization.     │
│  • You accept responsibility for the consequences of this scan.      │
╰──────────────────────────────────────────────────────────────────────╯
Type 'I AM AUTHORIZED' to proceed: """

def authorization_gate(cfg: Config, log: logging.Logger) -> bool:
    if cfg.skip_auth:
        log.warning("Authorization prompt skipped via --yes (you accept full responsibility)")
        return True
    try:
        answer = input(LEGAL_PROMPT).strip()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer == "I AM AUTHORIZED"


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

ALL_PHASES = [
    "passive", "dns", "httpx", "ports", "fingerprint", "crawl",
    "content", "js", "params", "takeover", "screenshot", "ssl",
    "vuln", "osint", "report",
]

PHASE_FUNCS: Dict[str, Callable] = {
    "passive":     phase_passive,
    "dns":         phase_dns,
    "httpx":       phase_httpx,
    "ports":       phase_ports,
    "fingerprint": phase_fingerprint,
    "crawl":       phase_crawl,
    "content":     phase_content,
    "js":          phase_js,
    "params":      phase_params,
    "takeover":    phase_takeover,
    "screenshot":  phase_screenshot,
    "ssl":         phase_ssl,
    "vuln":        phase_vuln,
    "osint":       phase_osint,
    "report":      phase_report,
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="reconx",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Active recon orchestrator — wraps the modern offensive toolkit.",
        epilog=f"version {VERSION}",
    )
    p.add_argument("-t", "--target", help="Target domain, IP, or CIDR")
    p.add_argument("-o", "--outdir", help="Output directory (default: recon_<target>_<ts>)")
    scope = p.add_mutually_exclusive_group()
    scope.add_argument("--web",  dest="scope", action="store_const", const="web")
    scope.add_argument("--net",  dest="scope", action="store_const", const="network")
    scope.add_argument("--both", dest="scope", action="store_const", const="both")
    p.set_defaults(scope="both")

    intensity = p.add_mutually_exclusive_group()
    intensity.add_argument("--stealth",    dest="profile", action="store_const", const="stealth")
    intensity.add_argument("--normal",     dest="profile", action="store_const", const="normal")
    intensity.add_argument("--aggressive", dest="profile", action="store_const", const="aggressive")
    p.set_defaults(profile="normal")

    p.add_argument("--phases", help=f"Comma-list of phases to run. Default: all. Available: {','.join(ALL_PHASES)}")
    p.add_argument("--skip-phases", help="Comma-list of phases to skip")
    p.add_argument("--wordlist", default=DEFAULT_WORDLISTS["content_medium"],
                   help="Wordlist for content discovery")
    p.add_argument("--nuclei-severity", default="critical,high,medium",
                   help="Comma-list for nuclei (default: critical,high,medium)")
    p.add_argument("--nuclei-tags", help="Extra nuclei tags (e.g. cve,exposure)")
    p.add_argument("--top-ports", type=int, default=1000,
                   help="Top N ports for naabu/nmap (default 1000)")
    p.add_argument("--notify", help="Provider name (slack/discord/telegram) — requires ~/.config/notify/provider-config.yaml")

    p.add_argument("--resume",   action="store_true", help="Skip phases whose output already exists")
    p.add_argument("--dry-run",  action="store_true", help="Print commands without running")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("-y", "--yes",     action="store_true", help="Skip authorization prompt")

    p.add_argument("--list-tools", action="store_true", help="Show tool install status and exit")
    p.add_argument("--version",    action="version", version=f"reconx {VERSION}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not _RICH:
        print(BANNER)
    else:
        console.print(Panel(BANNER.strip("\n"), border_style="cyan"))

    if args.list_tools:
        print_tool_status(); return 0

    if not args.target:
        parser.error("--target is required (use --list-tools without target)")

    # Output dir
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = re.sub(r"[^a-zA-Z0-9._-]", "_", args.target)
    outdir = Path(args.outdir or f"recon_{safe}_{ts}").resolve()
    outdir.mkdir(parents=True, exist_ok=True)

    log = setup_logging(outdir, args.verbose)
    log.info(f"Output: {outdir}")
    log.info(f"Target: {args.target} | scope={args.scope} | profile={args.profile}")

    # Phase selection
    phases = set(ALL_PHASES)
    if args.phases:
        phases = {p.strip() for p in args.phases.split(",") if p.strip()}
        invalid = phases - set(ALL_PHASES)
        if invalid:
            log.error(f"Unknown phases: {invalid}"); return 2
    if args.skip_phases:
        phases -= {p.strip() for p in args.skip_phases.split(",")}
    log.info(f"Phases: {sorted(phases, key=ALL_PHASES.index)}")

    cfg = Config(
        target=args.target.strip(),
        scope=args.scope,
        profile=args.profile,
        phases=phases,
        outdir=outdir,
        wordlist=args.wordlist,
        nuclei_severity=args.nuclei_severity,
        nmap_top_ports=args.top_ports,
        resume=args.resume,
        dry_run=args.dry_run,
        verbose=args.verbose,
        skip_auth=args.yes,
        notify_provider=args.notify,
        extra_nuclei_tags=args.nuclei_tags,
    )

    if not authorization_gate(cfg, log):
        log.error("Authorization not granted — aborting.")
        return 1

    # Tool status
    needed = list(TOOLS.keys())
    status = check_tools(needed)
    missing = [t for t, ok in status.items() if not ok]
    if missing:
        log.warning(f"Missing ({len(missing)}/{len(needed)}): {', '.join(missing[:10])}"
                    f"{'…' if len(missing) > 10 else ''}")
        log.warning("Run with --list-tools to see install commands.")

    runner = Runner(log, outdir, dry_run=args.dry_run)
    state = State()
    if cfg.is_cidr_or_ip:
        state.subdomains.add(cfg.target)

    overall_start = time.time()
    for name in ALL_PHASES:
        if name not in cfg.phases:
            continue
        log.info("")
        log.info(f"════════ PHASE: {name.upper()} ════════")
        try:
            PHASE_FUNCS[name](cfg, runner, log, state)
        except KeyboardInterrupt:
            log.warning("Interrupted by user — running report phase before exit")
            phase_report(cfg, runner, log, state)
            return 130
        except Exception as e:
            log.exception(f"Phase {name} crashed: {e}")

    log.info("")
    log.info(f"✅ Recon complete in {(time.time()-overall_start)/60:.1f} min — see {outdir}/REPORT.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
