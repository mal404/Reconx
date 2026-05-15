#!/usr/bin/env bash
# install_tools.sh — one-shot installer for ReconX dependencies
# Tested on Kali Rolling and Ubuntu 22.04/24.04. Requires sudo.
set -euo pipefail

GREEN=$'\e[32m'; YELLOW=$'\e[33m'; RED=$'\e[31m'; RESET=$'\e[0m'
log()  { echo "${GREEN}[+]${RESET} $*"; }
warn() { echo "${YELLOW}[!]${RESET} $*"; }
err()  { echo "${RED}[-]${RESET} $*" >&2; }

if [[ $EUID -ne 0 ]]; then
  warn "Re-running with sudo for apt installs..."
  exec sudo -E "$0" "$@"
fi

REAL_USER="${SUDO_USER:-$USER}"
USER_HOME="$(getent passwd "$REAL_USER" | cut -d: -f6)"
GO_BIN="$USER_HOME/go/bin"

log "Installing apt packages"
apt update
apt install -y \
  golang-go python3-pip pipx git curl jq wget cargo \
  nmap masscan amass nikto whatweb wafw00f sslscan testssl.sh \
  gobuster dirsearch theharvester wpscan

# Ensure ~/go/bin is on PATH for the invoking user
if ! grep -q 'go/bin' "$USER_HOME/.bashrc" 2>/dev/null; then
  echo 'export PATH="$PATH:$HOME/go/bin:$HOME/.cargo/bin:$HOME/.local/bin"' >> "$USER_HOME/.bashrc"
fi

run_user() { sudo -u "$REAL_USER" -H bash -lc "$1"; }

log "Installing Go-based tools (ProjectDiscovery + friends)"
GO_TOOLS=(
  "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  "github.com/projectdiscovery/httpx/cmd/httpx@latest"
  "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
  "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  "github.com/projectdiscovery/katana/cmd/katana@latest"
  "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
  "github.com/projectdiscovery/tlsx/cmd/tlsx@latest"
  "github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest"
  "github.com/projectdiscovery/notify/cmd/notify@latest"
  "github.com/projectdiscovery/chaos-client/cmd/chaos@latest"
  "github.com/tomnomnom/assetfinder@latest"
  "github.com/tomnomnom/waybackurls@latest"
  "github.com/lc/gau/v2/cmd/gau@latest"
  "github.com/lc/subjs@latest"
  "github.com/hakluke/hakrawler@latest"
  "github.com/jaeles-project/gospider@latest"
  "github.com/sensepost/gowitness@latest"
  "github.com/PentestPad/subzy@latest"
  "github.com/ffuf/ffuf/v2@latest"
)
for pkg in "${GO_TOOLS[@]}"; do
  log "  go install $pkg"
  run_user "go install -v $pkg" || warn "    failed: $pkg"
done

log "Installing Rust tools"
run_user "cargo install --locked feroxbuster rustscan x8" || warn "cargo install failed (non-fatal)"

log "Installing Python tools via pipx"
run_user "pipx install arjun" || true
run_user "pipx install trufflehog3" || true
run_user "pipx install git+https://github.com/m4ll0k/SecretFinder.git" || true
run_user "pipx install git+https://github.com/GerbenJavado/LinkFinder.git" || true
run_user "pipx install git+https://github.com/devanshbatham/ParamSpider.git" || true

log "Updating nuclei templates"
run_user "$GO_BIN/nuclei -update-templates" || warn "nuclei template update failed"

if [[ ! -d /usr/share/seclists ]]; then
  log "Cloning SecLists to /usr/share/seclists (large, ~600MB)"
  git clone --depth 1 https://github.com/danielmiessler/SecLists /usr/share/seclists
else
  log "SecLists already present"
fi

log "Optional: pip install rich (nicer CLI output)"
run_user "python3 -m pip install --user rich" || true

cat <<EOF

${GREEN}✓ Done.${RESET}
Open a new shell (or 'source ~/.bashrc') so PATH picks up:
  ~/go/bin   ~/.cargo/bin   ~/.local/bin

Verify with:
  python3 reconx.py --list-tools

For chaos-client, export your API key:
  export CHAOS_KEY=your_key_here

For notify (Slack/Discord/Telegram), create:
  ~/.config/notify/provider-config.yaml
EOF
