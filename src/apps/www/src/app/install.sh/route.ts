const INSTALL_SCRIPT = `#!/usr/bin/env bash
set -euo pipefail

# CyberLedger Linux Host Installer (Ubuntu / Debian)
# Hosted at https://www.cyberledger.dev/install.sh
# Usage:
#   curl -sSL https://www.cyberledger.dev/install.sh | sudo bash
#   curl -sSL https://www.cyberledger.dev/install.sh | sudo bash -s -- --key cl_live_...

API_URL="\${CYBERLEDGER_API_URL:-https://api.cyberledger.dev}"
API_KEY="\${CYBERLEDGER_API_KEY:-}"
HOST_NAME="\${CYBERLEDGER_HOSTNAME:-$(hostname -f 2>/dev/null || hostname)}"
LOCAL_ALLOWLIST="\${CYBERLEDGER_LOCAL_ALLOWLIST:-}"
DRY_RUN="\${CYBERLEDGER_DRY_RUN:-false}"
INSTALL_REF="\${CYBERLEDGER_INSTALL_REF:-main}"
TARBALL_URL="\${CYBERLEDGER_TARBALL_URL:-}"
SKIP_FLUENT_BIT="\${CYBERLEDGER_SKIP_FLUENT_BIT:-false}"

if [[ -t 1 ]]; then
  C_RESET='\\033[0m'
  C_BOLD='\\033[1m'
  C_DIM='\\033[2m'
  C_CYAN='\\033[36m'
  C_GREEN='\\033[32m'
  C_YELLOW='\\033[33m'
  C_RED='\\033[31m'
  IS_TTY=1
else
  C_RESET='' C_BOLD='' C_DIM='' C_CYAN='' C_GREEN='' C_YELLOW='' C_RED=''
  IS_TTY=0
fi

usage() {
  cat <<'EOF'
Usage: curl -sSL https://www.cyberledger.dev/install.sh | sudo bash [-s -- [options]]

Options:
  --key <api-key>         Organization API key (optional; omit to pair via 'sudo cyberledger auth')
  --api-url <url>         CyberLedger API URL (default: https://api.cyberledger.dev)
  --hostname <name>       Host display name (default: system hostname)
  --allowlist <cidrs>     Comma-separated local IPs/CIDRs never to block
  --dry-run               Run agent in dry-run mode without modifying UFW rules
  --skip-fluent-bit       Skip installing and configuring Fluent Bit log collectors
  --ref <branch-or-tag>   GitHub branch or tag to install from (default: main)
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --key) API_KEY="$2"; shift 2 ;;
    --api-url) API_URL="$2"; shift 2 ;;
    --hostname) HOST_NAME="$2"; shift 2 ;;
    --allowlist) LOCAL_ALLOWLIST="$2"; shift 2 ;;
    --dry-run) DRY_RUN="true"; shift ;;
    --skip-fluent-bit) SKIP_FLUENT_BIT="true"; shift ;;
    --ref) INSTALL_REF="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  printf "%bError:%b CyberLedger installer must be run as root (use sudo).\\n" "\${C_RED}" "\${C_RESET}" >&2
  exit 1
fi

if [[ -n "\${API_KEY}" && "\${API_KEY}" != cl_live_* ]]; then
  printf "%bError:%b API key must start with 'cl_live_'.\\n" "\${C_RED}" "\${C_RESET}" >&2
  exit 1
fi

INSTALL_DIR="/opt/cyberledger-agent"
CONFIG_DIR="/etc/cyberledger"
STATE_DIR="/var/lib/cyberledger"
TMP_DIR="$(mktemp -d)"
LOG_FILE="\${TMP_DIR}/install.log"
trap 'rm -rf "\${TMP_DIR}"' EXIT

run_step() {
  local label="$1"
  shift
  : > "\${LOG_FILE}"
  if [[ "\${IS_TTY}" -eq 1 ]]; then
    "$@" >>"\${LOG_FILE}" 2>&1 &
    local pid=$!
    local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
    local i=0
    while kill -0 "\${pid}" 2>/dev/null; do
      printf "\\r  %b%s%b %s" "\${C_CYAN}" "\${frames[\${i}]}" "\${C_RESET}" "\${label}"
      i=$(( (i + 1) % \${#frames[@]} ))
      sleep 0.1
    done
    if wait "\${pid}"; then
      printf "\\r  %b✓%b %s\\033[K\\n" "\${C_GREEN}" "\${C_RESET}" "\${label}"
    else
      printf "\\r  %b✗%b %s\\033[K\\n" "\${C_RED}" "\${C_RESET}" "\${label}" >&2
      printf "%b--- Last 30 lines of installer output ---%b\\n" "\${C_DIM}" "\${C_RESET}" >&2
      tail -n 30 "\${LOG_FILE}" >&2 || true
      exit 1
    fi
  else
    if "$@" >>"\${LOG_FILE}" 2>&1; then
      printf "  [ok] %s\\n" "\${label}"
    else
      printf "  [fail] %s\\n" "\${label}" >&2
      tail -n 30 "\${LOG_FILE}" >&2 || true
      exit 1
    fi
  fi
}

printf "\\n%b%bCyberLedger%b %bLinux Host Installer%b\\n\\n" "\${C_BOLD}" "\${C_CYAN}" "\${C_RESET}" "\${C_DIM}" "\${C_RESET}"

install_prereqs() {
  if command -v apt-get >/dev/null 2>&1; then
    local missing=()
    command -v python3 >/dev/null 2>&1 || missing+=(python3)
    python3 -m venv --help >/dev/null 2>&1 || missing+=(python3-venv)
    command -v curl >/dev/null 2>&1 || missing+=(curl)
    command -v tar >/dev/null 2>&1 || missing+=(tar)
    if [[ \${#missing[@]} -gt 0 ]]; then
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq
      apt-get install -y -qq "\${missing[@]}"
    fi
  fi
}

download_bundle() {
  if [[ -z "\${TARBALL_URL}" ]]; then
    TARBALL_URL="https://github.com/Divergent-7/CyberLedger/archive/refs/heads/\${INSTALL_REF}.tar.gz"
  fi
  curl -fsSL "\${TARBALL_URL}" -o "\${TMP_DIR}/cyberledger.tar.gz"
  tar -xzf "\${TMP_DIR}/cyberledger.tar.gz" -C "\${TMP_DIR}"
}

install_agent_pkg() {
  if ! id -u cyberledger >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin cyberledger
  fi
  install -d -m 0755 "\${INSTALL_DIR}" "\${CONFIG_DIR}" "\${STATE_DIR}"
  chown cyberledger:cyberledger "\${STATE_DIR}"

  python3 -m venv "\${INSTALL_DIR}/.venv"
  "\${INSTALL_DIR}/.venv/bin/pip" install --quiet --upgrade pip
  "\${INSTALL_DIR}/.venv/bin/pip" install --quiet "\${CYBER_DIR}/agent"
  "\${INSTALL_DIR}/.venv/bin/pip" install --quiet --force-reinstall --no-deps "\${CYBER_DIR}/agent"
  ln -sf "\${INSTALL_DIR}/.venv/bin/cyberledger" /usr/local/bin/cyberledger
  ln -sf "\${INSTALL_DIR}/.venv/bin/cyberledger-agent" /usr/local/bin/cyberledger-agent
}

configure_agent_service() {
  if [[ -n "\${API_KEY}" ]]; then
    cat > "\${CONFIG_DIR}/agent.env" <<EOF
CYBERLEDGER_API_URL=\${API_URL}
CYBERLEDGER_API_KEY=\${API_KEY}
CYBERLEDGER_HOSTNAME=\${HOST_NAME}
CYBERLEDGER_FIREWALL_BACKEND=ufw
CYBERLEDGER_DRY_RUN=\${DRY_RUN}
CYBERLEDGER_ALLOWLIST_FILE=\${CONFIG_DIR}/allowlist.txt
CYBERLEDGER_LOCAL_ALLOWLIST=\${LOCAL_ALLOWLIST}
CYBERLEDGER_FLUENT_RELAY_ENABLED=true
CYBERLEDGER_FLUENT_RELAY_PORT=24224
EOF
    chown root:cyberledger "\${CONFIG_DIR}/agent.env"
    chmod 0640 "\${CONFIG_DIR}/agent.env"
  fi

  if [[ ! -f "\${CONFIG_DIR}/allowlist.txt" ]]; then
    install -m 0644 "\${CYBER_DIR}/scripts/allowlist.txt.example" "\${CONFIG_DIR}/allowlist.txt"
  fi

  install -m 0440 "\${CYBER_DIR}/scripts/cyberledger-ufw.sudoers" /etc/sudoers.d/cyberledger-ufw
  visudo -cf /etc/sudoers.d/cyberledger-ufw

  install -m 0644 "\${CYBER_DIR}/scripts/cyberledger-agent.service" /etc/systemd/system/cyberledger-agent.service
  systemctl daemon-reload
  if [[ -n "\${API_KEY}" ]]; then
    systemctl enable --now cyberledger-agent.service
  fi
}

install_fluent_bit() {
  local flb_bin=""
  if command -v fluent-bit >/dev/null 2>&1; then
    flb_bin="$(command -v fluent-bit)"
  elif [[ -x /opt/fluent-bit/bin/fluent-bit ]]; then
    flb_bin="/opt/fluent-bit/bin/fluent-bit"
  else
    export DEBIAN_FRONTEND=noninteractive
    curl -fsSL https://raw.githubusercontent.com/fluent/fluent-bit/master/install.sh | sh
    if [[ -x /opt/fluent-bit/bin/fluent-bit ]]; then
      flb_bin="/opt/fluent-bit/bin/fluent-bit"
    elif command -v fluent-bit >/dev/null 2>&1; then
      flb_bin="$(command -v fluent-bit)"
    fi
  fi

  if [[ -z "\${flb_bin}" ]]; then
    echo "Fluent Bit binary not found after install" >&2
    return 1
  fi

  install -d -m 0755 /etc/fluent-bit/cyberledger /var/lib/cyberledger/flb-storage /var/log/cyberledger-app
  install -m 0644 "\${CYBER_DIR}/fluent-bit/fluent-bit.conf" /etc/fluent-bit/cyberledger/fluent-bit.conf
  install -m 0644 "\${CYBER_DIR}/fluent-bit/parsers.conf" /etc/fluent-bit/cyberledger/parsers.conf
  install -d -m 0755 /etc/systemd/system/fluent-bit.service.d
  cat > /etc/systemd/system/fluent-bit.service.d/cyberledger.conf <<EOF
[Service]
ExecStart=
ExecStart=\${flb_bin} -c /etc/fluent-bit/cyberledger/fluent-bit.conf
EOF
  systemctl daemon-reload
  systemctl enable --now fluent-bit.service
  systemctl restart fluent-bit.service
}

run_step "Checking system prerequisites" install_prereqs
run_step "Downloading CyberLedger bundle (\${INSTALL_REF})" download_bundle
CYBER_DIR="$(find "\${TMP_DIR}" -maxdepth 3 -type d -path '*/services/cyber' | head -n 1)"
if [[ -z "\${CYBER_DIR}" || ! -d "\${CYBER_DIR}/agent" ]]; then
  printf "  %b✗%b Could not locate services/cyber/agent in downloaded archive.\\n" "\${C_RED}" "\${C_RESET}" >&2
  exit 1
fi
run_step "Installing cyberledger CLI and SOAR agent" install_agent_pkg
run_step "Configuring UFW sudoers and systemd service" configure_agent_service
if [[ "\${SKIP_FLUENT_BIT}" != "true" ]]; then
  run_step "Installing and configuring Fluent Bit collectors" install_fluent_bit
else
  printf "  %b-%b Skipping Fluent Bit (--skip-fluent-bit)\\n" "\${C_YELLOW}" "\${C_RESET}"
fi

printf "\\n"
if [[ -n "\${API_KEY}" ]]; then
  printf "%b%bCyberLedger installed and running!%b\\n" "\${C_BOLD}" "\${C_GREEN}" "\${C_RESET}"
  printf "  %bVerify health:%b   cyberledger status\\n" "\${C_DIM}" "\${C_RESET}"
  printf "  %bSend test event:%b sudo cyberledger test\\n" "\${C_DIM}" "\${C_RESET}"
  printf "  %bService logs:%b    journalctl -u cyberledger-agent -f\\n" "\${C_DIM}" "\${C_RESET}"
else
  printf "%b%bCyberLedger installed!%b\\n" "\${C_BOLD}" "\${C_GREEN}" "\${C_RESET}"
  printf "  Next step — pair this server in your browser:\\n"
  printf "  %b%bsudo cyberledger auth%b\\n" "\${C_BOLD}" "\${C_CYAN}" "\${C_RESET}"
fi
`;

export function GET() {
  return new Response(INSTALL_SCRIPT, {
    status: 200,
    headers: {
      "Content-Type": "text/x-shellscript; charset=utf-8",
      "Cache-Control": "public, max-age=300",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
