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
  echo "Error: CyberLedger installer must be run as root (use sudo)." >&2
  exit 1
fi

if [[ -n "\${API_KEY}" && "\${API_KEY}" != cl_live_* ]]; then
  echo "Error: API key must start with 'cl_live_'." >&2
  exit 1
fi

INSTALL_DIR="/opt/cyberledger-agent"
CONFIG_DIR="/etc/cyberledger"
STATE_DIR="/var/lib/cyberledger"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "\${TMP_DIR}"' EXIT

echo "[1/6] Checking system prerequisites..."
if command -v apt-get >/dev/null 2>&1; then
  MISSING_PKGS=()
  command -v python3 >/dev/null 2>&1 || MISSING_PKGS+=(python3)
  python3 -m venv --help >/dev/null 2>&1 || MISSING_PKGS+=(python3-venv)
  command -v curl >/dev/null 2>&1 || MISSING_PKGS+=(curl)
  command -v tar >/dev/null 2>&1 || MISSING_PKGS+=(tar)
  if [[ \${#MISSING_PKGS[@]} -gt 0 ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq "\${MISSING_PKGS[@]}"
  fi
fi

echo "[2/6] Downloading CyberLedger agent bundle (ref: \${INSTALL_REF})..."
if [[ -z "\${TARBALL_URL}" ]]; then
  TARBALL_URL="https://github.com/Divergent-7/CyberLedger/archive/refs/heads/\${INSTALL_REF}.tar.gz"
fi
curl -fsSL "\${TARBALL_URL}" -o "\${TMP_DIR}/cyberledger.tar.gz"
tar -xzf "\${TMP_DIR}/cyberledger.tar.gz" -C "\${TMP_DIR}"
CYBER_DIR="$(find "\${TMP_DIR}" -maxdepth 3 -type d -path '*/services/cyber' | head -n 1)"
if [[ -z "\${CYBER_DIR}" || ! -d "\${CYBER_DIR}/agent" ]]; then
  echo "Error: Could not locate services/cyber/agent in downloaded archive." >&2
  exit 1
fi

echo "[3/6] Ensuring system user 'cyberledger' exists..."
if ! id -u cyberledger >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin cyberledger
fi

echo "[4/6] Installing cyberledger CLI and SOAR agent into \${INSTALL_DIR}..."
install -d -m 0755 "\${INSTALL_DIR}" "\${CONFIG_DIR}" "\${STATE_DIR}"
chown cyberledger:cyberledger "\${STATE_DIR}"

python3 -m venv "\${INSTALL_DIR}/.venv"
"\${INSTALL_DIR}/.venv/bin/pip" install --quiet --upgrade pip
"\${INSTALL_DIR}/.venv/bin/pip" install --quiet "\${CYBER_DIR}/agent"
"\${INSTALL_DIR}/.venv/bin/pip" install --quiet --force-reinstall --no-deps "\${CYBER_DIR}/agent"
ln -sf "\${INSTALL_DIR}/.venv/bin/cyberledger" /usr/local/bin/cyberledger
ln -sf "\${INSTALL_DIR}/.venv/bin/cyberledger-agent" /usr/local/bin/cyberledger-agent

echo "[5/6] Writing configuration, allowlist, and least-privilege UFW sudoers policy..."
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
visudo -cf /etc/sudoers.d/cyberledger-ufw >/dev/null

echo "[6/7] Installing cyberledger-agent.service..."
install -m 0644 "\${CYBER_DIR}/scripts/cyberledger-agent.service" /etc/systemd/system/cyberledger-agent.service
systemctl daemon-reload
if [[ -n "\${API_KEY}" ]]; then
  systemctl enable --now cyberledger-agent.service
fi

if [[ "\${SKIP_FLUENT_BIT}" != "true" ]]; then
  echo "[7/7] Installing and configuring Fluent Bit 4-layer log collectors..."
  FLB_BIN=""
  if command -v fluent-bit >/dev/null 2>&1; then
    FLB_BIN="$(command -v fluent-bit)"
  elif [[ -x /opt/fluent-bit/bin/fluent-bit ]]; then
    FLB_BIN="/opt/fluent-bit/bin/fluent-bit"
  else
    curl -fsSL https://raw.githubusercontent.com/fluent/fluent-bit/master/install.sh | sh
    if [[ -x /opt/fluent-bit/bin/fluent-bit ]]; then
      FLB_BIN="/opt/fluent-bit/bin/fluent-bit"
    elif command -v fluent-bit >/dev/null 2>&1; then
      FLB_BIN="$(command -v fluent-bit)"
    fi
  fi

  if [[ -n "\${FLB_BIN}" ]]; then
    install -d -m 0755 /etc/fluent-bit/cyberledger /var/lib/cyberledger/flb-storage /var/log/cyberledger-app
    install -m 0644 "\${CYBER_DIR}/fluent-bit/fluent-bit.conf" /etc/fluent-bit/cyberledger/fluent-bit.conf
    install -m 0644 "\${CYBER_DIR}/fluent-bit/parsers.conf" /etc/fluent-bit/cyberledger/parsers.conf
    install -d -m 0755 /etc/systemd/system/fluent-bit.service.d
    cat > /etc/systemd/system/fluent-bit.service.d/cyberledger.conf <<EOF
[Service]
ExecStart=
ExecStart=\${FLB_BIN} -c /etc/fluent-bit/cyberledger/fluent-bit.conf
EOF
    systemctl daemon-reload
    systemctl enable --now fluent-bit.service
    systemctl restart fluent-bit.service
  else
    echo "Warning: Fluent Bit binary not found after install; skipping collector service." >&2
  fi
else
  echo "[7/7] Skipping Fluent Bit installation (--skip-fluent-bit)."
fi

echo ""
if [[ -n "\${API_KEY}" ]]; then
  echo "CyberLedger installed and running!"
  echo "  Verify health:   cyberledger status"
  echo "  Send test event: sudo cyberledger test"
  echo "  Service logs:    journalctl -u cyberledger-agent -f"
else
  echo "CyberLedger installed!"
  echo "Next step: pair this server in your browser:"
  echo "  sudo cyberledger auth"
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
