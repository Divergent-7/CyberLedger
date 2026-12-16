#!/usr/bin/env bash
set -euo pipefail

# CyberLedger Linux Host Installer (Ubuntu / Debian)
# Hosted at https://www.cyberledger.dev/install.sh
# Usage:
#   curl -sSL https://www.cyberledger.dev/install.sh | sudo bash

PACKAGE_SPEC="${CYBERLEDGER_PACKAGE_SPEC:-cyberledger-agent}"
SKIP_FLUENT_BIT="${CYBERLEDGER_SKIP_FLUENT_BIT:-false}"

if [[ -t 1 ]]; then
  C_RESET='\033[0m'
  C_BOLD='\033[1m'
  C_DIM='\033[2m'
  C_CYAN='\033[36m'
  C_GREEN='\033[32m'
  C_YELLOW='\033[33m'
  C_RED='\033[31m'
  IS_TTY=1
else
  C_RESET='' C_BOLD='' C_DIM='' C_CYAN='' C_GREEN='' C_YELLOW='' C_RED=''
  IS_TTY=0
fi

if [[ $EUID -ne 0 ]]; then
  printf "%bError:%b CyberLedger installer must be run as root (use sudo).\n" "${C_RED}" "${C_RESET}" >&2
  exit 1
fi

INSTALL_DIR="/opt/cyberledger-agent"
TMP_DIR="$(mktemp -d)"
LOG_FILE="${TMP_DIR}/install.log"
trap 'rm -rf "${TMP_DIR}"' EXIT

run_step() {
  local label="$1"
  shift
  : > "${LOG_FILE}"
  if [[ "${IS_TTY}" -eq 1 ]]; then
    "$@" >>"${LOG_FILE}" 2>&1 &
    local pid=$!
    local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
    local i=0
    while kill -0 "${pid}" 2>/dev/null; do
      printf "\r  %b%s%b %s" "${C_CYAN}" "${frames[${i}]}" "${C_RESET}" "${label}"
      i=$(( (i + 1) % ${#frames[@]} ))
      sleep 0.1
    done
    if wait "${pid}"; then
      printf "\r  %b✓%b %s\033[K\n" "${C_GREEN}" "${C_RESET}" "${label}"
    else
      printf "\r  %b✗%b %s\033[K\n" "${C_RED}" "${C_RESET}" "${label}" >&2
      printf "%b--- Last 30 lines of installer output ---%b\n" "${C_DIM}" "${C_RESET}" >&2
      tail -n 30 "${LOG_FILE}" >&2 || true
      exit 1
    fi
  else
    if "$@" >>"${LOG_FILE}" 2>&1; then
      printf "  [ok] %s\n" "${label}"
    else
      printf "  [fail] %s\n" "${label}" >&2
      tail -n 30 "${LOG_FILE}" >&2 || true
      exit 1
    fi
  fi
}

printf "\n%b%bCyberLedger%b %bLinux Host Installer%b\n\n" "${C_BOLD}" "${C_CYAN}" "${C_RESET}" "${C_DIM}" "${C_RESET}"

install_prereqs() {
  if ! command -v curl >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq curl ca-certificates
  fi
}

ensure_uv() {
  if command -v uv >/dev/null 2>&1; then
    return 0
  fi
  if [[ -x /usr/local/bin/uv || -x /root/.local/bin/uv ]]; then
    return 0
  fi
  curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR="/usr/local/bin" sh
}

resolve_uv() {
  if command -v uv >/dev/null 2>&1; then
    command -v uv
  elif [[ -x /usr/local/bin/uv ]]; then
    echo "/usr/local/bin/uv"
  elif [[ -x /root/.local/bin/uv ]]; then
    echo "/root/.local/bin/uv"
  else
    echo "uv binary not found after install" >&2
    return 1
  fi
}

install_agent_pkg() {
  local uv_bin
  uv_bin="$(resolve_uv)"
  install -d -m 0755 "${INSTALL_DIR}"
  "${uv_bin}" venv --allow-existing --python ">=3.11" "${INSTALL_DIR}/.venv"
  "${uv_bin}" pip install --python "${INSTALL_DIR}/.venv/bin/python" --upgrade "${PACKAGE_SPEC}"
  ln -sf "${INSTALL_DIR}/.venv/bin/cyberledger" /usr/local/bin/cyberledger
  ln -sf "${INSTALL_DIR}/.venv/bin/cyberledger-agent" /usr/local/bin/cyberledger-agent
}

run_host_setup() {
  local args=()
  if [[ "${SKIP_FLUENT_BIT}" == "true" ]]; then
    args+=(--skip-fluent-bit)
  fi
  /usr/local/bin/cyberledger setup "${args[@]}"
}

run_step "Checking system prerequisites" install_prereqs
run_step "Ensuring uv is installed" ensure_uv
run_step "Installing cyberledger-agent from PyPI" install_agent_pkg
run_step "Configuring host service and log collectors" run_host_setup

printf "\n%b%bCyberLedger installed!%b\n" "${C_BOLD}" "${C_GREEN}" "${C_RESET}"
printf "  Next step — pair this server in your browser:\n"
printf "  %b%bsudo cyberledger auth%b\n" "${C_BOLD}" "${C_CYAN}" "${C_RESET}"
