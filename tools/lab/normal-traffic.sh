#!/usr/bin/env bash
# Four simulated normal users for the lab recording (#49), each from its own address.
# Normal traffic only. Run it on the normal-users VM, never on the attacker. See README.md.
set -u

VICTIM=192.168.56.102
ATTACKER=192.168.56.101
LAB_USER=testuser
BASE=${BASE-/DVWA} # Where DVWA lives. For the site root: BASE= bash normal-traffic.sh
PAGES=("$BASE/" "$BASE/login.php" "$BASE/index.php" "$BASE/about.php" "$BASE/instructions.php" "$BASE/no-such-page")
SSH=(ssh -n -b 192.168.56.112 -o ConnectTimeout=20 -o ServerAliveInterval=15 -o StrictHostKeyChecking=accept-new)

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*"; }
fail() {
  log "Not started: $*" >&2
  exit 1
}

# The time limit keeps a user from hanging forever when the victim restarts.
fetch() {
  curl -s -o /dev/null --max-time 20 --interface "$1" "http://$VICTIM$2" || log "$1 could not open $2"
}
page() { fetch "$1" "${PAGES[RANDOM % ${#PAGES[@]}]}"; }
has_address() { ip -4 -o addr show | grep -qF " $1/"; }

for tool in ip curl ssh sshpass; do
  command -v "$tool" >/dev/null || fail "$tool is missing. Run: sudo apt install -y sshpass curl"
done
has_address "$ATTACKER" && fail "this is the attacker VM. Use the normal-users VM."
for n in 111 112 113 114; do
  has_address "192.168.56.$n" || fail "this VM has no address 192.168.56.$n. Add the four addresses (README), also after a reboot."
done
status=$(curl -s -o /dev/null --max-time 20 --interface 192.168.56.111 -w '%{http_code}' "http://$VICTIM$BASE/login.php")
[[ $status == 200 ]] || fail "http://$VICTIM$BASE/login.php answered $status instead of 200. Set BASE to where DVWA lives."
"${SSH[@]}" -o BatchMode=yes "$LAB_USER@$VICTIM" true ||
  fail "$LAB_USER can't log in to the victim with a key. Run: ssh-copy-id $LAB_USER@$VICTIM"

# Person 1 (.111): reads a few pages, then takes a long break.
reader() {
  while true; do
    for ((i = RANDOM % 6 + 1; i > 0; i--)); do
      page 192.168.56.111
      sleep $((RANDOM % 20 + 2))
    done
    sleep $((RANDOM % 600 + 60))
  done
}

# Person 2 (.112): an admin who logs in over SSH now and then, and sometimes mistypes the password.
admin() {
  while true; do
    if ((RANDOM % 5 == 0)); then
      sshpass -p wrongpass "${SSH[@]}" -o PubkeyAuthentication=no -o PreferredAuthentications=password \
        -o NumberOfPasswordPrompts=1 "$LAB_USER@$VICTIM" true 2>/dev/null
      sleep 5
    fi
    "${SSH[@]}" -o BatchMode=yes "$LAB_USER@$VICTIM" 'uptime; ls ~' >/dev/null || log "192.168.56.112 could not log in"
    sleep $((RANDOM % 1800 + 300))
  done
}

# Person 3 (.113): a monitoring check every 30 seconds.
monitor() {
  while true; do
    fetch 192.168.56.113 "$BASE/"
    sleep 30
  done
}

# Person 4 (.114): a busy user who sometimes clicks through many pages quickly.
busy() {
  while true; do
    for ((i = RANDOM % 30 + 10; i > 0; i--)); do
      page 192.168.56.114
      sleep 1
    done
    sleep $((RANDOM % 2400 + 600))
  done
}

trap 'kill $(jobs -p) 2>/dev/null; log "Stopped. This is the end time of the four normal rows in notes.csv."' EXIT
trap 'exit 0' INT TERM

log "Started. This is the start time of the four normal rows in notes.csv."
reader &
admin &
monitor &
busy &
wait
