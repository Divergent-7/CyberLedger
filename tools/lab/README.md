# Lab attack runner

Runs the five lab attack types against the team's own victim VM
(`192.168.56.102`) for the CyberLedger training-lab recording. Each finished
session appends one row to `notes.csv` using the attacker VM's local clock.

The target address is fixed in `attack_runner.py`. It is never read from
arguments, environment variables or the config file. Before every session the
runner refuses to run unless:

1. this machine has an IPv4 address in `192.168.56.0/24`;
2. `ip route get 192.168.56.102` leaves through that host-only interface
   without a gateway and not through the default-route interface;
3. `192.168.56.102` answers on TCP 22 or 80 over that lab address.

Only run this on the attacker VM (`192.168.56.101`) inside the isolated lab
network.

## Install (Kali attacker VM)

Python 3.10+ is enough; no pip packages are needed for the runner itself.

```bash
sudo apt update
sudo apt install -y python3 nmap hydra sqlmap gobuster ffuf dirb nikto wordlists
# Kali ships rockyou gzipped; the runner expects the plain file:
sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz 2>/dev/null || true
```

Run the runner with `sudo` if you want SYN scans (`nmap -sS`), which need root. Without root it automatically uses `-sT` and `-sV` instead.

If a safety check fails during a multi-day run (for example, the victim VM is rebooting), the runner runs nothing, logs a warning, and tries again 5 minutes later. It doesn't exit. A failure at startup still exits straight away.

Each `web_scan` picks one of the installed scanners (`gobuster`, `ffuf`,
or less often `nikto`). The first two scan with a random 500 to 3,000 paths
sampled from one of `web.wordlists` into the session folder, sometimes with file
extensions or a browser User-Agent. Default wordlists:

- SSH: `/usr/share/wordlists/rockyou.txt`
- web scan: `dirb/common.txt`, `dirb/big.txt`, `dirb/small.txt`,
  `dirbuster/directory-list-2.3-small.txt` and `wfuzz/general/common.txt`, all
  under `/usr/share/wordlists`. Missing ones are skipped. The `dirb` package is
  installed only for its wordlists; the scanner itself crashes on Kali.

The runner fails early with a clear message if a tool or wordlist is missing.

## Configure

```bash
cd tools/lab
cp config.example.json config.json
nano config.json
```

Set at least:

- `end_time`: when the run must stop, in VM local time as `"YYYY-MM-DD HH:MM"`.
  `null` runs until Ctrl+C. If the time is already past, the runner exits with
  an error and runs nothing.
- `dvwa.base_path` (the real DVWA path, e.g. `/DVWA`, or `/` for the site root), `dvwa.username`,
  `dvwa.password`.
- `ssh.usernames`, `ssh.valid_password` (the known `testuser` lab password),
  `ssh.wordlist`.
- `web.wordlists`. An older `web.gobuster_wordlist` still works and is added
  to the list.
- `output.*` paths if you want them somewhere else; relative paths resolve
  against `config.json`'s folder.

Wrong hosts (`target`, `host`, etc.) are rejected. `dvwa.base_path` is only a
path; it cannot contain a hostname or query string.

## Run

Check the plan first (prints every scheduled start, label and command, runs
nothing, writes nothing):

```bash
python3 attack_runner.py --config config.json --dry-run
```

Practice one session now (still runs the safety checks and writes the row):

```bash
python3 attack_runner.py --config config.json --once port_scan
```

Add `--slow` to run the slow version of `port_scan`, `brute_force`,
`sql_injection` or `web_scan` (about 5 to 12 minutes):

```bash
python3 attack_runner.py --config config.json --once port_scan --slow
```

Start the 3-day run:

```bash
nohup python3 attack_runner.py --config config.json \
  >> runner.out 2>&1 &
echo $! > runner.pid
```

Or run it in a terminal so Ctrl+C stops it cleanly. On Ctrl+C/SIGTERM the
runner kills the current tool, still appends that session's `notes.csv` row
marked `stopped early`, then exits.

## Schedule rules

- Every label (`port_scan`, `brute_force`, `slow_brute_force`, `sql_injection`,
  `web_scan`) runs twice per calendar day in the VM's local timezone.
- At least 65 minutes between the end of one session and the start of the
  next; gaps and label order are random, and speeds/wordlist sizes vary.
- `port_scan`, `brute_force`, `sql_injection` and `web_scan` run fast the first
  time each day and slowly the second time, so every attack leaves enough rows
  in the training table. A fast run takes seconds to a few minutes. A slow run
  takes about 5 to 12 minutes, and its `notes` start with `slow run`:

  | Label           | Slow version                                                                                |
  | --------------- | ------------------------------------------------------------------------------------------- |
  | `port_scan`     | nmap on ports 1-1024, one probe every 0.3-0.7 s (`--scan-delay`)                            |
  | `brute_force`   | hydra `-t 1 -W 2` or `-W 3`, with about 100-180 passwords                                   |
  | `sql_injection` | sqlmap `--threads=1 --delay=3` to `5`                                                       |
  | `web_scan`      | one thread, 1,500-3,000 requests over 5-8 minutes (`--delay`, `-p`, `-z`; nikto `-Pause 1`) |

- `slow_brute_force` is hydra `-t 1 -W 60` with 30 passwords (about 30
  minutes).
- About half the `brute_force` runs try several of `ssh.usernames` instead of
  one, with fewer passwords each, so the run makes about as many attempts.
- Some `brute_force` runs append the configured known password at the end of
  the password list so the run ends with a success (`notes` says
  `password found: <user>`).

## Stop, resume and check

Stop:

```bash
kill "$(cat runner.pid)"     # sends SIGTERM; same clean shutdown as Ctrl+C
```

Check progress:

```bash
python3 - <<'PY'
import json
state = json.load(open("state.json"))
for day, counts in sorted(state["days"].items()):
    print(day, counts)
print("last end:", state.get("last_end"), "sessions:", state.get("sessions_recorded"))
PY
tail -n 20 notes.csv
tail -n 5 sessions.jsonl
```

Resume after a stop or reboot: run the exact same start command again. State
in `state.json` keeps the per-day counts, the last end time (so the 65-minute
gap still holds) and the session counter. Do not delete `state.json` during
the 3-day recording.

## Outputs

- `notes.csv`: columns exactly
  `start,end,from_ip,label,tool_and_command,notes`; times are
  `YYYY-MM-DD HH:MM:SS` local. A row is appended only after the session ends,
  then flushed and fsynced.
- `sessions.jsonl`: one JSON object per session with full argv, exact
  start/end times to the second, exit code, status, notes and log path.
- `state.json`: resume state.
- `session_logs/<timestamp>-<label>/`: each tool's raw output and any
  generated password list (audit only).

If the safety guard fails, nothing is run and the exit code is non-zero; fix
the host-only network or start the victim VM and try again.

## Block mode

Block mode records a whole training or test set in one sitting. The train and
test blocks together record 100 attack sessions in about 4 hours, instead of 10
sessions a day. Run it on the
Kali VM. Don't run `normal-traffic.sh` during a block. That script belongs to
the daily mode, and block mode plays its own normal users.

In a block:

- Every session sends from its own address in `block.address_pool` (default
  `192.168.56.115` to `192.168.56.254`). Each address lives in its own network
  namespace, `cl-N`, on an ipvlan link of the lab card. The namespace has no
  default route, so it reaches only `192.168.56.0/24`.
- Before a session runs, the three safety checks run inside its namespace and
  must report its planned address. If a check fails, the session runs nothing
  and writes no row. Inside a namespace, the reachability check is one ping,
  not a TCP connection: sshd logs every connection to port 22, so the old check
  gave every address an SSH line, and the rules scored a second layer for
  visitors who only browsed. The victim must answer ping, which ufw allows by
  default.
- Attacks run in parallel lanes. At most 1 `port_scan`, 4 `slow_brute_force`,
  1 `brute_force`, 1 `sql_injection` and 1 `web_scan` run at the same time.
  After a scan, its lane waits 200 seconds more, in case the victim still has
  ufw's default log limit, which every address shares (see
  [Victim firewall](#victim-firewall-once-per-victim)). `brute_force` uses at most 4 hydra threads.
- Paced attacks run fast 40% of the time. Every second attack of a label first
  browses DVWA for at least 10 to 60 minutes, and keeps browsing until its lane
  is free. Browsing doesn't hold the lane. That browsing gets its own `normal`
  row, which ends when the attack starts.
- Normal users browse DVWA until 10 minutes after the last attack ends. Each
  user has an address and habits of their own: think time (5 to 60 seconds on
  average), page count, old links that 404 (at most 5% of clicks), and HTTPS
  tries. 40% of them also log in over SSH as
  `testuser`, sometimes after a few mistyped passwords.

| Block   | Attacks per label | Normal users | Addresses |
| ------- | ----------------- | ------------ | --------- |
| `train` | 12                | 16           | 76        |
| `test`  | 8                 | 12           | 52        |

A block uses never-used addresses first. It uses an address again only 70
minutes after that address's last session: `lab export` labels an attack's
address until an hour after the attack ends, and the backend's per-IP profile
looks back up to 65 minutes. The address isn't a model input, so reusing one
doesn't mix the train and test sets. `state.json` stores each address's last
use under `address_last_end_epoch`. If the pool has too few free addresses, the
block stops before it runs anything and says how many are missing. The `block`
section of `config.example.json` holds the sizes, the pool and the timings.

Prepare Kali once:

```bash
sudo apt install -y sshpass iputils-ping
```

Then set `ssh.valid_password` in `config.json`. The normal users log in as
`testuser` with it.

VirtualBox's host-only DHCP hands out `.101` to `.254` by default, which
overlaps the pool. Give the VMs fixed addresses, or narrow the DHCP range in
VirtualBox's Host Network Manager, so no VM takes a pool address during a
block. Only one block runs at a time: a second one refuses to start while
`state.json.lock` is held.

Record the two blocks:

1. Print the plan. It lists the label, pace, address, browse time and command
   of every session, plus the habits of every normal user, and runs nothing:

   ```bash
   python3 attack_runner.py --config config.json --block train --dry-run
   ```

2. Run the train block as root, because namespaces and `nmap -sS` need root:

   ```bash
   sudo python3 attack_runner.py --config config.json --block train
   ```

3. Export it with `cyberledger-cli lab export --notes notes.csv` (see
   `apps/cli/README.md`), and check that every session in `notes.csv` has rows.
4. Run `--block test` the same way, then export it.

The train block takes about 2.5 hours and the test block about 1.5 hours.
`slow_brute_force` sets the pace: each session took about 45 minutes in the
Lab 1 check, because sshd drops idle logins after 120 seconds. Its timeout is
60 minutes.

Ctrl+C or SIGTERM stops the whole block. The runner kills every tool, writes
the attack rows marked `stopped early`, ends the normal rows at the stop time,
and deletes every namespace. A block also deletes leftover `cl-*` namespaces
when it starts. Its session folders are `session_logs/<timestamp>-<label>-<address>/`.

### Victim firewall (once per victim)

ufw logs at most 10 blocked tries, then 3 a minute, and every address shares
that limit. In the Lab 1 check, the port scans used it up, so only 2 of 8 HTTPS
tries from normal users made a `[UFW BLOCK]` line. Give each address its own
limit, with the same numbers, so ufw still behaves like the default when only
one attacker is scanning.

On the victim, open `/etc/ufw/after.rules` with sudo and add these lines just
above the `COMMIT` line of the first (`*filter`) block. Don't add them to `after6.rules`.

```text
# CyberLedger lab: log blocked TCP tries with a limit per source address
-A ufw-after-input -p tcp --syn -m hashlimit --hashlimit-upto 3/min --hashlimit-burst 10 --hashlimit-mode srcip --hashlimit-htable-expire 600000 --hashlimit-name cl_block_log -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-after-input -p tcp --syn -j ufw-skip-to-policy-input
```

The packets that reach these lines are the ones ufw is about to block. The first
line logs them with the usual prefix, so the agent reads them like any other ufw
line. The second line applies ufw's default policy and skips ufw's own
shared-limit log line, so nothing is logged twice. Other traffic, such as UDP,
keeps the default logging.

```bash
sudo ufw reload
sudo iptables -S ufw-after-input | grep cl_block_log   # prints the LOG line
sudo ufw status verbose                                # Logging: on (low)
```

### Lab check before the first block (45 minutes)

1. Block-mode source addresses show up in the victim's nginx, SSH and ufw logs.
   A normal user who only browses has no line in `/var/log/auth.log`.
2. Every normal user's HTTPS try makes a ufw line, even while a port scan runs.
3. Every port scan logs at least 10 ufw lines.
4. An admin login still succeeds with all SSH lanes running.
5. 20 minutes with every lane busy: memory, CPU, and ingest delay under 60 s.
6. `lab export` gives rows for every session and no overlaps.

## Normal traffic (normal-users VM)

`normal-traffic.sh` plays four normal users against the victim, each from its
own address. Run it on the normal-users VM (Ubuntu), never on the attacker.

| Address          | Person                                                                                             |
| ---------------- | -------------------------------------------------------------------------------------------------- |
| `192.168.56.111` | reads 3 to 15 pages, sometimes fills in a form, then takes a long break                            |
| `192.168.56.112` | admin who logs in over SSH, sometimes mistyping the password or user name, then checks the website |
| `192.168.56.113` | monitoring check every 30 seconds, plus the login page and HTTPS every 5 minutes                   |
| `192.168.56.114` | busy user who clicks through 10 to 50 pages quickly                                                |

The users also do what real people do now and then: open an old link that no longer exists (404),
send a form with its own query string, and try HTTPS first. The victim has no HTTPS, so ufw blocks
that and logs a few `[UFW BLOCK]` lines from `.111`, `.113` or `.114`.

Prepare the VM once. It needs internet for this (a NAT adapter next to the Host-only one):

```bash
sudo apt update && sudo apt install -y sshpass curl
ssh-keygen -t ed25519 -N ""              # skip if you already have a key
ssh-copy-id testuser@192.168.56.102      # asks for the victim's password once
curl -fsSLO https://raw.githubusercontent.com/Divergent-7/CyberLedger/main/tools/lab/normal-traffic.sh
```

Add the four addresses. **Run this again after every reboot.** Replace `enp0s8`
with the lab card, which is the one with a `192.168.56.x` address in
`ip -br addr`:

```bash
for a in 111 112 113 114; do sudo ip addr add 192.168.56.$a/24 dev enp0s8; done
```

Start it without `sudo`, because it uses your own SSH key:

```bash
nohup bash normal-traffic.sh >> normal-traffic.log 2>&1 &
echo $! > normal-traffic.pid
cat normal-traffic.log                   # "Started", or the reason it did not start
```

If DVWA is not at `/DVWA`, set its path: `BASE=/dvwa nohup bash ...`, or
`BASE= nohup bash ...` for the site root.

Within a few minutes the victim's `/var/log/nginx/access.log` must show `.111`,
`.113` and `.114`, and `/var/log/auth.log` must show `.112`. Within 5 minutes,
`/var/log/ufw.log` shows `.113`, unless ufw allows port 443. The log also lists
every page or login that failed. Keep the VM from sleeping.

Stop it with `kill "$(cat normal-traffic.pid)"`. The log then has the start and
end times for the four `normal` rows in `notes.csv`. While it runs, use the
upload time as their end (#49 has an example).
