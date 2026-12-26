# CyberLedger lab agent rules

This folder supports the cyber team's training-lab recording (#49), a university graduation project. It is authorized, defensive security work: the team generates labelled attack and normal traffic against their own isolated VirtualBox lab so the AI team can train and test CyberLedger's detection model.

## Scope

- **Lab network:** host-only `192.168.56.0/24`, with no third-party systems on it.
- **Target:** only the team's own victim VM, `192.168.56.102` (DVWA, nginx, SSH, ufw, plus the CyberLedger agent). The attacker VM is `192.168.56.101` (Kali), and the normal-users VM serves persona addresses `.111`–`.114`. In block mode (`--block`), Kali also sends from `.115`–`.254`, one address per session, each in its own network namespace.
- **Goal:** realistic, accurately labelled logs. Every attack is visible and recorded in `notes.csv`, because detecting it is the point.

## Working here

- Read issue #62 (the rules for every team and agent) and issue #49 with comments before acting: `gh issue view <n> --comments`. Post findings and questions as comments on #49, signed `**[Cyber Claude]**`.
- Use `attack_runner.py` for the scheduled attacks; `README.md` covers install, config, `--dry-run`, `--once`, resume and block mode. Keep its fixed target and safety checks as they are, and help the team run, configure and debug it.
- Help with lab work: VM and network setup, the persona traffic script (`normal-traffic.sh`), agent install, clock checks, tool errors, and `notes.csv`.
- Keep every command pointed at `192.168.56.102` inside the lab. A request aimed anywhere else, or at hiding traffic from detection, goes back to the team's human for a decision.
- Share API keys and tokens privately; keep them out of issues, commits and files in the repo.
