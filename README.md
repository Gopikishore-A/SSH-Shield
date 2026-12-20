# 🛡️ SSH Shield

Real-time SSH brute-force detection and auto-blocking, with a live web dashboard.

- Tails `/var/log/auth.log`, parses failed / accepted / invalid-user events into SQLite
- **Auto-block:** 4 failed logins from one IP within 60 s → `iptables` REJECT for 300 s, then auto-unblock
- Tracks fail2ban bans/unbans (`/var/log/fail2ban.log`) alongside its own blocks
- Flask dashboard: live feed, stats, blocked-IP table (refreshes every 2 s)

## Architecture
```
auth.log ──tail -F──▶ monitor.py ──▶ SQLite (data/attacks.db) ◀── app.py (Flask) ◀── browser
                        │  └─ threshold hit ─▶ iptables -I INPUT ... REJECT (expires after BLOCK_TIME)
fail2ban.log ───────────┘
```

## Setup
```bash
git clone <your-repo-url> ssh-shield && cd ssh-shield
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
./start.sh            # dashboard: http://127.0.0.1:5000
```

Requirements (Debian/Ubuntu):
- Read access to the logs: `sudo usermod -aG adm $USER` (re-login), or run the monitor with sudo.
  If `/var/log/auth.log` is missing: `sudo apt install rsyslog`.
- Blocking needs root, or passwordless sudo for iptables only:
  `echo "$USER ALL=(root) NOPASSWD: /usr/sbin/iptables" | sudo tee /etc/sudoers.d/ssh-shield`
- Optional: fail2ban (`fail2ban-client` for live ban status).

## Configuration
Policy constants live in `config.py` (`BLOCK_THRESHOLD`, `BLOCK_WINDOW`, `BLOCK_TIME`). Environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `SSH_SHIELD_WHITELIST` | – | Comma-separated IPs never blocked (**add your own admin IP**) |
| `SSH_SHIELD_HOST` / `_PORT` | `127.0.0.1` / `5000` | Dashboard bind address |
| `SSH_SHIELD_HOME` | project dir | Where `data/` lives |
| `SSH_SHIELD_AUTH_LOG` / `_F2B_LOG` | `/var/log/auth.log`, `/var/log/fail2ban.log` | Log paths |

## Security notes
- The dashboard has **no login** — it binds to localhost by default. Put it behind a VPN / authenticated reverse proxy before exposing it.
- Attacker-controlled strings (usernames) are HTML-escaped in the UI and a CSP is set.
- Always whitelist your own IP; a fat-fingered password can lock you out for 5 minutes.
- Test blocking only against your own systems.

## Tests
```bash
pip install pytest && python -m pytest -q tests
```
