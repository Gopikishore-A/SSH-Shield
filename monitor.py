#!/usr/bin/env python3
"""
SSH Shield v2
- Monitors SSH login attempts in real time (tails auth.log)
- Logs all events to SQLite
- Auto-blocks an IP (iptables) after BLOCK_THRESHOLD failed logins in BLOCK_WINDOW seconds
- Also tracks fail2ban bans/unbans
"""

import fcntl
import ipaddress
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime

import config
from config import (BLOCK_THRESHOLD, BLOCK_TIME, BLOCK_WINDOW, DB_PATH, F2B_LOG,
                    LIVE_LOG, LOCK_PATH, LOG_PATH, WHITELIST, connect)

SHIELD_JAIL = 'shield'
_lock_fh = None
_block_lock = threading.Lock()


def acquire_single_instance():
    """Refuse to run if another monitor.py is already running (prevents doubled events)"""
    global _lock_fh
    os.makedirs(os.path.dirname(LOCK_PATH), exist_ok=True)
    _lock_fh = open(LOCK_PATH, 'w')
    try:
        fcntl.flock(_lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("[!] Another monitor.py is already running - exiting to avoid duplicate events")
        print("[!] Stop it with: pkill -f monitor.py")
        sys.exit(1)


# ===== DATABASE =====
def init_db():
    conn = connect()
    c = conn.cursor()
    c.execute('PRAGMA journal_mode=WAL')   # readers (dashboard) don't block the writer (monitor)

    c.execute('''
        CREATE TABLE IF NOT EXISTS attacks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            timestamp INTEGER NOT NULL,
            username TEXT,
            port INTEGER
        )''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS live_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            ip TEXT,
            username TEXT,
            port INTEGER,
            message TEXT,
            raw_log TEXT
        )''')
    # Bans from fail2ban and from SSH Shield itself (unbanned_at NULL = currently blocked)
    c.execute('''
        CREATE TABLE IF NOT EXISTS blocks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            jail TEXT,
            banned_at INTEGER NOT NULL,
            unbanned_at INTEGER,
            UNIQUE(ip, banned_at)
        )''')
    c.execute('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_live_timestamp ON live_events(timestamp DESC)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_live_ip_type ON live_events(ip, event_type, timestamp)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_attacks_ip_time ON attacks(ip, timestamp)')
    conn.commit()
    conn.close()
    print("[+] Database initialized")


def get_cleared_at():
    """Timestamp of last dashboard 'Clear', or 0 if never cleared"""
    try:
        conn = connect()
        row = conn.execute('SELECT value FROM meta WHERE key = ?', ('cleared_at',)).fetchone()
        conn.close()
        return int(row[0]) if row else 0
    except Exception:
        return 0


# ===== EVENT PARSER =====
_ISO_TS = re.compile(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)')
_SYSLOG_TS = re.compile(r'^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})')


def parse_log_time(line, now=None):
    """Real time of the log line (so replayed old lines aren't treated as 'just now').
    Handles rsyslog's ISO format and classic 'Dec 20 13:02:00'. Falls back to now."""
    now = now or time.time()
    m = _ISO_TS.match(line)
    if m:
        s = m.group(1).replace('Z', '+00:00')
        s = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', s)
        try:
            return int(datetime.fromisoformat(s).timestamp())
        except ValueError:
            pass
    m = _SYSLOG_TS.match(line)
    if m:
        mon, day, hms = m.groups()
        try:
            dt = datetime.strptime(f"{datetime.fromtimestamp(now).year} {mon} {int(day)} {hms}",
                                   '%Y %b %d %H:%M:%S')
            ts = int(dt.timestamp())
            if ts > now + 86400:            # log from last December, read in January
                ts = int(dt.replace(year=dt.year - 1).timestamp())
            return ts
        except ValueError:
            pass
    return int(now)


def parse_ssh_event(line):
    """Parse one auth.log line -> event dict, or None if not an SSH login event"""
    event = {
        'timestamp': parse_log_time(line),
        'type': 'unknown', 'ip': None, 'username': None, 'port': None,
        'message': line.strip(), 'raw_log': line.strip(),
    }

    if 'Failed password' in line:
        m = re.search(r'Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)', line)
        if m:
            event.update(type='failed', username=m.group(1), ip=m.group(2), port=m.group(3))
            event['message'] = f"❌ FAILED: {event['username']} from {event['ip']}"
            return event

    if 'Accepted' in line and ('password' in line or 'publickey' in line):
        m = re.search(r'Accepted (?:password|publickey) for (\S+) from (\S+) port (\d+)', line)
        if m:
            event.update(type='success', username=m.group(1), ip=m.group(2), port=m.group(3))
            event['message'] = f"✅ SUCCESS: {event['username']} from {event['ip']}"
            return event

    if 'Invalid user' in line:
        m = re.search(r'Invalid user (\S+) from (\S+)', line)
        if m:
            event.update(type='invalid_user', username=m.group(1), ip=m.group(2))
            event['message'] = f"⚠️ INVALID: {event['username']} from {event['ip']}"
            return event

    if 'authentication failure' in line:
        m = re.search(r'rhost=(\S+)', line)
        if m:
            event.update(type='auth_failure', ip=m.group(1))
            event['message'] = f"🔐 AUTH FAIL: {event['ip']}"
            return event

    return None


# ===== AUTO-BLOCK =====
def _iptables(action, ip):
    """action: '-I' adds the rule, '-D' removes it. Needs root or sudoers NOPASSWD for iptables."""
    cmd = ['iptables', action, 'INPUT', '-s', ip, '-p', 'tcp', '--dport', '22',
           '-m', 'comment', '--comment', 'ssh-shield', '-j', 'REJECT']
    if os.geteuid() != 0:
        cmd = ['sudo', '-n'] + cmd
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as e:
        print(f"[!] iptables {action} failed for {ip}: {e}")
        return False
    if r.returncode != 0:
        print(f"[!] iptables {action} failed for {ip}: {r.stderr.strip()}")
    return r.returncode == 0


def check_auto_block(ip):
    """Block ip if it has >= BLOCK_THRESHOLD failed logins in the last BLOCK_WINDOW seconds"""
    try:
        ipaddress.ip_address(ip)       # guards the iptables argument against odd strings from the log
    except ValueError:
        return
    if ip in WHITELIST:
        return
    with _block_lock:
        conn = connect()
        try:
            if conn.execute('SELECT 1 FROM blocks WHERE ip = ? AND jail = ? AND unbanned_at IS NULL',
                            (ip, SHIELD_JAIL)).fetchone():
                return                  # already blocked
            now = int(time.time())
            fails = conn.execute(
                '''SELECT COUNT(*) FROM live_events
                   WHERE event_type = 'failed' AND ip = ? AND timestamp > ?''',
                (ip, now - BLOCK_WINDOW)).fetchone()[0]
            if fails >= BLOCK_THRESHOLD and _iptables('-I', ip):
                conn.execute('INSERT OR IGNORE INTO blocks (ip, jail, banned_at) VALUES (?, ?, ?)',
                             (ip, SHIELD_JAIL, now))
                conn.commit()
                print(f"[BLOCK] {ip} blocked for {BLOCK_TIME}s ({fails} failed logins in {BLOCK_WINDOW}s)")
        finally:
            conn.close()


def unblock_expired():
    """Thread: remove iptables rules once BLOCK_TIME has passed"""
    while True:
        try:
            conn = connect()
            now = int(time.time())
            rows = conn.execute(
                '''SELECT id, ip FROM blocks
                   WHERE jail = ? AND unbanned_at IS NULL AND banned_at <= ?''',
                (SHIELD_JAIL, now - BLOCK_TIME)).fetchall()
            for row_id, ip in rows:
                _iptables('-D', ip)
                conn.execute('UPDATE blocks SET unbanned_at = ? WHERE id = ?', (now, row_id))
                print(f"[UNBLOCK] {ip} block expired")
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"[ERROR] unblock loop: {e}")
        time.sleep(5)


# ===== STORE EVENT =====
def store_event(event, allow_block=True):
    """Store event; optionally trigger auto-block (disabled while replaying old log lines)"""
    if not event:
        return False

    try:
        conn = connect()
        # Duplicate guard: identical line (has sshd pid + port) at the same log time.
        # Also makes replaying the log tail on restart idempotent.
        if conn.execute('SELECT 1 FROM live_events WHERE raw_log = ? AND timestamp = ? LIMIT 1',
                        (event['raw_log'], event['timestamp'])).fetchone():
            conn.close()
            return False

        conn.execute('''
            INSERT INTO live_events (timestamp, event_type, ip, username, port, message, raw_log)
            VALUES (?, ?, ?, ?, ?, ?, ?)''',
                     (event['timestamp'], event['type'], event['ip'], event['username'],
                      event['port'], event['message'], event['raw_log']))

        if event['type'] in ('failed', 'invalid_user', 'auth_failure') and event['ip']:
            conn.execute('INSERT INTO attacks (ip, timestamp, username, port) VALUES (?, ?, ?, ?)',
                         (event['ip'], event['timestamp'], event['username'] or 'unknown',
                          event['port'] or 22))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[ERROR] Store failed: {e}")
        return False

    if allow_block and event['type'] == 'failed' and event['ip']:
        try:
            check_auto_block(event['ip'])
        except Exception as e:
            print(f"[ERROR] Auto-block failed: {e}")

    try:
        with open(LIVE_LOG, 'a') as f:
            f.write(f"{datetime.fromtimestamp(event['timestamp']).isoformat()} | {event['message']}\n")
    except OSError as e:
        print(f"[ERROR] live.log write failed: {e}")
    return True


# ===== FAIL2BAN BAN PARSER =====
F2B_RE = re.compile(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*?\[(\S+)\]\s+(Ban|Unban)\s+(\S+)')


def parse_f2b_line(line):
    """fail2ban.log line -> dict, or None (only 'Ban' / 'Unban', not 'Found')"""
    m = F2B_RE.match(line)
    if not m:
        return None
    ts_str, jail, action, ip = m.groups()
    try:
        ts = int(datetime.strptime(ts_str, '%Y-%m-%d %H:%M:%S').timestamp())
    except ValueError:
        ts = int(time.time())
    return {'timestamp': ts, 'jail': jail, 'action': action, 'ip': ip}


def store_block(ev):
    try:
        conn = connect()
        if ev['action'] == 'Ban':
            conn.execute('INSERT OR IGNORE INTO blocks (ip, jail, banned_at) VALUES (?, ?, ?)',
                         (ev['ip'], ev['jail'], ev['timestamp']))
        else:
            conn.execute('UPDATE blocks SET unbanned_at = ? WHERE ip = ? AND jail = ? AND unbanned_at IS NULL',
                         (ev['timestamp'], ev['ip'], ev['jail']))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[ERROR] Block store failed: {e}")


def monitor_fail2ban():
    """Thread: backfill + follow fail2ban.log so bans show on the dashboard"""
    if not os.path.exists(F2B_LOG):
        print(f"[!] {F2B_LOG} not found - fail2ban bans won't be tracked (SSH Shield's own blocks still work)")
        return
    cleared_at = get_cleared_at()
    try:
        out = subprocess.run(['tail', '-n', '500', F2B_LOG], capture_output=True, text=True, timeout=5)
        if out.returncode != 0:
            print(f"[!] Cannot read {F2B_LOG}: {out.stderr.strip()}")
            print("[!] Fix: sudo usermod -aG adm $USER  (re-login), or run monitor with sudo")
            return
        for line in out.stdout.split('\n'):
            ev = parse_f2b_line(line)
            if ev and ev['timestamp'] > cleared_at:
                store_block(ev)
    except Exception as e:
        print(f"[!] fail2ban backfill error: {e}")

    p = subprocess.Popen(['tail', '-F', '-n', '0', F2B_LOG],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
    for line in p.stdout:
        ev = parse_f2b_line(line)
        if ev:
            store_block(ev)
            print(f"[F2B] {ev['action'].upper()} {ev['ip']} ({ev['jail']})")


# ===== MAIN MONITOR =====
def monitor_logs():
    print("=" * 60)
    print("🛡️  SSH SHIELD v2 - DETECTION + AUTO-BLOCK")
    print("=" * 60)
    print(f"[+] Monitoring: {LOG_PATH}")
    print(f"[+] Database:   {DB_PATH}")
    print("=" * 60)

    init_db()

    if not os.path.exists(LOG_PATH):
        print(f"[!] ERROR: {LOG_PATH} not found!")
        print("[!] On journald-only systems: sudo apt install rsyslog && sudo systemctl restart ssh")
        return

    # Replay the tail of the log (history only: never triggers a block), skipping anything
    # at or before the last dashboard 'Clear'.
    cleared_at = get_cleared_at()
    if cleared_at:
        print(f"[+] Last cleared at {datetime.fromtimestamp(cleared_at).isoformat()} — skipping older log lines")
    try:
        result = subprocess.run(['tail', '-n', '100', LOG_PATH], capture_output=True, text=True, timeout=5)
        if result.returncode != 0:
            print(f"[!] Cannot read {LOG_PATH}: {result.stderr.strip()}")
            print("[!] Fix: sudo usermod -aG adm $USER  (re-login), or run monitor with sudo")
            return
        count = 0
        for line in result.stdout.split('\n'):
            if line.strip():
                event = parse_ssh_event(line)
                if event and event['timestamp'] > cleared_at and store_event(event, allow_block=False):
                    count += 1
        print(f"[+] Replayed {count} recent events")
    except Exception as e:
        print(f"[!] Error reading recent logs: {e}")

    threading.Thread(target=monitor_fail2ban, daemon=True).start()
    threading.Thread(target=unblock_expired, daemon=True).start()
    print(f"[+] Auto-block: {BLOCK_THRESHOLD} failed logins in {BLOCK_WINDOW}s -> blocked {BLOCK_TIME}s")
    print("[+] Waiting for SSH events...")
    print("-" * 60)

    process = None
    try:
        # -F (not -f): keeps following after logrotate replaces auth.log
        process = subprocess.Popen(['tail', '-F', '-n', '0', LOG_PATH],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   text=True, bufsize=1)
        while True:
            line = process.stdout.readline()
            if not line:
                if process.poll() is not None:
                    print("[!] tail exited unexpectedly - stopping")
                    break
                time.sleep(0.1)
                continue
            if line.strip():
                event = parse_ssh_event(line)
                if event:
                    store_event(event)
                    print(f"[EVENT] {event['message']}")
    except KeyboardInterrupt:
        print("\n[!] Stopping monitor...")
    except Exception as e:
        print(f"[!] Fatal error: {e}")
    finally:
        if process:
            process.terminate()


if __name__ == '__main__':
    acquire_single_instance()
    monitor_logs()
