#!/usr/bin/env python3
import os
import re
import sqlite3
import subprocess
import time
from datetime import datetime

from flask import Flask, jsonify, render_template, request

from config import BLOCK_TIME, connect

app = Flask(__name__)


def get_db():
    conn = connect()
    conn.row_factory = sqlite3.Row
    return conn


@app.after_request
def security_headers(resp):
    # Defence in depth: the page only needs its own inline script/style
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    return resp


@app.route('/')
def index():
    return render_template('dashboard.html')


@app.route('/api/live')
def api_live():
    limit = max(1, min(request.args.get('limit', 100, type=int), 1000))
    event_type = request.args.get('type')

    # Only failed/success by default; invalid_user/auth_failure are duplicates of 'failed'
    if event_type and event_type != 'all':
        query = "SELECT * FROM live_events WHERE LOWER(event_type) = LOWER(?) ORDER BY timestamp DESC LIMIT ?"
        params = [event_type, limit]
    else:
        query = ("SELECT * FROM live_events WHERE LOWER(event_type) IN ('failed', 'success') "
                 "ORDER BY timestamp DESC LIMIT ?")
        params = [limit]

    events = []
    conn = get_db()
    try:
        for row in conn.execute(query, params).fetchall():
            events.append({
                'id': row['id'],
                'timestamp': datetime.fromtimestamp(row['timestamp']).isoformat(),
                'type': row['event_type'].lower(),
                'ip': row['ip'],
                'username': row['username'],
                'port': row['port'],
                'message': row['message'],
                'raw_log': row['raw_log'],
            })
    except Exception as e:
        print(f"Live events error: {e}")
    finally:
        conn.close()
    return jsonify(events)


# ---- fail2ban status (cached so /api/stats + /api/blocked don't each spawn subprocesses) ----
_f2b_cache = {'t': 0.0, 'val': None}


def live_banned_ips(jail='sshd'):
    """Ask fail2ban who is banned right now. Returns list, or None if unavailable."""
    if time.time() - _f2b_cache['t'] < 3:
        return _f2b_cache['val']
    result = None
    for cmd in (['fail2ban-client', 'status', jail],
                ['sudo', '-n', 'fail2ban-client', 'status', jail]):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=4)
        except Exception:
            continue
        if r.returncode == 0:
            m = re.search(r'Banned IP list:\s*(.*)', r.stdout)
            result = m.group(1).split() if m and m.group(1).strip() else []
            break
    _f2b_cache.update(t=time.time(), val=result)
    return result


def build_blocks():
    conn = get_db()
    try:
        rows = conn.execute('SELECT * FROM blocks ORDER BY banned_at DESC LIMIT 200').fetchall()
        fails = {r['ip']: r['n'] for r in conn.execute(
            "SELECT ip, COUNT(*) n FROM live_events WHERE LOWER(event_type)='failed' GROUP BY ip")}
    except Exception as e:
        print(f"Blocked error: {e}")
        rows, fails = [], {}
    finally:
        conn.close()

    live = live_banned_ips()
    live_set = set(live) if live is not None else None
    now = time.time()

    blocks = []
    for r in rows:
        if r['jail'] == 'shield':
            active = r['unbanned_at'] is None
        elif live_set is not None:
            active = r['unbanned_at'] is None and r['ip'] in live_set
        else:
            active = r['unbanned_at'] is None and (now - r['banned_at']) < BLOCK_TIME
        blocks.append({
            'ip': r['ip'],
            'jail': r['jail'],
            'banned_at': datetime.fromtimestamp(r['banned_at']).isoformat(),
            'unbanned_at': datetime.fromtimestamp(r['unbanned_at']).isoformat() if r['unbanned_at'] else None,
            'expires_in': max(0, int(r['banned_at'] + BLOCK_TIME - now)) if active else 0,
            'failed_attempts': fails.get(r['ip'], 0),
            'active': active,
        })

    # Banned per fail2ban but missing from DB (banned before the monitor started)
    known = {b['ip'] for b in blocks if b['active']}
    for ip in (live or []):
        if ip not in known:
            blocks.insert(0, {'ip': ip, 'jail': 'sshd', 'banned_at': None, 'unbanned_at': None,
                              'expires_in': 0, 'failed_attempts': fails.get(ip, 0), 'active': True})

    blocks.sort(key=lambda b: b['banned_at'] or '9999', reverse=True)
    blocks.sort(key=lambda b: not b['active'])   # active first (stable)

    return {
        'active_count': sum(1 for b in blocks if b['active']),
        'source': 'fail2ban-client' if live is not None else 'log',
        'blocks': blocks,
    }


@app.route('/api/blocked')
def api_blocked():
    return jsonify(build_blocks())


@app.route('/api/stats')
def api_stats():
    stats = {'total_events': 0, 'failed_logins': 0, 'successful_logins': 0, 'blocked_ips': 0}
    conn = get_db()
    try:
        # Total = real attempts only (failed + success), no duplicates
        stats['total_events'] = conn.execute(
            "SELECT COUNT(*) FROM live_events WHERE LOWER(event_type) IN ('failed', 'success')").fetchone()[0]
        # Successful = only IPs that ALSO have failed attempts (possible brute-force success)
        stats['successful_logins'] = conn.execute("""
            SELECT COUNT(*) FROM live_events
            WHERE LOWER(event_type) = 'success'
              AND ip IN (SELECT DISTINCT ip FROM live_events WHERE LOWER(event_type) = 'failed')
        """).fetchone()[0]
        stats['failed_logins'] = conn.execute(
            "SELECT COUNT(*) FROM live_events WHERE LOWER(event_type) = 'failed'").fetchone()[0]
    except Exception as e:
        print(f"Stats error: {e}")
    finally:
        conn.close()

    try:
        stats['blocked_ips'] = build_blocks()['active_count']
    except Exception as e:
        print(f"Blocked stat error: {e}")
    return jsonify(stats)


@app.route('/api/clear', methods=['POST'])
def api_clear():
    # CSRF guard: browsers can't add a custom header cross-site without a CORS preflight
    if request.headers.get('X-Requested-With') != 'ssh-shield':
        return jsonify({'success': False, 'error': 'forbidden'}), 403
    conn = get_db()
    try:
        conn.execute('DELETE FROM live_events')
        conn.execute('DELETE FROM attacks')
        # keep currently-active SSH Shield blocks so their expiry is still tracked
        conn.execute("DELETE FROM blocks WHERE jail != 'shield' OR unbanned_at IS NOT NULL")
        conn.execute('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)')
        conn.execute('INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)',
                     ('cleared_at', str(int(time.time()))))
        conn.commit()
        return jsonify({'success': True, 'message': 'All logs cleared'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
    finally:
        conn.close()


if __name__ == '__main__':
    # Localhost by default: the dashboard has no login. Expose deliberately, e.g.
    #   SSH_SHIELD_HOST=0.0.0.0 python app.py   (put it behind a VPN / reverse proxy with auth)
    app.run(host=os.environ.get('SSH_SHIELD_HOST', '127.0.0.1'),
            port=int(os.environ.get('SSH_SHIELD_PORT', '5000')), debug=False)
