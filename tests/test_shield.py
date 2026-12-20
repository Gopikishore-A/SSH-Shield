import os
import sys
import tempfile
import time
from datetime import datetime

os.environ['SSH_SHIELD_HOME'] = tempfile.mkdtemp()
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

import monitor
from config import connect

NOW = int(time.time())


@pytest.fixture(autouse=True)
def fresh_db():
    import config
    if os.path.exists(config.DB_PATH):
        os.remove(config.DB_PATH)
    monitor.init_db()
    monitor.LIVE_LOG = os.path.join(config.DATA_DIR, 'live.log')
    yield


def failed_line(ip='203.0.113.9', n=1, ts=None):
    ts = ts or datetime.fromtimestamp(NOW).strftime('%b %d %H:%M:%S').replace(' 0', '  ', 1)
    return f"{ts} host sshd[{1000+n}]: Failed password for root from {ip} port {40000+n} ssh2"


def test_parse_failed_invalid_user_and_success():
    e = monitor.parse_ssh_event(failed_line())
    assert (e['type'], e['username'], e['ip']) == ('failed', 'root', '203.0.113.9')
    e = monitor.parse_ssh_event("Dec 20 13:00:00 h sshd[1]: Failed password for invalid user bob from 198.51.100.7 port 22 ssh2")
    assert e['username'] == 'bob'
    e = monitor.parse_ssh_event("Dec 20 13:00:00 h sshd[1]: Accepted publickey for john from 10.0.0.2 port 5000 ssh2")
    assert e['type'] == 'success'
    assert monitor.parse_ssh_event("Dec 20 13:00:00 h cron[1]: nothing") is None


def test_log_timestamp_is_used_not_now():
    old = monitor.parse_ssh_event("2020-01-02T03:04:05.123456+00:00 h sshd[1]: Failed password for a from 1.2.3.4 port 1 ssh2")
    assert old['timestamp'] == 1577934245
    syslog = monitor.parse_ssh_event(failed_line())
    assert abs(syslog['timestamp'] - NOW) <= 1


def test_replayed_old_lines_do_not_block(monkeypatch):
    calls = []
    monkeypatch.setattr(monitor, '_iptables', lambda a, ip: calls.append((a, ip)) or True)
    for i in range(10):
        e = monitor.parse_ssh_event(f"2020-01-02T03:04:0{i}+00:00 h sshd[{i}]: Failed password for a from 1.2.3.4 port {i} ssh2")
        monitor.store_event(e, allow_block=False)
    assert calls == []


def test_autoblock_after_threshold_and_whitelist(monkeypatch):
    calls = []
    monkeypatch.setattr(monitor, '_iptables', lambda a, ip: calls.append((a, ip)) or True)
    for i in range(monitor.BLOCK_THRESHOLD):
        monitor.store_event(monitor.parse_ssh_event(failed_line(n=i)))
    assert calls == [('-I', '203.0.113.9')]
    for i in range(10):                       # whitelisted IP is never blocked
        monitor.store_event(monitor.parse_ssh_event(failed_line(ip='127.0.0.1', n=50 + i)))
    assert calls == [('-I', '203.0.113.9')]


def test_replay_is_idempotent():
    line = failed_line()
    assert monitor.store_event(monitor.parse_ssh_event(line), allow_block=False)
    assert not monitor.store_event(monitor.parse_ssh_event(line), allow_block=False)


def test_f2b_parser():
    ev = monitor.parse_f2b_line("2026-12-20 13:02:00,123 fail2ban.actions [99]: NOTICE  [sshd] Ban 1.2.3.4")
    assert (ev['jail'], ev['action'], ev['ip']) == ('sshd', 'Ban', '1.2.3.4')
    assert monitor.parse_f2b_line("2026-12-20 13:02:00,123 fail2ban.filter [99]: INFO [sshd] Found 1.2.3.4") is None


def test_api_and_xss_payload_is_stored_raw_but_clear_needs_header():
    import app as webapp
    monitor.store_event(monitor.parse_ssh_event(
        failed_line().replace('for root', 'for <img/src=x/onerror=alert(1)>')), allow_block=False)
    c = webapp.app.test_client()
    assert c.get('/api/live').get_json()[0]['username'].startswith('<img')   # API returns data; the page must escape it
    assert 'esc(e.username)' in c.get('/').get_data(as_text=True)
    assert c.post('/api/clear').status_code == 403
    assert c.post('/api/clear', headers={'X-Requested-With': 'ssh-shield'}).get_json()['success']
    assert c.get('/api/live').get_json() == []
    assert c.get('/api/stats').status_code == 200
    assert c.get('/api/live?limit=-1').status_code == 200
