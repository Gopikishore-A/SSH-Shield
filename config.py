"""Shared paths/settings. Paths no longer depend on ~ (which differs under sudo)."""
import os
import sqlite3

BASE_DIR = os.environ.get('SSH_SHIELD_HOME', os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, 'data')
DB_PATH = os.path.join(DATA_DIR, 'attacks.db')
LIVE_LOG = os.path.join(DATA_DIR, 'live.log')
LOCK_PATH = os.path.join(DATA_DIR, 'monitor.lock')

LOG_PATH = os.environ.get('SSH_SHIELD_AUTH_LOG', '/var/log/auth.log')
F2B_LOG = os.environ.get('SSH_SHIELD_F2B_LOG', '/var/log/fail2ban.log')

# Auto-block policy (single source of truth for monitor.py and app.py)
BLOCK_THRESHOLD = 4     # failed logins from one IP ...
BLOCK_WINDOW = 60       # ... within this many seconds -> block
BLOCK_TIME = 300        # seconds the IP stays blocked
WHITELIST = {'127.0.0.1', '::1'} | {
    ip.strip() for ip in os.environ.get('SSH_SHIELD_WHITELIST', '').split(',') if ip.strip()}


def connect():
    """SQLite connection that waits on locks instead of failing (monitor threads + Flask share the DB)."""
    os.makedirs(DATA_DIR, exist_ok=True)
    return sqlite3.connect(DB_PATH, timeout=10)
