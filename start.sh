#!/bin/bash
# Starts the monitor (background) and the dashboard (foreground). Ctrl+C stops both.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1

[ -f venv/bin/activate ] && source venv/bin/activate
mkdir -p data

echo "🛡️ Starting SSH Shield..."
# Stop old instances (stale ones cause duplicate events / serve old code)
pkill -f "python.* monitor.py" 2>/dev/null
pkill -f "python.* app.py" 2>/dev/null
sleep 1

echo "📡 Starting real-time monitor..."
nohup python monitor.py > data/monitor.log 2>&1 &
MON_PID=$!
trap 'kill $MON_PID 2>/dev/null' EXIT

echo "🌐 Dashboard: http://127.0.0.1:${SSH_SHIELD_PORT:-5000}"
python app.py
