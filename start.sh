#!/bin/bash
# Запуск ctfrecon в фоне (переживает обрыв SSH). Остановка: ./stop.sh
cd "$(dirname "$0")" || exit 1
nohup sudo python3 app.py "$@" > ctfrecon.out 2>&1 &
echo $! > ctfrecon.pid
echo "[+] запущен в фоне, PID $(cat ctfrecon.pid), лог: ctfrecon.out"
echo "[+] http://127.0.0.1:8000"
