#!/bin/bash
cd "$(dirname "$0")" || exit 1
if [ -f ctfrecon.pid ]; then
  PID=$(cat ctfrecon.pid)
  kill "$PID" 2>/dev/null
  sleep 1
  kill -9 "$PID" 2>/dev/null
  rm -f ctfrecon.pid
  echo "[+] веб остановлен (PID $PID)"
else
  echo "[-] ctfrecon.pid не найден; pkill по app.py:"
  pkill -f "python3 app.py" && echo "[+] убит" || echo "[-] процессов app.py нет"
fi
echo "[i] tmux-сессии не тронуты (сканы продолжаются). Убить всё: sudo tmux -L ctfrecon kill-server"
