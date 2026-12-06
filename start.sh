#!/bin/bash
# Запуск ctfrecon в фоне (tmux-сессии переживают обрыв SSH). Остановка: ./stop.sh
# Нужен root: masscan/responder требуют raw sockets.
set -u
cd "$(dirname "$0")" || exit 1

PORT=8000
HOST=127.0.0.1
PASS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; PASS+=("$1" "$2"); shift 2 ;;
    --host) HOST="$2"; PASS+=("$1" "$2"); shift 2 ;;
    *) PASS+=("$1"); shift ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo -n"
  if ! $SUDO true 2>/dev/null; then
    echo "[!] Нет root и sudo требует пароль — запусти: sudo python3 app.py"
    exit 1
  fi
else
  SUDO=""
fi

nohup $SUDO python3 app.py "${PASS[@]:-}" > ctfrecon.out 2>&1 &
echo $! > ctfrecon.pid
sleep 2

if kill -0 "$(cat ctfrecon.pid)" 2>/dev/null; then
  echo "[+] запущен в фоне, PID $(cat ctfrecon.pid), лог: ctfrecon.out"
  echo "[+] UI:   http://$HOST:$PORT"
  echo "[+] tmux: sudo tmux -L ctfrecon ls        (root-сокет!)"
  echo "    или из root-шелла: tmux -L ctfrecon attach -t ctf-<проект>"
  echo "[+] стоп: ./stop.sh"
else
  echo "[!] Не запустилось, смотри ctfrecon.out:"
  tail -20 ctfrecon.out
  exit 1
fi
