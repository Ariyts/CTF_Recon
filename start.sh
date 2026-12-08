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
  if [ -n "${CTF_TMUX_SOCKET-}" ] && [ "${CTF_TMUX_SOCKET}" != "0" ]; then
    echo "[+] tmux: sudo tmux -L ${CTF_TMUX_SOCKET} ls   (отдельный сервер)"
    echo "    attach: sudo tmux -L ${CTF_TMUX_SOCKET} attach -t ctf-<проект>"
  else
    echo "[+] tmux: sudo tmux ls          (дефолтный сервер; под root — с sudo)"
    echo "    attach: sudo tmux attach -t ctf-<проект>"
    echo "    свои сессии: tmux ls"
  fi
  echo "[+] стоп: ./stop.sh"
else
  echo "[!] Не запустилось, смотри ctfrecon.out:"
  tail -20 ctfrecon.out
  exit 1
fi
