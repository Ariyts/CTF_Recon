#!/bin/bash
cd "$(dirname "$0")" || exit 1
[ -f ctfrecon.pid ] && sudo kill "$(cat ctfrecon.pid)" 2>/dev/null && rm -f ctfrecon.pid && echo "[+] остановлен" || echo "[-] pid-файла нет"
