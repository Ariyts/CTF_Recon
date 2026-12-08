"""Исполнительный слой: tmux + файлы на диске.

Одна tmux-сессия `ctf-<проект>` на дефолтном tmux-сервере — то есть в тех же
сессиях, что и у тебя в терминале, с твоим `~/.tmux.conf` и твоими хоткеями.
Окно = стадия. Каждая стадия пишет лог в logs/<key>.log и код возврата
в logs/<key>.rc. Веб-слой только читает эти файлы — поэтому он может
перезапускаться, не убивая сканы.

Режим задаётся env `CTF_TMUX_SOCKET`:
  - пусто/0 (по умолчанию) — дефолтный сервер: `tmux ls` видит сессии ctf-*,
    префикс/хоткеи из ~/.tmux.conf работают как обычно;
  - имя (например "ctfrecon") — изолированный сервер `tmux -L <имя>`,
    полезно, если не хочется смешивать с личными сессиями в одном `tmux ls`.
"""

import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import time

# Пустая строка = дефолтный tmux-сервер (тот же, что у тебя в терминале).
# Имя = отдельный сервер: tmux -L <имя>.
SOCKET = (os.environ.get("CTF_TMUX_SOCKET") or "").strip()
if SOCKET in ("0", "default", "none"):
    SOCKET = ""

TOOLS_REQUIRED = ["tmux"]
TOOLS_OPTIONAL = ["masscan", "nmap", "httpx", "responder", "nxc", "curl",
                  "ldapsearch", "redis-cli", "mongosh", "psql", "showmount",
                  "rpcinfo", "nc", "tnscmd10g", "nmblookup", "smbclient"]


# ------------------------------------------------------------- tmux ----

def tmux_cmd(*, socket=None):
    """Префикс команды tmux: дефолтный сервер или -L <сокет>."""
    sock = SOCKET if socket is None else socket
    return ["tmux", "-L", sock] if sock else ["tmux"]


def tmux(*args, check=False):
    cmd = tmux_cmd() + list(args)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if check and p.returncode != 0:
            raise RuntimeError(f"tmux {' '.join(args)}: {p.stderr.strip()}")
        return p
    except FileNotFoundError:
        raise RuntimeError("tmux не установлен (apt install tmux)")


def server_ok():
    return shutil.which("tmux") is not None


def ensure_server():
    tmux("start-server")
    tmux("set-option", "-g", "remain-on-exit", "on")
    tmux("set-option", "-g", "history-limit", "100000")
    tmux("set-option", "-g", "status", "on")


def session_name(slug):
    return f"ctf-{slug}"


def session_exists(slug):
    return tmux("has-session", "-t", session_name(slug)).returncode == 0


def ensure_session(slug):
    ensure_server()
    if not session_exists(slug):
        tmux("new-session", "-d", "-s", session_name(slug), "-n", "main")
        # первую пустую сессию сразу убиваем окно main позже, когда добавим своё
    return session_name(slug)


def window_exists(slug, win):
    p = tmux("list-windows", "-t", session_name(slug), "-F", "#{window_name}")
    if p.returncode != 0:
        return False
    return win in p.stdout.split()


def list_windows(slug):
    p = tmux("list-windows", "-t", session_name(slug), "-F", "#{window_name}")
    if p.returncode != 0:
        return []
    return [w for w in p.stdout.split() if w != "main"]


GENERATED_SH = re.compile(r"^[~/\w.-]*/run/[\w.-]+\.sh$")


def shell_wrap(cmdline, outdir=None):
    """Выполнить сгенерированный скрипт и оставить в окне ЖИВОЙ shell.

    Скрипт стадии — служебный: в нём длинная команда, которую неудобно
    набирать вручную. Когда он заканчивается, окно не должно умирать
    (иначе «Pane is dead» и в него не вписаться). Поэтому запускаем его
    и сразу отдаём управление интерактивному bash в каталоге проекта:
    виден баннер+вывод стадии, а ниже — приглашение, где можно дописать
    любую команду руками.
    """
    m = re.match(r"^(?:bash|sh)\s+(\S+)$", (cmdline or "").strip())
    if m and GENERATED_SH.match(m.group(1)):
        return m.group(1)
    return None


def new_window(slug, win, cmdline, keep=True):
    """Запустить команду в новом окне (или respawn существующего)."""
    ensure_session(slug)
    target = f"{session_name(slug)}:{win}"
    script = shell_wrap(cmdline)
    if script:
        # скрипт — подпроцессом (в нём есть exit), после него — живой prompt
        argv = ["bash", "-ic", f'bash {script}; __rc=$?; echo; echo "[окно живо, это твой shell; стадия вышла с rc=$__rc]"; exec bash -i']
    else:
        argv = ["bash", "-c", cmdline]
    if window_exists(slug, win):
        tmux("respawn-window", "-k", "-t", target, *argv)
    else:
        tmux("new-window", "-d", "-t", session_name(slug), "-n", win, *argv)
    if keep:
        tmux("set-window-option", "-t", target, "remain-on-exit", "on")
    # подчистим служебное окно main
    tmux("kill-window", "-t", f"{session_name(slug)}:main")


def kill_window(slug, win):
    tmux("kill-window", "-t", f"{session_name(slug)}:{win}")


def pane_alive(slug, win):
    """Окно есть и процесс в нём ещё жив (а не 'Pane is dead')."""
    if not (session_exists(slug) and window_exists(slug, win)):
        return False
    p = tmux("list-panes", "-t", f"{session_name(slug)}:{win}", "-F", "#{pane_dead}")
    return p.returncode == 0 and p.stdout.strip() == "0"


def capture(slug, win, lines=200):
    p = tmux("capture-pane", "-p", "-t", f"{session_name(slug)}:{win}", "-S", f"-{lines}")
    return p.stdout if p.returncode == 0 else ""


def kill_session(slug):
    tmux("kill-session", "-t", session_name(slug))


def socket_path():
    """Путь к сокету tmux-сервера.

    Дефолтный сервер: /tmp/tmux-<UID>/default (да, файл называется default).
    Отдельный: /tmp/tmux-<UID>/<SOCKET>. Под root всё лежит в /tmp/tmux-0/.
    """
    name = SOCKET or "default"
    return f"/tmp/tmux-{os.geteuid()}/{name}"


def attach_cmd(slug):
    prefix = f"tmux -L {SOCKET}" if SOCKET else "tmux"
    return f"{prefix} attach -t {session_name(slug)}"


def tmux_prefix():
    """Строка-префикс для подсказок в UI/логах."""
    return f"tmux -L {SOCKET}" if SOCKET else "tmux"


def diag_info():
    """Диагностика окружения для веба: где сокет, под кем процесс, жива ли сессия."""
    import glob
    pattern = "/tmp/tmux-*/" + (SOCKET or "default")
    return {
        "euid": os.geteuid(),
        "user": os.environ.get("USER") or os.environ.get("LOGNAME") or "",
        "socket": socket_path(),
        "sockets_on_disk": sorted(glob.glob(pattern)),
        "tmux_ok": server_ok(),
        "attach_prefix": ("sudo " if os.geteuid() == 0 else "") + tmux_prefix(),
        "mode": "socket" if SOCKET else "default",
        "server": SOCKET or "default",
    }


# --------------------------------------------------- автодетект сети ----

def scope_entries(scope_text):
    out = []
    for raw in scope_text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def count_scope_hosts(scope_text):
    total = 0
    for ent in scope_entries(scope_text):
        try:
            if "/" in ent:
                net = ipaddress.ip_network(ent, strict=False)
                total += net.num_addresses
            else:
                ipaddress.ip_address(ent)
                total += 1
        except ValueError:
            total += 1
    return total


def auto_iface(scope_text):
    for ent in scope_entries(scope_text):
        probe = ent
        try:
            if "/" in ent:
                net = ipaddress.ip_network(ent, strict=False)
                probe = str(next(net.hosts(), net.network_address))
        except ValueError:
            probe = ent.split("/")[0]
        try:
            p = subprocess.run(["ip", "route", "get", probe],
                               capture_output=True, text=True, timeout=5)
            m = re.search(r"\bdev\s+(\S+)", p.stdout)
            if m:
                return m.group(1)
        except Exception:
            pass
    # fallback: первый не-loopback интерфейс
    try:
        p = subprocess.run(["ip", "-brief", "link", "show"], capture_output=True, text=True, timeout=5)
        for line in p.stdout.splitlines():
            name = line.split()[0]
            if name not in ("lo",) and not name.startswith(("docker", "veth")):
                return name
    except Exception:
        pass
    return "eth0"


def auto_masscan_params(scope_text):
    """Те же пороги, что в massscan_scan.sh."""
    total = count_scope_hosts(scope_text)
    if total <= 256:
        return 1500, 2, 3, "~<256 хостов"
    if total <= 512:
        return 2500, 2, 4, "~/23"
    if total <= 70000:
        return 8000, 1, 8, "~/16"
    return 10000, 1, 10, "> /16"


# --------------------------------------------------- рендер команд ----

TOOL_RE = re.compile(r"\{tool:([^}]*)\}")
ENV_RE = re.compile(r"\{env:([A-Za-z_][A-Za-z0-9_]*):?([^}]*)\}")
VAR_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


def render(template, ctx):
    def tool_sub(m):
        parts = m.group(1).split(" ", 1)
        exe = parts[0]
        rest = parts[1] if len(parts) > 1 else ""
        if shutil.which(exe):
            return m.group(1)
        return f"echo '[hint] нужен {exe}: apt/pipx install {exe}; вручную: {m.group(1)}'"
    t = TOOL_RE.sub(tool_sub, template)

    def env_sub(m):
        return os.environ.get(m.group(1), m.group(2))
    t = ENV_RE.sub(env_sub, t)

    # подстановка простых {переменных}; неизвестные оставляем как есть
    def var_sub(m):
        name = m.group(1)
        if name in ctx:
            return str(ctx[name])
        return m.group(0)
    t = VAR_RE.sub(var_sub, t)
    return t


def build_ctx(project, pipeline, stage, outdir, extra=None):
    scope_text = project.get("scope") or ""
    iface = project.get("iface") or "auto"
    if iface == "auto":
        iface = auto_iface(scope_text)
    rate, retries, wait, size_hint = auto_masscan_params(scope_text)
    ctx = {
        "project": project["name"],
        "base": os.path.dirname(os.path.abspath(__file__)),
        "outdir": outdir,
        "targets": os.path.join(outdir, "scope.txt"),
        "exclude": os.path.join(outdir, "exclude_hosts.txt"),
        "iface": iface,
        "threads": "10",
        "tool": "",
        "rate": rate, "retries": retries, "wait": wait,
        "size_hint": size_hint,
        "top_ports": "1000",
        "timeout": 8, "screenshots": "0",
    }
    # пользовательские значения перекрывают авто-дефолты, только если заполнены
    for k, v in (pipeline.get("vars") or {}).items():
        val = v.get("value", "") if isinstance(v, dict) else v
        if val not in (None, ""):
            ctx[k] = val
    for k, v in (stage.get("vars") or {}).items():
        val = v.get("value", "") if isinstance(v, dict) else v
        if val not in (None, ""):
            ctx[k] = val
    # "auto" -> реальный интерфейс из автодетекта
    if ctx.get("iface") in (None, "", "auto"):
        ctx["iface"] = iface
    for k in ("rate", "retries", "wait"):
        if ctx.get(k) in (None, ""):
            ctx[k] = {"rate": rate, "retries": retries, "wait": wait}[k]
    if extra:
        ctx.update(extra)
    return ctx


# --------------------------------------------- генерация скриптов ----

def _sh(s):
    return shlex.quote(str(s))


def write_scope_files(outdir, scope, exclude):
    def norm(text):
        return "\n".join(scope_entries(text)) + "\n" if scope_entries(text) else ""
    with open(os.path.join(outdir, "scope.txt"), "w") as f:
        f.write(norm(scope))
    ex = norm(exclude)
    ex_path = os.path.join(outdir, "exclude_hosts.txt")
    if not ex:
        ex = ""
        open(ex_path, "w").close()
    else:
        with open(ex_path, "w") as f:
            f.write(ex)
    return ex_path


def stage_pid_path(outdir, key):
    return os.path.join(outdir, "logs", f"{key}.pid")


def stage_paths(outdir, key):
    logs = os.path.join(outdir, "logs")
    os.makedirs(logs, exist_ok=True)
    return (os.path.join(logs, f"{key}.log"), os.path.join(logs, f"{key}.rc"))


def _slug_of(label, key):
    """ctf-<slug> из заголовка стадии ("Masscan [masscan]" -> "masscan")."""
    base = (label or key).split(" [")[0].strip().lower()
    base = re.sub(r"[^a-z0-9_-]+", "-", base).strip("-")
    return base or key


STATUS_PANEL_TMPL = r"""#!/bin/bash
# Панель «что происходит»: чей это shell, что крутится, какие порты заняты.
# Держится в окне responder/стадии, чтобы дебажить без выхода из tmux.
export PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
echo "── панель $(date '+%H:%M:%S') ── пользователь $(whoami) (uid $(id -u)), машина $(hostname)"
if [ -n "$1" ]; then
  echo -n "   окна сессии $1: "
  ${TMUX_PREFIX:-tmux} list-windows -t "$1" -F '#{window_name}' 2>/dev/null | tr '\n' ' '
  echo
fi
echo
if command -v ss >/dev/null; then
  echo "   слушают (TCP):"
  ss -ltn 2>/dev/null | tail -n +2 | head -12 | while read -r state rq sq local peer rest; do
    printf "     %-22s %s\n" "$local" "$state"
  done
fi
busy=""
for p in 21 25 53 80 88 110 135 139 143 389 443 445 587 1433 3389 5985 5986 3141; do
  (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && busy="$busy $p" && exec 3>&-
done
[ -n "$busy" ] && echo "   заняты responder'у:$busy" && echo "   → выключи брокеров: sudo systemctl stop smbd nmbd apache2 nginx postfix named rpcbind winbind 2>/dev/null; или в responder: -w убрать нужные"
echo "   подсказка: это твой shell, можно писать команды; Ctrl-b d — выйти из tmux."
"""


def write_status_panel(outdir):
    run_dir = os.path.join(outdir, "run")
    os.makedirs(run_dir, exist_ok=True)
    path = os.path.join(run_dir, "status_panel.sh")
    with open(path, "w") as f:
        f.write(STATUS_PANEL_TMPL)
    os.chmod(path, 0o755)
    return path


def write_stage_script(outdir, key, command, env, title=None):
    """Скрипт-обёртка стадии: баннер с командой/таймингом, лог, rc.

    Баннер печатается ДО запуска: в tmux видно, что именно исполняется,
    когда стадия стартовала и сколько заняла — как если бы команду ввели руками.
    """
    run_dir = os.path.join(outdir, "run")
    os.makedirs(run_dir, exist_ok=True)
    log, rc = stage_paths(outdir, key)
    path = os.path.join(run_dir, f"{key}.sh")
    label = title or key
    lines = ["#!/bin/bash", "# generated by ctfrecon", f"cd {_sh(outdir)}"]
    # без построчной буферизации: python-утилиты (responder и пр.) иначе молчат в tmux
    lines.append("export PYTHONUNBUFFERED=1 PYTHONIOENCODING=utf-8")
    lines.append("export TMUX_PREFIX=" + _sh(tmux_prefix()))
    for k, v in env.items():
        lines.append(f"export {k}={_sh(v)}")
    lines.append("set -o pipefail")
    lines.append(f"rm -f {_sh(rc)}")
    lines.append(f"__ctf_log={_sh(log)}")
    # панель стадии: что крутится, где смотреть вживую, чей это терминал
    lines.append("{")
    lines.append("  printf '\\033[2m│ панель  : bash %s %s\\033[0m\\n' "
                 + _sh("run/status_panel.sh") + " " + _sh(session_name(env.get("PROJECT", _slug_of(label, key)))))
    lines.append("  printf '\\033[2m│ смотреть: %s attach -t %s:%s   (Ctrl-b d — выйти)\\033[0m\\n' "
                 + _sh(tmux_prefix()) + " " + _sh(session_name(env.get("PROJECT", _slug_of(label, key)))) + " " + _sh(key))
    lines.append("} 2>&1 | tee -a \"$__ctf_log\"")
    lines.append("{")
    lines.append("  printf '\\033[1;36m┌─ %s ─────────────────────────────────────────\\033[0m\\n' " + _sh(label))
    lines.append("  printf '\\033[1;36m│\\033[0m started : %s\\n' \"$(date '+%Y-%m-%d %H:%M:%S')\"")
    lines.append("  printf '\\033[1;36m│\\033[0m host    : %s  (euid %s)\\n' \"$(hostname)\" \"$(id -u)\"")
    lines.append("  printf '\\033[1;36m│\\033[0m dir     : %s\\n' " + _sh(outdir))
    lines.append("  printf '\\033[1;36m│\\033[0m cmd     : %s\\n' " + _sh(command))
    lines.append("  printf '\\033[1;36m└─ output ───────────────────────────────────\\033[0m\\n'")
    lines.append("} 2>&1 | tee -a \"$__ctf_log\"")
    # pid до запуска: longrun (responder) не доживёт до конца скрипта
    lines.append(f"echo \"$$\" > {_sh(stage_pid_path(outdir, key))}")
    lines.append("__ctf_t0=$(date +%s)")
    lines.append("(")
    lines.append(command)
    lines.append(f") 2>&1 | stdbuf -oL -eL tee -a {_sh(log)}")
    lines.append("rc=${PIPESTATUS[0]}")
    lines.append("__ctf_t1=$(date +%s)")
    lines.append("__ctf_dur=$(( __ctf_t1 - __ctf_t0 ))")
    lines.append("{")
    lines.append("  if [ \"$rc\" = 0 ]; then __ctf_c='\\033[1;32m'; else __ctf_c='\\033[1;31m'; fi")
    lines.append("  printf '%b── %s finished: rc=%s, %ss ──%b\\n' \"$__ctf_c\" " + _sh(label) + " \"$rc\" \"$__ctf_dur\" '\\033[0m'")
    lines.append("} 2>&1 | tee -a \"$__ctf_log\"")
    lines.append(f"echo \"$rc\" > {_sh(rc)}")
    lines.append("exit $rc")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(path, 0o755)
    return path, log, rc


# Порты, которые по умолчанию слушает responder (Responder.conf). Если порт
# уже занят, responder не падает, а пишет "Error starting TCP server" и идёт
# дальше — то есть молча не собирает хэши. Поэтому проверяем заранее.
RESPONDER_PORTS = [21, 25, 53, 80, 88, 110, 135, 139, 143, 389, 443, 445,
                   587, 1433, 3389, 5985, 5986, 3141]
PORT_OWNERS = {21: "vsftpd/ftp", 25: "postfix/exim/smtp", 53: "systemd-resolved/dnsmasq",
               80: "nginx/apache (веб-превью!)", 88: "krb5kdc", 110: "dovecot/pop3",
               135: "rpcbind/winbind", 139: "smbd", 143: "dovecot/imap", 389: "slapd",
               443: "nginx/apache", 445: "smbd", 587: "postfix", 1433: "mssql",
               3389: "xrdp", 5985: "winrm", 5986: "winrm ssl", 3141: "docker"}


def port_busy(port, timeout=1.2):
    """Занят ли TCP-порт на машине.

    Два теста: bind (EADDRINUSE = реально слушают) и connect на localhost.
    EACCES значит «непривилегированный процесс не может забиндить <1024» —
    это не «занят». connect нужен для случая, когда сервис слушает на
    внешнем интерфейсе и bind на 127.0.0.1 проходит, а снаружи порт занят.
    """
    import errno
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    busy = False
    try:
        try:
            s.bind(("0.0.0.0", port))
        except OSError as e:
            if e.errno == errno.EADDRINUSE:
                busy = True
    finally:
        s.close()
    if busy:
        return True
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.settimeout(0.4)
    try:
        if c.connect_ex(("127.0.0.1", port)) == 0:
            return True
    finally:
        c.close()
    return False


def busy_ports(ports=None):
    return [p for p in (ports or RESPONDER_PORTS) if port_busy(p)]


def port_hint(port):
    who = PORT_OWNERS.get(port, "")
    return f"{port} — занят ({who})" if who else f"{port} — занят"


def responder_env_ok():
    """Есть ли конфиг responder и включён ли в нём режим сервера."""
    return shutil.which("responder") is not None


def stage_env(ctx):
    return {
        "OUTDIR": ctx["outdir"], "PROJECT": ctx["project"], "IFACE": ctx["iface"],
        "TARGETS": ctx["targets"], "EXCLUDE": ctx["exclude"], "TOOL": "",
        "THREADS": str(ctx.get("threads", "10")), "TIMEOUT": str(ctx.get("timeout", 8)),
        "SCREENSHOTS": str(ctx.get("screenshots", "0")),
        "CTF_VERBOSE": str(ctx.get("verbose", "1")),
    }


# ------------------------------------------------ web runner ----

WEB_RUNNER_TMPL = r"""#!/bin/bash
# Сгенерировано ctfrecon: web-стадия за один прогон по всем спискам URL.
cd "$OUTDIR" || exit 1
[ "${CTF_VERBOSE:-1}" = "1" ] && set -x   # показывать исполняемые команды (+ httpx ...)
RESULTS="$OUTDIR/webRecon.jsonl"
: > "$RESULTS"
LIVE_ALL="$OUTDIR/webLive.txt"
: > "$LIVE_ALL"

have_httpx() {
  command -v httpx >/dev/null || return 1
  httpx -h 2>&1 | grep -qi -- '-threads' || return 1
  return 0
}

if ! have_httpx; then
  echo "[-] httpx (ProjectDiscovery) не найден или это не PD-версия."
  echo "    Установи: go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"
  echo "    Стадия завершится с ошибкой, но найденные списки URL останутся на диске."
  exit 2
fi

process_list() {
  local INPUT="$1" TAG="$2"
  [ -s "$INPUT" ] || { echo "[ ] $INPUT пуст — пропуск"; return; }
  local BASE LIVE HTTPX_LIVE LEGACY
  BASE=$(basename "$INPUT" .txt)
  LIVE="$OUTDIR/${BASE}_live.txt"
  HTTPX_LIVE="$OUTDIR/${BASE}_live_httpx.txt"
  LEGACY="$OUTDIR/${BASE}_live_curl_legacy.txt"

  echo ""
  echo "==== [$TAG] $(wc -l < "$INPUT") URL ===="
  echo "[1/4] httpx — проверка живости..."
  httpx -l "$INPUT" -mc 200,301,302,401,403 -threads "$THREADS" -timeout "$TIMEOUT" \
        -retries 2 -no-fallback-scheme -silent -o "$HTTPX_LIVE"
  echo "    httpx: $(wc -l < "$HTTPX_LIVE")"

  echo "[2/4] curl legacy-TLS fallback для https..."
  > "$LEGACY"
  local url code
  while read -r url; do
    [ -z "$url" ] && continue
    grep -qxF "$url" "$HTTPX_LIVE" 2>/dev/null && continue
    code=$(curl -s -o /dev/null -w "%{http_code}" -k --tlsv1.0 \
           --ciphers 'DEFAULT:@SECLEVEL=0' --connect-timeout 8 --max-time 15 "$url" 2>/dev/null)
    code=${code:-000}
    case "$code" in
      200|301|302|401|403) echo "[+] legacy-TLS $url -> $code"; echo "$url" >> "$LEGACY";;
    esac
  done < <(grep '^https://' "$INPUT")

  cat "$HTTPX_LIVE" "$LEGACY" 2>/dev/null | sed -E 's#:443$##; s#:80$##' | sort -u > "$LIVE"
  echo "[3/4] живых после dedup: $(wc -l < "$LIVE")"

  if [ -s "$LIVE" ]; then
    echo "[4/4] enrich (title/status/tech/favicon)..."
    if [ "$SCREENSHOTS" = "1" ]; then
      mkdir -p "$OUTDIR/screenshots"
      httpx -l "$LIVE" -title -status-code -tech-detect -favicon -json \
            -screenshot -system-chrome -srd "$OUTDIR/screenshots" -silent >> "$RESULTS"
    else
      httpx -l "$LIVE" -title -status-code -tech-detect -favicon -json -silent >> "$RESULTS"
    fi
    sed "s#\$#\t$TAG#" "$LIVE" >> "$OUTDIR/webLive.txt"
  fi
}

process_list "$OUTDIR/web_hosts_url.txt" web
process_list "$OUTDIR/admin_web_hosts_url.txt" admin

sort -u "$LIVE_ALL" -o "$LIVE_ALL" 2>/dev/null
echo ""
echo "==== Готово: webLive.txt ($(wc -l < "$LIVE_ALL" 2>/dev/null || echo 0)) ===="
echo ""
echo "Ручные проверки (по умолчанию не запускаются):"
echo "  nmap -sV --script http-default-accounts -iL $LIVE_ALL"
echo "  nuclei -l $LIVE_ALL -tags default-login -o $OUTDIR/nuclei_default_login.txt"
exit 0
"""


# ------------------------------------------------ service runner ----

SVC_LIB_TMPL = r"""#!/bin/bash
# lib: одна проверка на один хост. Пишет base64-строку в results.jsonl.
RESULTS="$OUTDIR/service_results.jsonl"
emit() {
  local check="$1" ip="$2" port="$3" svc="$4" rc="$5" b64="$6"
  exec 9>>"$RESULTS.lock"
  flock 9
  printf '@@RECON|%s|%s|%s|%s|%s|%s@@\n' "$check" "$ip" "$port" "$svc" "$rc" "$b64" >> "$RESULTS"
  flock -u 9
  exec 9>&-
}
run_check() {
  local check="$1" ip="$2" port="$3" svc="$4" timeout_s="$5"; shift 5
  local cmd="$*"
  local out rc b64
  local t0 t1
  if [ "${CTF_VERBOSE:-1}" = "1" ]; then
    printf '\033[36m[%s:%s]\033[0m $ %s  \033[2m(timeout %ss)\033[0m\n' "$ip" "$port" "$cmd" "$timeout_s"
  fi
  out=$(timeout --kill-after=2 "$timeout_s" bash -c "$cmd" 2>&1); rc=$?
  [ "$rc" = "124" ] || [ "$rc" = "137" ] && out="[TIMEOUT ${timeout_s}s] $out"
  if [ "${CTF_VERBOSE:-1}" = "1" ]; then
    if [ "$rc" -eq 0 ]; then printf '\033[32m[%s:%s] ok\033[0m\n' "$ip" "$port"
    else printf '\033[2m[%s:%s] rc=%s%s\033[0m\n' "$ip" "$port" "$rc" "$([ "$rc" = 124 ] && echo ' timeout')"; fi
  fi
  b64=$(printf '%s' "$out" | base64 -w0 2>/dev/null || printf '%s' "$out" | base64 | tr -d '\n')
  local d="$OUTDIR/service/$check"
  mkdir -p "$d"
  printf '%s' "$out" > "$d/${ip}_${port}.out"
  emit "$check" "$ip" "$port" "$svc" "$rc" "$b64"
}
"""


def host_file_for_service(outdir, service):
    """Имя файла со списком хостов для сервиса (после split masscan)."""
    mapping = {
        "smb": "smb_hosts.txt", "netbios": "netbios_hosts.txt", "ldap": "ldap_hosts.txt",
        "ftp": "ftp_hosts.txt", "ssh": "ssh_hosts.txt", "telnet": "telnet_hosts.txt",
        "smtp": "smtp_hosts.txt", "mssql": "mssql_hosts.txt", "mysql": "mysql_hosts.txt",
        "postgres": "postgres_hosts.txt", "redis": "redis_hosts.txt", "mongo": "mongodb_hosts.txt",
        "elastic": "elastic_hosts.txt", "nfs": "nfs_hosts.txt", "vnc": "vnc_hosts.txt",
        "oracle": "oracle_hosts.txt", "memcached": "memcached_hosts.txt", "docker": "docker_hosts.txt",
        "k8s": "k8s_hosts.txt", "rdp": "rdp_hosts.txt", "winrm": "winrm_hosts.txt",
        "rpc": "rpc_hosts.txt", "kerberos": "kerberos_hosts.txt",
    }
    name = mapping.get(service, f"{service}_hosts.txt")
    p = os.path.join(outdir, name)
    if os.path.exists(p):
        return p
    return os.path.join(outdir, "all_live_hosts.txt")


def write_service_scripts(outdir, pipeline):
    """Сгенерировать lib + по скрипту на каждую проверку + входной runner."""
    run_dir = os.path.join(outdir, "run")
    os.makedirs(run_dir, exist_ok=True)
    lib = os.path.join(run_dir, "svc_lib.sh")
    with open(lib, "w") as f:
        f.write(SVC_LIB_TMPL)
    os.chmod(lib, 0o755)

    checks = pipeline.get("service_checks") or []
    generated = []
    for chk in checks:
        if not chk.get("enabled", True):
            continue
        key = chk["key"]
        svc = chk.get("service", "")
        ports = chk.get("ports") or []
        threads = "10"
        script = os.path.join(run_dir, f"check_{key}.sh")
        hostfile = host_file_for_service(outdir, svc)
        lines = [
            "#!/bin/bash",
            f"# check: {chk.get('name', key)}",
            'cd "$OUTDIR" || exit 1',
            f"SELF={_sh(script)}",
            'source "$OUTDIR/run/svc_lib.sh"',
            f"HOSTFILE={_sh(hostfile)}",
            f"PORTS={_sh(' '.join(str(p) for p in ports))}",
            f"CMD={_sh(chk.get('cmd', ''))}",
            f"CHECK={_sh(key)}",
            f"SVC={_sh(svc)}",
            'RUNFILE="$OUTDIR/run/run_${CHECK}.sh"',
            f"BASE_TIMEOUT=${{TIMEOUT:-8}}",
            f"TOFF={int(chk.get('timeout_off', 5))}",
            'if [ -s "$HOSTFILE" ]; then awk \'NF{print $1}\' "$HOSTFILE" | sort -u > "$RUNFILE"; fi',
            'if [ ! -s "$RUNFILE" ]; then echo "[ ] $CHECK: нет хостов в $HOSTFILE"; exit 0; fi',
            'run_pair() {',
            '  local ip="$1" port="$2"',
            '  local cmd="$CMD"',
            '  cmd="${cmd//\\{ip\\}/$ip}"',
            '  cmd="${cmd//\\{port\\}/$port}"',
            '  cmd="${cmd//\\{ports\\}/$PORTS}"',
            '  cmd="${cmd//\\{service\\}/$SVC}"',
            '  cmd="${cmd//\\{outdir\\}/$OUTDIR}"',
            '  cmd="${cmd//\\{timeout\\}/$((BASE_TIMEOUT + TOFF))}"',
            '  cmd="${cmd//\\{cf_timeout\\}/$((BASE_TIMEOUT + TOFF))}"',
            '  cmd="${cmd//\\{guest_user\\}/${GUEST_USER:-qwe}}"',
            '  run_check "$CHECK" "$ip" "$port" "$SVC" "$((BASE_TIMEOUT + TOFF))" "$cmd"',
            '}',
            '# запуск одной пары через рекурсию (надёжнее export -f + xargs)',
            'if [ "$1" = "--pair" ]; then run_pair "$2" "$3"; exit $?; fi',
            'pairs() {',
            '  while read -r ip; do',
            '    [ -z "$ip" ] && continue',
            '    for p in $PORTS; do echo "$ip $p"; done',
            '  done < "$RUNFILE"',
            '}',
            'GUEST_USER="${GUEST_USER:-qwe}"',
            'export HOSTFILE PORTS CMD CHECK SVC BASE_TIMEOUT TOFF GUEST_USER',
            'pairs | xargs -P "${THREADS:-10}" -n 2 bash "$SELF" --pair',
            'echo "[ok] $CHECK завершена"',
        ]
        with open(script, "w") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(script, 0o755)
        generated.append((key, script, chk))

    runner = os.path.join(outdir, "_service_runner.sh")
    with open(runner, "w") as f:
        f.write("#!/bin/bash\n# generated\ncd \"$OUTDIR\" || exit 1\n"
                'for s in "$OUTDIR"/run/check_*.sh; do [ -f "$s" ] || continue; bash "$s"; done\n'
                'echo "==== service recon завершён ===="\n')
    os.chmod(runner, 0o755)
    return generated


def write_window_check_script(outdir, chk):
    """Скрипт для проверки, запущенной в отдельном tmux-окне."""
    run_dir = os.path.join(outdir, "run")
    os.makedirs(run_dir, exist_ok=True)
    path = os.path.join(run_dir, f"window_{chk['key']}.sh")
    log, rc = stage_paths(outdir, f"chk_{chk['key']}")
    hostfile = host_file_for_service(outdir, chk.get("service", ""))
    ports = " ".join(str(p) for p in (chk.get("ports") or []))
    cmd_line = f"bash $OUTDIR/run/check_{chk['key']}.sh"
    lines = [
        "#!/bin/bash",
        f"cd {_sh(outdir)}",
        "export PYTHONUNBUFFERED=1",
        f"export OUTDIR={_sh(outdir)}",
        f"export THREADS={_sh(str(chk.get('_threads', '10')))}",
        f"export TIMEOUT={_sh(str(chk.get('_timeout', '8')))}",
        'source "$OUTDIR/run/svc_lib.sh"',
        f"rm -f {_sh(rc)}",
        "{",
        "  printf '\\033[1;36m┌─ %s ─────────────────────────────────────────\\033[0m\\n' " + _sh("Проверка: " + chk.get("name", chk["key"])),
        "  printf '\\033[1;36m│\\033[0m started : %s\\n' \"$(date '+%Y-%m-%d %H:%M:%S')\"",
        "  printf '\\033[1;36m│\\033[0m cmd     : %s\\n' " + _sh(chk.get("cmd", "")),
        "  printf '\\033[1;36m└─ output ───────────────────────────────────\\033[0m\\n'",
        "} 2>&1 | tee -a " + _sh(log),
        "(",
        cmd_line,
        f") 2>&1 | stdbuf -oL -eL tee -a {_sh(log)}",
        "rc=${PIPESTATUS[0]}",
        "{",
        "  if [ \"$rc\" = 0 ]; then __c='\\033[1;32m'; else __c='\\033[1;31m'; fi",
        "  printf '%b── готово: rc=%s ──%s\\n' \"$__c\" \"$rc\" '\\033[0m'",
        "} 2>&1 | tee -a " + _sh(log),
        f"echo \"$rc\" > {_sh(rc)}",
    ]
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(path, 0o755)
    return path, log, rc


# ------------------------------------------------ подготовка ----

def prepare_project_files(project, pipeline, outdir):
    os.makedirs(outdir, exist_ok=True)
    for sub in ("logs", "run", "artifacts", "screenshots", "service"):
        os.makedirs(os.path.join(outdir, sub), exist_ok=True)
    write_scope_files(outdir, project.get("scope", ""), project.get("exclude", ""))
    with open(os.path.join(outdir, "_web_runner.sh"), "w") as f:
        f.write(WEB_RUNNER_TMPL)
    os.chmod(os.path.join(outdir, "_web_runner.sh"), 0o755)
    write_service_scripts(outdir, pipeline)
    write_status_panel(outdir)


def log_tail(path, offset=0, limit=200_000):
    if not os.path.exists(path):
        return "", offset
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        if offset <= 0 or offset > size:
            start = max(0, size - limit)
        else:
            start = offset
        f.seek(start)
        data = f.read(limit)
        new_size = f.tell()
    text = data.decode("utf-8", errors="replace")
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
    return text, new_size
