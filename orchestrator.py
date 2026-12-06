"""Оркестратор: DAG стадий поверх tmux + разбор артефактов.

Состояние стадий берётся из logs/<key>.rc (код возврата), а не из памяти
процесса — поэтому после рестарта веба всё восстанавливается.
"""

import json
import os
import re
import threading
import time

import parsers
import runner
import store

BASE = os.path.dirname(os.path.abspath(__file__))
PROJECTS_DIR = os.path.join(BASE, "projects")

_lock = threading.RLock()
_parsed_marks = {}  # (pid, stage_key) -> mtime
ARMED = set()       # проекты, у которых пайплайн запущен и ждёт зависимостей


def project_dir(project):
    return os.path.join(PROJECTS_DIR, project["name"])


def _pipeline(pid):
    data, ver = store.get_pipeline(pid)
    if not data:
        import pipelines
        data = pipelines.default_pipeline()
        ver = store.save_pipeline(pid, data, "init")
    return data, ver


def _stage_by_key(pipeline, key):
    for st in pipeline.get("stages", []):
        if st["key"] == key:
            return st
    return None


def stage_status(project, key):
    log, rc = runner.stage_paths(project_dir(project), key)
    st = store.stage_all(project["id"]).get(key) or {}
    if os.path.exists(rc):
        return st.get("status") if st.get("status") in ("done", "failed") else "done"
    if runner.pane_alive(project["name"], key):
        return "running"
    if runner.session_exists(project["name"]) and runner.window_exists(project["name"], key):
        # окно осталось (remain-on-exit), но процесс умер: стадия завершилась
        return st.get("status", "done")
    return st.get("status", "pending")


def _mark(project, key, status, rc=""):
    store.stage_set(project["id"], key, status=status, rc=rc,
                    started=store.now() if status == "running" else None,
                    ended=store.now() if status in ("done", "failed") else None)


def check_rc_files(project):
    """Синхронизировать статусы с файлами .rc, разобрать завершённые стадии."""
    outdir = project_dir(project)
    if not os.path.isdir(outdir):
        return
    pipeline, _ = _pipeline(project["id"])
    logs = os.path.join(outdir, "logs")
    if not os.path.isdir(logs):
        return
    changed = []
    for fname in os.listdir(logs):
        if not fname.endswith(".rc"):
            continue
        key = fname[:-3]
        path = os.path.join(logs, fname)
        status = store.stage_all(project["id"]).get(key, {}).get("status", "pending")
        if status in ("done", "failed"):
            continue
        try:
            rc = open(path).read().strip()
        except OSError:
            rc = "?"
        ok = rc == "0"
        _mark(project, key, "done" if ok else "failed", rc)
        changed.append((key, ok))
        _parse_stage(project, pipeline, key)
    return changed


def _parse_stage(project, pipeline, key):
    outdir = project_dir(project)
    st = _stage_by_key(pipeline, key)
    try:
        if key == "masscan":
            split = (st or {}).get("split") or {}
            raw = os.path.join(outdir, "masscan.txt")
            ips, pairs = parsers.parse_masscan_live(raw, outdir)
            if split:
                parsers.split_masscan(outdir, pairs, split)
            parsers.add_masscan_hosts_json(outdir, ips, pairs)
            _finding(project, "info", "masscan", "", None, "", f"Masscan: {len(ips)} живых хостов",
                     detail=f"Открытых пар ip:port — {len(pairs)}")
        elif key == "nmap_ping":
            ips = parsers.parse_gnmap_up(os.path.join(outdir, "nmap_ping.gnmap"))
            with open(os.path.join(outdir, "live_nmap_hosts.txt"), "w") as f:
                f.write("\n".join(ips) + ("\n" if ips else ""))
            _finding(project, "info", "nmap_ping", "", None, "",
                     f"Ping sweep: {len(ips)} живых хостов")
        elif key == "merge":
            merged = _do_merge(project)
            _finding(project, "info", "merge", "", None, "",
                     f"Объединено хостов: {len(merged)}")
        elif key in ("nmap_top", "nmap_all"):
            xml = os.path.join(outdir, f"{key}.xml")
            hosts = parsers.parse_nmap_xml(xml, key)
            parsers.update_hosts_json(outdir, hosts)
            open_ports = sum(len(h["ports"]) for h in hosts.values())
            _finding(project, "info", key, "", None, "",
                     f"{st['name'] if st else key}: {len(hosts)} хостов, {open_ports} открытых портов")
            services = {}
            for ip, rec in hosts.items():
                for p in rec["ports"].values():
                    svc = p.get("service") or "unknown"
                    services.setdefault(svc, set()).add(f"{ip}:{p['port']}")
            for svc, addrs in services.items():
                if svc in ("unknown", "tcpwrapped", ""):
                    continue
                for a in sorted(addrs)[:50]:
                    ip, port = a.rsplit(":", 1)
                    _finding(project, "info", key, ip, int(port), svc,
                             f"{svc}", detail=f"nmap {key}", dedup=f"svcpres|{key}|{ip}|{port}|{svc}")
        elif key == "web":
            entries = parsers.parse_web(outdir)
            for e in entries:
                host = e.get("host", "")
                port = e.get("port")
                if port is None:
                    p = e["url"].split(":")
                    port = 443 if e["url"].startswith("https") else 80
                title = e.get("title") or ""
                sts = e.get("status")
                _finding(project, "info", "web", host, int(port) if str(port).isdigit() else None,
                         "http", f"Web: {sts} {title or e['url']}"[:120],
                         detail=e["url"] + (("  [" + ",".join(e.get("tags", [])) + "]") if e.get("tags") else ""),
                         cmd="httpx", dedup=f"web|{e['url']}")
                for t in e.get("tech", [])[:10]:
                    _finding(project, "info", "web", host, int(port) if str(port).isdigit() else None,
                             "http", f"Tech: {t}", detail=e["url"],
                             dedup=f"tech|{e['url']}|{t}")
        elif key == "service":
            findings = parsers.parse_service_results(outdir, pipeline)
            for f in findings:
                _finding(project, f["severity"], f["source"], f["host"], f["port"],
                         f["service"], f["title"], detail=f["detail"], cmd=f["cmd"],
                         evidence=f["evidence"], dedup=f["dedup"])
            _finding(project, "info", "service", "", None, "",
                     f"Service recon завершён: {len(findings)} находок")
    except Exception as e:  # парсер не должен ронять сервер
        _finding(project, "info", "system", "", None, "", "Ошибка парсинга стадии",
                 detail=f"{key}: {e}")


def _finding(project, severity, source, host, port, service, title, detail="",
             cmd="", evidence="", dedup=None):
    store.add_finding(project["id"], severity, source, host, port, service, title,
                      detail=detail, cmd=cmd, evidence=evidence, dedup=dedup)


# -------------------------------------------------- запуск стадий ----

def _ctx(project, pipeline, stage):
    outdir = project_dir(project)
    return runner.build_ctx(project, pipeline, stage or {}, outdir)


def run_stage(project, key, force=False):
    """Запустить стадию в tmux-окне. Возвращает (ok, message)."""
    with _lock:
        pipeline, ver = _pipeline(project["id"])
        st = _stage_by_key(pipeline, key)
        if not st:
            return False, f"стадия {key} не найдена"
        outdir = project_dir(project)
        runner.prepare_project_files(project, pipeline, outdir)

        if st.get("kind") == "internal":
            _run_internal(project, pipeline, st)
            return True, "internal"

        extra = {}
        # auto-параметры masscan, если поля пусты
        ctx = _ctx(project, pipeline, st)

        cmd = runner.render(st.get("cmd", ""), ctx)
        env = runner.stage_env(ctx)
        if st.get("vars"):
            for k in st["vars"]:
                if k in ctx:
                    env[k.upper()] = str(ctx[k])
        script, log, rc = runner.write_stage_script(outdir, key, cmd, env,
                                                   title=f"{st.get('name', key)} [{key}]")
        if force and os.path.exists(rc):
            os.remove(rc)
        elif os.path.exists(rc) and not force:
            pass
        store.stage_set(project["id"], key, status="running", started=store.now(),
                        cmd=cmd, rc="")
        runner.new_window(project["name"], key, f"bash {script}")
        store.update_project(project["id"], status="running")
        return True, cmd


def _run_internal(project, pipeline, st):
    key = st["key"]
    outdir = project_dir(project)
    log, rc = runner.stage_paths(outdir, key)
    store.stage_set(project["id"], key, status="running", started=store.now(), cmd="(internal)")
    try:
        if key == "merge":
            merged = _do_merge(project)
            os.makedirs(os.path.dirname(log), exist_ok=True)
            with open(log, "a") as f:
                f.write(f"{time.strftime('%H:%M:%S')} merge: {len(merged)} хостов -> all_live_hosts.txt\n")
            with open(rc, "w") as f:
                f.write("0")
            _mark(project, key, "done", "0")
            _finding(project, "info", "merge", "", None, "",
                     f"Объединено хостов: {len(merged)}", dedup=f"merge|{len(merged)}")
        else:
            with open(rc, "w") as f:
                f.write("0")
            _mark(project, key, "done", "0")
    except Exception as e:
        with open(rc, "w") as f:
            f.write("1")
        _mark(project, key, "failed", "1")
        _finding(project, "info", "system", "", None, "", "Ошибка internal-стадии",
                 detail=f"{key}: {e}")


def _do_merge(project):
    outdir = project_dir(project)
    return parsers.merge_live(outdir, ["live_hosts.txt", "live_nmap_hosts.txt"])


def start_pipeline(project, keys=None, force=False):
    """Вооружить пайплайн: планировщик запустит стадии по готовности зависимостей."""
    pipeline, _ = _pipeline(project["id"])
    runner.prepare_project_files(project, pipeline, project_dir(project))
    ARMED.add(project["id"])
    started = scheduler_tick(project, only_keys=keys, force=force) or []
    if project.get("autostart_responder"):
        res = start_responder(project)
        started.append(f"responder:{'running' if res[0] else 'failed'}")
    store.update_project(project["id"], status="running")
    return started


def apply_profile(project, profile_key):
    """Применить профиль (набор стадий) к проекту: сохранить новой версией пайплайна."""
    import pipelines as pl_mod
    prof = pl_mod.PROFILES.get(profile_key)
    if not prof:
        return False, f"неизвестный профиль: {profile_key}", 0
    data, _ = _pipeline(project["id"])
    by_id = {s["key"]: s for s in data.get("stages", [])}
    enabled_ids = [s["id"] for s in prof["steps"] if s.get("enabled", True)]
    cmd_overrides = {s["id"]: s["command"] for s in prof["steps"]}
    allowed_extra = set(prof.get("keep_enabled", []))
    for st in data.get("stages", []):
        st["enabled"] = st["key"] in enabled_ids or st["key"] in allowed_extra
        if st["key"] in cmd_overrides:
            st["cmd"] = cmd_overrides[st["key"]]
        if st["kind"] == "stage" and st["key"] in enabled_ids and st["key"] not in cmd_overrides:
            st["enabled"] = False
    ver = store.save_pipeline(project["id"], data, f"profile: {profile_key}")
    outdir = project_dir(project)
    if os.path.isdir(outdir):
        with open(os.path.join(outdir, "pipeline.json"), "w") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
    return True, f"применён профиль {prof['name']}", ver


def scheduler_tick(project, only_keys=None, force=False):
    """Запустить все pending-стадии, у которых готовы зависимости.

    Состояние — только файлы/БД, поэтому логика переживает рестарт веба.
    """
    if project["id"] not in ARMED:
        return []
    pipeline, _ = _pipeline(project["id"])
    check_rc_files(project)
    launched = []
    pending_any = False
    for st in pipeline.get("stages", []):
        key = st["key"]
        if not st.get("enabled", True) or st.get("gate") == "manual":
            continue
        if only_keys and key not in only_keys:
            continue
        status = stage_status(project, key)
        if status not in ("pending", "blocked"):
            if status == "running":
                pending_any = True
            continue
        deps = [d for d in (st.get("deps") or [])]
        dep_status = {d: stage_status(project, d) for d in deps}
        if any(s in ("failed", "stopped") for s in dep_status.values()):
            if status != "blocked":
                _mark(project, key, "blocked", "blocked")
                _finding(project, "info", "scheduler", "", None, "",
                         f"Стадия {st.get('name', key)} заблокирована: зависимость упала",
                         dedup=f"blocked|{key}")
            pending_any = True
            continue
        if all(s == "done" for s in dep_status.values()):
            ok, msg = run_stage(project, key, force=force)
            if ok:
                launched.append(key)
                pending_any = True
            continue
        pending_any = True
    if not pending_any:
        ARMED.discard(project["id"])
        store.update_project(project["id"], status="done")
    return launched


def stop_pipeline(project):
    """Остановить все окна стадий и снять пайплайн «с взвода»."""
    pipeline, _ = _pipeline(project["id"])
    ARMED.discard(project["id"])
    stopped = []
    for st in pipeline.get("stages", []):
        key = st["key"]
        if st.get("kind") == "internal":
            continue
        if runner.session_exists(project["name"]) and runner.window_exists(project["name"], key):
            runner.kill_window(project["name"], key)
            _mark(project, key, "stopped", "stopped")
            stopped.append(key)
        elif runner.session_exists(project["name"]) and \
                runner.window_exists(project["name"], f"chk_{key}"):
            pass  # окна проверок чистятся отдельно
    store.update_project(project["id"], status="stopped")
    return stopped


def responder_health(project):
    """Живой ли responder: окно есть, процесс есть, нет ли ошибок старта.

    Возвращает dict: alive, pid, busy (занятые порты), errors (строки лога
    'Error starting ...').
    """
    slug = project["name"]
    alive = runner.pane_alive(slug, "responder")
    pid = None
    if alive:
        p = runner.tmux("list-panes", "-t", f"{runner.session_name(slug)}:responder",
                        "-F", "#{pane_pid}")
        if p.returncode == 0 and p.stdout.strip():
            try:
                pid = int(p.stdout.split()[0])
            except ValueError:
                pid = None
    outdir = project_dir(project)
    log, _rc = runner.stage_paths(outdir, "responder")
    errors = []
    if os.path.exists(log):
        try:
            text = open(log, encoding="utf-8", errors="replace").read()
            ansi = re.compile(r"\x1b\[[0-9;]*m")
            for ln in text.splitlines():
                clean = ansi.sub("", ln).strip()
                # отсекаем баннер: строка 'cmd : <команда>' может содержать текст ошибки
                if "Error starting" in clean and not clean.startswith(("│", "┌", "└", "cmd")):
                    errors.append(clean)
        except OSError:
            pass
    return {"alive": bool(alive), "pid": pid,
            "busy": runner.busy_ports() if alive and errors else [],
            "errors": errors}


def start_responder(project):
    pipeline, _ = _pipeline(project["id"])
    st = _stage_by_key(pipeline, "responder")
    if not st:
        return False, "нет стадии responder"
    outdir = project_dir(project)
    log, _ = runner.stage_paths(outdir, "responder")

    # 1) уже крутится и окно не умерло? тогда честно говорим об этом
    health = responder_health(project)
    if health["alive"]:
        return True, "уже запущен; если надо — перезапусти кнопкой «restart» или в его окне"

    # 2) порты: responder молча пишет 'Error starting ...', если 53/80/445 заняты
    busy = runner.busy_ports()
    if busy:
        hints = "; ".join(runner.port_hint(p) for p in busy[:6])
        tail = "" if len(busy) <= 6 else f" и ещё {len(busy)-6}"
        # это не фатально: автозапуск продолжается, но в лог уйдёт предупреждение
        warn = (f"занятые порты: {hints}{tail}. Responder их пропустит "
                f"(это нормально, если там уже твои сервисы: веб-превью, smbd и т.п.)")
    else:
        warn = ""

    runner.prepare_project_files(project, pipeline, outdir)
    ctx = _ctx(project, pipeline, st)
    cmd = runner.render(st["cmd"], ctx)
    script, log, rc = runner.write_stage_script(outdir, "responder", cmd,
                                                runner.stage_env(ctx),
                                                title="Responder [responder]")
    if os.path.exists(rc):
        os.remove(rc)
    if warn:
        try:
            with open(log, "a", encoding="utf-8") as f:
                f.write(f"[!] {warn}\n")
        except OSError:
            pass
    store.stage_set(project["id"], "responder", status="running", started=store.now(), cmd=cmd)
    runner.new_window(project["name"], "responder", f"bash {script}")
    return True, cmd


def _kill_stage_process(project, key):
    """Убить процесс стадии по pid-файлу (иначе responder переживёт закрытие окна)."""
    import signal, time as _t
    pidfile = runner.stage_pid_path(project_dir(project), key)
    if not os.path.exists(pidfile):
        return False
    try:
        pid = int(open(pidfile).read().strip())
    except (ValueError, OSError):
        return False
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(os.getpgid(pid), sig)
        except ProcessLookupError:
            return True
        except PermissionError:
            # процесс под root, мы не можем — сообщаем
            return False
        _t.sleep(0.4)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
    return True


def stop_stage(project, key):
    _kill_stage_process(project, key)
    if runner.window_exists(project["name"], key):
        runner.kill_window(project["name"], key)
    _mark(project, key, "stopped", "stopped")
    return True


def restart_stage(project, key):
    stop_stage(project, key)
    return run_stage(project, key, force=True)


def downstream_keys(pipeline, key):
    """Все стадии, транзитивно зависящие от key."""
    out, frontier = set(), {key}
    while frontier:
        cur = frontier.pop()
        for st in pipeline.get("stages", []):
            if cur in (st.get("deps") or []) and st["key"] not in out:
                out.add(st["key"])
                frontier.add(st["key"])
    return out


def restart_cascade(project, key):
    """Перезапустить стадию и сбросить все зависимые стадии в pending."""
    pipeline, _ = _pipeline(project["id"])
    outdir = project_dir(project)
    for dep in downstream_keys(pipeline, key):
        try:
            runner.kill_window(project["name"], dep)
        except Exception:
            pass
        log, rc = runner.stage_paths(outdir, dep)
        for f in (rc,):
            if os.path.exists(f):
                os.remove(f)
        store.stage_set(project["id"], dep, status="pending", rc="", cmd="")
    ARMED.add(project["id"])
    ok, msg = run_stage(project, key, force=True)
    return ok, msg, sorted(downstream_keys(pipeline, key))


# ---------------------------- проверки в отдельных окнах ------------

def window_checks(pipeline):
    return [c for c in pipeline.get("service_checks", [])
            if c.get("enabled", True) and c.get("window")]


def run_window_check(project, check_key, timeout=None, threads=None):
    pipeline, _ = _pipeline(project["id"])
    chk = next((c for c in pipeline.get("service_checks", []) if c["key"] == check_key), None)
    if not chk:
        return False, "проверка не найдена"
    outdir = project_dir(project)
    runner.prepare_project_files(project, pipeline, outdir)
    chk2 = dict(chk)
    chk2["_threads"] = str(threads or (pipeline.get("vars", {}).get("threads") or {}).get("value") or 10)
    chk2["_timeout"] = str(timeout or 8)
    script, log, rc = runner.write_window_check_script(outdir, chk2)
    if os.path.exists(rc):
        os.remove(rc)
    win = f"chk_{check_key}"
    store.stage_set(project["id"], win, status="running", started=store.now(), cmd=chk["cmd"])
    runner.new_window(project["name"], win, f"bash {script}")
    return True, win


def window_check_status(project, check_key):
    outdir = project_dir(project)
    log, rc = runner.stage_paths(outdir, f"chk_{check_key}")
    if os.path.exists(rc):
        rc_val = open(rc).read().strip()
        return "done" if rc_val == "0" else "failed"
    if runner.session_exists(project["name"]) and runner.window_exists(project["name"], f"chk_{check_key}"):
        return "running"
    return "pending"


def collect_window_check(project, check_key):
    pipeline, _ = _pipeline(project["id"])
    chk = next((c for c in pipeline.get("service_checks", []) if c["key"] == check_key), None)
    if not chk:
        return 0
    findings = parsers.parse_window_check(project_dir(project), check_key, chk)
    for f in findings:
        _finding(project, f["severity"], f["source"], f["host"], f["port"],
                 f["service"], f["title"], detail=f["detail"], cmd=f["cmd"],
                 evidence=f["evidence"], dedup=f["dedup"])
    return len(findings)


def collect_responder(project):
    """Разобрать лог responder на хэши/cleartext."""
    outdir = project_dir(project)
    log, rc = runner.stage_paths(outdir, "responder")
    text = runner.log_tail(log)[0]
    loot = parsers.parse_responder_log(text)
    n = 0
    for item in loot:
        added = store.add_finding(
            project["id"], item["severity"], "responder",
            item.get("host", ""), None, "responder", item["title"],
            detail=item["value"], cmd="", evidence=item["value"][:300],
            dedup=f"responder|{item['kind']}|{item['value']}")
        n += 1 if added else 0
    return loot


def project_summary(project):
    """Краткая сводка для UI header: stage statuses + findings counts + ip count."""
    pipeline, _ = _pipeline(project["id"])
    stages = {s["key"]: stage_status(project, s["key"]) for s in pipeline.get("stages", [])}
    counts = store.finding_counts(project["id"])
    outdir = project_dir(project)
    live = 0
    p = os.path.join(outdir, "live_hosts.txt")
    if os.path.exists(p):
        live = sum(1 for _ in open(p))
    return {"stages": stages, "findings": counts, "live_hosts": live,
            "windows": runner.list_windows(project["name"]) if runner.session_exists(project["name"]) else []}


def export_hosts(project):
    outdir = project_dir(project)
    path = os.path.join(outdir, "all_live_hosts.txt")
    if not os.path.exists(path):
        _do_merge(project)
        path = os.path.join(outdir, "all_live_hosts.txt")
    ips = [l.strip() for l in open(path) if l.strip()]
    return ips
