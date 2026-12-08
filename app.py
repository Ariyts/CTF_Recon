#!/usr/bin/env python3
"""ctfrecon — веб-оркестратор CTF-разведки поверх tmux.

Запуск (нужен root из-за masscan/responder/raw sockets):
    sudo python3 app.py [--port 8000] [--host 127.0.0.1]

Слушает ТОЛЬКО loopback: приложение осознанно позволяет менять команды,
поэтому наружу его выставлять нельзя.
"""

import argparse
import json
import mimetypes
import os
import re
import shutil
import subprocess
import sys
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import orchestrator
import parsers
import pipelines
import runner
import store

BASE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(BASE, "static")


def _check_root():
    if os.geteuid() != 0:
        print("[!] Запуск требует root (masscan, responder, raw sockets).")
        print("    sudo python3 app.py")
        sys.exit(1)


def jsonrpc_response(handler, code, obj):
    data = json.dumps(obj, ensure_ascii=False).encode()
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(data)


class API:
    """Все обработчики API. Каждый возвращает (status, payload)."""

    # ---------------------------------------------------- системное ----

    @staticmethod
    def system_info():
        tools = {}
        for t in ["tmux", "masscan", "nmap", "httpx", "responder", "nxc", "nuclei",
                  "curl", "ldapsearch", "redis-cli", "mongosh", "psql", "showmount",
                  "rpcinfo", "nc", "tnscmd10g", "nmblookup", "smbclient", "firefox"]:
            tools[t] = shutil.which(t) is not None
        iface_out = ""
        try:
            iface_out = subprocess.run(["ip", "-brief", "link", "show"],
                                       capture_output=True, text=True, timeout=5).stdout
        except Exception:
            pass
        ifaces = []
        for line in iface_out.splitlines():
            if not line.strip():
                continue
            name = line.split()[0]
            if name == "lo":
                continue
            state = " ".join(line.split()[1:3])
            ifaces.append({"name": name, "state": state})
        return {
            "root": os.geteuid() == 0,
            "tools": tools,
            "ifaces": ifaces,
            "sessions": [p["name"] for p in store.list_projects()],
            "version": 1,
            "diag": runner.diag_info(),
            "tmux_cmd": ("sudo " if os.geteuid() == 0 else "") + runner.tmux_prefix() + " ls",
        }

    @staticmethod
    def detect_iface(body):
        scope = body.get("scope", "")
        return {"iface": runner.auto_iface(scope)}

    @staticmethod
    def auto_params(body):
        scope = body.get("scope", "")
        rate, retries, wait, hint = runner.auto_masscan_params(scope)
        return {"total": runner.count_scope_hosts(scope), "size_hint": hint,
                "rate": rate, "retries": retries, "wait": wait}

    # ----------------------------------------------------- проекты ----

    @staticmethod
    def projects_list():
        return {"projects": store.list_projects()}

    @staticmethod
    def projects_create(body):
        name = (body.get("name") or "").strip()
        if not name:
            return 400, {"error": "имя проекта обязательно"}
        if not re.match(r"^[A-Za-z0-9_.-]{1,48}$", name):
            return 400, {"error": "имя: только латиница/цифры/._- (до 48 символов)"}
        if store.get_project_by_name(name):
            return 400, {"error": "проект с таким именем уже есть"}
        scope = body.get("scope") or ""
        if not runner.scope_entries(scope):
            return 400, {"error": "пустой scope"}
        pl = pipelines.default_pipeline()
        if body.get("top_ports"):
            for st in pl["stages"]:
                if st["key"] == "nmap_top":
                    st["vars"]["top_ports"]["value"] = str(body["top_ports"])
        if body.get("masscan_rate"):
            for st in pl["stages"]:
                if st["key"] == "masscan":
                    st["vars"]["rate"]["value"] = str(body["masscan_rate"])
                    st["vars"]["retries"]["value"] = str(body.get("masscan_retries") or "")
                    st["vars"]["wait"]["value"] = str(body.get("masscan_wait") or "")
        pid = store.create_project(name, scope, body.get("exclude") or "",
                                   body.get("iface") or "auto",
                                   bool(body.get("autostart_responder", True)), pl)
        project = store.get_project(pid)
        # сразу создаём артефакты (scope.txt и т.п.), чтобы вкладка «Файлы» была живой
        try:
            runner.prepare_project_files(project, pl, orchestrator.project_dir(project))
        except Exception:
            pass
        autostart = bool(body.get("autostart", True))
        result = {"id": pid, "name": name, "started": [], "attach": ""}
        if autostart:
            try:
                started = orchestrator.start_pipeline(project)
                result["started"] = started
                result["attach"] = runner.attach_cmd(name)
            except Exception as e:
                result["error"] = f"проект создан, но старт не удался: {e}"
        return result

    @staticmethod
    def project_get(pid):
        project = store.get_project(pid)
        if not project:
            return 404, {"error": "нет проекта"}
        data = dict(project)
        pipeline, ver = orchestrator._pipeline(pid)
        data["pipeline_version"] = ver
        st = store.stage_all(pid)
        data["stages"] = []
        for s in pipeline.get("stages", []):
            rec = dict(s)
            rec["status"] = orchestrator.stage_status(project, s["key"])
            rec["state"] = st.get(s["key"], {})
            data["stages"].append(rec)
        data["findings"] = store.finding_counts(pid)
        data["session_alive"] = runner.session_exists(project["name"])
        # диагностика responder: жив ли процесс, какие порты заняты, есть ли 'Error starting'
        try:
            data["responder"] = orchestrator.responder_health(project)
        except Exception:
            data["responder"] = {"alive": False, "pid": None, "busy": [], "errors": []}
        data["attach"] = (("sudo " if os.geteuid() == 0 else "") + runner.attach_cmd(project["name"]))
        return data

    @staticmethod
    def project_update(pid, body):
        allowed = {k: body[k] for k in ("scope", "exclude", "iface", "autostart_responder")
                   if k in body}
        store.update_project(pid, **allowed)
        project = store.get_project(pid)
        outdir = orchestrator.project_dir(project)
        runner.write_scope_files(outdir, project["scope"], project["exclude"])
        return {"ok": True}

    @staticmethod
    def project_delete(pid):
        project = store.get_project(pid)
        if project:
            try:
                runner.kill_session(project["name"])
            except Exception:
                pass
            store.delete_project(pid)
        return {"ok": True}

    # ---------------------------------------------------- пайплайн ----

    @staticmethod
    def pipeline_get(pid):
        data, ver = orchestrator._pipeline(pid)
        return {"pipeline": data, "version": ver}

    @staticmethod
    def pipeline_versions(pid):
        return {"versions": store.list_versions(pid)}

    @staticmethod
    def pipeline_version_get(pid, version):
        data = store.get_version(pid, version)
        if not data:
            return 404, {"error": "версия не найдена"}
        return {"pipeline": data, "version": version}

    @staticmethod
    def pipeline_save(pid, body):
        data = body.get("pipeline")
        if not isinstance(data, dict):
            return 400, {"error": "нужен объект pipeline"}
        err = validate_pipeline(data)
        if err:
            return 400, {"error": err}
        ver = store.save_pipeline(pid, data, body.get("note") or "")
        project = store.get_project(pid)
        outdir = orchestrator.project_dir(project)
        if os.path.isdir(outdir):
            with open(os.path.join(outdir, "pipeline.json"), "w") as f:
                json.dump(data, f, ensure_ascii=False, indent=1)
            runner.prepare_project_files(project, data, outdir)
        return {"ok": True, "version": ver}

    @staticmethod
    def pipeline_preview(pid, body):
        """Отрендерить команды всех стадий с реальными значениями."""
        project = store.get_project(pid)
        if not project:
            return 404, {"error": "нет проекта"}
        pipeline = body.get("pipeline") or orchestrator._pipeline(pid)[0]
        outdir = orchestrator.project_dir(project)
        out = []
        ctx_base = runner.build_ctx(project, pipeline, {}, outdir)
        for st in pipeline.get("stages", []):
            ctx = runner.build_ctx(project, pipeline, st, outdir)
            out.append({"key": st["key"], "name": st.get("name", st["key"]),
                        "kind": st.get("kind"), "deps": st.get("deps", []),
                        "enabled": st.get("enabled", True),
                        "command": runner.render(st.get("cmd", ""), ctx)
                        if st.get("kind") != "internal" else "(внутренняя: merge)"})
        return {"stages": out, "ctx": {k: str(v) for k, v in ctx_base.items()}}

    @staticmethod
    def pipeline_reset(pid):
        data = pipelines.default_pipeline()
        ver = store.save_pipeline(pid, data, "reset to default")
        return {"ok": True, "version": ver, "pipeline": data}

    # ------------------------------------------------------ стадии ----

    @staticmethod
    def stage_run(pid, key):
        project = store.get_project(pid)
        ok, msg = orchestrator.run_stage(project, key, force=True)
        if not ok:
            return 400, {"error": msg}
        return {"ok": True, "cmd": msg}

    @staticmethod
    def stage_stop(pid, key):
        project = store.get_project(pid)
        orchestrator.stop_stage(project, key)
        return {"ok": True}

    @staticmethod
    def stage_restart(pid, key, body=None):
        project = store.get_project(pid)
        body = body or {}
        if body.get("cascade"):
            ok, msg, deps = orchestrator.restart_cascade(project, key)
            return {"ok": ok, "cmd": msg, "reset": deps}
        ok, msg = orchestrator.restart_stage(project, key)
        return {"ok": ok, "cmd": msg}

    @staticmethod
    def stage_log(pid, key, query):
        project = store.get_project(pid)
        outdir = orchestrator.project_dir(project)
        offset = int(query.get("offset", ["0"])[0] or 0)
        log, rc = runner.stage_paths(outdir, key)
        text, new_offset = runner.log_tail(log, offset)
        rc_val = open(rc).read().strip() if os.path.exists(rc) else None
        return {"log": text, "offset": new_offset,
                "rc": rc_val,
                "status": orchestrator.stage_status(project, key)}

    @staticmethod
    def stage_sync(pid):
        project = store.get_project(pid)
        changed = orchestrator.check_rc_files(project) or []
        launched = orchestrator.scheduler_tick(project) or []
        return {"changed": [c[0] for c in changed], "launched": launched}

    @staticmethod
    def pipeline_start(pid, body):
        project = store.get_project(pid)
        started = orchestrator.start_pipeline(project, keys=body.get("keys"),
                                              force=bool(body.get("force", True)))
        return {"started": started, "attach": runner.attach_cmd(project["name"])}

    @staticmethod
    def responder_start(pid):
        project = store.get_project(pid)
        ok, msg = orchestrator.start_responder(project)
        health = orchestrator.responder_health(project)
        return {"ok": ok, "cmd": msg, "health": health}

    @staticmethod
    def responder_loot(pid):
        project = store.get_project(pid)
        loot = orchestrator.collect_responder(project)
        return {"loot": loot}

    @staticmethod
    def responder_stop(pid):
        project = store.get_project(pid)
        orchestrator.stop_stage(project, "responder")
        return {"ok": True}

    # ------------------------------------------------------ хинты ----

    @staticmethod
    def hints_list(pid):
        pipeline, _ = orchestrator._pipeline(pid)
        done = store.hint_list(pid)
        project = store.get_project(pid)
        outdir = orchestrator.project_dir(project)
        live = os.path.join(outdir, "webLive.txt")
        urls = []
        if os.path.exists(live):
            urls = [l.split("\t")[0].strip() for l in open(live) if l.strip()]
        hints = []
        for h in pipeline.get("hints", []):
            key = h.get("key")
            cmd = ""
            if key == "hint_nmap_default_acc":
                cmd = ("while read -r url; do host=$(echo \"$url\" | sed -E 's#https?://##' | cut -d: -f1); "
                       "port=$(echo \"$url\" | sed -E 's#https?://##' | cut -d: -f2); "
                       "[ -z \"$port\" ] && port=80; nmap -sV -p \"$port\" --script http-default-accounts \"$host\"; "
                       "done < webLive.txt")
            elif key == "hint_nuclei_default_login":
                cmd = "nuclei -l webLive.txt -tags default-login -o nuclei_default_login.txt"
            elif key == "hint_kerbrute":
                cmd = "kerbrute userenum --dc <DC_IP> -d <DOMAIN> userlist.txt"
            elif key == "hint_hashcat_timeroast":
                cmd = "hashcat -m 31300 timeroast_hashes.txt rockyou.txt"
            elif key == "hint_hashcat_ntlmv2":
                cmd = "hashcat -m 5600 responder_hashes.txt rockyou.txt"
            hints.append({"key": key, "name": h.get("name"), "note": h.get("note", ""),
                          "cmd": cmd, "done": bool(done.get(key, 0)),
                          "web_targets": len(urls)})
        return {"hints": hints}

    @staticmethod
    def hint_toggle(pid, key, body):
        store.hint_toggle(pid, key, bool(body.get("done")))
        return {"ok": True}

    # ---------------------------------------------------- находки ----

    @staticmethod
    def findings_list(pid, query):
        sev = query.get("severity", [None])[0]
        src = query.get("source", [None])[0]
        status = query.get("status", [None])[0]
        findings = store.list_findings(pid, sev, src, status)
        counts = store.finding_counts(pid)
        return {"findings": findings, "counts": counts}

    @staticmethod
    def finding_status(fid, body):
        store.set_finding_status(fid, body.get("status", "new"))
        return {"ok": True}

    @staticmethod
    def findings_clear(pid, body):
        store.clear_findings(pid, body.get("source"))
        return {"ok": True}

    # ------------------------------------------------------ хосты ----

    @staticmethod
    def hosts_list(pid):
        project = store.get_project(pid)
        outdir = orchestrator.project_dir(project)
        path = os.path.join(outdir, "hosts.json")
        hosts = {}
        if os.path.exists(path):
            try:
                with open(path) as f:
                    hosts = json.load(f)
            except json.JSONDecodeError:
                hosts = {}
        web_path = os.path.join(outdir, "web_results.json")
        if os.path.exists(web_path):
            try:
                web = {w.get("host"): w for w in json.load(open(web_path))}
                for ip, rec in hosts.items():
                    if ip in web:
                        rec["web"] = web[ip]
            except Exception:
                pass
        return {"hosts": sorted(hosts.values(), key=lambda h: _ipkey(h["ip"]))}

    @staticmethod
    def hosts_export(pid):
        project = store.get_project(pid)
        ips = orchestrator.export_hosts(project)
        return {"ips": ips, "text": "\n".join(ips)}

    @staticmethod
    def web_list(pid):
        project = store.get_project(pid)
        outdir = orchestrator.project_dir(project)
        entries = []
        wp = os.path.join(outdir, "web_results.json")
        if os.path.exists(wp):
            try:
                entries = json.load(open(wp))
            except Exception:
                entries = []
        shots = os.path.join(outdir, "screenshots")
        have = set(os.listdir(shots)) if os.path.isdir(shots) else set()
        for e in entries:
            e["screenshot"] = _find_screenshot(have, e.get("host", ""))
        return {"web": entries}

    @staticmethod
    def screenshot(pid, fname):
        project = store.get_project(pid)
        path = os.path.join(orchestrator.project_dir(project), "screenshots", fname)
        return path

    @staticmethod
    def files_tree(pid):
        project = store.get_project(pid)
        outdir = orchestrator.project_dir(project)
        items = []
        if os.path.isdir(outdir):
            for root, dirs, files in os.walk(outdir):
                if any(x in root for x in ("/run", "/logs", "/screenshots")):
                    continue
                for f in files:
                    p = os.path.join(root, f)
                    rel = os.path.relpath(p, outdir)
                    items.append({"path": rel, "size": os.path.getsize(p)})
        items.sort(key=lambda x: x["path"])
        return {"files": items}

    @staticmethod
    def file_content(pid, query):
        project = store.get_project(pid)
        rel = query.get("path", [""])[0]
        if ".." in rel:
            return 400, {"error": "bad path"}
        path = os.path.join(orchestrator.project_dir(project), rel)
        if not os.path.isfile(path):
            return 404, {"error": "нет файла"}
        with open(path, errors="replace") as f:
            data = f.read(400_000)
        return {"path": rel, "content": data}

    # ----------------------------------------------- проверки ----

    @staticmethod
    def check_run(pid, key):
        project = store.get_project(pid)
        ok, msg = orchestrator.run_window_check(project, key)
        if not ok:
            return 400, {"error": msg}
        return {"ok": True, "window": msg}

    @staticmethod
    def check_status(pid, key):
        project = store.get_project(pid)
        status = orchestrator.window_check_status(project, key)
        outdir = orchestrator.project_dir(project)
        log, rc = runner.stage_paths(outdir, f"chk_{key}")
        text, _ = runner.log_tail(log, 0, 100_000)
        return {"status": status, "log": text}

    @staticmethod
    def check_collect(pid, key):
        project = store.get_project(pid)
        n = orchestrator.collect_window_check(project, key)
        return {"ok": True, "findings": n}

    @staticmethod
    def check_test(pid, body):
        """Одноразовый прогон проверки на одном хосте (вне tmux)."""
        project = store.get_project(pid)
        cmd_tpl = body.get("cmd") or ""
        host = body.get("host") or ""
        port = body.get("port")
        timeout = int(body.get("timeout") or 25)
        if not re.match(r"^[0-9a-fA-F.:]+$", host) or not cmd_tpl:
            return 400, {"error": "нужны host и cmd"}
        outdir = orchestrator.project_dir(project)
        ctx = runner.build_ctx(project, orchestrator._pipeline(pid)[0], {}, outdir)
        rendered = runner.render(cmd_tpl, ctx)
        rendered = (rendered.replace("{ip}", host).replace("{port}", str(port or ""))
                    .replace("{ports}", str(port or "")).replace("{timeout}", str(timeout))
                    .replace("{cf_timeout}", str(timeout)))
        try:
            p = subprocess.run(["timeout", str(timeout), "bash", "-c", rendered],
                               capture_output=True, text=True, timeout=timeout + 5)
            output = (p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")
            rc = p.returncode
        except subprocess.TimeoutExpired:
            output, rc = "TIMEOUT", 124
        rules = body.get("parse") or []
        matched = []
        for rule in rules:
            ok, detail = parsers._rule_match(rule, output)
            matched.append({"rule": rule, "matched": ok, "detail": detail})
        return {"cmd": rendered, "rc": rc, "output": output[:20_000], "rules": matched}

    # ------------------------------------------------------- tmux ----

    @staticmethod
    def tmux_info(pid):
        project = store.get_project(pid)
        alive = runner.session_exists(project["name"])
        windows = runner.list_windows(project["name"]) if alive else []
        return {"alive": alive, "windows": windows,
                "attach": (("sudo " if os.geteuid() == 0 else "") + runner.attach_cmd(project["name"]))}

    @staticmethod
    def tmux_capture(pid, query):
        project = store.get_project(pid)
        win = query.get("window", [""])[0]
        lines = int(query.get("lines", ["300"])[0])
        text = runner.capture(project["name"], win, lines)
        return {"text": text}

    # ------------------------- профили / стоп -------------------------

    @staticmethod
    def profiles_list():
        return {"profiles": pipelines.profile_names()}

    @staticmethod
    def profile_detail(key):
        prof = pipelines.PROFILES.get(key)
        if not prof:
            return 404, {"error": "нет профиля"}
        return {"key": key, "name": prof["name"], "description": prof.get("description", ""),
                "params": prof.get("params", []),
                "steps": [{"id": s["id"], "name": s["name"],
                           "enabled": s.get("enabled", True),
                           "parallel": s.get("parallel", False),
                           "command": s["command"]} for s in prof.get("steps", [])]}

    @staticmethod
    def profile_apply(pid, body):
        project = store.get_project(pid)
        key = body.get("profile", "")
        ok, msg, ver = orchestrator.apply_profile(project, key)
        if not ok:
            return 400, {"error": msg}
        return {"ok": True, "message": msg, "version": ver}

    @staticmethod
    def pipeline_stop(pid):
        project = store.get_project(pid)
        stopped = orchestrator.stop_pipeline(project)
        return {"ok": True, "stopped": stopped}

    @staticmethod
    def project_summary(pid):
        project = store.get_project(pid)
        return orchestrator.project_summary(project)

    @staticmethod
    def pipeline_export(pid):
        data, ver = orchestrator._pipeline(pid)
        project = store.get_project(pid)
        return {"project": project["name"], "version": ver,
                "pipeline": data}

    @staticmethod
    def pipeline_import(pid, body):
        data = body.get("pipeline")
        if not isinstance(data, dict):
            return 400, {"error": "нужен объект pipeline в теле"}
        err = validate_pipeline(data)
        if err:
            return 400, {"error": err}
        ver = store.save_pipeline(pid, data, body.get("note") or "import")
        project = store.get_project(pid)
        outdir = orchestrator.project_dir(project)
        if os.path.isdir(outdir):
            runner.prepare_project_files(project, data, outdir)
        return {"ok": True, "version": ver}

    @staticmethod
    def tmux_restore(pid):
        """Восстановить сессию: пересоздать окна незавершённых/упавших стадий."""
        project = store.get_project(pid)
        pipeline, _ = orchestrator._pipeline(pid)
        runner.prepare_project_files(project, pipeline, orchestrator.project_dir(project))
        restarted = []
        for st in pipeline.get("stages", []):
            if not st.get("enabled", True) or st.get("kind") == "internal":
                continue
            if st.get("gate") == "manual":
                if runner.window_exists(project["name"], st["key"]):
                    continue
                continue
            status = orchestrator.stage_status(project, st["key"])
            if status not in ("done", "running"):
                ok, _ = orchestrator.run_stage(project, st["key"])
                if ok:
                    restarted.append(st["key"])
        return {"restarted": restarted, "windows": runner.list_windows(project["name"])}


def _ipkey(ip):
    try:
        return tuple(int(x) for x in ip.split("."))
    except Exception:
        return (999,)


def _find_screenshot(have, host):
    if not host:
        return ""
    pat = re.compile(re.escape(host).replace(r"\.", "[._]"))
    for f in have:
        if f.endswith(".png") and (host in f or pat.search(f)):
            return f
    return ""


def validate_pipeline(data):
    if not isinstance(data.get("stages"), list) or not data["stages"]:
        return "stages должен быть непустым списком"
    keys = set()
    for st in data["stages"]:
        if not st.get("key"):
            return "у каждой стадии должен быть key"
        if st["key"] in keys:
            return f"дубликат стадии: {st['key']}"
        keys.add(st["key"])
        if st.get("kind") not in ("stage", "longrun", "internal"):
            return f"{st['key']}: kind должен быть stage/longrun/internal"
        for dep in st.get("deps", []) or []:
            if dep not in keys and dep not in {s.get("key") for s in data["stages"]}:
                return f"{st['key']}: неизвестная зависимость {dep}"
    for chk in data.get("service_checks", []) or []:
        if not chk.get("key"):
            return "у каждой проверки должен быть key"
        if not chk.get("cmd") and chk.get("enabled", True):
            return f"{chk['key']}: пустая команда"
    return None


def make_handler(api):
    routes = {
        ("GET", r"^/api/system$"): lambda h, m, q, b: api.system_info(),
        ("POST", r"^/api/detect-iface$"): lambda h, m, q, b: api.detect_iface(b),
        ("POST", r"^/api/auto-params$"): lambda h, m, q, b: api.auto_params(b),
        ("GET", r"^/api/projects$"): lambda h, m, q, b: api.projects_list(),
        ("POST", r"^/api/projects$"): lambda h, m, q, b: api.projects_create(b),
        ("GET", r"^/api/projects/(\d+)$"): lambda h, m, q, b: api.project_get(int(m.group(1))),
        ("PATCH", r"^/api/projects/(\d+)$"): lambda h, m, q, b: api.project_update(int(m.group(1)), b),
        ("DELETE", r"^/api/projects/(\d+)$"): lambda h, m, q, b: api.project_delete(int(m.group(1))),
        ("GET", r"^/api/projects/(\d+)/pipeline$"): lambda h, m, q, b: api.pipeline_get(int(m.group(1))),
        ("POST", r"^/api/projects/(\d+)/pipeline$"): lambda h, m, q, b: api.pipeline_save(int(m.group(1)), b),
        ("GET", r"^/api/projects/(\d+)/pipeline/versions$"): lambda h, m, q, b: api.pipeline_versions(int(m.group(1))),
        ("GET", r"^/api/projects/(\d+)/pipeline/versions/(\d+)$"): lambda h, m, q, b: api.pipeline_version_get(int(m.group(1)), int(m.group(2))),
        ("POST", r"^/api/projects/(\d+)/pipeline/preview$"): lambda h, m, q, b: api.pipeline_preview(int(m.group(1)), b),
        ("POST", r"^/api/projects/(\d+)/pipeline/reset$"): lambda h, m, q, b: api.pipeline_reset(int(m.group(1))),
        ("POST", r"^/api/projects/(\d+)/start$"): lambda h, m, q, b: api.pipeline_start(int(m.group(1)), b),
        ("POST", r"^/api/projects/(\d+)/stages/([\w-]+)/run$"): lambda h, m, q, b: api.stage_run(int(m.group(1)), m.group(2)),
        ("POST", r"^/api/projects/(\d+)/stages/([\w-]+)/stop$"): lambda h, m, q, b: api.stage_stop(int(m.group(1)), m.group(2)),
        ("POST", r"^/api/projects/(\d+)/stages/([\w-]+)/restart$"): lambda h, m, q, b: api.stage_restart(int(m.group(1)), m.group(2), b),
        ("GET", r"^/api/projects/(\d+)/stages/([\w-]+)/log$"): lambda h, m, q, b: api.stage_log(int(m.group(1)), m.group(2), q),
        ("POST", r"^/api/projects/(\d+)/sync$"): lambda h, m, q, b: api.stage_sync(int(m.group(1))),
        ("POST", r"^/api/projects/(\d+)/responder/start$"): lambda h, m, q, b: api.responder_start(int(m.group(1))),
        ("POST", r"^/api/projects/(\d+)/responder/stop$"): lambda h, m, q, b: api.responder_stop(int(m.group(1))),
        ("POST", r"^/api/projects/(\d+)/responder/loot$"): lambda h, m, q, b: api.responder_loot(int(m.group(1))),
        ("GET", r"^/api/projects/(\d+)/hints$"): lambda h, m, q, b: api.hints_list(int(m.group(1))),
        ("POST", r"^/api/projects/(\d+)/hints/([\w-]+)$"): lambda h, m, q, b: api.hint_toggle(int(m.group(1)), m.group(2), b),
        ("GET", r"^/api/projects/(\d+)/findings$"): lambda h, m, q, b: api.findings_list(int(m.group(1)), q),
        ("POST", r"^/api/findings/(\d+)/status$"): lambda h, m, q, b: api.finding_status(int(m.group(1)), b),
        ("POST", r"^/api/projects/(\d+)/findings/clear$"): lambda h, m, q, b: api.findings_clear(int(m.group(1)), b),
        ("GET", r"^/api/projects/(\d+)/hosts$"): lambda h, m, q, b: api.hosts_list(int(m.group(1))),
        ("GET", r"^/api/projects/(\d+)/hosts/export$"): lambda h, m, q, b: api.hosts_export(int(m.group(1))),
        ("GET", r"^/api/projects/(\d+)/web$"): lambda h, m, q, b: api.web_list(int(m.group(1))),
        ("GET", r"^/api/projects/(\d+)/files$"): lambda h, m, q, b: api.files_tree(int(m.group(1))),
        ("GET", r"^/api/projects/(\d+)/file$"): lambda h, m, q, b: api.file_content(int(m.group(1)), q),
        ("POST", r"^/api/projects/(\d+)/checks/([\w-]+)/run$"): lambda h, m, q, b: api.check_run(int(m.group(1)), m.group(2)),
        ("GET", r"^/api/projects/(\d+)/checks/([\w-]+)/status$"): lambda h, m, q, b: api.check_status(int(m.group(1)), m.group(2)),
        ("POST", r"^/api/projects/(\d+)/checks/([\w-]+)/collect$"): lambda h, m, q, b: api.check_collect(int(m.group(1)), m.group(2)),
        ("POST", r"^/api/projects/(\d+)/checks/test$"): lambda h, m, q, b: api.check_test(int(m.group(1)), b),
        ("GET", r"^/api/profiles$"): lambda h, m, q, b: api.profiles_list(),
        ("GET", r"^/api/profiles/([\w-]+)$"): lambda h, m, q, b: api.profile_detail(m.group(1)),
        ("POST", r"^/api/projects/(\d+)/profile$"): lambda h, m, q, b: api.profile_apply(int(m.group(1)), b),
        ("POST", r"^/api/projects/(\d+)/stop$"): lambda h, m, q, b: api.pipeline_stop(int(m.group(1))),
        ("GET", r"^/api/projects/(\d+)/summary$"): lambda h, m, q, b: api.project_summary(int(m.group(1))),
        ("GET", r"^/api/projects/(\d+)/pipeline/export$"): lambda h, m, q, b: api.pipeline_export(int(m.group(1))),
        ("POST", r"^/api/projects/(\d+)/pipeline/import$"): lambda h, m, q, b: api.pipeline_import(int(m.group(1)), b),
        ("GET", r"^/api/projects/(\d+)/tmux$"): lambda h, m, q, b: api.tmux_info(int(m.group(1))),
        ("GET", r"^/api/projects/(\d+)/tmux/capture$"): lambda h, m, q, b: api.tmux_capture(int(m.group(1)), q),
        ("POST", r"^/api/projects/(\d+)/tmux/restore$"): lambda h, m, q, b: api.tmux_restore(int(m.group(1))),
    }
    compiled = [(meth, re.compile(pat), fn) for (meth, pat), fn in routes.items()]

    class Handler(BaseHTTPRequestHandler):
        server_version = "ctfrecon/1.0"

        def log_message(self, fmt, *args):
            sys.stderr.write("[web] %s\n" % (fmt % args))

        def _body(self):
            length = int(self.headers.get("Content-Length") or 0)
            if not length:
                return {}
            raw = self.rfile.read(length)
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return {}

        def _dispatch(self, method):
            parsed = urlparse(self.path)
            path = parsed.path
            if path.startswith("/api/"):
                if not self.server.allow_remote and self.client_address[0] not in ("127.0.0.1", "::1"):
                    return jsonrpc_response(self, 403, {"error": "loopback only"})
                body = self._body() if method in ("POST", "PATCH", "PUT", "DELETE") else {}
                query = parse_qs(parsed.query)
                for rmeth, rx, fn in compiled:
                    if rmeth != method:
                        continue
                    m = rx.match(path)
                    if not m:
                        continue
                    try:
                        result = fn(self, m, query, body)
                        if isinstance(result, tuple):
                            return jsonrpc_response(self, result[0], result[1])
                        return jsonrpc_response(self, 200, result)
                    except Exception as e:
                        traceback.print_exc()
                        return jsonrpc_response(self, 500, {"error": str(e)})
                return jsonrpc_response(self, 404, {"error": "no route"})
            if path in ("/", "/index.html"):
                return self._serve_static("index.html")
            if path.startswith("/shot/"):
                try:
                    parts = path.split("/", 3)
                    pid = int(parts[2])
                    fname = parts[3]
                except (IndexError, ValueError):
                    return self._not_found()
                if ".." in fname:
                    return self._not_found()
                return self._serve_file(api.screenshot(pid, fname), "image/png")
            return self._serve_static(path.lstrip("/"))

        def _serve_static(self, rel):
            if ".." in rel:
                return self._not_found()
            p = os.path.join(STATIC, rel)
            if not os.path.isfile(p):
                return self._not_found()
            ctype, _ = mimetypes.guess_type(p)
            return self._serve_file(p, ctype or "application/octet-stream")

        def _serve_file(self, p, ctype):
            if not os.path.isfile(p):
                return self._not_found()
            with open(p, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _not_found(self):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def do_PATCH(self):
            self._dispatch("PATCH")

        def do_DELETE(self):
            self._dispatch("DELETE")

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--demo", action="store_true",
                    help="без проверки root (UI по демо-данным, сканы не запустятся)")
    args = ap.parse_args()
    if args.demo:
        args.host = os.environ.get("CTF_HOST", "0.0.0.0")
    if not args.demo:
        _check_root()
    store.init()
    n = store.migrate_pipelines()
    if n:
        print(f"[migrate] обновлены пайплайны проектов: {n}", flush=True)
    api_cls = API
    handler = make_handler(api_cls)
    def scheduler_loop():
        import time as _t
        while True:
            try:
                for proj in store.list_projects():
                    pobj = store.get_project(proj["id"])
                    if pobj and pobj["id"] in orchestrator.ARMED:
                        orchestrator.scheduler_tick(pobj)
            except Exception:
                traceback.print_exc()
            _t.sleep(3)
    threading.Thread(target=scheduler_loop, daemon=True).start()

    srv = ThreadingHTTPServer((args.host, args.port), handler)
    srv.allow_remote = args.demo  # demo: превью в песочнице; боевой режим — только loopback
    print(f"[+] ctfrecon: http://{args.host}:{args.port}")
    print(f"[+] tmux-сессии: {runner.tmux_prefix()} ls  ({runner.diag_info()['server']})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] остановлено")


if __name__ == "__main__":
    main()
