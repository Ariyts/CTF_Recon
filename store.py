"""SQLite-хранилище: проекты, версии пайплайна, находки, состояние стадий."""

import json
import os
import sqlite3
import threading
import time

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "state.db")
_LOCK = threading.RLock()
_conn = None


def conn():
    global _conn
    if _conn is None:
        _conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA journal_mode=WAL")
    return _conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    exclude TEXT NOT NULL DEFAULT '',
    iface TEXT NOT NULL DEFAULT 'auto',
    autostart_responder INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'created',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pipeline_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    version INTEGER NOT NULL,
    data TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    UNIQUE(project_id, version)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    source TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    port INTEGER,
    service TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    cmd TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'new',
    dedup_key TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(project_id, dedup_key)
);
CREATE TABLE IF NOT EXISTS stage_state (
    project_id INTEGER NOT NULL,
    stage_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    rc TEXT NOT NULL DEFAULT '',
    started_at INTEGER,
    ended_at INTEGER,
    cmd TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(project_id, stage_key)
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS hints (
    project_id INTEGER NOT NULL,
    hint_key TEXT NOT NULL,
    done INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(project_id, hint_key)
);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id, severity);
"""


def init():
    with _LOCK:
        c = conn()
        c.executescript(SCHEMA)
        c.commit()


def now():
    return int(time.time())


# ------------------------------------------------------------- проекты ----

def create_project(name, scope, exclude, iface, autostart_responder, pipeline_data):
    with _LOCK:
        c = conn()
        t = now()
        cur = c.execute(
            "INSERT INTO projects(name, scope, exclude, iface, autostart_responder, status, created_at, updated_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (name, scope, exclude, iface, int(autostart_responder), "created", t, t))
        pid = cur.lastrowid
        c.execute("INSERT INTO pipeline_versions(project_id, version, data, note, created_at)"
                  " VALUES(?,?,?,?,?)", (pid, 1, json.dumps(pipeline_data), "default", t))
        c.commit()
        return pid


def list_projects():
    with _LOCK:
        rows = conn().execute("SELECT * FROM projects ORDER BY id DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["findings"] = conn().execute(
                "SELECT COUNT(*) c FROM findings WHERE project_id=? AND status!='ignored'",
                (r["id"],)).fetchone()["c"]
            out.append(d)
        return out


def get_project(pid):
    with _LOCK:
        r = conn().execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
        return dict(r) if r else None


def get_project_by_name(name):
    with _LOCK:
        r = conn().execute("SELECT * FROM projects WHERE name=?", (name,)).fetchone()
        return dict(r) if r else None


def update_project(pid, **kw):
    allowed = {"scope", "exclude", "iface", "autostart_responder", "status", "name"}
    sets, vals = [], []
    for k, v in kw.items():
        if k in allowed:
            sets.append(f"{k}=?")
            vals.append(v)
    if not sets:
        return
    sets.append("updated_at=?")
    vals.append(now())
    vals.append(pid)
    with _LOCK:
        conn().execute(f"UPDATE projects SET {', '.join(sets)} WHERE id=?", vals)
        conn().commit()


def delete_project(pid):
    with _LOCK:
        c = conn()
        for t in ("findings", "stage_state", "pipeline_versions", "hints", "projects"):
            col = "id" if t == "projects" else "project_id"
            c.execute(f"DELETE FROM {t} WHERE {col}=?", (pid,))
        c.commit()


# ------------------------------------------------- пайплайн/версии ----

def get_pipeline(pid):
    with _LOCK:
        r = conn().execute(
            "SELECT * FROM pipeline_versions WHERE project_id=? ORDER BY version DESC LIMIT 1",
            (pid,)).fetchone()
        if not r:
            return None, 0
        return json.loads(r["data"]), r["version"]


def save_pipeline(pid, data, note=""):
    with _LOCK:
        c = conn()
        v = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM pipeline_versions WHERE project_id=?",
                      (pid,)).fetchone()[0]
        c.execute("INSERT INTO pipeline_versions(project_id, version, data, note, created_at) VALUES(?,?,?,?,?)",
                  (pid, v, json.dumps(data), note, now()))
        c.commit()
        return v


def list_versions(pid):
    with _LOCK:
        rows = conn().execute(
            "SELECT id, version, note, created_at FROM pipeline_versions WHERE project_id=? ORDER BY version DESC",
            (pid,)).fetchall()
        return [dict(r) for r in rows]


def get_version(pid, version):
    with _LOCK:
        r = conn().execute("SELECT data FROM pipeline_versions WHERE project_id=? AND version=?",
                           (pid, version)).fetchone()
        return json.loads(r["data"]) if r else None


# ------------------------------------------------------- находки ----

def add_finding(pid, severity, source, host, port, service, title, detail="",
                cmd="", evidence="", dedup=None):
    dk = dedup or f"{source}|{host}|{port or ''}|{title}"
    t = now()
    with _LOCK:
        c = conn()
        try:
            c.execute(
                "INSERT INTO findings(project_id, severity, source, host, port, service, title,"
                " detail, cmd, evidence, status, dedup_key, created_at, updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (pid, severity, source, host, port, service, title, detail, cmd, evidence,
                 "new", dk, t, t))
            c.commit()
            return True
        except sqlite3.IntegrityError:
            return False


def list_findings(pid, severity=None, source=None, status=None, limit=2000):
    q = "SELECT * FROM findings WHERE project_id=?"
    args = [pid]
    if severity:
        q += " AND severity=?"
        args.append(severity)
    if source:
        q += " AND source=?"
        args.append(source)
    if status:
        q += " AND status=?"
        args.append(status)
    q += (" ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2"
          " WHEN 'low' THEN 3 ELSE 4 END, id DESC LIMIT ?")
    args.append(limit)
    with _LOCK:
        return [dict(r) for r in conn().execute(q, args).fetchall()]


def finding_counts(pid):
    with _LOCK:
        rows = conn().execute(
            "SELECT severity, COUNT(*) c FROM findings WHERE project_id=? AND status!='ignored'"
            " GROUP BY severity", (pid,)).fetchall()
        return {r["severity"]: r["c"] for r in rows}


def set_finding_status(fid, status):
    with _LOCK:
        conn().execute("UPDATE findings SET status=?, updated_at=? WHERE id=?", (status, now(), fid))
        conn().commit()


def clear_findings(pid, source=None):
    with _LOCK:
        if source:
            conn().execute("DELETE FROM findings WHERE project_id=? AND source=?", (pid, source))
        else:
            conn().execute("DELETE FROM findings WHERE project_id=?", (pid,))
        conn().commit()


# ------------------------------------------------- состояние стадий ----

def stage_set(pid, key, status=None, rc=None, started=None, ended=None, cmd=None):
    with _LOCK:
        c = conn()
        c.execute("INSERT OR IGNORE INTO stage_state(project_id, stage_key) VALUES(?,?)", (pid, key))
        sets, vals = [], []
        if status is not None:
            sets.append("status=?")
            vals.append(status)
        if rc is not None:
            sets.append("rc=?")
            vals.append(str(rc))
        if started is not None:
            sets.append("started_at=?")
            vals.append(started)
        if ended is not None:
            sets.append("ended_at=?")
            vals.append(ended)
        if cmd is not None:
            sets.append("cmd=?")
            vals.append(cmd)
        if sets:
            vals += [pid, key]
            c.execute(f"UPDATE stage_state SET {', '.join(sets)} WHERE project_id=? AND stage_key=?", vals)
        c.commit()


def stage_all(pid):
    with _LOCK:
        rows = conn().execute("SELECT * FROM stage_state WHERE project_id=?", (pid,)).fetchall()
        return {r["stage_key"]: dict(r) for r in rows}


# --------------------------------------------------------- хинты ----

def hint_list(pid):
    with _LOCK:
        rows = conn().execute("SELECT hint_key, done FROM hints WHERE project_id=?", (pid,)).fetchall()
        return {r["hint_key"]: r["done"] for r in rows}


def hint_toggle(pid, key, done):
    with _LOCK:
        conn().execute("INSERT INTO hints(project_id, hint_key, done) VALUES(?,?,?)"
                       " ON CONFLICT(project_id, hint_key) DO UPDATE SET done=excluded.done",
                       (pid, key, int(done)))
        conn().commit()


# ------------------------------------------------------------- миграции ----

PIPELINE_SCHEMA_VERSION = "2"   # 2 = добавлены vars verbose у web/service


def migrate_pipelines():
    """Подмешать в сохранённые пайплайны новые переменные и поля стадий из default.

    Старые проекты (в т.ч. state.db из репозитория) не должны требовать
    пересоздания, чтобы получить новые ручки вроде «Показывать команды».
    """
    import pipelines
    fresh = pipelines.default_pipeline()
    fresh_by_key = {s["key"]: s for s in fresh.get("stages", [])}
    with _LOCK:
        c = conn()
        row = c.execute("SELECT value FROM meta WHERE key='pipeline_schema'").fetchone()
        if row and row["value"] == PIPELINE_SCHEMA_VERSION:
            return 0
        changed = 0
        for proj in c.execute("SELECT id FROM projects").fetchall():
            pid = proj["id"]
            data, ver = get_pipeline(pid)
            if not data:
                continue
            dirty = False
            for st in data.get("stages", []):
                f = fresh_by_key.get(st.get("key"))
                if not f:
                    continue
                # добавляем недостающие vars (значения существующих не трогаем)
                vars_ = st.setdefault("vars", {})
                for k, v in (f.get("vars") or {}).items():
                    if k not in vars_:
                        vars_[k] = v
                        dirty = True
                # новые служебные поля стадии
                for k in ("hint", "gate", "kind", "name"):
                    if k not in st and k in f:
                        st[k] = f[k]
                        dirty = True
            if dirty:
                save_pipeline(pid, data, "migrate: новые переменные стадий")
                changed += 1
        c.execute("INSERT INTO meta(key, value) VALUES('pipeline_schema', ?)"
                  " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (PIPELINE_SCHEMA_VERSION,))
        c.commit()
        return changed
