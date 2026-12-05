#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   BREACHING — Search API + Admin Panel  v1.0        ║
║   FastAPI | Turso | Key Management | Anti-DDoS      ║
╚══════════════════════════════════════════════════════╝
"""

import os, sys, json, time, uuid, hashlib, threading
from datetime import datetime, timedelta
from pathlib import Path
from collections import defaultdict
from fastapi import FastAPI, Request, HTTPException, Depends, Query, Form
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
import urllib.request

# ─── CONFIG ────────────────────────────────────────────
TURSO_URL   = "libsql://database-tg-to-num-shuvoxmods.aws-ap-northeast-1.turso.io"
TURSO_TOKEN = "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJhIjoicnciLCJpYXQiOjE3OTYzOTgyMTgsImlkIjoiMDFhMjQxYWQtNjAwMS03ODc5LWJmMDAtOWNmZThkNGQ0MTk5Iiwia2lkIjoibGRJQmtuN2N2NTdLU2pDSS1pTmxYeWRXcXlJWU1DWVl0c2Rhcm9nUW1tZyIsInJpZCI6IjJkZWJiMmIxLTA3OGMtNDY5Ny05NzU0LTg5Y2FmM2EzMmI2MCJ9.je9_NfdCKGpIQXN08Gzc4MGdGmgMdoEE3tUFYGHg33Q-krikM7O8X2wrhLGzzHUCt-KC7mCqTv7HFvvrc8jvCw"
TURSO_API   = TURSO_URL.replace("libsql://", "https://") + "/v2/pipeline"
ADMIN_PASSWORD     = "SHUVO5600"
API_HOST           = "0.0.0.0"
API_PORT           = int(os.environ.get("PORT", 8000))
DDOS_WINDOW_SEC    = 60
DDOS_MAX_REQ       = 300
DDOS_BURST_WINDOW  = 5
DDOS_BURST_MAX     = 30
DDOS_BAN_DURATION  = 600
SEARCH_RESULT_LIMIT= 100

# ══════════════════════════════════════════════════════
# TURSO CLIENT
# ══════════════════════════════════════════════════════
class TursoDB:
    def __init__(self):
        self._lock = threading.Lock()
        self._ensure_tables()

    def _arg(self, v):
        if v is None:            return {"type": "null"}
        if isinstance(v, bool):  return {"type": "integer", "value": str(int(v))}
        if isinstance(v, int):   return {"type": "integer", "value": str(v)}
        if isinstance(v, float): return {"type": "float",   "value": str(v)}
        return {"type": "text", "value": str(v)[:8192]}

    def _send(self, stmts: list, attempt=0):
        if not stmts: return None
        reqs = [{"type": "execute",
                 "stmt": {"sql": s["sql"],
                          "args": [self._arg(a) for a in s.get("args", [])]}}
                for s in stmts]
        reqs.append({"type": "close"})
        payload = json.dumps({"requests": reqs}).encode()
        req = urllib.request.Request(
            TURSO_API, data=payload,
            headers={"Authorization": f"Bearer {TURSO_TOKEN}",
                     "Content-Type": "application/json",
                     "Accept": "application/json"},
            method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read().decode())
        except Exception:
            if attempt < 2:
                time.sleep(1)
                return self._send(stmts, attempt + 1)
            return None

    def execute(self, sql: str, args: list = None):
        return self._send([{"sql": sql, "args": args or []}])

    def fetchall(self, sql: str, args: list = None) -> list:
        resp = self._send([{"sql": sql, "args": args or []}])
        if not resp: return []
        try:
            result = resp["results"][0]["response"]["result"]
            cols   = [c["name"] for c in result["cols"]]
            return [dict(zip(cols, [cell.get("value") for cell in row]))
                    for row in result["rows"]]
        except Exception:
            return []

    def fetchone(self, sql: str, args: list = None) -> dict:
        rows = self.fetchall(sql, args)
        return rows[0] if rows else None

    def _ensure_tables(self):
        tables = [
            """CREATE TABLE IF NOT EXISTS api_keys (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                key_id        TEXT UNIQUE NOT NULL,
                key_hash      TEXT NOT NULL,
                label         TEXT DEFAULT '',
                created_at    TEXT NOT NULL,
                expires_at    TEXT,
                daily_limit   INTEGER DEFAULT 1000,
                total_limit   INTEGER DEFAULT 0,
                total_used    INTEGER DEFAULT 0,
                daily_used    INTEGER DEFAULT 0,
                last_reset    TEXT NOT NULL,
                is_active     INTEGER DEFAULT 1,
                note          TEXT DEFAULT ''
            )""",
            """CREATE TABLE IF NOT EXISTS request_log (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                key_id     TEXT,
                ip         TEXT,
                query      TEXT,
                ts         TEXT,
                hits       INTEGER DEFAULT 0,
                status     INTEGER DEFAULT 200
            )""",
            """CREATE TABLE IF NOT EXISTS banned_ips (
                ip         TEXT PRIMARY KEY,
                banned_at  TEXT,
                reason     TEXT,
                expires_at TEXT
            )""",
            """CREATE TABLE IF NOT EXISTS admin_sessions (
                token      TEXT PRIMARY KEY,
                created_at TEXT,
                expires_at TEXT
            )""",
        ]
        for ddl in tables:
            self.execute(ddl)


# ══════════════════════════════════════════════════════
# ANTI-DDOS ENGINE
# ══════════════════════════════════════════════════════
class DDoSGuard:
    def __init__(self, db: TursoDB):
        self.db      = db
        self._window = defaultdict(list)
        self._burst  = defaultdict(list)
        self._lock   = threading.Lock()
        threading.Thread(target=self._cleanup_loop, daemon=True).start()

    def check(self, ip: str) -> tuple:
        now = time.time()
        ban = self.db.fetchone(
            "SELECT expires_at FROM banned_ips WHERE ip=?", [ip])
        if ban:
            exp = ban["expires_at"]
            if exp and datetime.fromisoformat(exp) > datetime.utcnow():
                return False, f"IP banned until {exp}"
            else:
                self.db.execute("DELETE FROM banned_ips WHERE ip=?", [ip])
        with self._lock:
            self._window[ip] = [t for t in self._window[ip]
                                 if now - t < DDOS_WINDOW_SEC]
            self._window[ip].append(now)
            if len(self._window[ip]) > DDOS_MAX_REQ:
                self._ban(ip, f"Rate>{DDOS_MAX_REQ}/{DDOS_WINDOW_SEC}s")
                return False, "Rate limit exceeded"
            self._burst[ip] = [t for t in self._burst[ip]
                                if now - t < DDOS_BURST_WINDOW]
            self._burst[ip].append(now)
            if len(self._burst[ip]) > DDOS_BURST_MAX:
                self._ban(ip, f"Burst>{DDOS_BURST_MAX}/{DDOS_BURST_WINDOW}s")
                return False, "Burst limit exceeded"
        return True, "ok"

    def _ban(self, ip, reason):
        expires = (datetime.utcnow() +
                   timedelta(seconds=DDOS_BAN_DURATION)).isoformat()
        self.db.execute(
            "INSERT OR REPLACE INTO banned_ips (ip,banned_at,reason,expires_at) "
            "VALUES (?,?,?,?)",
            [ip, datetime.utcnow().isoformat(), reason, expires])

    def manual_ban(self, ip, minutes, reason="admin"):
        expires = (datetime.utcnow() + timedelta(minutes=minutes)).isoformat()
        self.db.execute(
            "INSERT OR REPLACE INTO banned_ips (ip,banned_at,reason,expires_at) "
            "VALUES (?,?,?,?)",
            [ip, datetime.utcnow().isoformat(), reason, expires])

    def unban(self, ip):
        self.db.execute("DELETE FROM banned_ips WHERE ip=?", [ip])
        with self._lock:
            self._window.pop(ip, None)
            self._burst.pop(ip, None)

    def _cleanup_loop(self):
        while True:
            time.sleep(60)
            self.db.execute(
                "DELETE FROM banned_ips WHERE expires_at < ?",
                [datetime.utcnow().isoformat()])


# ══════════════════════════════════════════════════════
# KEY MANAGER
# ══════════════════════════════════════════════════════
class KeyManager:
    def __init__(self, db: TursoDB):
        self.db = db

    def _hash(self, key):
        return hashlib.sha256(key.encode()).hexdigest()

    def create_key(self, label="", daily_limit=1000,
                   total_limit=0, expire_days=0, note=""):
        raw_key  = "BREACH-" + uuid.uuid4().hex.upper()
        key_id   = uuid.uuid4().hex[:12]
        key_hash = self._hash(raw_key)
        now      = datetime.utcnow().isoformat()
        expires  = (datetime.utcnow() +
                    timedelta(days=expire_days)).isoformat() if expire_days else None
        self.db.execute(
            "INSERT INTO api_keys "
            "(key_id,key_hash,label,created_at,expires_at,"
            "daily_limit,total_limit,total_used,daily_used,last_reset,is_active,note) "
            "VALUES (?,?,?,?,?,?,?,0,0,?,1,?)",
            [key_id, key_hash, label, now, expires,
             daily_limit, total_limit, now, note])
        return {"key": raw_key, "key_id": key_id, "label": label,
                "daily_limit": daily_limit, "total_limit": total_limit,
                "expires_at": expires, "note": note}

    def validate(self, raw_key):
        kh  = self._hash(raw_key)
        row = self.db.fetchone("SELECT * FROM api_keys WHERE key_hash=?", [kh])
        if not row:              return False, "Invalid API key", {}
        if not row["is_active"]: return False, "Key disabled", {}
        if row["expires_at"]:
            if datetime.fromisoformat(row["expires_at"]) < datetime.utcnow():
                return False, "Key expired", {}
        last_reset = datetime.fromisoformat(row["last_reset"])
        if datetime.utcnow().date() > last_reset.date():
            self.db.execute(
                "UPDATE api_keys SET daily_used=0,last_reset=? WHERE key_id=?",
                [datetime.utcnow().isoformat(), row["key_id"]])
            row["daily_used"] = 0
        if row["daily_limit"] > 0 and int(row["daily_used"]) >= int(row["daily_limit"]):
            return False, "Daily limit reached", {}
        if row["total_limit"] > 0 and int(row["total_used"]) >= int(row["total_limit"]):
            return False, "Total limit reached", {}
        return True, "ok", row

    def consume(self, key_id):
        self.db.execute(
            "UPDATE api_keys SET daily_used=daily_used+1,total_used=total_used+1 "
            "WHERE key_id=?", [key_id])

    def get_all(self):
        return self.db.fetchall(
            "SELECT key_id,label,created_at,expires_at,daily_limit,"
            "total_limit,daily_used,total_used,is_active,note "
            "FROM api_keys ORDER BY created_at DESC")

    def toggle(self, key_id, active):
        self.db.execute("UPDATE api_keys SET is_active=? WHERE key_id=?",
                        [active, key_id])

    def delete(self, key_id):
        self.db.execute("DELETE FROM api_keys WHERE key_id=?", [key_id])

    def update(self, key_id, daily_limit=None, total_limit=None,
               expire_days=None, note=None, label=None):
        fields, args = [], []
        if daily_limit is not None:
            fields.append("daily_limit=?"); args.append(daily_limit)
        if total_limit is not None:
            fields.append("total_limit=?"); args.append(total_limit)
        if expire_days is not None:
            exp = (datetime.utcnow() +
                   timedelta(days=expire_days)).isoformat() if expire_days else None
            fields.append("expires_at=?"); args.append(exp)
        if note  is not None: fields.append("note=?");  args.append(note)
        if label is not None: fields.append("label=?"); args.append(label)
        if fields:
            args.append(key_id)
            self.db.execute(
                f"UPDATE api_keys SET {','.join(fields)} WHERE key_id=?", args)


# ══════════════════════════════════════════════════════
# ADMIN AUTH
# ══════════════════════════════════════════════════════
class AdminAuth:
    def __init__(self, db: TursoDB):
        self.db = db

    def login(self, password):
        if password != ADMIN_PASSWORD: return None
        token = uuid.uuid4().hex
        now   = datetime.utcnow().isoformat()
        exp   = (datetime.utcnow() + timedelta(hours=12)).isoformat()
        self.db.execute(
            "INSERT INTO admin_sessions (token,created_at,expires_at) VALUES (?,?,?)",
            [token, now, exp])
        return token

    def check(self, token):
        row = self.db.fetchone(
            "SELECT expires_at FROM admin_sessions WHERE token=?", [token])
        if not row: return False
        return datetime.fromisoformat(row["expires_at"]) > datetime.utcnow()

    def logout(self, token):
        self.db.execute("DELETE FROM admin_sessions WHERE token=?", [token])


# ══════════════════════════════════════════════════════
# APP INIT
# ══════════════════════════════════════════════════════
db   = TursoDB()
ddos = DDoSGuard(db)
keys = KeyManager(db)
auth = AdminAuth(db)

app = FastAPI(title="BREACHING Search API", version="1.0",
              docs_url="/docs", redoc_url=None)
app.add_middleware(CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

def get_ip(request: Request):
    xff = request.headers.get("X-Forwarded-For", "")
    return xff.split(",")[0].strip() if xff else (request.client.host if request.client else "0.0.0.0")

def admin_required(request: Request):
    return auth.check(request.cookies.get("admin_token", ""))

@app.middleware("http")
async def ddos_middleware(request: Request, call_next):
    ip = get_ip(request)
    allowed, reason = ddos.check(ip)
    if not allowed:
        return JSONResponse(status_code=429,
            content={"error": "Too Many Requests", "detail": reason,
                     "retry_after": DDOS_BAN_DURATION})
    return await call_next(request)


# ══════════════════════════════════════════════════════
# SEARCH
# ══════════════════════════════════════════════════════
@app.get("/search")
async def search(
    request: Request,
    q:       str = Query(..., min_length=1, max_length=200),
    limit:   int = Query(20, ge=1, le=SEARCH_RESULT_LIMIT),
    offset:  int = Query(0, ge=0),
    fmt:     str = Query(None),
    file:    str = Query(None),
    api_key: str = Query(..., alias="key"),
):
    ip = get_ip(request)
    valid, reason, key_row = keys.validate(api_key)
    if not valid:
        db.execute("INSERT INTO request_log (key_id,ip,query,ts,hits,status) "
                   "VALUES (?,?,?,?,0,401)",
                   ["INVALID", ip, q, datetime.utcnow().isoformat()])
        raise HTTPException(status_code=401, detail=reason)

    where, params = ["_search_text LIKE ?"], [f"%{q.lower()}%"]
    if fmt:  where.append("_format=?");              params.append(fmt.upper())
    if file: where.append("_source_file LIKE ?");    params.append(f"%{file}%")
    wc = " AND ".join(where)

    rows = db.fetchall(
        f"SELECT _table,_source_file,_format,_indexed_at,_row_json "
        f"FROM _search_index WHERE {wc} LIMIT ? OFFSET ?",
        params + [limit, offset])

    results = []
    for r in rows:
        try:   data = json.loads(r["_row_json"])
        except: data = {"raw": r["_row_json"]}
        results.append({"table": r["_table"], "file": r["_source_file"],
                         "format": r["_format"], "indexed": r["_indexed_at"],
                         "data": data})

    cnt = db.fetchone(f"SELECT COUNT(*) as n FROM _search_index WHERE {wc}",
                      params)
    total = int(cnt["n"]) if cnt else len(results)

    keys.consume(key_row["key_id"])
    db.execute("INSERT INTO request_log (key_id,ip,query,ts,hits,status) "
               "VALUES (?,?,?,?,?,200)",
               [key_row["key_id"], ip, q, datetime.utcnow().isoformat(), len(results)])

    return {"query": q, "total": total, "limit": limit,
            "offset": offset, "count": len(results), "results": results}


# ══════════════════════════════════════════════════════
# CSS
# ══════════════════════════════════════════════════════
ADMIN_CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0a0a0f;color:#e0e0e0;font-family:'Courier New',monospace;font-size:14px}
.top{background:#111;border-bottom:1px solid #1e3a5f;padding:12px 24px;
     display:flex;align-items:center;justify-content:space-between}
.logo{color:#00bfff;font-size:18px;font-weight:bold;letter-spacing:2px}
.logout{color:#888;text-decoration:none;font-size:12px;padding:6px 14px;
        border:1px solid #333;border-radius:4px}
.logout:hover{color:#fff;border-color:#555}
.wrap{max-width:1200px;margin:0 auto;padding:24px}
.section{background:#111;border:1px solid #1e3a5f;border-radius:8px;
         margin-bottom:24px;overflow:hidden}
.sec-head{background:#0d1f33;padding:12px 20px;font-size:13px;
          color:#00bfff;letter-spacing:1px;border-bottom:1px solid #1e3a5f;
          display:flex;align-items:center;gap:10px}
.sec-body{padding:20px}
.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.stat-card{background:#0d1f33;border:1px solid #1a3a5a;border-radius:6px;
           padding:16px;text-align:center}
.stat-num{font-size:28px;font-weight:bold;color:#00bfff}
.stat-lbl{font-size:11px;color:#666;margin-top:4px;letter-spacing:1px}
.form-row{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end}
.form-row input,.form-row select{background:#0a0a0f;border:1px solid #1e3a5f;
  border-radius:4px;padding:8px 12px;color:#e0e0e0;font-family:monospace;
  font-size:13px;width:160px}
.form-row input:focus{outline:none;border-color:#00bfff}
.form-row label{font-size:11px;color:#888;display:block;margin-bottom:4px}
.btn{padding:8px 18px;border:none;border-radius:4px;cursor:pointer;
     font-family:monospace;font-size:13px;font-weight:bold;transition:.15s}
.btn-primary{background:#00bfff;color:#000}.btn-primary:hover{background:#33cfff}
.btn-danger{background:#cc0000;color:#fff}.btn-danger:hover{background:#ee2222}
.btn-warn{background:#cc7700;color:#fff}.btn-warn:hover{background:#ee9900}
.btn-green{background:#007700;color:#fff}.btn-green:hover{background:#009900}
.btn-sm{padding:4px 10px;font-size:11px}
table{width:100%;border-collapse:collapse;font-size:12px}
th{background:#0d1f33;color:#00bfff;padding:8px 10px;text-align:left;
   border-bottom:1px solid #1e3a5f;white-space:nowrap}
td{padding:7px 10px;border-bottom:1px solid #161616;vertical-align:middle}
tr:hover td{background:#0d1520}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px}
.badge-on{background:#003300;color:#00cc00;border:1px solid #005500}
.badge-off{background:#330000;color:#cc0000;border:1px solid #550000}
.key-val{color:#00bfff;font-size:11px;word-break:break-all}
.info-box{background:#0d1f33;border:1px solid #1e3a5f;border-radius:6px;padding:14px;margin-top:12px}
.info-box code{color:#00bfff;background:#060d1a;padding:3px 8px;border-radius:3px;
               display:block;margin-top:8px;word-break:break-all;font-size:12px;line-height:1.6}
.msg{padding:10px 16px;border-radius:4px;margin-bottom:16px;font-size:13px}
.msg-ok{background:#002200;border:1px solid #004400;color:#00cc00}
.msg-err{background:#220000;border:1px solid #440000;color:#cc0000}
.bar-wrap{background:#0a0a0f;border-radius:4px;height:8px;overflow:hidden;margin-top:4px}
.bar-fill{height:100%;background:#00bfff;border-radius:4px}
.login-wrap{display:flex;align-items:center;justify-content:center;min-height:100vh}
.login-box{background:#111;border:1px solid #1e3a5f;border-radius:10px;
           padding:40px;width:360px;text-align:center}
.login-logo{color:#00bfff;font-size:22px;font-weight:bold;letter-spacing:3px;margin-bottom:30px}
.login-box input{background:#0a0a0f;border:1px solid #1e3a5f;border-radius:4px;
  padding:12px;color:#e0e0e0;font-family:monospace;font-size:14px;width:100%;margin-bottom:14px}
.login-box .btn{width:100%;padding:12px}
"""

def login_page(err=""):
    err_html = f'<div class="msg msg-err" style="margin-bottom:16px">✗ {err}</div>' if err else ""
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>BREACHING Admin</title><style>{ADMIN_CSS}</style></head><body>
<div class="login-wrap"><div class="login-box">
<div class="login-logo">⚡ BREACHING</div>{err_html}
<form method="post" action="/admin/login">
<input type="password" name="password" placeholder="Admin Password" autofocus>
<button class="btn btn-primary">LOGIN</button>
</form></div></div></body></html>"""


# ══════════════════════════════════════════════════════
# ADMIN PANEL
# ══════════════════════════════════════════════════════
@app.get("/admin", response_class=HTMLResponse)
async def admin_panel(request: Request, msg: str = "", err: str = ""):
    if not admin_required(request):
        return HTMLResponse(login_page())

    total_keys  = db.fetchone("SELECT COUNT(*) as n FROM api_keys") or {}
    active_keys = db.fetchone("SELECT COUNT(*) as n FROM api_keys WHERE is_active=1") or {}
    total_req   = db.fetchone("SELECT COUNT(*) as n FROM request_log") or {}
    today_req   = db.fetchone("SELECT COUNT(*) as n FROM request_log WHERE ts >= ?",
                              [datetime.utcnow().date().isoformat()]) or {}
    banned_cnt  = db.fetchone("SELECT COUNT(*) as n FROM banned_ips WHERE expires_at > ?",
                              [datetime.utcnow().isoformat()]) or {}
    idx_rows    = db.fetchone("SELECT COUNT(*) as n FROM _search_index") or {}

    all_keys   = keys.get_all()
    recent_log = db.fetchall(
        "SELECT key_id,ip,query,ts,hits,status FROM request_log ORDER BY id DESC LIMIT 50")
    ban_list   = db.fetchall(
        "SELECT ip,reason,banned_at,expires_at FROM banned_ips "
        "WHERE expires_at > ? ORDER BY banned_at DESC", [datetime.utcnow().isoformat()])

    msg_html = (f'<div class="msg msg-ok">✓ {msg}</div>' if msg else
                f'<div class="msg msg-err">✗ {err}</div>' if err else "")

    keys_rows = ""
    for k in all_keys:
        dl  = int(k["daily_limit"] or 0)
        du  = int(k["daily_used"]  or 0)
        pct = min(int(du/dl*100),100) if dl else 0
        badge = ('<span class="badge badge-on">ACTIVE</span>' if k["is_active"]
                 else '<span class="badge badge-off">OFF</span>')
        t_btn = (f'<form method="post" action="/admin/key/disable" style="display:inline">'
                 f'<input type="hidden" name="key_id" value="{k["key_id"]}">'
                 f'<button class="btn btn-warn btn-sm">Disable</button></form>'
                 if k["is_active"] else
                 f'<form method="post" action="/admin/key/enable" style="display:inline">'
                 f'<input type="hidden" name="key_id" value="{k["key_id"]}">'
                 f'<button class="btn btn-green btn-sm">Enable</button></form>')
        d_btn = (f'<form method="post" action="/admin/key/delete" style="display:inline"'
                 f' onsubmit="return confirm(\'Delete?\')"><input type="hidden" '
                 f'name="key_id" value="{k["key_id"]}">'
                 f'<button class="btn btn-danger btn-sm">Del</button></form>')
        keys_rows += f"""<tr>
          <td><code class="key-val">{k["key_id"]}</code></td>
          <td>{k["label"] or "—"}</td><td>{badge}</td>
          <td>{dl}<div class="bar-wrap"><div class="bar-fill" style="width:{pct}%"></div></div>
              <small style="color:#888">{du} today</small></td>
          <td>{k["total_limit"] or "∞"}</td>
          <td style="color:#888">{k["total_used"]}</td>
          <td style="color:#888;font-size:11px">{k["expires_at"] or "∞"}</td>
          <td style="color:#666;font-size:11px">{k["note"] or "—"}</td>
          <td>{t_btn} {d_btn}</td></tr>"""

    log_rows = ""
    for l in recent_log:
        sc = l["status"]
        c  = "#00cc00" if sc == 200 else "#cc0000" if sc == 401 else "#ccaa00"
        log_rows += f"""<tr>
          <td style="color:#888">{str(l["ts"])[:19]}</td>
          <td><code style="color:#00bfff">{str(l["key_id"])[:12]}</code></td>
          <td style="color:#888">{l["ip"] or "—"}</td>
          <td>{l["query"] or "—"}</td>
          <td style="color:#888">{l["hits"]}</td>
          <td style="color:{c}">{sc}</td></tr>"""

    ban_rows = ""
    for b in ban_list:
        ban_rows += f"""<tr>
          <td style="color:#ff4444">{b["ip"]}</td>
          <td style="color:#888;font-size:11px">{b["reason"] or "—"}</td>
          <td style="color:#888;font-size:11px">{str(b["banned_at"])[:19]}</td>
          <td style="color:#888;font-size:11px">{str(b["expires_at"])[:19]}</td>
          <td><form method="post" action="/admin/ip/unban" style="display:inline">
            <input type="hidden" name="ip" value="{b["ip"]}">
            <button class="btn btn-green btn-sm">Unban</button></form></td></tr>"""

    html = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BREACHING Admin</title><style>{ADMIN_CSS}</style></head><body>
<div class="top">
  <div class="logo">⚡ BREACHING ADMIN</div>
  <a href="/admin/logout" class="logout">Logout</a>
</div>
<div class="wrap">{msg_html}

<div class="section"><div class="sec-head">📊 OVERVIEW</div><div class="sec-body">
<div class="stat-grid">
  <div class="stat-card"><div class="stat-num">{total_keys.get("n",0)}</div><div class="stat-lbl">TOTAL KEYS</div></div>
  <div class="stat-card"><div class="stat-num" style="color:#00cc00">{active_keys.get("n",0)}</div><div class="stat-lbl">ACTIVE KEYS</div></div>
  <div class="stat-card"><div class="stat-num">{total_req.get("n",0)}</div><div class="stat-lbl">TOTAL REQUESTS</div></div>
  <div class="stat-card"><div class="stat-num" style="color:#ffaa00">{today_req.get("n",0)}</div><div class="stat-lbl">TODAY</div></div>
  <div class="stat-card"><div class="stat-num" style="color:#cc0000">{banned_cnt.get("n",0)}</div><div class="stat-lbl">BANNED IPs</div></div>
  <div class="stat-card"><div class="stat-num" style="color:#aa88ff">{idx_rows.get("n",0)}</div><div class="stat-lbl">INDEXED ROWS</div></div>
</div></div></div>

<div class="section"><div class="sec-head">🔗 API USAGE</div><div class="sec-body">
<div class="info-box">
  <div style="color:#888;font-size:12px">Search endpoint:</div>
  <code>GET /search?key=YOUR_KEY&amp;q=keyword&amp;limit=20&amp;offset=0</code>
  <code>GET /search?key=YOUR_KEY&amp;q=keyword&amp;fmt=CSV&amp;file=users.csv</code>
  <div style="color:#888;font-size:12px;margin-top:10px">Optional params: fmt, file, limit (max 100), offset</div>
</div></div></div>

<div class="section"><div class="sec-head">🔑 CREATE API KEY</div><div class="sec-body">
<form method="post" action="/admin/key/create"><div class="form-row">
  <div><label>Label</label><input type="text" name="label" placeholder="e.g. user1"></div>
  <div><label>Daily Limit (0=∞)</label><input type="number" name="daily_limit" value="1000" min="0"></div>
  <div><label>Total Limit (0=∞)</label><input type="number" name="total_limit" value="0" min="0"></div>
  <div><label>Expire Days (0=never)</label><input type="number" name="expire_days" value="0" min="0"></div>
  <div><label>Note</label><input type="text" name="note" placeholder="optional"></div>
  <div><label>&nbsp;</label><button class="btn btn-primary">Generate Key</button></div>
</div></form></div></div>

<div class="section"><div class="sec-head">🗝 ALL API KEYS</div>
<div class="sec-body" style="overflow-x:auto"><table>
  <tr><th>KEY ID</th><th>LABEL</th><th>STATUS</th><th>DAILY</th>
      <th>TOTAL LIMIT</th><th>TOTAL USED</th><th>EXPIRES</th><th>NOTE</th><th>ACTIONS</th></tr>
  {keys_rows or '<tr><td colspan="9" style="color:#666;text-align:center">No keys yet</td></tr>'}
</table></div></div>

<div class="section"><div class="sec-head">✏️ UPDATE KEY</div><div class="sec-body">
<form method="post" action="/admin/key/update"><div class="form-row">
  <div><label>Key ID</label><input type="text" name="key_id" placeholder="12-char id" required></div>
  <div><label>Daily Limit</label><input type="number" name="daily_limit" placeholder="blank=skip"></div>
  <div><label>Total Limit</label><input type="number" name="total_limit" placeholder="blank=skip"></div>
  <div><label>Expire Days</label><input type="number" name="expire_days" placeholder="blank=skip"></div>
  <div><label>Label</label><input type="text" name="label" placeholder="blank=skip"></div>
  <div><label>Note</label><input type="text" name="note" placeholder="blank=skip"></div>
  <div><label>&nbsp;</label><button class="btn btn-warn">Update</button></div>
</div></form></div></div>

<div class="section"><div class="sec-head">🚫 BAN IP</div><div class="sec-body">
<form method="post" action="/admin/ip/ban"><div class="form-row">
  <div><label>IP Address</label><input type="text" name="ip" placeholder="1.2.3.4" required></div>
  <div><label>Duration (min)</label><input type="number" name="minutes" value="60" min="1"></div>
  <div><label>Reason</label><input type="text" name="reason" placeholder="manual ban"></div>
  <div><label>&nbsp;</label><button class="btn btn-danger">Ban IP</button></div>
</div></form></div></div>

<div class="section"><div class="sec-head">🔴 BANNED IPs ({banned_cnt.get("n",0)} active)</div>
<div class="sec-body" style="overflow-x:auto"><table>
  <tr><th>IP</th><th>REASON</th><th>BANNED AT</th><th>EXPIRES</th><th>ACTION</th></tr>
  {ban_rows or '<tr><td colspan="5" style="color:#666;text-align:center">No bans</td></tr>'}
</table></div></div>

<div class="section"><div class="sec-head">📋 REQUEST LOG (last 50)</div>
<div class="sec-body" style="overflow-x:auto"><table>
  <tr><th>TIME</th><th>KEY ID</th><th>IP</th><th>QUERY</th><th>HITS</th><th>STATUS</th></tr>
  {log_rows or '<tr><td colspan="6" style="color:#666;text-align:center">No requests yet</td></tr>'}
</table></div></div>

</div><script>setTimeout(()=>location.reload(),30000)</script>
</body></html>"""
    return HTMLResponse(html)


@app.post("/admin/login")
async def admin_login(request: Request, password: str = Form(...)):
    token = auth.login(password)
    if not token: return HTMLResponse(login_page("Wrong password"))
    resp = RedirectResponse("/admin", status_code=302)
    resp.set_cookie("admin_token", token, httponly=True, max_age=43200, samesite="lax")
    return resp

@app.get("/admin/logout")
async def admin_logout(request: Request):
    auth.logout(request.cookies.get("admin_token", ""))
    resp = RedirectResponse("/admin", status_code=302)
    resp.delete_cookie("admin_token")
    return resp

@app.post("/admin/key/create")
async def key_create(request: Request, label: str = Form(""),
    daily_limit: int = Form(1000), total_limit: int = Form(0),
    expire_days: int = Form(0), note: str = Form("")):
    if not admin_required(request): raise HTTPException(403)
    result = keys.create_key(label, daily_limit, total_limit, expire_days, note)
    return HTMLResponse(f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<style>{ADMIN_CSS}</style>
<meta http-equiv="refresh" content="30;url=/admin"></head><body>
<div class="top"><div class="logo">⚡ BREACHING ADMIN</div>
<a href="/admin" class="logout">← Back</a></div>
<div class="wrap"><div class="section"><div class="sec-head">🔑 NEW KEY GENERATED</div>
<div class="sec-body">
<div class="msg msg-ok">Key created. Copy it now — shown only once.</div>
<div class="info-box">
  <div style="color:#888;font-size:12px">Your API Key:</div>
  <code style="font-size:15px;color:#00ff88">{result["key"]}</code>
  <div style="color:#888;font-size:11px;margin-top:12px">
    Label: {result["label"] or "—"} | Daily: {result["daily_limit"]} |
    Total: {result["total_limit"] or "∞"} | Expires: {result["expires_at"] or "never"}
  </div>
</div>
<div style="margin-top:16px"><a href="/admin" class="btn btn-primary">← Back</a></div>
</div></div></div></body></html>""")

@app.post("/admin/key/delete")
async def key_delete(request: Request, key_id: str = Form(...)):
    if not admin_required(request): raise HTTPException(403)
    keys.delete(key_id)
    return RedirectResponse("/admin?msg=Key+deleted", status_code=302)

@app.post("/admin/key/enable")
async def key_enable(request: Request, key_id: str = Form(...)):
    if not admin_required(request): raise HTTPException(403)
    keys.toggle(key_id, 1)
    return RedirectResponse("/admin?msg=Key+enabled", status_code=302)

@app.post("/admin/key/disable")
async def key_disable(request: Request, key_id: str = Form(...)):
    if not admin_required(request): raise HTTPException(403)
    keys.toggle(key_id, 0)
    return RedirectResponse("/admin?msg=Key+disabled", status_code=302)

@app.post("/admin/key/update")
async def key_update(request: Request, key_id: str = Form(...),
    daily_limit: str = Form(""), total_limit: str = Form(""),
    expire_days: str = Form(""), label: str = Form(""), note: str = Form("")):
    if not admin_required(request): raise HTTPException(403)
    keys.update(key_id,
        daily_limit  = int(daily_limit)  if daily_limit.strip()  else None,
        total_limit  = int(total_limit)  if total_limit.strip()  else None,
        expire_days  = int(expire_days)  if expire_days.strip()  else None,
        label        = label if label.strip() else None,
        note         = note  if note.strip()  else None)
    return RedirectResponse("/admin?msg=Key+updated", status_code=302)

@app.post("/admin/ip/ban")
async def ip_ban(request: Request, ip: str = Form(...),
    minutes: int = Form(60), reason: str = Form("manual ban")):
    if not admin_required(request): raise HTTPException(403)
    ddos.manual_ban(ip, minutes, reason)
    return RedirectResponse("/admin?msg=IP+banned", status_code=302)

@app.post("/admin/ip/unban")
async def ip_unban(request: Request, ip: str = Form(...)):
    if not admin_required(request): raise HTTPException(403)
    ddos.unban(ip)
    return RedirectResponse("/admin?msg=IP+unbanned", status_code=302)

@app.get("/health")
async def health():
    return {"status": "ok", "time": datetime.utcnow().isoformat()}

if __name__ == "__main__":
    uvicorn.run(app, host=API_HOST, port=API_PORT,
                log_level="warning", access_log=False)
