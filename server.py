#!/usr/bin/env python3
"""Clinic Manager - Python standard library only (no pip install needed)."""
import hashlib, json, os, secrets, sqlite3, time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).parent
DB = os.environ.get("CLINIC_DB", str(BASE / "clinic.db"))
PORT = int(os.environ.get("PORT", 8000))
HOST = os.environ.get("HOST", "127.0.0.1")
SECURE = os.environ.get("COOKIE_SECURE") == "1"  # set to 1 when served over HTTPS
TTL = 8 * 3600
STATUSES = ("Scheduled", "Completed", "Cancelled")
TABLES = {
    "doctors": ["name", "specialty", "phone", "days", "fee"],
    "patients": ["name", "age", "gender", "phone", "notes"],
    "visits": ["patient_id", "doctor_id", "date", "time", "reason", "status", "notes"],
}
FAILS = {}  # ip -> (count, first_time) for login throttling


def conn():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex(), salt


def init():
    c = conn()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
        pw_hash TEXT NOT NULL, salt TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'staff');
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS doctors(id INTEGER PRIMARY KEY, name TEXT NOT NULL,
        specialty TEXT, phone TEXT, days TEXT, fee REAL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS patients(id INTEGER PRIMARY KEY, name TEXT NOT NULL,
        age INTEGER, gender TEXT, phone TEXT, notes TEXT);
    CREATE TABLE IF NOT EXISTS visits(id INTEGER PRIMARY KEY,
        patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE RESTRICT,
        doctor_id INTEGER NOT NULL REFERENCES doctors(id) ON DELETE RESTRICT,
        date TEXT NOT NULL, time TEXT NOT NULL, reason TEXT,
        status TEXT NOT NULL DEFAULT 'Scheduled', notes TEXT);
    """)
    if not c.execute("SELECT 1 FROM users").fetchone():
        h, s = hash_pw("admin123")
        c.execute("INSERT INTO users(username,pw_hash,salt,role) VALUES('admin',?,?,'admin')", (h, s))
        print("Created default login: admin / admin123  -> change the password after first login!")
    c.execute("DELETE FROM sessions WHERE expires<?", (time.time(),))
    c.commit()
    c.close()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, data=None, headers=None, raw=None, ctype="application/json"):
        body = raw if raw is not None else json.dumps(data if data is not None else {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def err(self, code, msg):
        self.send(code, {"error": msg})

    def json_body(self):
        try:
            return json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        except ValueError:
            return {}

    def current_user(self, c):
        ck = SimpleCookie(self.headers.get("Cookie", ""))
        if "sid" not in ck:
            return None
        return c.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
                         "WHERE s.token=? AND s.expires>?", (ck["sid"].value, time.time())).fetchone()

    def do_GET(self): self.route("GET")
    def do_POST(self): self.route("POST")
    def do_PUT(self): self.route("PUT")
    def do_DELETE(self): self.route("DELETE")

    def route(self, m):
        path = self.path.split("?")[0]
        if m == "GET" and path in ("/", "/index.html"):
            return self.send(200, raw=(BASE / "static" / "index.html").read_bytes(), ctype="text/html; charset=utf-8")
        if not path.startswith("/api/"):
            return self.err(404, "Not found")
        parts = path[5:].strip("/").split("/")
        c = conn()
        try:
            if parts == ["login"] and m == "POST":
                return self.login(c)
            u = self.current_user(c)
            if not u:
                return self.err(401, "Login required")
            self.dispatch(c, u, m, parts)
        except sqlite3.IntegrityError as e:
            msg = "Cannot delete: it is used by existing visits." if "FOREIGN KEY" in str(e) else "Duplicate or invalid data."
            self.err(409, msg)
        except Exception as e:  # keep the server alive
            self.err(500, "Server error")
            print("ERROR:", e)
        finally:
            c.close()

    def login(self, c):
        ip = self.client_address[0]
        n, t0 = FAILS.get(ip, (0, time.time()))
        if time.time() - t0 > 300:
            n, t0 = 0, time.time()
        if n >= 5:
            return self.err(429, "Too many attempts. Try again in a few minutes.")
        d = self.json_body()
        u = c.execute("SELECT * FROM users WHERE username=?", (str(d.get("username", "")).strip(),)).fetchone()
        ok = False
        if u:
            h, _ = hash_pw(str(d.get("password", "")), u["salt"])
            ok = secrets.compare_digest(h, u["pw_hash"])
        if not ok:
            FAILS[ip] = (n + 1, t0)
            return self.err(401, "Wrong username or password")
        FAILS.pop(ip, None)
        tok = secrets.token_urlsafe(32)
        c.execute("INSERT INTO sessions VALUES(?,?,?)", (tok, u["id"], time.time() + TTL))
        c.commit()
        ck = f"sid={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age={TTL}" + ("; Secure" if SECURE else "")
        self.send(200, {"username": u["username"], "role": u["role"]}, {"Set-Cookie": ck})

    def dispatch(self, c, u, m, parts):
        r = parts[0]
        rid = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
        if r == "me" and m == "GET":
            return self.send(200, {"username": u["username"], "role": u["role"]})
        if r == "logout" and m == "POST":
            ck = SimpleCookie(self.headers.get("Cookie", ""))
            c.execute("DELETE FROM sessions WHERE token=?", (ck["sid"].value,))
            c.commit()
            return self.send(200, {"ok": True}, {"Set-Cookie": "sid=; Path=/; Max-Age=0"})
        if r == "password" and m == "POST":
            d = self.json_body()
            h, _ = hash_pw(str(d.get("old", "")), u["salt"])
            if not secrets.compare_digest(h, u["pw_hash"]):
                return self.err(400, "Current password is wrong")
            if len(str(d.get("new", ""))) < 8:
                return self.err(400, "New password must be at least 8 characters")
            h, s = hash_pw(d["new"])
            c.execute("UPDATE users SET pw_hash=?,salt=? WHERE id=?", (h, s, u["id"]))
            c.commit()
            return self.send(200, {"ok": True})
        if r == "users":
            if u["role"] != "admin":
                return self.err(403, "Admin only")
            if m == "GET":
                return self.send(200, [dict(x) for x in c.execute("SELECT id,username,role FROM users ORDER BY id")])
            if m == "POST":
                d = self.json_body()
                name, pw, role = str(d.get("username", "")).strip(), str(d.get("password", "")), d.get("role", "staff")
                if not name or len(pw) < 8 or role not in ("admin", "staff"):
                    return self.err(400, "Username required, password at least 8 characters")
                h, s = hash_pw(pw)
                c.execute("INSERT INTO users(username,pw_hash,salt,role) VALUES(?,?,?,?)", (name, h, s, role))
                c.commit()
                return self.send(200, {"ok": True})
            if m == "DELETE" and rid:
                if rid == u["id"]:
                    return self.err(400, "You cannot delete yourself")
                c.execute("DELETE FROM users WHERE id=?", (rid,))
                c.commit()
                return self.send(200, {"ok": True})
        if r in TABLES:
            return self.crud(c, u, r, rid, m)
        self.err(404, "Not found")

    def crud(self, c, u, t, rid, m):
        cols = TABLES[t]
        if m == "GET":
            return self.send(200, [dict(x) for x in c.execute(f"SELECT * FROM {t} ORDER BY id")])
        if m == "DELETE" and rid:
            if u["role"] != "admin":
                return self.err(403, "Only an admin can delete records")
            c.execute(f"DELETE FROM {t} WHERE id=?", (rid,))
            c.commit()
            return self.send(200, {"ok": True})
        if m not in ("POST", "PUT"):
            return self.err(405, "Not allowed")
        src = self.json_body()
        d = {k: (src.get(k) if src.get(k) != "" else None) for k in cols}
        if t == "visits":
            d["status"] = d["status"] or "Scheduled"
            if not all(d[k] for k in ("patient_id", "doctor_id", "date", "time")) or d["status"] not in STATUSES:
                return self.err(400, "Patient, doctor, date and time are required")
            if d["status"] == "Scheduled" and c.execute(
                    "SELECT 1 FROM visits WHERE doctor_id=? AND date=? AND time=? AND status='Scheduled' AND id IS NOT ?",
                    (d["doctor_id"], d["date"], d["time"], rid)).fetchone():
                return self.err(409, "This doctor already has a visit at that date and time")
        elif not d["name"]:
            return self.err(400, "Name is required")
        vals = [d[k] for k in cols]
        if m == "POST":
            cur = c.execute(f"INSERT INTO {t}({','.join(cols)}) VALUES({','.join('?' * len(cols))})", vals)
            rid = cur.lastrowid
        else:
            c.execute(f"UPDATE {t} SET {','.join(k + '=?' for k in cols)} WHERE id=?", vals + [rid])
        c.commit()
        self.send(200, dict(c.execute(f"SELECT * FROM {t} WHERE id=?", (rid,)).fetchone()))


if __name__ == "__main__":
    init()
    print(f"Clinic Manager running at http://{HOST}:{PORT}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
