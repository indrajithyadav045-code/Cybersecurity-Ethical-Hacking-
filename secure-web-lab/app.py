"""Practice app for a local security lab. 'vulnerable' mode is deliberately unsafe.
Binds to 127.0.0.1 only. Never deploy it. Usage: python3 app.py vulnerable|fixed [port]"""
import hashlib, hmac, html, os, secrets, sqlite3, sys
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse


def make_server(mode, port):
    fixed = mode == "fixed"
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, pw TEXT, salt BLOB)")
    db.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, owner INTEGER, body TEXT)")
    sessions = {}

    def hash_pw(pw, salt):
        if fixed:
            return hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex()
        return hashlib.md5(pw.encode()).hexdigest()  # weak: fast and unsalted

    # Demo accounts with made-up passwords
    for uid, name, pw in [(1, "alice", "alice-demo-pass"), (2, "bob", "bob-demo-pass")]:
        salt = os.urandom(16)
        db.execute("INSERT INTO users VALUES(?,?,?,?)", (uid, name, hash_pw(pw, salt), salt))
        db.execute("INSERT INTO notes VALUES(?,?,?)", (uid, uid, f"private note of {name}"))

    def login(name, pw):
        if fixed:
            row = db.execute("SELECT id,pw,salt FROM users WHERE name=?", (name,)).fetchone()
            if row and hmac.compare_digest(row[1], hash_pw(pw, row[2])):
                return row[0]
            return None
        q = f"SELECT id FROM users WHERE name='{name}' AND pw='{hash_pw(pw, b'')}'"  # SQL injection
        row = db.execute(q).fetchone()
        return row[0] if row else None

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, code, body, cookie=None):
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            if cookie:
                self.send_header("Set-Cookie", cookie)
            if fixed:
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body.encode())

        def user(self):
            c = SimpleCookie(self.headers.get("Cookie", ""))
            if "sid" not in c:
                return None
            if fixed:
                return sessions.get(c["sid"].value)
            return int(c["sid"].value) if c["sid"].value.isdigit() else None  # forgeable

        def do_POST(self):
            if self.path != "/login":
                return self.send(404, "not found")
            form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
            uid = login(form.get("name", [""])[0], form.get("password", [""])[0])
            if uid is None:
                return self.send(401, "login failed")
            if fixed:
                sid = secrets.token_urlsafe(32)
                sessions[sid] = uid
                # Add Secure when served over HTTPS
                return self.send(200, "logged in", f"sid={sid}; HttpOnly; SameSite=Strict; Path=/")
            return self.send(200, "logged in", f"sid={uid}; Path=/")

        def do_GET(self):
            url = urlparse(self.path)
            qs = parse_qs(url.query)
            if url.path == "/search":
                term = qs.get("q", [""])[0]
                if fixed:
                    term = html.escape(term)
                return self.send(200, f"<p>Results for: {term}</p>")  # XSS if unescaped
            if url.path == "/note":
                uid = self.user()
                if uid is None:
                    return self.send(401, "login required")
                row = db.execute("SELECT owner,body FROM notes WHERE id=?",
                                 (qs.get("id", ["0"])[0],)).fetchone()
                if not row or (fixed and row[0] != uid):  # ownership check
                    return self.send(404, "not found")
                return self.send(200, html.escape(row[1]))
            return self.send(200, "practice app")

    return HTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "fixed"
    if mode not in ("vulnerable", "fixed"):
        sys.exit("mode must be vulnerable or fixed")
    make_server(mode, int(sys.argv[2]) if len(sys.argv) > 2 else 8000).serve_forever()
