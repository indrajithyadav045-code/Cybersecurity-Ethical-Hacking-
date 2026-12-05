"""Starts both modes on localhost, runs the same checks, prints the evidence."""
import threading, urllib.error, urllib.parse, urllib.request
from app import make_server


def req(base, path, data=None, cookie=None):
    r = urllib.request.Request(base + path,
                               urllib.parse.urlencode(data).encode() if data else None,
                               {"Cookie": cookie} if cookie else {})
    try:
        with urllib.request.urlopen(r, timeout=5) as res:
            return res.status, res.read().decode(), res.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers


for mode in ("vulnerable", "fixed"):
    srv = make_server(mode, 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    print(f"\n== {mode} ==")
    s, b, h = req(base, "/login", {"name": "alice", "password": "alice-demo-pass"})
    cookie = h["Set-Cookie"].split(";")[0]
    flags = h["Set-Cookie"].split(";", 1)[1].strip()
    print(f"0 normal login: {s} {b} | cookie flags: {flags}")
    s, b, _ = req(base, "/login", {"name": "alice' --", "password": "wrong"})
    print(f"1 SQL injection login: {s} {b}")
    s, b, _ = req(base, "/note?id=2", cookie=cookie)
    print(f"2 alice reads bob's note: {s} {b}")
    s, b, _ = req(base, "/note?id=2", cookie="sid=2")
    print(f"3 forged session cookie: {s} {b}")
    s, b, _ = req(base, "/search?q=" + urllib.parse.quote("<script>alert(1)</script>"))
    print(f"4 script in search: {s} {b}")
    s, b, _ = req(base, "/note?id=1", cookie=cookie)
    print(f"5 alice reads own note: {s} {b}")
    srv.shutdown()
