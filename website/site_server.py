"""
Aegis Portal - a tiny functional website for the IDS lab demo.
Serves the static pages AND handles a real login form, using only the
Python standard library (no Flask, no installs).

Run:  python site_server.py
Then open http://192.168.56.1:8000  (login: admin / Admin@123)
"""
import os
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST = "192.168.56.1"
PORT = 8000
WEBROOT = r"C:\ids\website"

# the one valid account (the "admin"); everything else is rejected
VALID = {"admin": "Admin@123"}

MIME = {".html": "text/html; charset=utf-8", ".txt": "text/plain; charset=utf-8",
        ".css": "text/css", ".js": "application/javascript", ".png": "image/png",
        ".ico": "image/x-icon"}


def serve_file(path):
    full = os.path.normpath(os.path.join(WEBROOT, path.lstrip("/\\")))
    if not full.startswith(os.path.normpath(WEBROOT)):
        return None, None                      # no path traversal
    if os.path.isdir(full):
        full = os.path.join(full, "index.html")
    if not os.path.isfile(full):
        return None, None
    ext = os.path.splitext(full)[1].lower()
    with open(full, "rb") as f:
        return f.read(), MIME.get(ext, "application/octet-stream")


class Handler(BaseHTTPRequestHandler):
    server_version = "AegisPortal/1.0"       # a realistic-looking banner

    def log_message(self, *a):
        pass                                 # quiet; the IDS is the real log

    def _send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            path = "/index.html"
        body, ctype = serve_file(path)
        if body is None:
            self._send(404, "<h1>404 Not Found</h1>", "text/html; charset=utf-8")
        else:
            self._send(200, body, ctype)

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "ignore") if length else ""
        form = parse_qs(raw)
        if path == "/login":
            user = (form.get("username", [""])[0]).strip()
            pw = (form.get("password", [""])[0])
            if VALID.get(user) == pw:
                # success -> show the dashboard
                body, ctype = serve_file("/dashboard.html")
                return self._send(200, body or "<h1>Welcome</h1>", ctype or "text/html; charset=utf-8")
            # failure -> back to login with an error (realistic 401)
            u = html.escape(user)
            page = f"""<!DOCTYPE html><html><head><meta charset='utf-8'>
<title>Aegis Portal - Sign in</title>
<style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
font:15px/1.5 'Segoe UI',sans-serif;color:#e8edf9;background:#0b1020}}
.c{{background:#121a33;border:1px solid #24304f;border-radius:14px;padding:30px;max-width:380px;text-align:center}}
.e{{background:rgba(231,76,60,.12);color:#ff6b6b;padding:10px;border-radius:8px;margin-bottom:14px;font-size:13px}}
a{{color:#4f7cff;text-decoration:none}}</style></head>
<body><div class='c'><div class='e'>Invalid username or password for "{u}".</div>
<p>Access denied.</p><a href='/'>&larr; Back to sign in</a></div></body></html>"""
            return self._send(401, page)
        self._send(404, "<h1>404 Not Found</h1>")


if __name__ == "__main__":
    print(f"Aegis Portal running -> http://{HOST}:{PORT}   (login: admin / Admin@123)")
    print("Serving from", WEBROOT, "- Ctrl+C to stop")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
