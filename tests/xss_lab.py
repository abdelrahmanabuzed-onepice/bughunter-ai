"""
XSS Lab — tiny deliberately-vulnerable HTTP server for isolated verification of
the XSS Hunter bot. Binds 127.0.0.1 only. Authorized-internal test harness.

Endpoints:
  /              home page with links (crawlable)
  /search?q=     reflects q raw into HTML body           (body-context XSS)
  /profile?name= reflects name into <input value="..."> (attribute XSS)
  /notes?text=   reflects text inside <textarea>        (textarea XSS)
  /safe?q=       reflects q fully html-escaped          (control — must NOT fire)
  /goto?url=     302 open redirect                      (open-redirect finding)
  /comment       POST form reflecting raw               (POST-form XSS)

Usage:  python tests/xss_lab.py [port]     (default 8901)
"""

import html
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

PAGE = """<!DOCTYPE html>
<html><head><title>BugHunter XSS Lab</title></head>
<body>
<h1>XSS Lab (authorized-internal test target)</h1>
<ul>
  <li><a href="/search?q=hello">search</a></li>
  <li><a href="/profile?name=guest">profile</a></li>
  <li><a href="/notes?text=note">notes</a></li>
  <li><a href="/safe?q=ok">safe</a></li>
  <li><a href="/goto?url=/">goto</a></li>
  <li><a href="/comment">comment</a></li>
</ul>
</body></html>"""


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("[lab] %s %s\n" % (getattr(self, "command", "-"), getattr(self, "path", "-")))

    def _send(self, code, body, headers=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            self._send(200, PAGE)
        elif u.path == "/search":
            term = (q.get("q", [""])[0])
            # VULNERABLE: raw reflection into body
            self._send(200, f"<html><body><h1>Search</h1><p>Results for: {term}</p>"
                            "<a href='/'>home</a></body></html>")
        elif u.path == "/profile":
            name = (q.get("name", [""])[0])
            # VULNERABLE: raw reflection into a double-quoted attribute
            self._send(200, f"<html><body><h1>Profile</h1>"
                            f"<form><input name='display' value=\"{name}\"></form>"
                            "<a href='/'>home</a></body></html>")
        elif u.path == "/notes":
            text = (q.get("text", [""])[0])
            # VULNERABLE: reflection inside <textarea>
            self._send(200, f"<html><body><h1>Notes</h1>"
                            f"<textarea>{text}</textarea>"
                            "<a href='/'>home</a></body></html>")
        elif u.path == "/safe":
            term = (q.get("q", [""])[0])
            # CONTROL: fully escaped
            self._send(200, f"<html><body><h1>Safe</h1>"
                            f"<p>Escaped: {html.escape(term)}</p>"
                            "<a href='/'>home</a></body></html>")
        elif u.path == "/goto":
            target = (q.get("url", ["/"])[0])
            # VULNERABLE: open redirect
            self._send(302, b"", {"Location": target})
        elif u.path == "/comment":
            self._send(200, "<html><body><h1>Comment</h1>"
                            "<form method='post' action='/comment'>"
                            "<input name='message'></form>"
                            "<a href='/'>home</a></body></html>")
        else:
            self._send(404, "<html><body>not found <a href='/'>home</a></body></html>")

    def do_POST(self):
        u = urlparse(self.path)
        if u.path == "/comment":
            length = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace")
            fields = parse_qs(raw)
            msg = fields.get("message", [""])[0]
            # VULNERABLE: raw reflection of POST field
            self._send(200, f"<html><body><h1>Comment saved</h1>"
                            f"<p>{msg}</p><a href='/'>home</a></body></html>")
        else:
            self._send(404, "not found")


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8901
    server = HTTPServer(("127.0.0.1", port), LabHandler)
    print(f"[xss-lab] listening on http://127.0.0.1:{port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
