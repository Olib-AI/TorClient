"""Loopback-only synthetic responses. No filesystem routes or access logs."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys

NOTICE = b'<!doctype html><title>Demo</title><h1>Temporarily unavailable</h1>'
ROUTES = {"keep", "drop", "preserve"}
BODY = b"demo=sample"

class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass

class Handler(BaseHTTPRequestHandler):
    timeout = 4
    def log_message(self, *args):
        pass

    def respond(self, status, body=b"", location=None, cookie=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        if cookie:
            self.send_header("Set-Cookie", "demo=" + cookie + "; Path=/; HttpOnly; SameSite=Lax")
        self.end_headers()
        self.wfile.write(body)

    def valid_host(self):
        return self.headers.get("Host") == "127.0.0.1:%d" % self.server.server_port

    def do_GET(self):
        if not self.valid_host():
            return self.respond(400)
        route = self.path
        if route in {"/200", "/503", "/429", "/403"}:
            return self.respond(int(route[1:]), NOTICE)
        if route in ("/a", "/b"):
            return self.respond(302, location="/b" if route == "/a" else "/a")
        if route == "/seed":
            return self.respond(200, b"<!doctype html>ready", cookie="initial")
        if route == "/receipt":
            return self.receipt()
        self.respond(404)

    def do_POST(self):
        if not self.valid_host() or self.headers.get("Content-Length") != str(len(BODY)):
            return self.respond(400)
        if self.rfile.read(len(BODY)) != BODY:
            return self.respond(422)
        if self.path == "/repeat":
            return self.receipt()
        if self.path[1:] not in ROUTES:
            return self.respond(404)
        if self.headers.get("Cookie") != "demo=initial":
            return self.respond(412, b"<!doctype html>initial marker missing")
        repeat = self.path == "/preserve"
        self.respond(307 if repeat else 303, location="/repeat" if repeat else "/receipt",
                     cookie="; Max-Age=0" if self.path == "/drop" else "rotated")

    def receipt(self):
        if self.headers.get("Cookie") == "demo=rotated":
            return self.respond(200, b"<!doctype html>returned")
        return self.respond(409, b"<!doctype html>marker missing")

if __name__ == "__main__":
    with QuietServer(("127.0.0.1", 0), Handler) as server:
        Path(sys.argv[1]).write_text(str(server.server_port))
        server.serve_forever()
