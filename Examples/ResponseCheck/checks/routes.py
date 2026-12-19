"""Two private loopback servers. Only fixed test paths and dummy inputs are accepted."""
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException
from threading import Thread, Lock, Event
from fixture import Handler, QuietServer, BODY, NOTICE
from pathlib import Path
import sys

# Each entry gives the final status, number of redirects and final method.
CASES = {"direct200": (200, 0, "POST"), "direct503": (503, 0, "POST"),
         "local503": (503, 0, "POST"), "return303": (200, 1, "GET"),
         "return307": (200, 1, "POST"), "return503": (503, 1, "GET")}
PATHS = {"/trial/" + name for name in CASES}

class Origin(Handler):
    def do_GET(self):
        self.respond(405)
    def do_POST(self):
        if (not self.valid_host() or self.path not in ("/200", "/503")
            or self.headers.get("Content-Length") != str(len(BODY))
            or self.rfile.read(len(BODY)) != BODY):
            return self.respond(400)
        with self.server.lock:
            self.server.count += 1
        self.server.started.set()
        if not self.server.release.wait(4):
            return self.respond(504)
        self.respond(int(self.path[1:]), NOTICE)

class Gate(QuietServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Gateway)
        self.lock = Lock()
        self.generation = 0
        self.listener = None
        self.events = []
        self.matched = set()
        self.done = Event()

    def change(self):
        with self.lock:
            self.listener = None
            self.generation += 1
            return self.generation

    def ready(self, generation, origin):
        with self.lock:
            if self.generation != generation or self.listener is not None:
                return False
            self.listener = origin.server_port
            return True

    def observe(self, kind, method, code):
        with self.lock:
            self.events = (self.events + [(kind, method, code)])[-8:]

class Gateway(Handler):
    def do_GET(self):
        if self.path not in PATHS:
            return super().do_GET()
        if not self.valid_host():
            return self.respond(400)
        case = self.path.split("/")[-1]
        if self.headers.get("Cookie") == "demo=next" + case:
            return self.final(case)
        return self.respond(200, b'<!doctype html><title>Local test</title>'
                            b'<form method="post"><input type="hidden" name="demo" '
                            b'value="sample"><button>Submit sample</button></form>',
                            cookie="start" + case)

    def do_POST(self):
        if self.path not in PATHS:
            return super().do_POST()
        if (not self.valid_host() or self.headers.get("Content-Length") != str(len(BODY))
                or self.rfile.read(len(BODY)) != BODY):
            return self.respond(422)
        case = self.path.split("/")[-1]
        marker = self.headers.get("Cookie")
        if marker == "demo=next" + case:
            return self.final(case)
        if marker != "demo=start" + case:
            return self.respond(412)
        if CASES[case][1]:
            status = 307 if case == "return307" else 303
            self.server.observe("redirect", self.command, status)
            return self.respond(status, location=self.path, cookie="next" + case)
        self.final(case)

    def final(self, case):
        status, _, method = CASES[case]
        if self.command != method:
            return self.respond(405)
        kind, code, body = "local", 503, NOTICE
        with self.server.lock:
            generation, port = self.server.generation, self.server.listener
        if case != "local503" and port is not None:
            # Deliberately narrow test adapter. Always send a fixed dummy body to
            # our own backend. Never forward incoming headers, paths or data.
            conn = HTTPConnection("127.0.0.1", port, timeout=2)
            try:
                conn.request("POST", "/" + str(status), body=BODY)
                with conn.getresponse() as reply:
                    data = reply.read(len(NOTICE) + 1)
                    with self.server.lock:
                        if generation == self.server.generation and data == NOTICE:
                            kind, code, body = "forwarded", reply.status, data
            except (OSError, EOFError, HTTPException):
                pass
            finally:
                conn.close()
        self.server.observe(kind, self.command, code)
        expected = "local" if case == "local503" else "forwarded"
        if kind == expected and code == status and body == NOTICE:
            with self.server.lock:
                self.server.matched.add(case)
                if self.server.matched == set(CASES):
                    self.server.done.set()
        self.respond(code, body, cookie="; Max-Age=0")

@contextmanager
def serving(server):
    with server:
        worker = Thread(target=server.serve_forever, args=(.025,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()

def backend():
    s = QuietServer(("127.0.0.1", 0), Origin)
    s.lock, s.count = Lock(), 0
    s.started, s.release = Event(), Event()
    s.release.set()
    return s

if __name__ == "__main__":
    import time
    with serving(backend()) as origin, serving(Gate()) as gate:
        if not gate.ready(gate.change(), origin):
            sys.exit("Cannot start test")
        Path(sys.argv[1]).write_text(str(gate.server_port))
        gate.done.wait()
        Path(sys.argv[2]).write_text("verified")
        while True:
            time.sleep(60)
