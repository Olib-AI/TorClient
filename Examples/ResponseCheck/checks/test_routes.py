"""Controlled HTTP hops. libcurl follows redirects. No Apple frameworks required."""
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import sys
import subprocess
from routes import CASES, BODY, NOTICE, Gate, serving, backend

class Trace(c.Structure):
    _fields_ = [('attempt', c.c_uint64), ('hop', c.c_uint32), ('code', c.c_int32),
                ('origin', c.c_int32), ('frozen', c.c_int32)]

core = c.CDLL(sys.argv[1])
ptr = c.POINTER(Trace)
core.pp_trace_begin.argtypes = [ptr, c.c_uint64]
core.pp_trace_redirect.argtypes = [ptr]
core.pp_trace_evidence.argtypes = [ptr, c.c_uint64, c.c_uint32, c.c_int32, c.c_int32]
for f in (core.pp_trace_begin, core.pp_trace_redirect, core.pp_trace_evidence):
    f.restype = None
core.pp_trace_finish.argtypes = [ptr, c.c_int32]
core.pp_trace_finish.restype = c.c_int32

def submit(gate, case, expected, unavailable=False):
    url = "http://127.0.0.1:%d/trial/%s" % (gate.server_port, case)
    curl = ["/usr/bin/curl", "-q", "--noproxy", "*", "--proto", "=http",
            "--max-redirs", "2", "--max-time", "5", "-sS"]
    seed = subprocess.run(curl+["-f", "-c", "-", "-o", "/dev/null", url],
                          stdout=subprocess.PIPE, check=True).stdout
    with gate.lock:
        gate.events.clear()
    value = subprocess.run(curl+["-L", "-b", "-", "-d", BODY.decode(),
                                 "-w", "\\n%{http_code} %{num_redirects} %{url_effective}", url],
                           input=seed, stdout=subprocess.PIPE, check=True).stdout
    body, summary = value.rsplit(b"\n", 1)
    code, count, last = summary.decode().split()
    assert last == url and body == NOTICE, case
    status, hops, method = CASES[case]
    if unavailable:
        status = 503
    assert (int(code), int(count)) == (status, hops), case
    with gate.lock:
        events = list(gate.events)
    assert len(events) == hops + 1 and events[-1] == (expected, method, status), events
    if hops:
        assert events[0] == ("redirect", "POST", 307 if method == "POST" else 303)
    # The harness serializes each request. In production, use correlated IDs,
    # never the address, timestamp, FIFO order, response text or a header.
    for observe in (False, True):
        t = Trace()
        core.pp_trace_begin(t, 8)
        for index, (source, _, event_code) in enumerate(events):
            if observe:
                core.pp_trace_evidence(t, 8, index, event_code, int(source != "forwarded"))
            if source == "redirect":
                core.pp_trace_redirect(t)
        result = core.pp_trace_finish(t, int(code))
        assert result == ({"local": 2, "forwarded": 1}[expected] if observe else 0)
    print("PASS ", case, method, status, "redirects=%d" % hops, expected, "same URL and body")

with serving(backend()) as old, serving(backend()) as new, serving(Gate()) as gate:
    g1 = gate.change()
    assert gate.ready(g1, old)
    for case in CASES:
        submit(gate, case, "local" if case == "local503" else "forwarded")
    assert old.count == 5 and new.count == 0
    # Keep the obsolete listener OPEN. A stale connection would succeed.
    g2 = gate.change()
    assert not gate.ready(g1, old)
    submit(gate, "direct200", "local", unavailable=True)
    assert old.count == 5 and new.count == 0
    assert gate.ready(g2, new)
    assert not gate.ready(g1, old)
    submit(gate, "direct200", "forwarded")
    assert old.count == 5 and new.count == 1
    print("PASS  stale listener ignored, gap blocked, fresh listener used")
    # Hold an old reply until the replacement is live. Even a 503 from the
    # old backend is indistinguishable from a local 503 without provenance.
    new.started.clear()
    new.release.clear()
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(submit, gate, "direct503", "local", True)
        try:
            assert new.started.wait(1.5)
            g3 = gate.change()
            assert gate.ready(g3, old)
        finally:
            new.release.set()
        future.result(timeout=6)
    assert new.count == 2 and old.count == 5
    submit(gate, "direct503", "forwarded")
    assert new.count == 2 and old.count == 6
    print("PASS  in-flight stale reply discarded and identical 503 attributed correctly")
