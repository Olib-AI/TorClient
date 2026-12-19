"""Independent client with automatic redirects and in-memory synthetic cookies."""
import ctypes as c
import sys
import subprocess
import threading
from fixture import QuietServer, Handler

class Observation(c.Structure):
    _fields_ = [(key, c.c_int32) for key in ("http", "redirects", "session")]

core = c.CDLL(sys.argv[1])
core.pp_response.argtypes = [c.POINTER(Observation), c.c_int32, c.c_int32]
core.pp_redirect.argtypes = [c.POINTER(Observation)]
core.pp_synthetic_marker.argtypes = [c.POINTER(Observation), c.c_int32]
for fn in (core.pp_synthetic_marker, core.pp_response, core.pp_redirect):
    fn.restype = None
core.pp_outcome.argtypes = [Observation, c.c_int]
core.pp_outcome.restype = c.c_char_p

def check(base, path, status, redirects, marker, expected):
    cmd = ["/usr/bin/curl", "-q", "--noproxy", "*", "--proto", "=http",
           "--max-time", "5", "--max-redirs", "6", "-s", "-L", "-b", "",
           "-o", "/dev/null", "-w", "%{http_code} %{num_redirects}\\n"]
    if marker:
        # Seed in a separate GET operation
        # with a cookie jar in RAM, passed directly to the next process.
        seed = subprocess.run(["/usr/bin/curl","-q","--noproxy","*","-fsS","--max-time","5",
                               "-o","/dev/null","-c","-", base+"/seed"],
                              stdout=subprocess.PIPE, check=True).stdout
        cmd += ["-b", "-", "-d", "demo=sample"]
    else:
        seed = b""
    result = subprocess.run(cmd+[base+"/"+path], input=seed, stdout=subprocess.PIPE)
    code, count = map(int, result.stdout.split())
    assert (code,count) == (status, redirects), (path,code,count)
    assert result.returncode == (47 if path == "a" else 0)
    s = Observation()
    for _ in range(count):
        core.pp_redirect(c.byref(s))
    if result.returncode == 0:
        core.pp_response(c.byref(s),code,1)
    if marker and code in (200,409,412):
        core.pp_synthetic_marker(c.byref(s),int(code==200))
    # PPRedirectLimit=3, PPFinished=0 in ProbeCore.h.
    actual = core.pp_outcome(s, 3 if result.returncode == 47 else 0).decode()
    assert (s.session,actual,s.redirects)==(marker,expected,redirects), (path,actual)
    print("PASS ", path, actual, "redirects=%d" % count, ["unknown","returned","missing"][s.session])

with QuietServer(("127.0.0.1",0),Handler) as server:
    t = threading.Thread(target=server.serve_forever,daemon=True)
    t.start()
    try:
        for case in [("200",200,0,0,"http-2xx"),("503",503,0,0,"http-server-error"),
                     ("403",403,0,0,"http-client-error"),("429",429,0,0,"rate-limited"),
                     ("keep",200,1,1,"http-2xx"),("drop",409,1,2,"http-client-error"),
                     ("preserve",200,1,1,"http-2xx"),("a",302,6,0,"too-many-redirects")]:
            check("http://127.0.0.1:%d" % server.server_port, *case)
    finally:
        server.shutdown()
        t.join()
