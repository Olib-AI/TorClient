"""Exercise the server independently of the Apple toolchain."""
from fixture import Handler, QuietServer, BODY
from http.client import HTTPConnection
from http.cookiejar import CookieJar
from threading import Thread
import urllib.request as u
from urllib.error import HTTPError
import unittest

class Local(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = QuietServer(("127.0.0.1", 0), Handler)
        cls.base = "http://127.0.0.1:%s" % cls.server.server_port
        cls.worker = Thread(target=cls.server.serve_forever, daemon=True)
        cls.worker.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.worker.join()
        cls.server.server_close()

    def setUp(self):
        self.opener = u.build_opener(u.ProxyHandler({}), u.HTTPCookieProcessor(CookieJar()))

    def load(self, path, body=None):
        try:
            response = self.opener.open(self.base + path, body, timeout=3)
        except HTTPError as err:
            response = err
        with response:
            return (response.code, response.read())

    def test_identical_html(self):
        pair = [self.load(route) for route in ("/200", "/503")]
        self.assertEqual([code for code, _ in pair], [200, 503])
        self.assertEqual(pair[0][1], pair[1][1])

    def test_cookie_rotation_and_303(self):
        self.load("/seed")
        self.assertEqual(self.load("/keep", BODY)[0], 200)

    def test_cookie_expiry_and_303(self):
        self.load("/seed")
        self.assertEqual(self.load("/drop", BODY)[0], 409)

    def test_no_initial_cookie(self):
        self.assertEqual(self.load("/keep", BODY)[0], 412)

    def test_bad_form(self):
        self.assertEqual(self.load("/keep", b"x" * len(BODY))[0], 422)

    def test_307_contract(self):
        # urllib does not automatically replay POST on a 307. Exercise each leg.
        conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            for path, marker, code in [("/preserve","initial",307),("/repeat","rotated",200)]:
                conn.request("POST", path, BODY, {"Cookie":"demo=" + marker})
                with conn.getresponse() as resp:
                    self.assertEqual(resp.status, code)
                    if code == 307:
                        self.assertEqual(resp.getheader("Location"), "/repeat")
                        self.assertIn("demo=rotated", resp.getheader("Set-Cookie"))
        finally:
            conn.close()

    def test_redirect_loop_is_bounded(self):
        self.assertEqual(self.load("/a")[0], 302)

    def test_http_errors(self):
        for code in (403, 429, 503):
            self.assertEqual(self.load("/" + str(code))[0], code)

    def test_no_unknown_destinations(self):
        self.assertEqual(self.load("/missing")[0], 404)

if __name__ == "__main__":
    unittest.main(verbosity=2)
