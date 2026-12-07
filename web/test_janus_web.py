"""Tests for Janus Web: argument building, result shapes and the HTTP guards.

    python3 -m unittest discover -s web -p 'test_*.py'

The end-to-end test runs the real ../janus binary against a local listener.
"""
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import janus_web as jw  # noqa: E402

JANUS = str(Path(__file__).resolve().parent.parent / "janus")


class BuildArgvTests(unittest.TestCase):
    def argv(self, **form):
        return jw.build_argv("/bin/janus", {"target": "192.168.1.0/24", **form})

    def test_defaults(self):
        self.assertEqual(self.argv(), ["/bin/janus", "-t", "192.168.1.0/24", "--json", "--top-ports", "20",
                                       "--timeout", "1000", "--threads", "64", "--open"])

    def test_options_become_flags(self):
        argv = self.argv(sv=True, discover=True, adaptive=True, banner=True, preset="custom", ports="22,80-90")
        for flag in ("--sv", "--discover", "--adaptive", "--banner"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("-p") + 1], "22,80-90")

    def test_single_host_has_no_open_filter(self):
        self.assertNotIn("--open", jw.build_argv("j", {"target": "nas.home"}))

    def test_hostile_input_never_becomes_an_option(self):
        bad = ["-p1", "--udp", "a b", "x;rm -rf /", "$(id)", "", "a" * 300, "192.168.1.1\n-p1", ".."]
        for target in bad:
            with self.subTest(target=target), self.assertRaises(jw.ValidationError):
                jw.build_argv("j", {"target": target})
        for ports in ["-1", "22;id", "--sv", ""]:
            with self.subTest(ports=ports), self.assertRaises(jw.ValidationError):
                self.argv(preset="custom", ports=ports)

    def test_types_and_ranges_are_checked(self):
        for form in ({"sv": "true"}, {"timeout": 10}, {"timeout": "abc"}, {"timeout": 99999},
                     {"preset": "everything"}, {"udp": True, "adaptive": True},
                     {"udp": True, "discover": True}, {"udp": True, "preset": "top100"},
                     {"preset": "udp20"}):
            with self.subTest(form=form), self.assertRaises(jw.ValidationError):
                self.argv(**form)
        with self.assertRaises(jw.ValidationError):
            jw.build_argv("j", ["not", "a", "dict"])

    def test_udp_preset(self):
        argv = self.argv(udp=True, preset="udp20")
        self.assertIn("--udp", argv)
        self.assertNotIn("--top-ports", argv)

    def test_profiles(self):
        self.assertEqual(self.argv(profile="quick", preset="custom", ports="1", sv=True),
                         ["/bin/janus", "-t", "192.168.1.0/24", "--json", "--profile", "quick", "--open"])
        self.assertEqual(self.argv(profile="home")[-2:], ["--profile", "home"], "home already filters")
        self.assertEqual(jw.build_argv("j", {"target": "nas.home", "profile": "full"}),
                         ["j", "-t", "nas.home", "--json", "--profile", "full"])
        self.assertIn("--timeout", self.argv(profile="custom"))
        self.assertIn("--timeout", self.argv(profile=None))
        for bad in ("list", "--sv", "everything", 3):
            with self.subTest(profile=bad), self.assertRaises(jw.ValidationError):
                self.argv(profile=bad)
        for target in ("192.168.1.0/24", "10.0.0.1,10.0.0.2"):
            with self.subTest(target=target), self.assertRaises(jw.ValidationError):
                jw.build_argv("j", {"target": target, "profile": "full"})

    def test_profiles_exist_in_the_binary(self):
        if not os.access(JANUS, os.X_OK):
            self.skipTest("janus is not built")
        out = subprocess.run([JANUS, "--profile", "list"], capture_output=True, text=True, timeout=10).stdout
        for name in jw.PROFILES:
            self.assertRegex(out, rf"(?m)^  {name} ")


class NormalizeTests(unittest.TestCase):
    def test_single_and_multi_host_reports_look_the_same(self):
        single = {"version": "1.9.0", "target": "a", "ip": "10.0.0.1", "open_ports": [{"port": 22}],
                  "summary": {"open": 1}}
        multi = {"version": "1.9.0", "hosts": [single | {"status": "up"}, {"target": "b", "ip": "10.0.0.2",
                 "status": "down", "open_ports": []}], "summary": {"hosts": 2, "hosts_up": 1, "hosts_down": 1}}
        one = jw.normalize(single)
        self.assertEqual((len(one["hosts"]), one["hosts"][0]["status"], one["hosts_total"]), (1, "up", 1))
        two = jw.normalize(multi)
        self.assertEqual((two["hosts_total"], two["hosts_up"], two["hosts"][1]["status"]), (2, 1, "down"))


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.access(JANUS, os.X_OK):
            raise unittest.SkipTest("build janus first (make)")
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        cls.port = sock.getsockname()[1]
        sock.close()
        cls.app = jw.App(JANUS, cls.port)
        cls.server = ThreadingHTTPServer(("127.0.0.1", cls.port), jw.make_handler(cls.app))
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        # a service to find
        cls.listener = socket.socket()
        cls.listener.bind(("127.0.0.1", 0))
        cls.listener.listen()
        cls.open_port = cls.listener.getsockname()[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.listener.close()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        base = {"Host": f"127.0.0.1:{self.port}"}
        if body is not None:
            base |= {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{self.port}"}
        base |= headers or {}
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=base)
        response = conn.getresponse()
        data = response.read()
        return response.status, response, data

    def test_page_and_security_headers(self):
        status, response, data = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"Janus", data)
        self.assertIn("script-src 'self'", response.getheader("Content-Security-Policy"))
        self.assertEqual(response.getheader("X-Content-Type-Options"), "nosniff")

    def test_static_files_cannot_escape(self):
        for path in ("/static/../janus_web.py", "/static/%2e%2e/janus_web.py", "/janus_web.py", "/static/nope.css"):
            self.assertEqual(self.request("GET", path)[0], 404, path)

    def test_dns_rebinding_and_cross_site_posts_are_refused(self):
        self.assertEqual(self.request("GET", "/api/info", headers={"Host": "evil.example"})[0], 403)
        status = self.request("POST", "/api/scans", {"target": "127.0.0.1"},
                              headers={"Origin": "http://evil.example"})[0]
        self.assertEqual(status, 403)
        status = self.request("POST", "/api/scans", {"target": "127.0.0.1"}, headers={"Content-Type": "text/plain"})[0]
        self.assertEqual(status, 415)

    def test_invalid_form_is_a_400(self):
        status, _, data = self.request("POST", "/api/scans", {"target": "--udp"})
        self.assertEqual(status, 400)
        self.assertIn("target", json.loads(data)["error"])

    def test_real_scan_end_to_end(self):
        form = {"target": "127.0.0.1", "preset": "custom", "ports": f"{self.open_port},1", "timeout": 300}
        status, _, data = self.request("POST", "/api/scans", form)
        self.assertEqual(status, 202, data)
        scan_id = json.loads(data)["id"]
        for _ in range(100):
            view = json.loads(self.request("GET", f"/api/scans/{scan_id}")[2])
            if view["state"] != "running":
                break
            time.sleep(0.1)
        self.assertEqual(view["state"], "done", view)
        host = view["result"]["hosts"][0]
        self.assertEqual([p["port"] for p in host["open_ports"]], [self.open_port])
        listing = json.loads(self.request("GET", "/api/scans")[2])
        self.assertEqual(listing[0]["id"], scan_id)
        self.assertIsNone(listing[0]["result"], "the history list stays small")

    def test_real_scan_with_a_profile(self):
        status, _, data = self.request("POST", "/api/scans", {"target": "127.0.0.1", "profile": "quick"})
        self.assertEqual(status, 202, data)
        scan_id = json.loads(data)["id"]
        for _ in range(200):
            view = json.loads(self.request("GET", f"/api/scans/{scan_id}")[2])
            if view["state"] != "running":
                break
            time.sleep(0.1)
        self.assertEqual(view["state"], "done", view)
        self.assertEqual(view["form"]["profile"], "quick")
        self.assertIn("quick", json.loads(self.request("GET", "/api/info")[2])["profiles"])


if __name__ == "__main__":
    unittest.main()
