#!/usr/bin/env python3
"""Janus Web: a local browser front end for the Janus scanner.

    python3 web/janus_web.py            # then open http://127.0.0.1:8740

It runs the janus binary (argument list, no shell) and shows the result:
hosts, open ports, what runs on them, TLS certificates and STARTTLS.
Python standard library only, like Janus itself needs nothing.

Safety: it listens on 127.0.0.1 only, checks the Host header (DNS
rebinding) and the Origin of every POST (other sites cannot start scans),
sends a strict Content-Security-Policy, validates every field before it
becomes an argument, and runs one scan at a time.

Scan only devices you own or are allowed to test.
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess  # nosec B404 - janus is run with an argument list, never a shell
import threading
import time
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"
DEFAULT_PORT = 8740
MAX_BODY = 4096
MAX_HISTORY = 20
SCAN_WALL_LIMIT = 15 * 60  # seconds; a scan running longer is stopped

TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:/,\-\[\]]{0,252}$")
PORTS_RE = re.compile(r"^[0-9][0-9,\-]{0,199}$")

PRESETS = {
    "top20": ["--top-ports", "20"],
    "top100": ["--top-ports", "100"],
    "well-known": ["-p", "1-1024"],
    "udp20": [],  # with --udp, the default list is the 20 most common UDP ports
}

# janus --profile NAME (src/cli.c): the page shows what each one does, the binary decides how.
PROFILES = {
    "quick": "the 100 most common TCP ports, short adaptive waits",
    "home": "skips hosts that are down, 100 common ports, what runs on them, only hosts with open ports",
    "full": "all 65535 TCP ports of one host",
    "udp": "the 20 most common UDP ports, replies decoded",
}

STATIC_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
                ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml"}

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class ValidationError(ValueError):
    pass


def find_janus(explicit=None):
    """The janus binary: --janus, $JANUS, ../janus next to this folder, or PATH."""
    for candidate in (explicit, os.environ.get("JANUS"), str(HERE.parent / "janus")):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which("janus")


def build_argv(janus, form):
    """Turn the submitted form into a janus argument list, or raise ValidationError."""
    if not isinstance(form, dict):
        raise ValidationError("expected a JSON object")
    target = str(form.get("target", "")).strip()
    if not TARGET_RE.fullmatch(target):
        raise ValidationError("target: a host name, an IP address, a list (a,b) or a CIDR block")
    udp = form.get("udp") is True
    argv = [janus, "-t", target, "--json"]
    many = "/" in target or "," in target

    profile = form.get("profile") or "custom"
    if profile != "custom":
        if profile not in PROFILES:
            raise ValidationError(f"profile: one of custom, {', '.join(PROFILES)}")
        if profile == "full" and many:
            raise ValidationError("the full profile scans all 65535 ports: give it one host, not a network")
        argv += ["--profile", profile]
        if many and profile != "home":     # home already shows only hosts with open ports
            argv.append("--open")
        return argv

    preset = form.get("preset", "top20")
    ports = str(form.get("ports", "")).strip()
    if preset == "custom":
        if not PORTS_RE.fullmatch(ports):
            raise ValidationError("ports: numbers and ranges like 22,80,443 or 1-1024")
        argv += ["-p", ports]
    elif preset in PRESETS:
        if udp and preset == "top100":
            raise ValidationError("UDP has a list of 20 common ports; pick 'Top 20' or custom ports")
        if not udp and preset == "udp20":
            raise ValidationError("the UDP preset needs the UDP option")
        argv += PRESETS[preset]
    else:
        raise ValidationError("unknown port preset")

    try:
        timeout = int(form.get("timeout", 1000))
    except (TypeError, ValueError):
        raise ValidationError("timeout must be a number of milliseconds") from None
    if not 50 <= timeout <= 10000:
        raise ValidationError("timeout: 50 to 10000 ms")
    argv += ["--timeout", str(timeout), "--threads", "64"]

    for key, flag in (("udp", "--udp"), ("sv", "--sv"), ("discover", "--discover"),
                      ("adaptive", "--adaptive"), ("banner", "--banner")):
        value = form.get(key, False)
        if not isinstance(value, bool):
            raise ValidationError(f"{key} must be true or false")
        if value:
            argv.append(flag)
    if udp and form.get("adaptive"):
        raise ValidationError("adaptive timeouts work for TCP only")
    if udp and form.get("discover"):
        raise ValidationError("host discovery uses TCP; turn it off for a UDP scan")
    if many:
        argv.append("--open")
    return argv


def normalize(report):
    """Janus prints one shape for a single host and another for several: return one list."""
    hosts = report.get("hosts")
    if hosts is None:
        hosts = [report]
    out = []
    for h in hosts:
        out.append({
            "target": h.get("target"), "ip": h.get("ip"), "protocol": h.get("protocol"),
            "latency_ms": h.get("latency_ms"), "duration_ms": h.get("duration_ms"),
            "summary": h.get("summary", {}), "open_ports": h.get("open_ports", []),
            "status": h.get("status", "up"),
        })
    total = report.get("summary", {}) if "hosts" in report else {}
    return {"version": report.get("version"), "timestamp": report.get("timestamp"),
            "duration_ms": report.get("duration_ms"), "hosts": out,
            "hosts_total": total.get("hosts", len(out)), "hosts_up": total.get("hosts_up"),
            "hosts_down": total.get("hosts_down")}


class Scan:
    def __init__(self, argv, form):
        self.id = uuid.uuid4().hex[:12]
        self.argv = argv
        self.form = {k: form.get(k) for k in ("target", "preset", "ports", "udp", "sv",
                                              "discover", "adaptive", "banner", "timeout")}
        self.form["profile"] = form.get("profile") or "custom"   # checked by build_argv already
        self.started = time.time()
        self.finished = None
        self.state = "running"
        self.result = None
        self.error = None
        self.process = None

    def run(self):
        try:
            self.process = subprocess.Popen(  # nosec B603 - validated argument list
                self.argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                out, err = self.process.communicate(timeout=SCAN_WALL_LIMIT)
            except subprocess.TimeoutExpired:
                self.process.send_signal(signal.SIGINT)
                out, err = self.process.communicate()
            code = self.process.returncode
            if out.strip():
                self.result = normalize(json.loads(out))
            if code == 130:
                self.state = "stopped"
            elif code in (0, 1) and self.result is not None:
                self.state = "done"
            else:
                self.state = "failed"
                self.error = (err.strip().splitlines() or ["janus exited with code %d" % code])[-1][:300]
        except (OSError, json.JSONDecodeError) as exc:
            self.state, self.error = "failed", str(exc)[:300]
        finally:
            self.finished = time.time()

    def stop(self):
        if self.state == "running" and self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)  # janus prints partial results on Ctrl+C

    def view(self):
        end = self.finished or time.time()
        return {"id": self.id, "state": self.state, "form": self.form, "started": self.started,
                "elapsed": round(end - self.started, 2), "result": self.result, "error": self.error}


class App:
    def __init__(self, janus, port):
        self.janus = janus
        self.port = port
        self.lock = threading.Lock()
        self.scans = []  # newest first

    def janus_version(self):
        try:
            out = subprocess.run([self.janus, "--version"], capture_output=True, text=True,  # nosec B603
                                 timeout=5).stdout
            return out.strip().split()[-1] if out.strip() else None
        except (OSError, subprocess.SubprocessError):
            return None

    def start(self, form):
        argv = build_argv(self.janus, form)
        with self.lock:
            if any(s.state == "running" for s in self.scans):
                raise ValidationError("a scan is already running; wait for it or stop it")
            scan = Scan(argv, form)
            self.scans.insert(0, scan)
            del self.scans[MAX_HISTORY:]
        threading.Thread(target=scan.run, daemon=True).start()
        return scan

    def get(self, scan_id):
        with self.lock:
            return next((s for s in self.scans if s.id == scan_id), None)


def make_handler(app):
    allowed_hosts = {f"127.0.0.1:{app.port}", f"localhost:{app.port}"}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}

    class Handler(BaseHTTPRequestHandler):
        server_version = "JanusWeb"
        sys_version = ""
        timeout = 15

        def log_message(self, fmt, *args):  # quiet: one line per scan is printed instead
            pass

        def send(self, status, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def host_ok(self):
            if self.headers.get("Host") not in allowed_hosts:
                self.send(HTTPStatus.FORBIDDEN, {"error": "unexpected Host header"})
                return False
            return True

        def do_GET(self):
            if not self.host_ok():
                return
            path = self.path.split("?", 1)[0]
            if path == "/api/info":
                return self.send(200, {"janus": app.janus, "version": app.janus_version(), "profiles": PROFILES})
            if path == "/api/scans":
                with app.lock:
                    return self.send(200, [s.view() | {"result": None} for s in app.scans])
            m = re.fullmatch(r"/api/scans/([0-9a-f]{12})", path)
            if m:
                scan = app.get(m.group(1))
                return self.send(200, scan.view()) if scan else self.send(404, {"error": "no such scan"})
            name = "index.html" if path == "/" else path.removeprefix("/static/")
            file = (STATIC / name).resolve()
            if (path == "/" or path.startswith("/static/")) and file.parent == STATIC and file.is_file() \
                    and file.suffix in STATIC_TYPES:
                return self.send(200, file.read_bytes(), STATIC_TYPES[file.suffix])
            self.send(404, {"error": "not found"})

        def do_POST(self):
            if not self.host_ok():
                return
            if self.headers.get("Origin") not in allowed_origins:
                return self.send(HTTPStatus.FORBIDDEN, {"error": "cross-site request refused"})
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self.send(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "send JSON"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 <= length <= MAX_BODY:
                return self.send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "request too large"})
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                return self.send(400, {"error": "invalid JSON"})
            if self.path == "/api/scans":
                try:
                    scan = app.start(body)
                except ValidationError as exc:
                    return self.send(400, {"error": str(exc)})
                print(f"scan {scan.id}: {' '.join(scan.argv[1:])}", flush=True)
                return self.send(202, scan.view())
            m = re.fullmatch(r"/api/scans/([0-9a-f]{12})/stop", self.path)
            if m:
                scan = app.get(m.group(1))
                if not scan:
                    return self.send(404, {"error": "no such scan"})
                scan.stop()
                return self.send(200, scan.view())
            self.send(404, {"error": "not found"})

    return Handler


def main():
    parser = argparse.ArgumentParser(description="Janus Web: local browser front end for Janus")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--janus", help="path to the janus binary (default: ../janus, $JANUS or PATH)")
    args = parser.parse_args()
    janus = find_janus(args.janus)
    if not janus:
        parser.error("janus binary not found: run `make` first or pass --janus")
    app = App(janus, args.port)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(app))
    print(f"Janus Web on http://127.0.0.1:{args.port}  (janus: {janus})")
    print("Scan only devices you own or are allowed to test. Ctrl+C to quit.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
