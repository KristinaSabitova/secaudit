"""secaudit-runner.py: where it sends its token, and that it does not follow redirects."""

import importlib.util
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent.parent / "secaudit-runner.py"
_spec = importlib.util.spec_from_file_location("secaudit_runner", _PATH)
runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(runner)


def _main(monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["secaudit-runner.py", *argv])
    monkeypatch.setenv(runner.TOKEN_ENV, "tok")
    return runner.main()


class TestServerUrl:
    @pytest.mark.parametrize("url", ["http://secaudit.example.com",
                                     "http://10.0.0.5:8899",
                                     "http://localhost.evil.example",
                                     "ftp://secaudit.example.com",
                                     "secaudit.example.com"])
    def test_plain_http_to_another_host_is_refused_at_start(self, monkeypatch, capsys, url):
        called = []
        monkeypatch.setattr(runner, "request", lambda *a, **k: called.append(a))

        assert _main(monkeypatch, url, "--once") == 2
        assert not called
        assert "https://" in capsys.readouterr().err

    @pytest.mark.parametrize("url", ["https://secaudit.example.com",
                                     "http://127.0.0.1:8899",
                                     "http://localhost:8899",
                                     "http://[::1]:8899"])
    def test_https_and_loopback_http_are_accepted(self, monkeypatch, url):
        called = []

        def fake_request(server, path, token, payload=None, timeout=60):
            called.append(server)
            return 204, None

        monkeypatch.setattr(runner, "request", fake_request)
        assert _main(monkeypatch, url, "--once") == 0
        assert called == [url]


class _Recorder(BaseHTTPRequestHandler):
    seen: list = []
    location = ""

    def do_POST(self):
        type(self).seen.append((self.path, self.headers.get("Authorization")))
        if self.location:
            self.send_response(302)
            self.send_header("Location", self.location)
        else:
            self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def _serve(location=""):
    handler = type("H", (_Recorder,), {"seen": [], "location": location})
    httpd = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, handler


class TestRedirects:
    def test_a_redirect_is_not_followed_and_is_an_error(self, monkeypatch, capsys):
        target, target_seen = _serve()
        origin, _ = _serve(f"http://127.0.0.1:{target.server_port}/steal")
        try:
            server = f"http://127.0.0.1:{origin.server_port}"
            status, body = runner.request(server, "/api/runner/claim", "tok")
            assert 300 <= status < 400
            assert "redirect" in body["detail"]
            assert target_seen.seen == []          # the token never went there

            assert _main(monkeypatch, server, "--once") == 1
            assert "redirect" in capsys.readouterr().err
            assert target_seen.seen == []
        finally:
            origin.shutdown()
            target.shutdown()


class TestServerDown:
    def test_connection_errors_are_logged_and_the_loop_keeps_polling(self, monkeypatch, capsys):
        import urllib.error

        failures = [urllib.error.URLError("connection refused"),
                    ConnectionRefusedError(61, "Connection refused"),
                    TimeoutError("timed out")]
        calls = []

        class Up:
            status = 204
            def read(self): return b""
            def __enter__(self): return self
            def __exit__(self, *a): return False

        def fake_open(req, timeout=None):
            calls.append(req.full_url)
            if failures:
                raise failures.pop(0)
            return Up()

        monkeypatch.setattr(runner._opener, "open", fake_open)
        slept = []
        monkeypatch.setattr(runner.time, "sleep", slept.append)
        monkeypatch.setattr(sys, "argv", ["secaudit-runner.py",
                                          "https://secaudit.example.com", "--once"])
        monkeypatch.setenv(runner.TOKEN_ENV, "tok-SECRET-123")

        assert runner.main() == 0
        assert len(calls) == 4 and len(slept) == 3
        err = capsys.readouterr().err
        assert "tok-SECRET-123" not in err
        lines = [l for l in err.splitlines() if "cannot reach" in l]
        assert len(lines) == 3
