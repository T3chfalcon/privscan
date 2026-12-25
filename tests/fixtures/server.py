"""Local multi-host fixture server.

Every fixture "site" is served from 127.0.0.1; Chromium is launched with
``--host-resolver-rules=MAP * 127.0.0.1`` so distinct hostnames give real eTLD+1
first-/third-party boundaries. Routing is by ``Host`` header.
"""

from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

SITES = Path(__file__).parent / "sites"
BUYER_EMAIL = "jdoe.shopper@inboxmail.net"
BUYER_SHA256 = hashlib.sha256(BUYER_EMAIL.encode()).hexdigest()
RESET_TOKEN = "Zx81kQpL0vR7mT2nB9yC4wE6uH3j"
GIF_1X1 = bytes.fromhex("47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b")

BUGGY = "buggy-shop.com"
CLEAN = "clean-site.org"
TRACKER = "metrics-collector.net"
ADS = "adsync-pixel.io"
CDN = "static-cdn.net"
DEEP = "deep-media.localhost"  # *.localhost is a secure context: enables SW + Cache Storage
TAGMGR = "tagpilot-cdn.com"
SUBTRACKER = "datafusion-ads.net"
FOURTH = "bidstream-exchange.io"
GPC_AD = "adbeacon-gpc.net"
REPLAY = "replay-cloud.io"
SCROLL = "scrollmetrics.io"
FONTS = "webfont-cdn.net"
FORMLAB = "formlab.localhost"
CHALLENGED = "walled.localhost"     # serves a bot-challenge interstitial (Cloudflare-style)
LOOPWALL = "loopwall.localhost"     # managed challenge that keeps re-navigating (HTML unreadable)
APP = "acme-app.localhost"          # authenticated app (login + session cookie)
APP_TRACKER = "insights-pixel.io"   # third party that receives post-login PII
APP_SESSION = "sess-7Hq2Lk9Vx4Rm8Tz1Pc6Nw3Yb"
APP_USER_EMAIL = "owner.tester@acmeteam-mail.net"
APP_USER_ID = "usr_8f2k3m9q"
FORMLAB_POSTS = ("/subscribe", "/contact", "/session", "/auth/magic-link", "/confirm", "/account/delete")
READER_EMAIL = "jane.reader84@inboxmail.net"
CLEAN_CSP = ("default-src 'self'; script-src 'self' http://static-cdn.net:{{PORT}} http://metrics-collector.net:{{PORT}}; "
             "connect-src 'self' http://metrics-collector.net:{{PORT}}; img-src 'self' data: http://metrics-collector.net:{{PORT}}; "
             "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
CLEAN_HEADERS = (
    ("Content-Security-Policy", CLEAN_CSP),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), browsing-topics=()"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
)
HTML = "text/html; charset=utf-8"
JS = "application/javascript"


@dataclass(frozen=True)
class Route:
    file: str | None
    content_type: str
    headers: tuple[tuple[str, str], ...] = ()
    status: int = 200
    body: bytes | None = None


ROUTES: dict[tuple[str, str], Route] = {
    (BUGGY, "/"): Route(f"{BUGGY}/index.html", "text/html; charset=utf-8"),
    (BUGGY, "/product/42"): Route(f"{BUGGY}/product.html", "text/html; charset=utf-8",
                                  headers=(("Cache-Control", "public, max-age=600"),)),
    (BUGGY, "/checkout/thanks"): Route(f"{BUGGY}/thanks.html", "text/html; charset=utf-8"),
    (BUGGY, "/reset-password"): Route(f"{BUGGY}/reset.html", "text/html; charset=utf-8",
                                      headers=(("Referrer-Policy", "unsafe-url"),)),
    (BUGGY, "/fp"): Route(f"{BUGGY}/fp.html", "text/html; charset=utf-8"),
    (BUGGY, "/static/consent.js"): Route(f"{BUGGY}/static/consent.js", "application/javascript"),
    (TRACKER, "/tracker.js"): Route(f"{TRACKER}/tracker.js", "application/javascript"),
    (TRACKER, "/fp.js"): Route(f"{TRACKER}/fp.js", "application/javascript"),
    (TRACKER, "/collect"): Route(None, "text/plain", status=204, body=b""),
    (ADS, "/pixel.gif"): Route(None, "image/gif", body=GIF_1X1),
    (CLEAN, "/"): Route(f"{CLEAN}/index.html", HTML,
                        headers=(("Set-Cookie", "theme=dark; Max-Age=31536000; Path=/"), *CLEAN_HEADERS)),
    (CLEAN, "/about"): Route(f"{CLEAN}/about.html", HTML, headers=CLEAN_HEADERS),
    (TRACKER, "/tracker-lite.js"): Route(f"{TRACKER}/tracker-lite.js", JS),
    # ---- deep-media.com: active-browse / matrix fixtures
    (DEEP, "/"): Route(f"{DEEP}/index.html", HTML),
    (DEEP, "/static/cmp.js"): Route(f"{DEEP}/static/cmp.js", JS),
    (DEEP, "/sw.js"): Route(f"{DEEP}/sw.js", JS),
    (DEEP, "/api/profile"): Route(None, "application/json",
                                  body=('{"user":{"displayName":"Jane R.","email":"' + READER_EMAIL + '","plan":"basic"}}').encode()),
    (DEEP, "/newsletter"): Route(None, "text/plain", status=204, body=b""),
    (TAGMGR, "/tm.js"): Route(f"{TAGMGR}/tm.js", JS),
    (SUBTRACKER, "/sub.js"): Route(f"{SUBTRACKER}/sub.js", JS),
    (SUBTRACKER, "/sw-ping"): Route(None, "text/plain", status=204, body=b""),
    (FOURTH, "/px"): Route(None, "image/gif", body=GIF_1X1),
    (GPC_AD, "/ad.js"): Route(f"{GPC_AD}/ad.js", JS),
    (GPC_AD, "/ad"): Route(None, "image/gif", body=GIF_1X1),
    (REPLAY, "/rec.js"): Route(f"{REPLAY}/rec.js", JS),
    (REPLAY, "/rec"): Route(None, "text/plain", status=204, body=b""),
    (SCROLL, "/px"): Route(None, "image/gif", body=GIF_1X1),
    (FORMLAB, "/"): Route(f"{FORMLAB}/index.html", HTML),
    **{(FORMLAB, p): Route(None, "text/plain", status=204, body=b"") for p in FORMLAB_POSTS},
    (ADS, "/collect"): Route(None, "text/plain", status=204, body=b""),
    (CHALLENGED, "/"): Route(None, HTML, status=403, body=(
        b"<!doctype html><html><head><title>Just a moment...</title></head><body>"
        b"<div id='challenge'>Checking if the site connection is secure</div>"
        b"<script src='/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1'></script></body></html>")),
    (LOOPWALL, "/"): Route(None, HTML, status=403, headers=(("cf-mitigated", "challenge"),), body=(
        b"<!doctype html><html><head><title>Example Site</title></head><body>"
        b"<script src='/cdn-cgi/challenge-platform/h/g/orchestrate/managed/v1'></script>"
        b"<script>setTimeout(function(){location.reload()},40)</script></body></html>")),
    (APP_TRACKER, "/track"): Route(None, "image/gif", body=GIF_1X1),
    (FONTS, "/f.woff2"): Route(None, "font/woff2", body=b"wOF2\x00\x01\x00\x00privscan-fixture-font"),
    (CLEAN, "/static/chart.js"): Route(f"{CLEAN}/static/chart.js", "application/javascript"),
    (CLEAN, "/static/cmp.js"): Route(f"{CLEAN}/static/cmp.js", "application/javascript"),
    (CLEAN, "/api/rum"): Route(None, "text/plain", status=204, body=b""),
    (CLEAN, "/api/validate"): Route(None, "application/json", body=b'{"valid":true,"format":"email"}'),
    (CDN, "/lib.js"): Route(f"{CDN}/lib.js", "application/javascript"),
}


class FixtureServer:
    def __init__(self, port: int = 0) -> None:
        self.hits: list[tuple[str, str, str]] = []  # (host, method, path?query)
        self.headers_log: list[tuple[str, str, dict[str, str]]] = []  # (host, path, lower-cased headers)
        self.hit_times: list[tuple[float, str, str]] = []  # (monotonic time, host, path)
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:  # silence
                return

            def _serve(self) -> None:
                host = (self.headers.get("Host") or "").split(":")[0].lower()
                path = urlsplit(self.path).path or "/"
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                with outer._lock:
                    outer.hits.append((host, self.command, self.path))
                    outer.headers_log.append((host, path, {k.lower(): v for k, v in self.headers.items()}))
                    outer.hit_times.append((time.monotonic(), host, path))
                if host == APP:
                    self._app(path)
                    return
                route = ROUTES.get((host, path))
                if route is None:
                    body = b"not found"
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if route.file is not None:
                    text = (SITES / route.file).read_text(encoding="utf-8")
                    text = (text.replace("{{PORT}}", str(outer.port))
                            .replace("{{BUYER_EMAIL}}", BUYER_EMAIL)
                            .replace("{{BUYER_SHA256}}", BUYER_SHA256)
                            .replace("{{RESET_TOKEN}}", RESET_TOKEN))
                    body = text.encode("utf-8")
                else:
                    body = route.body or b""
                self.send_response(route.status)
                self.send_header("Content-Type", route.content_type)
                if not any(k.lower() == "cache-control" for k, _ in route.headers):
                    self.send_header("Cache-Control", "no-store")
                for k, v in route.headers:
                    self.send_header(k, v.replace("{{PORT}}", str(outer.port)))
                if route.status != 204:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if route.status != 204 and self.command != "HEAD":
                    self.wfile.write(body)

            def _send(self, status: int, body: bytes = b"", ctype: str = "text/html; charset=utf-8",
                      headers: tuple[tuple[str, str], ...] = ()) -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Cache-Control", "no-store")
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _app(self, path: str) -> None:
                """Tiny authenticated app: cookie session, login redirect, post-login leak."""
                cookies = dict(p.strip().split("=", 1) for p in (self.headers.get("Cookie") or "").split(";") if "=" in p)
                authed = cookies.get("sid") == APP_SESSION
                page = lambda name: (SITES / APP / name).read_text(encoding="utf-8").replace("{{PORT}}", str(outer.port)).encode()  # noqa: E731
                if path == "/login" and self.command == "POST":
                    self._send(302, headers=(("Location", "/dashboard"),
                                             ("Set-Cookie", f"sid={APP_SESSION}; Path=/; HttpOnly; SameSite=Lax")))
                elif path == "/login":
                    self._send(200, page("login.html"))
                elif path == "/logout":
                    self._send(302, headers=(("Location", "/login"), ("Set-Cookie", "sid=; Path=/; Max-Age=0")))
                elif path == "/static/app.js":
                    self._send(200, page("app.js"), "application/javascript")
                elif path == "/api/me":
                    if not authed:
                        self._send(401, b'{"error":"unauthorized"}', "application/json")
                    else:
                        body = ('{"id":"' + APP_USER_ID + '","email":"' + APP_USER_EMAIL + '","plan":"team"}').encode()
                        self._send(200, body, "application/json")
                elif not authed:
                    self._send(302, headers=(("Location", "/login"),))
                elif path in ("/dashboard", "/projects/1"):
                    self._send(200, page("dashboard.html" if path == "/dashboard" else "project.html"))
                elif path in ("/workspace/delete", "/settings/billing", "/tokens/revoke"):
                    self._send(200, b"<!doctype html><title>danger</title><p>dangerous page</p>")
                else:
                    self._send(404, b"not found", "text/plain")

            do_GET = _serve
            do_POST = _serve
            do_HEAD = _serve

        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def url(self, host: str, path: str = "/") -> str:
        return f"http://{host}:{self.port}{path}"

    def start(self) -> "FixtureServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


if __name__ == "__main__":  # manual exploration: python tests/fixtures/server.py
    import os
    srv = FixtureServer(int(os.environ.get("PRIVSCAN_FIXTURE_PORT", "0"))).start()
    print(f"serving on 127.0.0.1:{srv.port}; run privscan with --host-resolver-rules 'MAP * 127.0.0.1'", flush=True)
    print("  ", srv.url(BUGGY), srv.url(CLEAN), srv.url(DEEP))
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.stop()
