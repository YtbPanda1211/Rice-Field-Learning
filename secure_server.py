#!/usr/bin/env python3
"""Static preview with a lightweight JavaScript gate and basic abuse controls.

This raises the cost of plain HTTP scraping but is NOT authentication and cannot
stop a crawler that runs browser JavaScript. For production, use CDN/WAF controls.
"""
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, unquote
from collections import defaultdict, deque
from threading import Lock
import hashlib
import hmac
import json
import os
import secrets
import time

ROOT = Path(__file__).resolve().parent
PORT = int(os.environ.get("PORT", "4173"))
SECRET = secrets.token_bytes(32)  # Rotates on restart; existing gate cookies then expire.
COOKIE_NAME = "rf_gate"
COOKIE_TTL = 6 * 60 * 60
CHALLENGE_TTL = 120
RATE_WINDOW = 60
RATE_LIMIT = 120
RATE_EVENTS = defaultdict(deque)
RATE_LOCK = Lock()

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow, noarchive, nosnippet, noimageindex, noai, noimageai",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Content-Security-Policy": (
        "default-src 'self' data: blob:; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
        "font-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'self'; form-action 'self'; upgrade-insecure-requests"
    ),
    "Cache-Control": "no-store, max-age=0",
}

CHALLENGE_PAGE = """<!doctype html><html lang=\"vi\"><meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">
<title>Đang kiểm tra trình duyệt…</title>
<style>body{font:16px system-ui,sans-serif;background:#11101d;color:#f5f1e8;display:grid;min-height:90vh;place-items:center}main{max-width:34rem;padding:2rem;text-align:center;border:1px solid #756b8b;border-radius:1rem}p{line-height:1.6;color:#d8d2e5}</style>
<main><h1>Đang kiểm tra trình duyệt</h1><p>Vui lòng đợi trong giây lát. Kiểm tra diễn ra tự động; không cần thao tác.</p><noscript><p>Trang cần JavaScript để hoàn tất kiểm tra và hiển thị ứng dụng.</p></noscript><p id=\"status\" aria-live=\"polite\">Đang xác minh…</p></main>
<script>
(async()=>{
 const status=document.getElementById('status');
 try {
  const nonce=__NONCE__;
  const bytes=new TextEncoder().encode('RF-GATE-V1|'+nonce);
  const digest=await crypto.subtle.digest('SHA-256',bytes);
  const proof=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('');
  const response=await fetch('/__verify',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({nonce,proof})});
  if(!response.ok) throw new Error('verify');
  location.replace('/');
 } catch(e) {
  status.textContent='Không thể xác minh tự động. Hãy bật JavaScript và tải lại trang.';
 }
})();
</script></html>"""


class SecureStaticHandler(SimpleHTTPRequestHandler):
    server_version = "RiceFieldPreview"
    sys_version = ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def end_headers(self):
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        super().end_headers()

    def log_message(self, fmt, *args):
        # Never include query strings, which may contain verification values.
        print(f"{self.address_string()} - {self.command} {urlsplit(self.path).path!r}")

    def _allowed_host(self):
        host = self.headers.get("Host", "").split(":", 1)[0].lower().rstrip(".")
        return host in {"localhost", "127.0.0.1", "0.0.0.0"} or (host.startswith(f"{PORT}-") and host.endswith(".e2b.app"))

    def _client_key(self):
        # In production, derive this only from a trusted proxy's forwarded-IP header.
        return self.client_address[0]

    def _rate_limited(self):
        now = time.monotonic()
        key = self._client_key()
        with RATE_LOCK:
            events = RATE_EVENTS[key]
            while events and now - events[0] > RATE_WINDOW:
                events.popleft()
            if len(events) >= RATE_LIMIT:
                return True
            events.append(now)
            if len(RATE_EVENTS) > 2048:
                for stale in list(RATE_EVENTS)[:512]:
                    if not RATE_EVENTS[stale]:
                        RATE_EVENTS.pop(stale, None)
        return False

    def _send_error(self, status, message, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write((message + "\n").encode())

    def _cookie_value(self, expires):
        payload = str(expires)
        signature = hmac.new(SECRET, ("cookie|" + payload).encode(), hashlib.sha256).hexdigest()
        return payload + "." + signature

    def _has_valid_cookie(self):
        for part in self.headers.get("Cookie", "").split(";"):
            name, sep, value = part.strip().partition("=")
            if name != COOKIE_NAME or not sep:
                continue
            try:
                expires, signature = value.split(".", 1)
                if int(expires) < int(time.time()):
                    return False
                expected = hmac.new(SECRET, ("cookie|" + expires).encode(), hashlib.sha256).hexdigest()
                return hmac.compare_digest(signature, expected)
            except (ValueError, TypeError):
                return False
        return False

    def _make_nonce(self):
        payload = str(int(time.time())) + "." + secrets.token_urlsafe(18)
        signature = hmac.new(SECRET, ("challenge|" + payload).encode(), hashlib.sha256).hexdigest()
        return payload + "." + signature

    def _valid_nonce(self, nonce):
        try:
            issued, random_part, signature = nonce.split(".", 2)
            age = int(time.time()) - int(issued)
            if age < 0 or age > CHALLENGE_TTL:
                return False
            payload = issued + "." + random_part
            expected = hmac.new(SECRET, ("challenge|" + payload).encode(), hashlib.sha256).hexdigest()
            return hmac.compare_digest(signature, expected)
        except (ValueError, TypeError):
            return False

    def _is_same_origin(self):
        host = self.headers.get("Host", "").lower()
        origin = self.headers.get("Origin", "")
        # Browser POST includes Origin. Accept local test clients without it.
        if not origin:
            return self.client_address[0] in {"127.0.0.1", "::1"}
        return origin in ("http://" + host, "https://" + host)

    def _send_challenge(self):
        nonce = json.dumps(self._make_nonce())
        body = CHALLENGE_PAGE.replace("__NONCE__", nonce).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._allowed_host():
            return self._send_error(421, "Misdirected Request")
        if self._rate_limited():
            return self._send_error(429, "Too Many Requests", {"Retry-After": "60"})

        decoded_path = unquote(urlsplit(self.path).path)
        if "\\" in decoded_path or any(part.startswith(".") for part in decoded_path.split("/")):
            return self._send_error(404, "Not Found")
        if decoded_path == "/robots.txt":
            self.path = "/robots.txt"
            return super().do_GET()
        if decoded_path not in ("/", "/index.html"):
            return self._send_error(404, "Not Found")
        if not self._has_valid_cookie():
            return self._send_challenge()
        self.path = "/index.html"
        return super().do_GET()

    def do_POST(self):
        if not self._allowed_host() or urlsplit(self.path).path != "/__verify":
            return self._send_error(404, "Not Found")
        if self._rate_limited():
            return self._send_error(429, "Too Many Requests", {"Retry-After": "60"})
        if not self._is_same_origin():
            return self._send_error(403, "Forbidden")
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return self._send_error(415, "Unsupported Media Type")
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 1 or length > 2048:
                return self._send_error(413, "Payload Too Large")
            data = json.loads(self.rfile.read(length))
            nonce, proof = data["nonce"], data["proof"]
            expected_proof = hashlib.sha256(("RF-GATE-V1|" + nonce).encode()).hexdigest()
            if not self._valid_nonce(nonce) or not hmac.compare_digest(proof, expected_proof):
                return self._send_error(403, "Browser check failed")
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            return self._send_error(400, "Bad Request")

        expires = int(time.time()) + COOKIE_TTL
        secure = self.headers.get("X-Forwarded-Proto", "").lower() == "https"
        cookie = f"{COOKIE_NAME}={self._cookie_value(expires)}; Path=/; Max-Age={COOKIE_TTL}; HttpOnly; SameSite=Lax"
        if secure:
            cookie += "; Secure"
        self.send_response(204)
        self.send_header("Set-Cookie", cookie)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def do_HEAD(self):
        self._send_error(405, "Method Not Allowed", {"Allow": "GET, POST"})

    def do_PUT(self):
        self._send_error(405, "Method Not Allowed", {"Allow": "GET, POST"})

    do_PATCH = do_PUT
    do_DELETE = do_PUT
    do_OPTIONS = do_PUT

    def list_directory(self, path):
        self._send_error(404, "Not Found")
        return None


class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    server = Server(("0.0.0.0", PORT), SecureStaticHandler)
    print(f"Static preview with automatic JS gate listening on 0.0.0.0:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
