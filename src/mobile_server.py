"""Opt-in, read-only HTTP service for viewing PopupControl on a LAN."""

from collections import deque
import base64
import hashlib
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import re
import secrets
import socket
import threading
import time
from urllib.parse import parse_qs, urlsplit


_MOBILE_PRIVATE_NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_MOBILE_TAILSCALE_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_MOBILE_LOOPBACK = ipaddress.IPv4Address("127.0.0.1")
_MOBILE_COOKIE = "popupcontrol_pair"
_MOBILE_PUBLIC_COOKIE = "__Host-popupcontrol_pair"
_MOBILE_PUBLIC_PORT = 8765
_MOBILE_PAIR_SECONDS = 15 * 60
_MOBILE_SESSION_SECONDS = 12 * 60 * 60
_MOBILE_MAX_JSON_BYTES = 512 * 1024


def _mobile_private(address):
    return any(address in network for network in _MOBILE_PRIVATE_NETWORKS)


def _mobile_json(value):
    data = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    if len(data) > _MOBILE_MAX_JSON_BYTES:
        raise ValueError("手机查看的数据超过单次响应上限。")
    return data


def _mobile_hostname(value):
    if not isinstance(value, str):
        raise ValueError("请输入 Cloudflare 公网域名。")
    hostname = value.strip().lower()
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(hostname) > 253 or not re.fullmatch(rf"(?:{label}\.)+[a-z][a-z0-9-]{{0,62}}", hostname):
        raise ValueError("请输入 Cloudflare 裸域名或子域名，例如 viewer.example.com。")
    if hostname.endswith("-"):
        raise ValueError("Cloudflare 公网域名无效。")
    return hostname


def _mobile_csp(html):
    def block_hashes(tag):
        blocks = re.findall(rf"<{tag}\b[^>]*>(.*?)</{tag}\s*>", html, flags=re.IGNORECASE | re.DOTALL)
        return " ".join(
            "'sha256-" + base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii") + "'"
            for block in blocks
        ) or "'none'"

    return ("default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; "
            "connect-src 'self'; img-src 'self' data:; "
            f"script-src {block_hashes('script')}; style-src {block_hashes('style')}")


class MobileShare:
    """Publish a bounded snapshot and user-approved log summaries until stopped."""

    def __init__(self, bind_ip, html, log_reader, *, peer_network=None, tailscale=False,
                 public_hostname=None, access_verify=None, port=0):
        self._address = ipaddress.IPv4Address(bind_ip)
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("手机查看的本地端口无效。")
        if (public_hostname is None) != (access_verify is None):
            raise ValueError("公网模式需要公用域名和 Cloudflare Access 校验。")
        self._public_hostname = None
        if public_hostname is not None:
            if self._address != _MOBILE_LOOPBACK or tailscale:
                raise ValueError("公网模式只能绑定本机回环地址。")
            if not callable(access_verify):
                raise ValueError("Cloudflare Access 校验设置无效。")
            self._public_hostname = _mobile_hostname(public_hostname)
        self._access_verify = access_verify
        self._port = (port or _MOBILE_PUBLIC_PORT) if self._public_hostname else port
        self._cookie_name = _MOBILE_PUBLIC_COOKIE if self._public_hostname else _MOBILE_COOKIE
        if tailscale and self._address not in _MOBILE_TAILSCALE_NETWORK:
            raise ValueError("请选择 Tailscale 的本机 IPv4 地址。")
        if not tailscale and self._address != _MOBILE_LOOPBACK and not _mobile_private(self._address):
            raise ValueError("请选择这台电脑的本地 IPv4 地址。")
        self._peer_network = ipaddress.IPv4Network(peer_network, strict=False) if peer_network else None
        if self._peer_network is not None and self._address not in self._peer_network:
            raise ValueError("所选地址与允许访问的网络不一致。")
        self._tailscale = tailscale
        html = html.replace("\r\n", "\n").replace("\r", "\n")
        self._page = html.encode("utf-8")
        self._csp = _mobile_csp(html)
        self._log_reader = log_reader
        self._lock = threading.Lock()
        self._snapshot = b"{}"
        self._server = None
        self._pair_code = ""
        self._pair_deadline = 0.0
        self._attempts = deque()
        self._sessions = {}

    @property
    def url(self):
        with self._lock:
            return self._server.browser_origin + "/" if self._server else ""

    @property
    def origin_url(self):
        with self._lock:
            return f"http://{self._server.listen_authority}/" if self._server else ""

    @property
    def pair_code(self):
        with self._lock:
            return self._pair_code

    @property
    def session_count(self):
        with self._lock:
            self._expire_sessions(time.monotonic())
            return len(self._sessions)

    def start(self):
        with self._lock:
            if self._server:
                return
            server = _MobileHTTPServer(self)
            self._server = server
            self._pair_code = f"{secrets.randbelow(100_000_000):08d}"
            self._pair_deadline = time.monotonic() + _MOBILE_PAIR_SECONDS
            self._attempts.clear()
            self._sessions.clear()
            try:
                threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2},
                                 daemon=True, name="PopupControl mobile viewer").start()
            except RuntimeError:
                self._server = None
                server.server_close()
                raise

    def stop(self):
        with self._lock:
            server, self._server = self._server, None
            self._sessions.clear()
            self._attempts.clear()
            self._pair_code = ""
        if server is not None:
            server.shutdown()
            server.server_close()

    def publish(self, snapshot):
        payload = _mobile_json(snapshot)
        with self._lock:
            self._snapshot = payload

    def _accepts(self, client_ip):
        address = ipaddress.IPv4Address(client_ip)
        if self._address == _MOBILE_LOOPBACK:
            return address == _MOBILE_LOOPBACK
        allowed = address in _MOBILE_TAILSCALE_NETWORK if self._tailscale else _mobile_private(address)
        return allowed and (self._peer_network is None or address in self._peer_network)

    def _expire_sessions(self, now):
        for token in tuple(self._sessions):
            if self._sessions[token][1] <= now:
                del self._sessions[token]

    def _pair(self, request_server, client_ip, code):
        with self._lock:
            now = time.monotonic()
            if self._server is not request_server or now >= self._pair_deadline:
                return 410, "配对码已过期。请在电脑端重新开启手机查看。"
            while self._attempts and self._attempts[0][0] <= now - 60:
                self._attempts.popleft()
            if len(self._attempts) >= 12 or sum(peer == client_ip for _, peer in self._attempts) >= 5:
                return 429, "尝试次数过多。请等一分钟再试。"
            self._attempts.append((now, client_ip))
            if not re.fullmatch(r"[0-9]{8}", code) or not secrets.compare_digest(self._pair_code, code):
                return 403, "配对码不正确。"
            self._expire_sessions(now)
            if len(self._sessions) >= 4:
                del self._sessions[next(iter(self._sessions))]
            token = secrets.token_urlsafe(32)
            self._sessions[token] = (client_ip, now + _MOBILE_SESSION_SECONDS)
            return 200, token

    def _paired(self, request_server, client_ip, token):
        with self._lock:
            self._expire_sessions(time.monotonic())
            return self._server is request_server and self._sessions.get(token, (None, 0))[0] == client_ip

    def _logout(self, request_server, client_ip, token):
        with self._lock:
            if self._server is request_server and self._sessions.get(token, (None, 0))[0] == client_ip:
                self._sessions.pop(token, None)


class _MobileHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 8

    def __init__(self, share):
        self.share = share
        self._workers = threading.BoundedSemaphore(8)
        super().__init__((str(share._address), share._port), _MobileRequestHandler)
        self.listen_authority = f"{self.server_address[0]}:{self.server_address[1]}"
        self.authority = share._public_hostname or self.listen_authority
        scheme = "https" if share._public_hostname else "http"
        self.browser_origin = f"{scheme}://{self.authority}"

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def verify_request(self, request, client_address):
        request.settimeout(5)
        return self.share._accepts(client_address[0])

    def process_request(self, request, client_address):
        if not self._workers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._workers.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._workers.release()

    def handle_error(self, request, client_address):
        return  # Browser disconnects and local log paths do not belong in the console.


class _MobileRequestHandler(BaseHTTPRequestHandler):
    server_version = "PopupControl"
    sys_version = ""

    def log_message(self, *args):
        return

    def _send(self, status, payload, content_type="application/json; charset=utf-8", cookie=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", self.server.share._csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        if getattr(self, "command", "") != "HEAD":
            self.wfile.write(payload)

    def _json(self, status, value, cookie=None):
        self._send(status, _mobile_json(value), cookie=cookie)

    def send_error(self, code, message=None, explain=None):
        self._json(code, {"error": "手机查看无法处理该请求。"})

    def _check_origin(self):
        hosts = self.headers.get_all("Host")
        origins = self.headers.get_all("Origin")
        fetch_site = self.headers.get("Sec-Fetch-Site")
        opening_page = (self.command == "GET" and self.path == "/" and origins is None
                        and self.headers.get("Sec-Fetch-Mode") == "navigate")
        if (hosts != [self.server.authority]
                or (origins is not None and origins != [self.server.browser_origin])
                or (fetch_site not in (None, "none", "same-origin") and not opening_page)):
            self._json(403, {"error": "请直接打开电脑端显示的手机查看地址。"})
            return False
        return True

    def _check_access(self):
        verify = self.server.share._access_verify
        if verify is None:
            return True
        values = self.headers.get_all("Cf-Access-Jwt-Assertion")
        if values and len(values) == 1:
            token = values[0]
            if len(token) <= 16384 and re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}", token):
                try:
                    if verify(token) is True:
                        return True
                except Exception:
                    pass  # Origin access fails closed if verification is unavailable.
        self._json(403, {"error": "Cloudflare Access 身份校验失败。请从已配置的公网域名登录。"})
        return False

    def parse_request(self):
        return super().parse_request() and self._check_origin() and self._check_access()

    def _token(self):
        share = self.server.share
        fields = self.headers.get_all("Cookie") or []
        limit = 16 * 1024 if share._public_hostname else 1024
        if sum(len(field) + 2 for field in fields) > limit:
            return ""
        cookies = SimpleCookie()
        try:
            cookies.load("; ".join(fields))
        except CookieError:
            return ""
        cookie = cookies.get(share._cookie_name)
        return cookie.value if cookie and re.fullmatch(r"[A-Za-z0-9_-]{43}", cookie.value) else ""

    def _cookie(self, token, max_age):
        share = self.server.share
        secure = "; Secure" if share._public_hostname else ""
        return f"{share._cookie_name}={token}; Max-Age={max_age}; Path=/; HttpOnly; SameSite=Strict{secure}"

    def _signed_in(self, token):
        if self.server.share._paired(self.server, self.client_address[0], token):
            return True
        self._json(401, {"error": "请先输入电脑端的配对码。"})
        return False

    def do_GET(self):
        if self.path == "/":
            self._send(200, self.server.share._page, "text/html; charset=utf-8")
            return
        if self.path == "/favicon.ico":
            self._send(204, b"")
            return
        if self.path not in ("/api/snapshot", "/api/logs") and not self.path.startswith("/api/log?"):
            self.send_error(404)
            return
        if not self._signed_in(self._token()):
            return
        if self.path == "/api/snapshot":
            with self.server.share._lock:
                snapshot = self.server.share._snapshot
            self._send(200, snapshot)
            return

        name = None
        if self.path != "/api/logs":
            try:
                args = parse_qs(urlsplit(self.path).query, keep_blank_values=True, max_num_fields=1)
                name, = args["name"]
                if not name or len(name) > 180 or name in (".", "..") or any(char in name for char in "/\\\0:"):
                    raise ValueError("invalid name")
            except (KeyError, ValueError):
                self._json(400, {"error": "日志名称无效。"})
                return
        try:
            data = _mobile_json(self.server.share._log_reader(name))
        except FileNotFoundError:
            self._json(404, {"error": "当前日志已移动或删除。"})
        except (ValueError, TypeError, OSError):
            self._json(503, {"error": "暂时无法读取日志。"})
        else:
            self._send(200, data)

    def do_POST(self):
        if self.path == "/api/logout":
            self.server.share._logout(self.server, self.client_address[0], self._token())
            self._json(200, {"ok": True}, self._cookie("", 0))
            return
        if self.path != "/api/pair":
            self.send_error(404)
            return
        try:
            lengths = self.headers.get_all("Content-Length") or []
            length, = lengths
            length = int(length)
            if (not 0 < length <= 128 or "Transfer-Encoding" in self.headers
                    or self.headers.get_content_type() != "application/json"):
                raise ValueError("invalid body")
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            code = payload.get("code") if isinstance(payload, dict) else None
            if not isinstance(code, str):
                raise ValueError("invalid code")
        except (OSError, ValueError):
            self._json(400, {"error": "请在网页配对框里输入八位数字。"})
            return
        status, result = self.server.share._pair(self.server, self.client_address[0], code)
        if status != 200:
            self._json(status, {"error": result})
            return
        self._json(200, {"ok": True}, self._cookie(result, _MOBILE_SESSION_SECONDS))
