"""Verify Cloudflare Access application JWTs at a loopback origin."""

import base64
from http.client import HTTPException
import json
import re
import threading
import time
from urllib.request import HTTPRedirectHandler, Request, build_opener

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding as cf_rsa_padding, rsa as cf_rsa
except ImportError:
    cf_rsa = None


_CF_TEAM_DOMAIN = re.compile(r"(?:https://)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com)")
_CF_AUD = re.compile(r"[0-9a-f]{64}")
_CF_KEY_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_CF_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")
_CF_MAX_TOKEN = 8192
_CF_MAX_KEYS_BYTES = 128 * 1024
_CF_KEY_CACHE_SECONDS = 600
_CF_REFRESH_COOLDOWN_SECONDS = 30


class _CloudflareNoRedirect(HTTPRedirectHandler):
    """The public keys must come from the configured HTTPS issuer."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _cf_unique_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def _cf_json_object(data):
    value = json.loads(data.decode("utf-8"), object_pairs_hook=_cf_unique_json_keys)
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def _cf_decode(segment, limit):
    if not isinstance(segment, str) or len(segment) > limit or not _CF_BASE64URL.fullmatch(segment):
        raise ValueError("Invalid base64url value")
    padded = segment + "=" * (-len(segment) % 4)
    return base64.b64decode(padded, altchars=b"-_", validate=True)


def _cf_parse_jwk(entry):
    if not isinstance(entry, dict) or entry.get("kty") != "RSA":
        return None
    if entry.get("alg", "RS256") != "RS256" or entry.get("use", "sig") != "sig":
        return None
    key_id = entry.get("kid")
    if not isinstance(key_id, str) or not _CF_KEY_ID.fullmatch(key_id):
        return None
    modulus = int.from_bytes(_cf_decode(entry.get("n"), 684), "big")
    exponent = int.from_bytes(_cf_decode(entry.get("e"), 8), "big")
    if not 2048 <= modulus.bit_length() <= 4096 or exponent > 0xFFFFFFFF:
        return None
    return key_id, cf_rsa.RSAPublicNumbers(exponent, modulus).public_key()


class CloudflareAccess:
    """Accept application tokens for the configured issuer, audience, and email."""

    def __init__(self, team_domain, audience, allowed_email):
        if cf_rsa is None:
            raise OSError("请用打包后的 EXE 开启公网查看。运行 Python 源码时，公网模式需安装 cryptography。")
        team = _CF_TEAM_DOMAIN.fullmatch(team_domain.strip().lower().removesuffix("/"))
        if team is None:
            raise ValueError("请填写形如 team.cloudflareaccess.com 的 Access 团队域名。")
        self.audience = audience.strip().lower()
        if not _CF_AUD.fullmatch(self.audience):
            raise ValueError("请填写 Cloudflare Access 应用的 64 位十六进制 AUD。")
        email = allowed_email.strip()
        if (len(email) > 254 or not email.isprintable()
                or not re.fullmatch(r"[^@\s]+@[^@\s.]+(?:\.[^@\s.]+)+", email)):
            raise ValueError("请填写唯一允许登录手机查看的邮箱。")
        self.allowed_email = email.casefold()
        self.issuer = "https://" + team.group(1)
        self._certs_url = self.issuer + "/cdn-cgi/access/certs"
        self._opener = build_opener(_CloudflareNoRedirect())
        self._lock = threading.Lock()
        self._keys = {}
        self._fresh_until = 0.0
        self._refresh_after = 0.0

    def __call__(self, token):
        if not isinstance(token, str) or len(token) > _CF_MAX_TOKEN:
            return False
        try:
            header_part, body_part, signature_part = token.split(".")
            header = _cf_json_object(_cf_decode(header_part, 1024))
            claims = _cf_json_object(_cf_decode(body_part, _CF_MAX_TOKEN))
            signature = _cf_decode(signature_part, 684)
            if (header.get("alg") != "RS256" or header.get("typ", "JWT") != "JWT"
                    or header.keys() - {"alg", "kid", "typ"} or not self._allow_claims(claims)):
                return False
            key_id = header.get("kid")
            if not isinstance(key_id, str) or not _CF_KEY_ID.fullmatch(key_id):
                return False
            key = self._get_key(key_id)
            if key is None:
                return False
            data = f"{header_part}.{body_part}".encode("ascii")
            key.verify(signature, data, cf_rsa_padding.PKCS1v15(), hashes.SHA256())
            return self._allow_claims(claims)
        except (ValueError, OSError, HTTPException, InvalidSignature, RecursionError):
            return False

    def _allow_claims(self, claims):
        aud = claims.get("aud")
        email = claims.get("email")
        if (claims.get("iss") != self.issuer or claims.get("type") != "app"
                or not isinstance(aud, list) or self.audience not in aud
                or not isinstance(email, str) or email.casefold() != self.allowed_email
                or claims.get("email_verified", True) is not True):
            return False
        now = time.time()
        expiry = claims.get("exp")
        starts = claims.get("nbf", 0)
        issued = claims.get("iat", 0)
        return all(type(value) is int for value in (expiry, starts, issued)) and starts <= now < expiry and issued <= now

    def _get_key(self, key_id):
        with self._lock:
            now = time.monotonic()
            if now < self._fresh_until and key_id in self._keys:
                return self._keys[key_id]
            if now < self._refresh_after:
                return None
            self._refresh_after = now + _CF_REFRESH_COOLDOWN_SECONDS
            keys = self._fetch_keys()
            self._keys = keys
            self._fresh_until = time.monotonic() + _CF_KEY_CACHE_SECONDS
            return keys.get(key_id)

    def _fetch_keys(self):
        request = Request(self._certs_url, headers={"Accept": "application/json"})
        with self._opener.open(request, timeout=4) as response:
            if response.status != 200 or response.geturl() != self._certs_url:
                raise ValueError("Unexpected Access signing-key response")
            raw = response.read(_CF_MAX_KEYS_BYTES + 1)
        if len(raw) > _CF_MAX_KEYS_BYTES:
            raise ValueError("Oversized Access signing-key response")
        entries = _cf_json_object(raw).get("keys")
        if not isinstance(entries, list) or not 1 <= len(entries) <= 16:
            raise ValueError("Invalid Access signing-key set")
        keys = {}
        for entry in entries:
            selected = _cf_parse_jwk(entry)
            if selected is None:
                continue
            key_id, public_key = selected
            if key_id in keys:
                raise ValueError("Duplicate Access signing key")
            keys[key_id] = public_key
        if not keys:
            raise ValueError("No usable Access signing keys")
        return keys
