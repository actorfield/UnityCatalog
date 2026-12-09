"""A stand-in OIDC issuer for the Spark client check.

uc-server trusts exactly one issuer: at startup it reads
{issuer}/.well-known/openid-configuration, then the JWKS it names. This
serves both, with one HS256 key, so the test can mint a token for any
subject without a real identity provider.

    python oidc_stub.py PORT          # serve until killed
    from oidc_stub import mint        # mint(sub) -> bearer token

Test-only: the key is a fixed shared secret.
"""

import base64
import hashlib
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ.get("OIDC_STUB_SECRET", "spark-ci-oidc-stub-secret-32-bytes!!").encode()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def issuer() -> str:
    return os.environ["OIDC_ISSUER"]


def mint(sub: str, ttl: int = 3600) -> str:
    """An HS256 JWT for `sub` from this issuer."""
    now = int(time.time())
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    claims = _b64(
        json.dumps({"sub": sub, "iss": issuer(), "iat": now, "exp": now + ttl}).encode()
    )
    signing_input = f"{header}.{claims}".encode()
    sig = hmac.new(SECRET, signing_input, hashlib.sha256).digest()
    return f"{header}.{claims}.{_b64(sig)}"


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/.well-known/openid-configuration":
            body = {"issuer": issuer(), "jwks_uri": f"{issuer()}/jwks"}
        elif self.path == "/jwks":
            body = {"keys": [{"kty": "oct", "alg": "HS256", "k": _b64(SECRET)}]}
        else:
            self.send_error(404)
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1])
    ThreadingHTTPServer(("127.0.0.1", port), _Handler).serve_forever()
