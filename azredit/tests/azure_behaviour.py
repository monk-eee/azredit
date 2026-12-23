# /// script
# requires-python = ">=3.12"
# dependencies = ["cryptography==46.0.3"]
# ///
"""Checks a running Azredit over TLS, using signing keys this script owns.

Run through run.py, which starts Azredit and puts both on one network.
"""

import base64
import json
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HOST = "mycache.redis.cache.windows.net"
ISSUER = "http://identity:8080/tenant/v2.0"
APP_ID = "acca5fbb-b7e4-4009-81f1-37e38fd66d78"
OWNER = "00000000-0000-4000-8000-000000000001"
CONTRIBUTOR = "00000000-0000-4000-8000-000000000002"
READER = "00000000-0000-4000-8000-000000000003"
CUSTOM = "00000000-0000-4000-8000-000000000004"
STRANGER = "00000000-0000-4000-8000-000000000009"
ACCESS_KEY = "primaryAccessKey0123456789="

keys = {"one": rsa.generate_private_key(public_exponent=65537, key_size=2048)}
published = ["one"]
failures = 0


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Jwks(BaseHTTPRequestHandler):
    def do_GET(self):
        entries = []
        for kid in published:
            n = keys[kid].public_key().public_numbers()
            entries.append({"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
                            "n": b64(n.n.to_bytes(256, "big")), "e": b64(n.e.to_bytes(3, "big"))})
        body = json.dumps({"keys": entries}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def token(oid, life=3600, kid="one", signer=None, **claims):
    now = int(time.time())
    head = {"alg": "RS256", "typ": "JWT", "kid": kid}
    body = {"iss": ISSUER, "aud": APP_ID, "oid": oid, "tid": "tenant", "sub": oid,
            "iat": now - 5, "nbf": now - 5, "exp": now + life} | claims
    signed = b64(json.dumps(head).encode()) + "." + b64(json.dumps(body).encode())
    signature = (signer or keys[kid]).sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256())
    return signed + "." + b64(signature)


class Client:
    def __init__(self):
        context = ssl.create_default_context(cafile="/trust/azredit-ca.pem")
        self.sock = context.wrap_socket(socket.create_connection((HOST, 6380), 10), server_hostname=HOST)
        self.file = self.sock.makefile("rb")

    def __call__(self, *args):
        parts = [str(a).encode() for a in args]
        self.sock.sendall(b"*%d\r\n" % len(parts) + b"".join(b"$%d\r\n%s\r\n" % (len(p), p) for p in parts))
        return self.read()

    def read(self):
        line = self.file.readline()
        if not line:
            raise ConnectionError("closed")
        kind, rest = line[:1], line[1:-2].decode()
        if kind == b"$":
            return None if rest == "-1" else self.file.read(int(rest) + 2)[:-2].decode()
        if kind == b"*":
            return [self.read() for _ in range(int(rest))]
        return rest


def check(name, got, want):
    global failures
    ok = want(got) if callable(want) else got == want
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {got!r}"), flush=True)


def signed_in(oid, **kw):
    client = Client()
    assert client("AUTH", oid, token(oid, **kw)) == "OK"
    return client


def main():
    threading.Thread(target=HTTPServer(("0.0.0.0", 8080), Jwks).serve_forever, daemon=True).start()
    deadline = time.time() + 60
    while True:
        try:
            Client()
            break
        except OSError:
            if time.time() > deadline:
                raise
            time.sleep(0.3)

    wrong = "WRONGPASS invalid username-password pair"
    check("no sign-in is refused", Client()("GET", "k"), "NOAUTH Authentication required.")
    check("a valid token signs in", Client()("AUTH", OWNER, token(OWNER)), "OK")
    check("the redis.azure.com audience signs in",
          Client()("AUTH", OWNER, token(OWNER, aud="https://redis.azure.com")), "OK")
    check("HELLO signs in with a token", Client()("HELLO", "3", "AUTH", OWNER, token(OWNER))[:6], str.isdigit)
    forger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    refused = {
        "a forged signature": token(OWNER, signer=forger),
        "another person's token": token(STRANGER),
        "a Storage token": token(OWNER, aud="https://storage.azure.com"),
        "another issuer": token(OWNER, iss="http://evil/v2.0"),
        "an expired token": token(OWNER, life=-1),
        "an unknown signing key": token(OWNER, kid="ghost", signer=forger),
        "an unsigned token": token(OWNER).rsplit(".", 1)[0] + ".",
        "a password": "secret",
    }
    for name, secret in refused.items():
        check(f"{name} is refused", Client()("AUTH", OWNER, secret), wrong)
    check("an identity without access is refused", Client()("AUTH", STRANGER, token(STRANGER)), wrong)

    owner, contributor, reader, custom = map(signed_in, (OWNER, CONTRIBUTOR, READER, CUSTOM))
    noperm = lambda got: got.startswith("NOPERM ")
    check("owner can flush", owner("FLUSHALL"), "OK")
    check("contributor can write", contributor("SET", "k", "v"), "OK")
    check("contributor cannot flush", contributor("FLUSHALL"), noperm)
    check("reader can read", reader("GET", "k"), "v")
    check("reader cannot write", reader("SET", "k", "x"), noperm)
    check("custom policy allows its keys", custom("SET", "app:1", "v"), "OK")
    check("custom policy denies other keys", custom("GET", "k"), noperm)

    for command in ("ACL", "BGREWRITEAOF", "BGSAVE", "CONFIG", "DEBUG", "MIGRATE", "PSYNC",
                    "REPLICAOF", "REPLCONF", "SAVE", "SHUTDOWN", "SLAVEOF", "SYNC"):
        check(f"{command} is blocked", owner(command, "x"),
              f"ERR unknown command `{command}`, with args beginning with: `x`, ")
    check("scripts cannot reach CONFIG", owner("EVAL", "return redis.call('CONFIG','GET','*')", "0"),
          lambda got: "Unknown Redis command" in got)
    info = owner("INFO")
    check("Redis 6.0", info, lambda got: "redis_version:6.0." in got)
    check("volatile-lru is the default", info, lambda got: "maxmemory_policy:volatile-lru" in got)

    check("an access key signs in", Client()("AUTH", ACCESS_KEY), "OK")
    check("a wrong access key is refused", Client()("AUTH", "x" * 24), wrong)

    short = signed_in(OWNER, life=4)
    renewed = signed_in(OWNER, life=4)
    check("a new token keeps the connection", renewed("AUTH", OWNER, token(OWNER)), "OK")
    time.sleep(7)
    try:
        after = short("PING")
    except (ConnectionError, OSError):
        after = "closed"
    check("the connection closes when its token expires", after, "closed")
    check("the renewed connection is still open", renewed("PING"), "PONG")

    keys["two"] = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    published.append("two")
    result = None
    for _ in range(40):
        result = Client()("AUTH", OWNER, token(OWNER, kid="two"))
        if result == "OK":
            break
        time.sleep(1)
    check("a new signing key is picked up", result, "OK")
    print(f"{failures} failed", flush=True)
    sys.exit(bool(failures))


main()
