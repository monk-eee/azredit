"""Captures how a Redis server answers, so Azredit can be compared with Azure.

    python record.py capture HOST azure.json --user OBJECT_ID
    python record.py capture localhost azredit.json --user OBJECT_ID --ca azredit-ca.pem
    python record.py compare azure.json azredit.json

Set REDIS_SECRET to an Entra token, or to an access key and leave out --user.
Add --until-expiry to also watch what happens when the token expires.

Use a non-production cache. The probes write only keys starting with
"azredit-record:", which expire after a minute, and send no command that could
change settings. The secret, host name and server identifiers are not saved.
"""

import argparse
import json
import os
import socket
import ssl
import sys
import time

KEY = "azredit-record:k"
BLOCKED = ("ACL", "BGREWRITEAOF", "BGSAVE", "CONFIG", "DEBUG", "MIGRATE", "PSYNC",
           "REPLICAOF", "REPLCONF", "SAVE", "SHUTDOWN", "SLAVEOF", "SYNC")
INFO_VALUES = {"redis_version", "redis_mode", "maxmemory_policy", "maxmemory_human", "role",
               "cluster_enabled", "mem_allocator", "aof_enabled", "maxclients"}


class Client:
    def __init__(self, args):
        context = ssl.create_default_context(cafile=args.ca)
        raw = socket.create_connection((args.host, args.port), 15)
        self.sock = context.wrap_socket(raw, server_hostname=args.host)
        self.file = self.sock.makefile("rb")

    def raw(self, *words):
        """Sends one command and returns the reply exactly as it arrived."""
        words = [w.encode() for w in words]
        self.sock.sendall(b"*%d\r\n" % len(words) + b"".join(b"$%d\r\n%s\r\n" % (len(w), w) for w in words))
        return self.reply().decode("utf-8", "backslashreplace")

    def reply(self):
        line = self.file.readline()
        if not line:
            raise ConnectionError("closed")
        kind, size = line[:1], line[1:-2]
        if kind in b"$=" and size != b"-1":
            return line + self.file.read(int(size) + 2)
        if kind in b"*~>%" and size != b"-1":
            return line + b"".join(self.reply() for _ in range(int(size) * (2 if kind == b"%" else 1)))
        return line


def attempt(action):
    try:
        return action()
    except (ConnectionError, ssl.SSLError, TimeoutError) as error:
        return f"<connection ended: {type(error).__name__}>"


def capture(args):
    secret = os.environ.get("REDIS_SECRET") or sys.exit("Set REDIS_SECRET")
    login = ("AUTH", args.user, secret) if args.user else ("AUTH", secret)
    seen = {}
    fresh = lambda *words: attempt(lambda: Client(args).raw(*words))
    seen["GET before sign-in"] = fresh("GET", KEY)
    seen["AUTH wrong password"] = fresh("AUTH", "wrong")
    seen["AUTH unknown user"] = fresh("AUTH", "00000000-0000-4000-8000-00000000dead", "wrong")
    if args.user:
        head, body, _ = secret.split(".")
        seen["AUTH unsigned token"] = fresh("AUTH", args.user, f"{head}.{body}.")
        seen["AUTH token for another user"] = fresh("AUTH", "00000000-0000-4000-8000-00000000dead", secret)

    client = Client(args)
    seen["AUTH"] = client.raw(*login)
    if not seen["AUTH"].startswith("+OK"):
        sys.exit(f"Sign-in failed: {seen['AUTH'].strip()}")
    seen["AUTH again"] = client.raw(*login)
    probes = [("SET", KEY, "v", "EX", "60"), ("GET", KEY), ("GET", KEY, "extra"), ("INCR", KEY),
              ("NOSUCHCOMMAND", "a", "b"), ("SELECT", "15"), ("SELECT", "16"), ("SELECT", "0"),
              ("CLUSTER", "INFO"), ("CLUSTER", "SLOTS"), ("CLUSTER", "RESET", "x"),
              ("CLIENT", "SETNAME", "azredit"), ("CLIENT", "GETNAME"), ("LATENCY", "x"), ("MODULE", "x"),
              ("EVAL", "return redis.call('CONFIG','x')", "0")] + [(name, "x") for name in BLOCKED]
    for words in probes:
        def send(words=words):
            return client.raw(*words)
        seen[" ".join(words)] = attempt(send)
        if seen[" ".join(words)].startswith("<"):
            client = Client(args)
            client.raw(*login)
    info = client.raw("INFO", "everything").split("\r\n")
    fields = dict(line.split(":", 1) for line in info if ":" in line)
    seen["INFO fields"] = sorted(name for name in fields if not name.startswith(("cmdstat_", "db")))
    seen["INFO values"] = {name: fields.get(name) for name in sorted(INFO_VALUES)}

    if args.until_expiry:
        started, ending = time.time(), None
        while ending is None and time.time() - started < 7200:
            answer = attempt(lambda: client.raw("PING"))
            if answer != "+PONG\r\n":
                ending = answer
            time.sleep(1)
        seen["after the token expires"] = ending
    with open(args.output, "w", encoding="utf-8", newline="\n") as file:
        json.dump(seen, file, indent=2)
        file.write("\n")
    print(f"{len(seen)} answers saved to {args.output}")


def compare(args):
    first, second = (json.load(open(path, encoding="utf-8")) for path in (args.first, args.second))
    different = [name for name in first | second if first.get(name) != second.get(name)]
    for name in different:
        a, b = first.get(name), second.get(name)
        if name == "INFO fields" and a and b:
            a, b = sorted(set(a) - set(b)), sorted(set(b) - set(a))
        print(f"{name}\n  {args.first}: {a!r}\n  {args.second}: {b!r}")
    print(f"{len(first | second) - len(different)} the same, {len(different)} different")
    return bool(different)


parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
commands = parser.add_subparsers(required=True)
one = commands.add_parser("capture")
one.add_argument("host")
one.add_argument("output")
one.add_argument("--port", type=int, default=6380)
one.add_argument("--user", help="Entra object ID")
one.add_argument("--ca", help="certificate authority to trust")
one.add_argument("--until-expiry", action="store_true")
one.set_defaults(run=capture)
two = commands.add_parser("compare")
two.add_argument("first")
two.add_argument("second")
two.set_defaults(run=compare)
options = parser.parse_args()
sys.exit(options.run(options))
