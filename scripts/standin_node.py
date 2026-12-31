# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""A stand-in node on this machine that answers what a case of spec/vectors/commands.json says, and the runner of such a case.

make-vectors.py runs the C++ zbc-cli through it to record the cases; check-commands-cli.py runs a port through it to compare."""
import json, os, pathlib, re, select, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "py"))
import zbc  # noqa: E402  (the envelope of a payload, for the hash a node answers with)

def one_way(route):
    """A route with its query in one order: the order of a query's parts says nothing."""
    path, q, query = route.partition("?")
    return path + q + "&".join(sorted(query.split("&")))


ENV_CLEARED = ("ZBC_KEY", "ZBC_API", "ZBC_TIMEOUT", "ZOOBC_GENESIS_HASH", "ZBC_NODE_KEY", "ZBC_NEW_NODE_KEY", "ZBC_REGISTERED_KEY", "ZBC_VOUCHER", "ZBC_KNOWN_CHAINS")


def unsigned_of(p):
    """The unsigned bytes of a submitted payload (signing.md 2)."""
    e, esc = p.get("escrow"), None
    if e:
        esc = zbc.Escrow("", e["commission"], e["timeout"], e.get("instruction", ""), approver_bytes=bytes.fromhex(e["approver_address"]),
                         escrow_request_id=int(e.get("escrow_request_id", "0")))
    return zbc.unsigned_bytes(p["transaction_type"], p["timestamp"], bytes.fromhex(p["sender_account_address"]), bytes.fromhex(p["recipient_account_address"]),
                              p["fee"], bytes.fromhex(p["transaction_body_bytes"]), esc, bytes.fromhex(p.get("message_hex", "")), p["version"])


def hash_of(p):
    return zbc.transaction_hash(unsigned_of(p), bytes.fromhex(p["signature"])).hex()


class StandIn:
    """`node`: {"GET /path?query": [status, JSON], "DELETE /path": [status, JSON]} (301 to 308 with a route as a text: a redirect to that
    route of this stand-in; {"not_json": <text>} in the place of the JSON: that text is the body, as it is; status 0: the request is
    taken and never answered); `post`: one [status, error text] per submission, the
    last repeated (200 to 299 without a text: accepted, the answer names the transaction; 200 to 299 with a text: an answer that does not
    name the transaction; 301 to 308 with a route: a redirect to that route of this
    stand-in, in the header `Location`); none = every submission is accepted. A route that is not named answers 404. `requests` holds every
    request that arrived, as "METHOD /path?query", in the order of arrival: a case's `not_asked` names what must not be among them."""

    def __init__(self):
        standin = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def reply(self, status, body):
                if status == 0:   # never answered: the request is held until the caller gives up and closes (a minute at most)
                    select.select([self.connection], [], [], 60)
                    self.close_connection = True
                    return
                if isinstance(body, dict) and list(body) == ["not_json"]:   # a body that is no JSON, as a proxy's page
                    data = body["not_json"].encode()
                    self.send_response(status); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(data))); self.end_headers()
                    self.wfile.write(data)
                    return
                if 300 < status < 400 and isinstance(body, str):   # a redirect: the route it names is one of this stand-in
                    data = b"moved\n"
                    self.send_response(status); self.send_header("Location", standin.url + body); self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
                    return
                data = body["raw"].encode() if isinstance(body, dict) and set(body) == {"raw"} else json.dumps(body).encode()   # {"raw": text}: an answer no JSON writer makes
                self.send_response(status); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers()
                self.wfile.write(data)

            def body(self):
                return json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"null")

            def do_GET(self):
                standin.asked.append(self.path); standin.requests.append("GET " + self.path)
                self.reply(*standin.node.get(one_way("GET " + self.path), [404, {"error": "not found"}]))

            def do_DELETE(self):
                standin.requests.append("DELETE " + self.path)
                standin.deleted.append({"path": self.path, "body": self.body()})
                self.reply(*standin.node.get("DELETE " + self.path, [404, {"error": "not found"}]))

            def do_POST(self):
                standin.requests.append("POST " + self.path)
                payload = self.body()
                if self.path != "/api/v1/transactions":   # a submission that was sent on to another route: recorded above, taken by nobody
                    return self.reply(404, {"error": "not found"})
                n = len(standin.posted); standin.posted.append(payload)
                status, text = standin.post[min(n, len(standin.post) - 1)] if standin.post else (200, None)
                if 300 < status < 400:
                    return self.reply(status, text)
                self.reply(status, {"error": text} if not 200 <= status < 300 else {"status": text} if text else {"status": "staging", "transaction_hash": hash_of(payload)})
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.set({}, [])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def set(self, node, post):
        self.node, self.post, self.posted, self.deleted, self.asked, self.requests = {one_way(k): v for k, v in node.items()}, post, [], [], [], []

    def close(self):
        self.server.shutdown()


def run_case(standin, cli, case):
    """Run one case: {file:<name>} in an argument is the path of a file the case brings, {dir} an empty folder; {times:<n>:<text>}, in an
    argument or on standard input, is the text n times over. --api is added when the case has a node. Returns (exit code, stdout, stderr, the folder's files by name after the run); the stand-in holds what was sent,
    and in `seconds` how long the run took (a case's `seconds_at_most` and `seconds_at_least` bound it)."""
    env = {k: v for k, v in os.environ.items() if k not in ENV_CLEARED}
    env.update(case.get("env") or {})
    standin.set(case.get("node") or {}, case.get("post") or [])
    with tempfile.TemporaryDirectory() as tmp:
        for name, text in (case.get("files") or {}).items():
            (pathlib.Path(tmp) / name).write_text(text)
        def repeat(a): return re.sub(r"\{times:([0-9]+):([^{}]*)\}", lambda m: m.group(2) * int(m.group(1)), a)
        def fill(a):
            for name in (case.get("files") or {}): a = a.replace("{file:%s}" % name, str(pathlib.Path(tmp) / name))
            return repeat(a.replace("{dir}", tmp))
        args = [fill(a) for a in case["args"]]
        if "node" in case: args += ["--api", standin.url]
        began = time.monotonic()
        p = subprocess.run(list(cli) + args, input=repeat(case.get("stdin") or ""), capture_output=True, text=True, env=env)
        standin.seconds = time.monotonic() - began
        left = {f.name: (f.read_text(), f.stat().st_mode & 0o777) for f in pathlib.Path(tmp).iterdir() if f.name not in (case.get("files") or {})}
        return p.returncode, p.stdout.replace(tmp, "{dir}").replace(standin.url, "{api}"), p.stderr.replace(tmp, "{dir}"), left
