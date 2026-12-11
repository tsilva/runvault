"""Black-box checks with an ephemeral loopback origin, CA and synthetic credential."""

import base64
import http.client
import json
import os
from pathlib import Path
import socket as sockets
import subprocess
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

binary, directory, project, proxy, endpoint, fingerprint = sys.argv[1:]
directory = Path(directory)
cli = [binary, "agent-vault"]
socket = "--socket=" + str(directory / "issuer")
scope = ["--project-id", project, "--access-bundle", "fixture-read", "--ttl", "5m"]
run = [*cli, "run", socket, "--ca-file", str(directory / "ca.pem"),
       "--ca-fingerprint", fingerprint, "--proxy", proxy, "--no-ca-trust",
       "--no-skills", "--no-mcp-servers", "--silent", "--telemetry=false"]
allocation = "gradlab-" + "a" * 32
url = f"http://127.0.0.1:{endpoint}/api/project/main/runs/get"
seen = []


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        seen.append(self.path)
        assert self.headers["Authorization"] == "Bearer synthetic-service-value"
        assert not self.headers.get("Proxy-Authorization")
        assert not self.headers.get("Cookie")
        assert self.headers["X-API-Version"] == "0.20.28"
        assert json.loads(self.rfile.read(int(self.headers["Content-Length"]))) == {"run_name": allocation}
        payload = json.dumps({"project_name": "main", "run_spec": {"run_name": allocation},
                              "status": "done", "other": "private"}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def request(token, path=url, body=None, method="POST"):
    c = http.client.HTTPConnection(proxy, timeout=5)
    headers = {"Proxy-Authorization": "Basic " + base64.b64encode(
        ("x-agent-vault:" + token).encode()).decode(), "Authorization": "Bearer placeholder",
        "X-API-Version": "0.20.28", "Content-Type": "application/json", "Cookie": "drop"}
    c.request(method, path, json.dumps(body if body is not None else {"run_name": allocation}), headers)
    r = c.getresponse()
    result = r.status, r.read()
    c.close()
    return result


def control(method, path, payload=b""):
    stream = sockets.socket(sockets.AF_UNIX)
    stream.settimeout(4)
    stream.connect(str(directory / "issuer"))
    client = http.client.HTTPConnection("localhost")
    client.sock = stream
    client.request(method, "/api/v1/agent-vault" + path, body=payload)
    reply = client.getresponse()
    result = reply.status, json.loads(reply.read())
    client.close()
    return result


def launch(args, **kw):
    return subprocess.run(args, capture_output=True, timeout=15, **kw)


for unsupported in (["connect"], ["skills", "get"], ["run", "--keep-session"], ["run", "--no-proxy"]):
    out = launch([*cli, *unsupported])
    assert (out.returncode, out.stdout, out.stderr) == (1, b"", b"not implemented\n")
with HTTPServer(("127.0.0.1", int(endpoint)), Origin) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    assert control("GET", "/unknown")[0] == 404
    assert control("GET", "/skills") == (501, {"error": "not_implemented", "message": "not implemented"})
    assert control("PATCH", "/services/example", b"{}")[0] == 501
    assert not control("GET", "/sessions")[1]["sessions"]
    created = launch([*cli, "sessions", "create", socket, *scope, "-o", "json"])
    assert created.returncode == 0, "lease creation failed"
    session = json.loads(created.stdout)
    token = session["token"]
    assert request("bad")[0] == 407
    for target in [url + "?override=1", url + "/extra", url.replace("/get", "/stop"),
                   url.replace("/runs/", "/%72uns/"), url.replace("main", "other")]:
        assert request(token, target)[0] == 403
    assert request(token, body={"run_name": allocation, "other": True})[0] == 403
    assert request(token, method="DELETE")[0] == 403
    assert not seen
    status, data = request(token)
    assert status == 200 and json.loads(data)["status"] == "done"
    assert b"private" not in data and b"synthetic-service-value" not in data
    child = """
import os, urllib.request, json
u = "https://app.infisical.com/api/v1/agent-vault/session/services"
assert "synthetic-service-value" not in str(os.environ)
with urllib.request.urlopen(u,timeout=5) as r:
    assert r.headers["X-Agent-Vault-Decision"] == "discovery"
    assert json.load(r)["session"]["accessBundle"] == "fixture-read"
with urllib.request.urlopen(urllib.request.Request(u,method="HEAD"),timeout=5) as r:
    assert r.status==200 and not r.read()
"""
    invocation = launch([*run, *scope, "--", sys.executable, "-c", child])
    assert invocation.returncode == 0, "TLS discovery failed"
    assert launch([*run, *scope, "--", sys.executable, "-c", "raise SystemExit(17)"]).returncode == 17
    leases = control("GET", "/sessions")[1]["sessions"]
    assert len(leases) == 1 and "token" not in leases[0]
    env = {**os.environ, "INFISICAL_AGENT_VAULT_SESSION_TOKEN": token}
    assert launch([*run, "--", sys.executable, "-c", child], env=env).returncode == 0
    assert len(control("GET", "/sessions")[1]["sessions"]) == 1
    assert launch([*cli, "sessions", "revoke", socket, session["id"]]).returncode == 0
    assert request(token)[0] == 407
    assert len(seen) == 1
    server.shutdown()
