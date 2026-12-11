"""Black-box credential boundaries using only deterministic, synthetic parents."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import urllib.request

binary, root, project, proxy, fingerprint = sys.argv[1:]
directory = Path(root)
run = [binary, "agent-vault", "run", "--socket", str(directory / "issuer"),
       "--ca-file", str(directory / "ca.pem"), "--ca-fingerprint", fingerprint,
       "--proxy", proxy, "--project-id", project, "--ttl", "5m"]
account = "b" * 32
run_id = "gradlab-" + "1" * 32
attempt = "attempt-" + "2" * 16
buckets = {
    k: {"name": name, "key_prefix": "", "parent_access_key_id": str(i) * 32}
    for i, (k, name) in enumerate([("control", "control-private"), ("evaluation", "eval-private"),
                                  ("models", "models-public")], 1)
}
policy = directory / "fixture.json"
policy.write_text(json.dumps({"account_id": account, "buckets": buckets}))
policy.chmod(0o600)
base = [*run, "--access-bundle"]
env = dict(os.environ, GRADLAB_VAULT_PROXY_ADDRESS=proxy,
           GRADLAB_VAULT_CA_SHA256=fingerprint.split(":", 1)[1].replace(":", "").lower())
objects = [f"runs/{run_id}/writer-lease.json", f"runs/{run_id}/attempts/{attempt}/terminal.json"]
observer = {"bucket": "control-private", "parentAccessKeyId": "1"*32,
            "permission": "object-read-only", "objects": objects, "ttlSeconds": 120}
code = """
import json,ssl,sys,urllib.request
url="https://api.cloudflare.com/client/v4/accounts/"+"b"*32+"/r2/temp-access-credentials"
req=urllib.request.Request(url,method="POST",data=sys.stdin.buffer.read(),headers={
    "Content-Type":"application/json","Authorization":"Bearer gradlab_direct_r2_issuer_placeholder"})
try:
    with urllib.request.urlopen(req,timeout=5) as r:
        sys.stdout.buffer.write(r.read(16384))
except OSError:
    sys.exit(7)
"""
def call(bundle, data, ok=False):
    proc = subprocess.run([*base, bundle, "--", sys.executable, "-B", "-c", code],
                          input=json.dumps(data).encode(), capture_output=True, env=env, timeout=15)
    assert (proc.returncode == 0) == ok, (bundle, proc.returncode)
    if ok:
        return json.loads(proc.stdout)["result"]
    assert not proc.stdout

def decode(credential):
    raw = base64.b64decode(credential["sessionToken"])
    assert raw.startswith(b"jwt/")
    jwt = raw[4:]
    message, signature = jwt.rsplit(b".", 1)
    assert hmac.compare_digest(base64.urlsafe_b64decode(signature+b"=="),
                               hmac.digest(b"s"*64, message, "sha256"))
    assert hashlib.sha256(jwt).hexdigest() == credential["secretAccessKey"]
    claims = json.loads(base64.urlsafe_b64decode(message.split(b".")[1]+b"==="))
    assert claims["sub"] == account and claims["iss"] == credential["accessKeyId"]
    assert claims["aud"] == account + ".r2.cloudflarestorage.com"
    return claims

call("operator", observer)
call("worker", observer)
call("observer", dict(observer, objects=["runs/other", objects[1]]))
call("observer", dict(observer, ttlSeconds=86401))
call("observer", dict(observer, prefixes=[""]))
claims = decode(call("observer", observer, True))
assert claims["exp"] - claims["iat"] == 120
assert claims["actions"] == ["HeadObject","GetObject"]
assert claims["paths"] == {"prefixPaths": [], "objectPaths": objects}
for role, bucket in buckets.items():
    prefixes = [f"runs/{run_id}/"]
    actions = ["HeadObject","GetObject","ListObjectsV2"]
    if role == "control":
        prefixes.extend([f"run-index-events/v2/goals/{'c'*64}/{run_id}/{attempt}/",
                         f"expiring-metric-journals/{run_id}/"])
        actions.extend(["PutObject","CopyObject","DeleteObject"])
    if role == "models":
        actions.append("PutObject")
    data = {"bucket":bucket["name"], "parentAccessKeyId":bucket["parent_access_key_id"],
            "actions": actions, "prefixes": prefixes, "ttlSeconds":86400}
    call("observer",data)
    call("worker",dict(data, prefixes=["runs/"]))
    call("worker",dict(data, actions=actions+["DeleteObjects"]))
    granted = decode(call("worker", data, True))
    assert granted["paths"]["prefixPaths"] == prefixes and granted["actions"] == actions
    assert granted["exp"] - granted["iat"] == 86400

# Optional integration with a reviewed local GradLab client, using the same fake keys.
if "GRADLAB_FIXTURE_SRC" in os.environ:
    source = Path(os.environ["GRADLAB_FIXTURE_SRC"]).resolve()
    python = os.environ["GRADLAB_FIXTURE_PYTHON"]
    from hashlib import sha256
    slug = "fixture/goal"
    digest = sha256(json.dumps({"goal_slug":slug},sort_keys=True,separators=(",",":")).encode()).hexdigest()
    scopes = {k: {"bucket":v["name"],"prefixes":[f"runs/{run_id}/"]} for k,v in buckets.items()}
    scopes["control"]["prefixes"].extend([f"run-index-events/v2/goals/{digest}/{run_id}/{attempt}/",
                                         f"expiring-metric-journals/{run_id}/"])
    for kind in ("worker","observer"):
        request = {"run_id":run_id,"attempt_id":attempt,"ttl_seconds":86400}
        command = [*base, kind, "--", python, "-B", "-m", "gradlab.direct_r2_issuer", "--config", str(policy)]
        if kind=="observer":
            request.update(purpose="observe",ttl_seconds=120)
            command.append("--observer-only")
        else:
            request.update(scopes=scopes,goal_slug=slug)
        proc = subprocess.run(command, env=dict(env,PYTHONPATH=str(source),GRADLAB_R2_ISSUER_BUNDLE=kind),
                              input=json.dumps(request).encode(),capture_output=True,timeout=22)
        assert proc.returncode == 0, (kind,proc.returncode)
        result = json.loads(proc.stdout)
        assert set(result["credentials"]) == ({"observer"} if kind=="observer" else set(buckets))
        print("GradLab issuer verified with fixture",kind)
