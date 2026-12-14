"""Synthetic Hub upstream for the real dataset gateway and publishing clients."""
import json
import os
from pathlib import Path
import runpy
import sys
from urllib.parse import urlsplit

TOKEN = "hf_" + "f" * 32
BASE = "/api/datasets/fixture/demo"
HEAD = "a" * 40
NEXT = "b" * 40
LFS = "/datasets/fixture/demo.git/info/lfs/objects"
VERSION = "1.2.3.post1"
PROJECT = "fixture-project"
REPO = "fixture/demo"


def stage_benchmark(stage, helper):
    commands = runpy.run_path(helper)
    bundle_id = "d" * 64
    entry_path = f"bundles/v{VERSION}/vs-baseline/{bundle_id}"
    directory = stage / entry_path
    directory.mkdir(parents=True)
    (directory / "evidence.tar.gz").write_bytes(b"synthetic benchmark evidence\n" * 10_000)
    (stage / "README.md").write_text("---\npretty_name: Synthetic fixture\n---\n")
    (stage / "benchmark-index.json").write_text(json.dumps({
        "schema": PROJECT + ".benchmark-index/v1", "repo_id": REPO,
        "latest_version": VERSION, "latest_bundle_id": bundle_id,
        "entries": [{"package_version": VERSION, "bundle_id": bundle_id, "path": entry_path}],
    }))
    return commands["stage_plan"](stage, REPO, PROJECT, VERSION, HEAD)


def gateway(endpoint, socket, broker_source, mode, stage_path, helper):
    sys.path.insert(0, broker_source)
    from infisical_token_broker import hf_gateway

    replace = mode == "replace"
    benchmark = mode == "benchmark"
    tagged = False
    committed = False
    storage_parts = {}
    completed = set()

    def upstream(method, url, body, bearer, _content_type):
        nonlocal tagged, committed
        parsed = urlsplit(url)
        path = parsed.path
        if parsed.hostname == "storage.example.com":
            assert bearer is None and method == "PUT" and parsed.query == "signature=private-canary"
            number = int(path.rsplit("/", 1)[1])
            storage_parts[number] = body
            return 200, {"etag": f'"part-{number}"'}, b""
        assert parsed.hostname == "huggingface.co" and bearer == TOKEN
        if path == "/api/whoami-v2":
            result = {"name": "fixture", "type": "user", "secret_fixture": TOKEN}
        elif path in {BASE, f"{BASE}/revision/main", f"{BASE}/revision/{HEAD}"}:
            result = {"id": REPO, "private": not benchmark, "sha": NEXT if committed else HEAD}
        elif benchmark and path == BASE + f"/revision/v{VERSION}":
            if not tagged:
                return 404, {"x-error-code": "RevisionNotFound"}, b"{}"
            result = {"id": REPO, "private": False, "sha": NEXT}
        elif path == f"{BASE}/tree/{HEAD}":
            assert parsed.query == "recursive=false&expand=false"
            result = [{"path": "data", "type": "directory", "oid": HEAD}]
        elif path == f"{BASE}/tree/{HEAD}/data":
            assert parsed.query == "recursive=true&expand=false"
            result = [{"path": "data/train-00000-of-00002.parquet", "type": "file", "oid": HEAD, "size": 7},
                      {"path": "data/train-00001-of-00002.parquet", "type": "file", "oid": HEAD, "size": 7}]
        elif path in {"/api/repos/create", "/api/validate-yaml"}:
            result = {}
        elif path == BASE + "/preupload/main":
            result = {"files": [{"path": entry["path"], "shouldIgnore": False,
                                 "uploadMode": "lfs" if entry["path"].endswith((".bin", ".parquet", ".tar.gz")) else "regular"}
                                for entry in json.loads(body)["files"]]}
        elif path == LFS + "/batch":
            rows = json.loads(body)["objects"]
            assert len(rows) == 1 and rows[0]["size"] > 1
            size = rows[0]["size"]
            chunk = (size + 1) // 2
            result = {"objects": [{**rows[0], "actions": {"upload": {
                "href": "https://huggingface.co/api/complete_multipart",
                "header": {"chunk_size": str(chunk), **{
                    str(i): f"https://storage.example.com/part/{i}?signature=private-canary" for i in (1, 2)
                }}}, "verify": {"href": "https://huggingface.co" + LFS + "/verify"}}}]}
        elif path == "/api/complete_multipart":
            payload = json.loads(body)
            assert {part["partNumber"] for part in payload["parts"]} == set(storage_parts) == {1, 2}
            completed.add(payload["oid"])
            result = {}
        elif path == LFS + "/verify":
            payload = json.loads(body)
            assert payload["oid"] in completed and sum(map(len, storage_parts.values())) == payload["size"]
            result = {}
        elif path == BASE + "/commit/main":
            changes = [json.loads(row) for row in body.splitlines()]
            assert any(row["key"] == "lfsFile" and row["value"]["oid"] in completed for row in changes)
            if replace or benchmark:
                assert changes[0]["value"]["parentCommit"] == HEAD
            if replace:
                assert sum(row["key"] == "deletedFile" for row in changes) == 2
            committed = True
            result = {"commitOid": NEXT}
        elif benchmark and path == BASE + "/tag/" + NEXT:
            assert committed and not tagged and json.loads(body)["tag"] == f"v{VERSION}"
            tagged = True
            result = {}
        else:
            raise AssertionError(f"Unexpected synthetic request {method} {path}")
        return 200, {}, json.dumps(result).encode()

    wrapped = hf_gateway.Gateway
    options = {}
    if replace:
        from infisical_token_broker.hf_dataset import DatasetGateway

        wrapped = DatasetGateway
    elif benchmark:
        from infisical_token_broker.hf_benchmark import BenchmarkGateway

        wrapped = BenchmarkGateway
        options["plan"] = stage_benchmark(Path(stage_path), helper)
    with hf_gateway.Server(int(endpoint.rsplit(":", 1)[1]), unix_socket=socket,
                           gateway_factory=lambda origin: wrapped(
                               owner="fixture", repository="demo", repo_type="dataset", origin=origin,
                               storage_hosts=["storage.example.com"], upstream=upstream, writable=True, **options)) as server:
        print("ready", flush=True)
        server.serve_forever()


def publish(checkout, sdk, path, mode):
    sys.path[:0] = [sdk, str(Path(checkout) / "src")]
    synthetic = Path(path)
    if mode == "benchmark":
        import huggingface_hub as hub
        from huggingface_hub import errors

        commands = runpy.run_path(checkout)
        client = hub.HfApi(endpoint=os.environ["HF_ENDPOINT"], token=os.environ["HF_TOKEN"])
        identity = client.whoami()
        assert identity == {"name": "fixture", "type": "user"}
        assert commands["inspect_parent"](REPO, client, errors.RepositoryNotFoundError)["parent"] == HEAD
        plan = commands["stage_plan"](synthetic, REPO, PROJECT, VERSION, HEAD)
        receipt = commands["publish"](synthetic, plan, REPO, PROJECT, client, hub.CommitOperationAdd,
                                      errors.RepositoryNotFoundError, errors.RevisionNotFoundError)
        assert receipt["commit"] == NEXT and receipt["tag"] == f"v{VERSION}"
        return
    synthetic.mkdir()
    if mode == "replace":
        from PIL import Image
        from youtube2datasets.hf import upload_imagefolder_dataset

        label = synthetic / "label"
        label.mkdir()
        for index in range(2):
            Image.new("RGB", (5, 5), (index * 30, 0, 0)).save(label / f"{index}.png")
        upload_imagefolder_dataset(synthetic, "fixture/demo", private=True, token=os.environ["HF_TOKEN"])
    else:
        from datamixxer.hub import preflight_upload, upload_folder

        (synthetic / "data.bin").write_bytes(b"synthetic content\n" * 10_000)
        preflight_upload(repo_id="fixture/demo", repo_type="dataset", private=True)
        upload_folder(repo_id="fixture/demo", repo_type="dataset", private=True, folder_path=synthetic)


if sys.argv[1] == "gateway":
    gateway(*sys.argv[2:8])
else:
    publish(*sys.argv[2:6])
