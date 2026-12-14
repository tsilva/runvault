"""Exercise the real CLI and read-only credential boundary with synthetic sources."""
import base64
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.parse
import urllib.request


def workload():
    discovery = 'https://app.infisical.com/api/v1/agent-vault/session/services'
    with urllib.request.urlopen(discovery, timeout=5) as response:
        catalog = json.load(response)
    assert catalog['session']['accessBundle'] == 'follow'
    assert {tuple(row['hosts']): row['allowedMethods'] for row in catalog['services']} == {
        ('127.0.0.1:3000',): ['POST'],
        ('127.0.0.1:19401',): ['HEAD', 'GET'],
        ('127.0.0.1:19402',): ['HEAD', 'GET'],
        ('127.0.0.1:19403',): ['HEAD', 'GET'],
    }
    assert catalog['services'][0]['allowedPathPrefixes'] == ['/api/runs/list']

    def denied(url, *, method, body=None):
        proxy = urllib.parse.urlsplit(os.environ['HTTP_PROXY'])
        userinfo, _ = proxy.netloc.rsplit('@', 1)
        authorization = base64.b64encode(urllib.parse.unquote(userinfo).encode()).decode()
        connection = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=5)
        try:
            connection.request(method, url, body=body, headers={
                'Host': urllib.parse.urlsplit(url).netloc,
                'Proxy-Authorization': 'Basic ' + authorization,
                'Content-Type': 'application/json', 'X-API-Version': '0.20.28',
            })
            assert connection.getresponse().status == 403
        finally:
            connection.close()

    denied('http://127.0.0.1:3000/api/project/main/runs/apply', method='POST', body=b'{}')
    denied('http://127.0.0.1:3000/api/project/main/secrets/list', method='POST', body=b'{}')
    denied('http://127.0.0.1:19401/control-private/runs/fixture.json', method='PUT', body=b'{}')
    denied('http://127.0.0.1:19403/models-public/runs/fixture.json', method='DELETE')


if sys.argv[1:] == ['workload']:
    workload()
else:
    binary, root, project, proxy, fingerprint = sys.argv[1:]
    directory = Path(root)
    base = [binary, 'agent-vault', 'run', '--socket', str(directory / 'issuer'),
            '--ca-file', str(directory / 'ca.pem'), '--ca-fingerprint', fingerprint,
            '--proxy', proxy, '--project-id', project, '--ttl', '8h', '--access-bundle']
    for rejected in ('worker', 'observer', 'operator'):
        result = subprocess.run([*base, rejected, '--', sys.executable, '-c', 'raise SystemExit(99)'],
                                capture_output=True, timeout=10)
        assert result.returncode not in (0, 99)
    subprocess.run([*base, 'follow', '--', sys.executable, '-B', __file__, 'workload'], check=True, timeout=25)
