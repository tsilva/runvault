"""Exercise the Parsefood proxy route with a synthetic secret and private relay."""

import json
import os
import socketserver
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler
from pathlib import Path

HOST = 'http://127.0.0.1:63841/v1/reporting'
MARKER = 'parsefood_reporting_public_placeholder'
CHECK_RESULT = {'ok': True, 'read_only': True}
READ_RESULT = {**CHECK_RESULT, 'profile': 'cristina'}


def browserless_request(method, path, body=None, marker=MARKER, origin=None):
    headers = {'Authorization': f'Bearer {marker}', 'Content-Type': 'application/json'}
    if origin:
        headers['Origin'] = origin
    request = urllib.request.Request(HOST + path, data=body, headers=headers, method=method)
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.load(response)


def workload():
    assert browserless_request('GET', '/check') == CHECK_RESULT
    assert browserless_request('POST', '/daily', b'{"dataset":"timeline","through":"2026-12-11"}') == READ_RESULT
    for args in [
        ('GET', '/check?extra=true'),
        ('POST', '/check', b'{}'),
        ('POST', '/daily', b'{"dataset":"food","food_id":1,"profile":"other"}'),
        ('POST', '/daily', b'{"dataset":"foods","profile":"other"}'),
        ('POST', '/daily', b'{"dataset":"timeline","through":"2026-12-11"}', 'wrong'),
        ('GET', '/check', None, MARKER, 'https://example.test'),
    ]:
        try:
            browserless_request(*args)
        except urllib.error.HTTPError as error:
            assert error.code == 403, error.code
        else:
            raise AssertionError('The proxy accepted an unsupported report request')


def main():
    cli, directory, project, proxy, fingerprint = sys.argv[1:]
    directory = Path(directory)
    calls = []

    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            self.report(CHECK_RESULT)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            if body == {'dataset': 'foods'}:
                self.report({**READ_RESULT, 'rows': [{'id': 42, 'name': 'pão'}]})
            else:
                self.report(READ_RESULT)

        def report(self, result):
            assert self.headers['Authorization'] == 'Bearer synthetic-neon-value'
            assert not self.headers.get('Proxy-Authorization')
            calls.append((self.command, self.path))
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(result).encode())

    with socketserver.UnixStreamServer(str(directory / 'relay.sock'), Relay) as relay:
        (directory / 'relay.sock').chmod(0o600)
        thread = threading.Thread(target=relay.serve_forever, daemon=True)
        thread.start()
        launch = [cli, 'agent-vault', 'run', '--socket', str(directory / 'issuer'),
                  '--project-id', project, '--access-bundle', 'fixture-read', '--ttl', '5m',
                  '--proxy', proxy, '--ca-file', str(directory / 'ca.pem'),
                  '--ca-fingerprint', fingerprint, '--no-ca-trust', '--no-skills', '--no-mcp-servers', '--']
        try:
            subprocess.run([*launch, sys.executable, '-B', __file__, 'workload'], check=True, timeout=15)
            if client := os.getenv('RUNVAULT_PARSEFOOD_REPORTING_CLIENT'):
                env = {**os.environ, 'PARSEFOOD_REPORTING_TOKEN': MARKER}
                for args, expected in (
                    (['check'], [CHECK_RESULT]),
                    (['food', '--id', '1'], [READ_RESULT]),
                    (['foods'], [{**READ_RESULT, 'row_count': 1}, {'food_row': {'id': 42, 'name': 'pão'}}]),
                ):
                    result = subprocess.run([*launch, sys.executable, '-I', '-S', '-B', client, *args],
                                            env=env, capture_output=True, check=True, timeout=15)
                    assert b'synthetic-neon-value' not in result.stdout + result.stderr
                    records = [json.loads(line) for line in result.stdout.splitlines() if line.startswith(b'{')]
                    assert records == expected
                    assert calls[-1] == (('GET', '/v1/reporting/check') if args == ['check'] else ('POST', '/v1/reporting/daily'))
                assert len(calls) == 5
            else:
                assert calls == [('GET', '/v1/reporting/check'), ('POST', '/v1/reporting/daily')]
        finally:
            relay.shutdown()
            thread.join()


if __name__ == '__main__':
    workload() if sys.argv[1:] == ['workload'] else main()
