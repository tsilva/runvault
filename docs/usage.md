# Operating Runvault

## Trust and policy

Use one reviewed [policy](../examples/status-policy.json) for the pilot. Replace the sample identities with local identifiers. The top-level project and bundle describe the session grant. The source project, environment, folder and key identify the one shared Infisical Secret Manager record. Only the trusted supervisor supplies the policy. A workload cannot pick a source or override a destination.

The issuer speaks HTTP over a Unix socket. Use a canonical 0700 directory owned by the configured issuer UID. The server verifies the peer UID and restricts the socket to mode 0600. The socket authorizes its holder to create, inspect and revoke sessions within the configured bundle. Keep it outside workload sandboxes. Processes with the same unrestricted OS identity share this authority.

The data proxy binds an IPv4 loopback address. Protect the local coordinator endpoint against replacement. A process that can take over that port could receive the dstack bearer credential. Use an authenticated, operator-controlled tunnel and verify its ownership before starting a live broker. Do not expose either listener to the network. The proxy cannot enforce general network isolation.

## Bootstrap

A trusted supervisor starts the following command and provides one bounded JSON object on a private stdin pipe, then closes the pipe. Keep the payload out of shell arguments, environment variables, files, shell history, crash dumps and logs.

```sh
runvault agent-vault proxy --socket /private/issuer/control.sock
```

| JSON field | Meaning |
| --- | --- |
| `policy` | Complete reviewed policy object |
| `authentication` | Either `kind: universal-auth` with `client_id` and `client_secret`, or `kind: access-token` with `access_token` and remaining `valid_seconds` from 1 through 3600 |
| `ca_certificate`, `ca_key` | Optional matching PEM strings from protected storage. Omit both for ephemeral test trust |

Grant the machine identity read access to the intended shared key alone. The [Universal Auth login](https://infisical.com/docs/api-reference/endpoints/universal-auth/login) exchanges its credentials for a temporary token. The [single-secret read](https://infisical.com/docs/api-reference/endpoints/secrets/read) disables imports and expansion. The adapter checks the returned name, path, environment and type. API calls use the fixed HTTPS origin `https://app.infisical.com` with system proxy discovery and redirects disabled. There is no Cloud Agent Vault request in this path.

Reload policy and key material by replacing the broker through the trusted supervisor. A restart invalidates all leases. An access-token bootstrap stops allowing new reads at its local deadline. Machine login refreshes on demand. A cached secret can remain usable for up to 30 seconds after a source change. An upstream rejection does not trigger a replay. Plan a controlled replacement before the one-day TLS leaf expires. Provide an external audit sink for the broker's stderr. It reports session IDs, creation, revocation, request outcomes and denial codes. Logs are local and have no built-in tamper protection.

## Workload launcher

Pin a verified public CA file and its DER SHA-256 fingerprint, formatted as `SHA256:` followed by uppercase colon-separated bytes. Obtain the pin through a trusted channel independent of the public certificate endpoint. The launcher checks the socket's advertised fingerprint and listener address before running a child.

```sh
runvault agent-vault run --socket /private/issuer/control.sock \
  --project-id 11111111-1111-4111-8111-111111111111 \
  --access-bundle allocation-read --ttl 5m --proxy 127.0.0.1:19090 \
  --ca-file /private/issuer/public-ca.pem --ca-fingerprint "$PUBLIC_CA_PIN" \
  --no-ca-trust --no-skills --no-mcp-servers -- your-status-command
```

The child receives a scoped session and matching HTTP and HTTPS proxy settings. Use a launcher that scrubs inherited credentials and restricts command arguments. Runvault revokes leases it creates when the child exits. A borrowed session supplied through `INFISICAL_AGENT_VAULT_SESSION_TOKEN` retains its existing owner. Omit the project, bundle and TTL when borrowing. Clients must honor the proxy even for loopback requests.

## Compatibility

The [compatibility inventory](../compatibility.json) records the upstream baseline and desired scope. The entries marked `runtime` or `trusted` are targets. Current support is narrower.

* The CLI supports `agent-vault run`, `sessions create -o json`, `sessions revoke` and `proxy` with an explicit issuer socket. Send lease JSON only to a protected pipe. The JSON contains a bearer capability.
* The private control socket supports session creation, revocation by ID, bearer self-revocation and masked inventory for active sessions, the configured bundle and its service. Inventory is single-bundle and lacks cloud search and pagination.
* The loopback proxy supports `GET /_agent-vault/ca`, authenticated HTTP absolute-form dstack status requests and HTTP/1.1 CONNECT for allowed TLS origins. Service discovery uses GET or HEAD on `/api/v1/agent-vault/session/services`. A bearer can revoke its own session through the same authenticated tunnel.
* The dstack policy accepts only a single `run_name` in the GradLab identifier format. It grants status reads across matching allocations in that project. It does not bind the session to one admitted allocation. HTTPS read policies use `{"kind":"https-read","host":"api.example.org","path":"/v1/status"}` and allow only GET and HEAD with no query string. Use trusted JSON endpoints that do not echo authorization data.
* Known unsupported management operations, including credential publication by PATCH, return HTTP 501 with `not implemented`. Unsupported commands and flags use the same message on stderr and exit 1. Unknown API paths return 404 on the API surface. Wrong-session and wrong-route requests are denied.
* Remote workers, SSH, arbitrary tunnels, signing, write grants, OAuth renewal, CLI login profiles, additional secret stores and multi-bundle deployments are outside this pilot. Runvault has no automatic fallback to another credential source.

## TubeScribe Production provider routes

TubeScribe bundles Runvault in the Production web and Workflow functions.
Its approved delivery workflow installs the OpenRouter and Apify keys as
sensitive runtime variables sourced from the owning Infisical project.
The launcher passes the selected key to the portable broker over standard
input as a `provisioned` credential. This bootstrap accepts only the fixed
TubeScribe policy for that provider. The provider client receives its
placeholder, a loopback proxy lease, and the public CA.

The OpenRouter route supports the reviewed speech models, non-streaming
chat and key metadata. The Apify route supports the pinned media actor
and constrains returned run and storage access to the scoped lease.
Provider probes read key and actor metadata without starting work.
