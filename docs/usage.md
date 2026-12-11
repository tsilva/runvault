# Operating Runvault

## Trust and policy

Give each broker a reviewed policy. Start with the [status example](../examples/status-policy.json) for a read-only broker. Replace the sample identities with local identifiers. The top-level project and bundle describe the session grant. The source project, environment, folder and key identify the primary shared Infisical Secret Manager record. Only the trusted supervisor supplies the policy. A workload cannot pick a source or override a destination.

The issuer speaks HTTP over a Unix socket. Use a canonical 0700 directory owned by the configured issuer UID. The server verifies the peer UID and restricts the socket to mode 0600. The socket authorizes its holder to create, inspect and revoke sessions within the registered bundles. Keep it outside workload sandboxes. Processes with the same unrestricted OS identity share this authority.

The data proxy binds an IPv4 loopback address. Protect the local coordinator endpoint against replacement. A process that can take over that port could receive the dstack bearer credential. Use an authenticated, operator-controlled tunnel and verify its ownership before starting a live broker. Do not expose either listener to the network. The proxy cannot enforce general network isolation.

## Existing Infisical CLI login on macOS

This mode lets the trusted broker read registered shared secrets with an
existing CLI login. It needs no separate service login. The account may have
wider rights than the selected keys. Protect the launcher, registration and
CLI binary from untrusted processes. A process with unrestricted access to
the same macOS account is outside this isolation boundary.

Keep the following files together in a private, canonical directory owned by
the issuer. Registration and policy must be regular files with mode 0600.

* `policy.json` contains the [reviewed policy](../examples/status-policy.json).
  Use the route for the service this broker owns.
* `registration.json` includes the installed absolute `broker` path,
  `broker_sha256`, `policy_sha256`, a `login` object with absolute
  `executable`, `sha256`, `home` and optional CLI `profile`, and an `ssh`
  object with the managed public host `alias` and absolute master socket
  `control` for dstack routes. SHA-256 values are lowercase hexadecimal. Review these pins
  independently and pin the registration digest in the host service manager.

Run `runvault agent-vault verify-registration --registration PATH --registration-sha256 HEX`
for an offline check. Use `init-ca` with the same options once to create a
dedicated private CA in the login Keychain and write only the public
`ca.pem` beside the registration. This leaves system trust unchanged.
Start `proxy` with those same options as a protected per-user service. Its
control socket is `issuer.sock`. Pin the public CA, launcher, policy,
registration and CLI in the workload runtime. A restarted broker invalidates
outstanding sessions and reuses the same CA. A missing CA or a hash mismatch
requires operator review.

For each source lookup, Runvault uses a private pipe to the pinned CLI.
It passes exactly one key, project, environment and folder. It disables
imports, recursion, personal overrides and reference expansion. Only the
home directory and a system search path are inherited. A rejected login,
failed command, changed executable or malformed output fails closed.
The in-memory cache is shared across sessions for up to 30 seconds.

For this mode, the loopback address in the status URL identifies the
coordinator on the remote host. The broker sends a single HTTP request over
an OpenSSH stdio channel through the existing managed master. No local
coordinator listener is used. Configure an SSH alias that refuses independent
authentication when its master is down. The read-only broker allows only its fixed status endpoint. The admission broker separately validates coordinator operations.

## Google Sheets read access

Use the `google-sheets-read` route with `spreadsheet_id`, `service_account`, and
the public `placeholder` used by the client. Omit `ssh` and `scheduling` from
the macOS registration. Set `source` to the reviewed Infisical record for the
Google impersonation grant, and pin the registration and a dedicated public CA
the same way as other local routes.

The registered Secret Manager record must hold an `authorized_user` source
inside an `impersonated_service_account` configuration with an empty delegation
chain and the exact registered Google IAM target. Runvault refreshes the source
via the fixed Google OAuth endpoint, then asks IAM for a 15-minute
`spreadsheets.readonly` token. It keeps the token in memory and renews on demand,
starting five minutes before expiry. The OAuth and IAM endpoints are private
broker operations. [Google IAM token reference](https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateAccessToken)

The proxy allows authenticated GET requests to the registered workbook's
metadata and `values:batchGet` endpoints. Metadata requests must select the
spreadsheet ID or the ID and sheet grid properties. Batch reads require explicit
sheet-qualified A1 ranges and accept the supported Sheets render options.
[Google Sheets batch-read reference](https://developers.google.com/workspace/sheets/api/reference/rest/v4/spreadsheets.values/batchGet)

Set the Runbox provider to `runvault` and pin the broker executable, issuer
socket and CA in its machine runtime. For online readiness, use a workbook
identity probe with `fields=spreadsheetId&includeGridData=false`. The client
supplies the public placeholder and receives a process-local proxy session.

## GradLab shared scheduling

The macOS scheduling registration sets the route kind to `dstack-admission`
and includes a `scheduling` object. The status reader remains separate.
The primary source is `DSTACK_B3_TOKEN`. Use a fixed coordinator, project,
fleet and repository. Bind the account ID, three distinct R2 parent key
IDs and the corresponding access and secret key references to the same
Infisical project, environment and folder. The registration contains
references and hashes only. See [the configuration](../src/admission.rs)
and [bucket constraints](../src/r2.rs) for the accepted fields.

| Session | Authority |
| --- | --- |
| Operator | Plan against the existing fleet, submit a bounded shared task, manage its temporary secret references and sign S3 requests for the registered buckets. Restrict this session to the trusted operator. |
| Worker issuer | Mint separate 24-hour control, evaluation and models credentials for a validated run. The control grant includes the attempt's goal index and run journal prefixes. |
| Observer issuer | Mint read-only credentials for exactly the run's writer lease and the attempt's terminal receipt for up to 24 hours. |
| Allocation reader | Use the separate status policy to read a GradLab allocation in the selected project. |

Use distinct names and UUIDs for the issuer and observer bundles. Register
only reviewed hashes of the network MLflow settings required by the fleet.
The operator uses virtual S3 destinations on loopback ports 19401 through
19403 in control, evaluation and models order. They are proxy destinations,
not listeners. The broker signs upstream requests with AWS Signature V4.
The operator can access whole registered buckets within the parent keys'
permissions. Only the delegated grants have run-specific scope.

The two issuer bundles accept the account-specific Cloudflare temporary
credential request shape on the authenticated proxy. Runvault validates
the requested actions, paths, role and expiry and [signs the JWT locally](https://developers.cloudflare.com/r2/api/s3/temporary-credentials/).
No Cloudflare management token is needed. The supervisor receives the
temporary credentials over a private pipe and encrypted dstack secret
handoff. It talks directly to R2. Never save the grant or log the response.
Revoking a Runvault session prevents new requests. A previously issued R2
grant remains valid until its own expiry. Remove coordinator copies after
the allocation releases.

Run `cargo test --locked --test scheduling --test sigv4` for synthetic
issuer and signing checks. To exercise the GradLab adapter too, set
`GRADLAB_FIXTURE_SRC` to an absolute GradLab source directory containing
the `gradlab` package and `GRADLAB_FIXTURE_PYTHON` to its Python executable.
The admission tests use a [synthetic dstack apply request](../tests/fixtures/shared-apply.json).
A live readiness check must use approved read-only probes. A successful
probe alone does not establish that the coordinator accepted a task.

## Private stdin bootstrap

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

Reload policy and key material by replacing the broker through the trusted supervisor. A restart invalidates all leases. An access-token bootstrap stops allowing new reads at its local deadline. Machine login refreshes on demand. A cached secret can remain usable for up to 30 seconds after a source change. An upstream rejection does not trigger a replay. A persistent CA allows the broker to refresh its TLS leaf on demand. Ephemeral test brokers need a restart before the one-day leaf expires. Provide an external audit sink for the broker's stderr. It reports session IDs, creation, revocation, request outcomes and denial codes. Logs are local and have no built-in tamper protection.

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
* The private control socket supports session creation, revocation by ID, bearer self-revocation and masked inventory for active sessions, registered bundles and services. Inventory lacks cloud search and pagination.
* The loopback proxy supports `GET /_agent-vault/ca`, authenticated HTTP absolute-form requests for registered dstack and storage routes and HTTP/1.1 CONNECT for allowed TLS origins. Service discovery uses GET or HEAD on `/api/v1/agent-vault/session/services`. A bearer can revoke its own session through the same authenticated tunnel.
* The dstack status policy accepts only a single `run_name` in the GradLab identifier format. It grants status reads across matching allocations in that project. It does not bind the session to one admitted allocation. HTTPS read policies use `{"kind":"https-read","host":"api.example.org","path":"/v1/status"}` and allow only GET and HEAD with no query string. Use trusted JSON endpoints that do not echo authorization data.
* Known unsupported management operations, including credential publication by PATCH, return HTTP 501 with `not implemented`. Unsupported commands and flags use the same message on stderr and exit 1. Unknown API paths return 404 on the API surface. Wrong-session and wrong-route requests are denied.
* General SSH access, arbitrary tunnels, general-purpose signing, OAuth renewal, workload-selected login profiles and additional secret stores are outside this implementation. Runvault has no automatic fallback to another credential source.
