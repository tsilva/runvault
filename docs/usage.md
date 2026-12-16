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

## Isolated local PostgreSQL relay

The `local-database` route forwards to the existing Development PostgreSQL
relay at a fixed `127.0.0.1` endpoint. The relay continues to check the database,
login, connection sequence, idle timeout, and application permissions.
Runvault accepts the public database placeholder and binds the application's
owner nonce to the current lease before forwarding the three POST operations
`/v1/db/open`, `/v1/db/query`, and `/v1/db/close`.

Use the owning project's Development `/agents/database` source with the
`LOCAL_POSTGRES_DSN` key. Keep the existing relay startup and shutdown
under its approved launcher. The broker supplies the DSN only to the loopback
relay and does not retry database operations. Use a read-only identity and
permissions probe to verify the route, and leave the established application
profile in place until its other required services have passed verification.

If the same Development profile also uses Clerk, add the optional `clerk`
scope to the route. It selects the application's existing Clerk relay and
the owning project's Development `CLERK_SECRET_KEY`. Runvault validates
the Clerk host and request, then passes the private key only to the loopback
relay. The relay verifies the configured Clerk instance fingerprint and
restricts the responses. Pin a separate authority for the Clerk relay and
verify its JWKS through the existing SDK before retiring a combined grant.

For local storage controls, add `storage` with the application
(`paper-clean` or `reshoot`), its loopback relay endpoint and the owning
project's Development `/agents/storage` source for `LOCAL_STORAGE_RELAY_TOKEN`.
PaperClean uses metadata requests and capability signing. Reshoot also
supports direct object reads, writes and deletes through the broker.
Runvault streams those object bodies and enforces the relay's size limit.
The relay handles signed browser transfers directly.

Reshoot can add the `reshoot_agentbridge` scope to the same lease.
It preserves the existing loopback model, chat, image, and key-status
routes. The AgentBridge daemon retains its own upstream credential and
the application still receives a public placeholder.

## Sandbox Tinker

The `tinker` route uses the owning project's Production
`TINKER_API_KEY` from the root secret folder. The client supplies its
reviewed public placeholder. The broker injects the key only on the
reviewed Tinker SDK endpoints and preserves protobuf encoding and
idempotency headers. It does not retry SDK requests.

Use the pinned SDK's capability check before switching a profile. This
check uses the REST client and does not create a training or sampling
session. Preserve the adapter's existing execution and budget checks.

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

## Price tracker workbook

The `price-sheets` route binds one workbook and its Sheets impersonation
source. Read and write profiles use distinct scopes and ten-minute leases.
Both permit the workbook identity and tab metadata reads. The write
profile also admits the exact `batchUpdate` path and supported operation
types. Its pinned Runbox validator checks requests against a fresh tab
inventory and protects manual tabs.

The online probes use the workbook identity request for both profiles.
Exercise the write validator with synthetic workbook data when changing
the transport.

## Watchlist workbook

The `watchlist-sheets` route binds one workbook and its Sheets impersonation
source. Register separate read and write policies with ten-minute leases
and distinct placeholders. Both policies permit the workbook identity,
the reviewed metadata projection, and bounded batch reads of the five
Watchlist tabs. The write policy also permits the Sheets batch operations
used by the setup and refresh planners.

Keep the Watchlist validator and its input files pinned in the Runbox
command sandbox. The validator rebuilds the planned changes from a fresh
workbook snapshot and checks the proposed batch before it can reach
Runvault. Use the workbook identity for both online checks and exercise
planner writes using synthetic data.

## TubeScribe OpenRouter

The `tubescribe-openrouter` route preserves key identity, the current
JSON MAI transcription format, the legacy Nemotron multipart format,
and TubeScribe's non-streaming text and vision model. The registered
source is the workload's dedicated Production `/openrouter` key. The
proxy forwards the provider generation ID so the client can keep its
existing receipts and ambiguous-result handling.

Use the key identity endpoint for live readiness. Run model and audio
requests against a synthetic upstream for migration verification.

## TubeScribe Apify media

The `tubescribe-apify` route uses TubeScribe's dedicated Production
`/apify` key. It admits the reviewed media actor, build, and run
parameters. For recovery and output discovery, the broker limits access
to input and dataset identifiers returned by the reviewed actor within
the current lease. A resume requires a matching timed-out run
observation. [Run Actor](https://docs.apify.com/api/v2/actors-runs-post),
[Get Actor run](https://docs.apify.com/api/v2/actor-run-get),
[Resurrect Actor run](https://docs.apify.com/api/v2/actor-run-resurrect-post)

Verify starts, resumes and lost-acknowledgement recovery through a
synthetic service. The hosted cutover preserves existing admitted jobs.

## TubeScribe hosted workload authentication

TubeScribe Production includes Runvault in the web and Workflow functions.
The approved delivery workflow supplies the OpenRouter and Apify keys as
sensitive runtime variables from TubeScribe's Infisical project. The launcher
passes one provider key over standard input as a `provisioned` credential.
That bootstrap is limited to the two fixed TubeScribe policies.

The portable broker accepts the `oidc` authentication kind for the two
TubeScribe routes. The trusted launcher supplies the pinned route policy,
`identity_id`, and the workload `assertion` over standard input. Runvault
exchanges the assertion with Infisical and reads only the policy's registered
provider key. The provider client receives a local lease, a public CA and
its placeholder.
[Infisical OIDC login](https://infisical.com/docs/api-reference/endpoints/oidc-auth/login)

Use separate Infisical identities for the model and media secrets. Constrain
each identity to the approved Production workload claims and its single
secret. Verify each provider with its read-only probe before switching the
hosted workflow. Keep existing sessions available until their jobs finish.

## AIPit development storage

The local AgentBridge route can also serve the AIPit Development share
snapshot client at its reviewed loopback storage address. Configure
`storage` with that address, the Development account and object prefix,
and the two existing R2 credential references. Runvault signs only the
empty bucket metadata check, the exact share-object read, and a
create-only JSON write under that prefix in `aipit-development`. The app
uses the scoped proxy and its public storage placeholder. Signing
credentials and the bucket metadata response stay inside the broker.

Use the existing storage check to verify the live metadata request.
Exercise missing objects, immutable writes and prefix boundaries with a
synthetic R2 upstream.

## Shared Waxon MCP

The `waxon-mcp` route uses the dedicated `WAXON_MCP_TOKEN` from the owning
Waxon project's Development `/agents/mcp` folder. Register only the
stateless HTTPS endpoint at `waxon.tsilva.eu/api/mcp` and preserve the
one-hour lease. Runbox supplies the public placeholder and continues to
validate the tool schemas inside the existing sandbox. Runvault admits
initialization, tool discovery, and the reviewed `search_questions`,
`check_questions`, and `add_questions` calls.

Run the installed client's initialization and tool discovery for online
readiness. Use a synthetic Waxon server to verify tool calls or writes.

## Shared Sentry MCP

Use a `sentry-mcp` route with the reviewed public `placeholder` and the
dedicated Sentry User Auth Token source in Infisical Secret Manager. The
broker supplies the token through Sentry's `Sentry-Bearer` scheme at its fixed
HTTPS MCP endpoint. It reads no other keys and rejects redirects.

Use the approved Runbox Sentry MCP profile. Its offline catalog and call
validation keep the reviewed 17 tools and issue-status restrictions. Runvault
also checks the tool, region and write fields before any upstream call. It binds
upstream MCP session identifiers to the finite local lease. Verify discovery
with the profile's online check and confirm access with a scoped issue search.

## Google Analytics reporting

Use a `google-analytics-read` route with exact nine-digit `property_ids`, the
Google `service_account`, a `realtime` flag, and the client's public
`placeholder`. Register historical and realtime property sets separately.
The policy omits the Secret Manager `source`. Use `google_login` in the
registration in place of `login` to pin the existing Google Cloud CLI,
its SHA-256, canonical home, authorized account, and service account project.

The broker uses that login to mint a 15-minute `analytics.readonly` token for
the registered service account. It renews on demand, starting five minutes
before expiry, and keeps the token in memory. Workloads receive only a scoped
Runvault session. Pin the broker, Google Cloud executable, registration,
policy, and dedicated CA in the Runbox runtime.

The proxy accepts JSON POST bodies up to 128 KiB at the exact registered
`runReport` or `runRealtimeReport` paths. Historical reports accept up to
10,000 rows. Realtime accepts one active-users aggregate filtered by up to
16 numeric stream IDs, with the reviewed Portugal exclusion as an option.
Reads use TLS and reject upstream redirects. Verify both report types with
bounded probes through the sandboxed reporting client.

## RepoMan GitHub inventory

Use a `github-inventory` policy for the approved App ID, installation ID,
owner, public signing-key fingerprint, and read permissions. Its source is
the existing GitHub App key in Infisical Secret Manager. The local broker
uses a pinned Infisical login to read the key and sign a short-lived JWT in
memory. It checks the installation and mints a one-hour read-only installation
token on demand. RepoMan receives a public placeholder and a short local
Runvault session.

Keep the query allowlist tied to the exact RepoMan binary. Export the maintained
`GitHubVault.queries` set from its reviewed Swift source when preparing the
policy. For each query, store its UTF-8 SHA-256 digest and required and optional
variable names. The broker enforces the registered owner scope, the reviewed REST
metadata endpoints, and the registered GraphQL reads. Git transport and the
separate Vercel broker keep their own access routes.

## Public GitHub repository collection

Use a `github-public-repos` policy with the approved GitHub owner and a
lease of up to ten minutes. The route has no credential source. It accepts
only the reviewed repository-list query for that owner and forwards it to
GitHub without authentication. A response must contain at most 100 public
repositories owned by that account.

The CV collector uses its existing Runbox sandbox for the read-only
`github-check` and the snapshot-writing `github-collect` profiles. Both
profiles use the read-only query for their online checks.

## RepoMan Vercel inventory

Use a `vercel-inventory` route with the reviewed `user_id`, `username`,
`production_team_id`, public `placeholder`, and
`max_token_lifetime_seconds`. This policy has no Secret Manager source.
The `vercel_login` registration pins the native Vercel CLI executable and
SHA-256, canonical login directory and home, and an empty private workspace.

The broker makes the fixed GET requests through the pinned CLI. The CLI
continues to own the native OAuth login and renewal. The broker checks
the stored account identity and expiry while keeping credentials out of
the workload. It allows identity, teams, projects, assigned domains, and
the reviewed production-deployment lookup. Scoped reads require the team
to have been resolved in the same Runvault session. Production detail
requires a READY, alias-assigned target observed in that team's project
list. Responses retain metadata needed by the inventory and exclude
environment values and unrelated fields.

Keep the approved Runbox HTTP guard and pinned RepoMan reader. Use its
existing command link. Verify the account probe, project and domain
inventory, and production deployment detail before switching callers.

## ScummBench W&B

The `scummbench-wandb` policy brokers POST requests to `api.wandb.ai` using
the owning Infisical project's `WANDB_API_KEY` from `prod/wandb`. The worker
uses the existing Basic Auth placeholder and a 30-minute Runbox lease.
Only the fixed viewer query, the ScummBench run mutation, and scalar
history, summary, and completion posts for the configured projects are
allowed. Runvault rejects other GraphQL operations and upload destinations.

Verify the existing worker with its `--check` argument. It reads the viewer
identity without starting a benchmark or publishing metrics.

## Shared W&B API

Use `wandb-api` for the established personal W&B profile. Register the
existing `WANDB_API_KEY` source and keep the SDK's Basic Auth user `api`
and public `placeholder`. The broker pins `api.wandb.ai`, preserves normal
API verbs, and refuses redirects to other hosts. Request and response bodies
are bounded at 64 MiB. Verify the SDK viewer and project queries with the
reviewed profile. Keep unattended workers on their scoped profiles.

## Gmail user OAuth

The `gmail-read` route uses the existing pair of Infisical OAuth client and
refresh records. It verifies the client, the scope returned by Google, and
the approved mailbox before caching a finite access token in broker memory.
Runbox supplies a placeholder and a process-local CA to the Gmail SDK.

The identity profile allows only the `emailAddress` field from `getProfile`.
The read-only mailbox profile also accepts the existing attachment search,
message reads, and attachment downloads. Use the existing `gmail-check`
command to verify the identity without opening, downloading, or sending mail.

## Parsefood OpenRouter

Separate `open-router-json` policies serve the metadata reader and the
native and Python corpus clients. Both use the owning Infisical project's
inference key and a 30-minute lease. The read policy allows only
`GET /api/v1/key`. The corpus policy also accepts non-streaming JSON
requests to `POST /api/v1/chat/completions` and preserves the reviewed
OpenRouter metadata header. Runbox keeps the original command and sandbox
rules. The provider credential stays inside the broker.

Use the native `openrouter-vault check` command through its `read` profile
or the existing online probes for the corpus profiles. All five checks
request key metadata only.

## AgentBridge OpenRouter gateway

Use `open-router-json` with `chat: true` and `agentbridge: true` for the
reviewed daemon and companion. Register the owning Infisical project's
scoped OpenRouter inference credential. The fixed host policy covers the key,
credits, model and endpoint metadata, chat, embeddings, images, and decisions.
It also streams authorized chat responses and preserves the gateway's provider
title and referer headers. The broker supplies the credential and refuses
upstream redirects.

Keep the existing eight-hour lease, daemon renewal window, and connection
limit in the Runbox profile. Verify the gateway against a synthetic provider
before running the configured live key-metadata probe.

## Waldofinder OpenRouter

Use `open-router-json` with `chat: true` and `waldofinder: true` for the
reviewed Waldofinder client. Keep its thirty-minute lease and the existing
OpenRouter inference scope. The broker supplies the credential for key
metadata, chat and Gemini Decision 1. The two public model catalog reads
use the same verified connection without sending a provider credential.

Verify the client's image payloads against a synthetic provider. Use only
the configured key metadata probe for live readiness.

## Google Health read access

The `google-health-read` route uses the existing authorization and application
records in the owning Infisical project. The broker pins the OAuth client,
profile and Health user ID. It verifies the Google account and Health identity
after renewal and keeps the temporary bearer in memory.

The broker accepts the identity request and the reviewed reconcile and daily
rollup operations for supported metrics. Dates, data-source family and
pagination are checked before forwarding. Use the identity request for
live verification and exercise metric retrieval with synthetic records.
[Google Health REST reference](https://developers.google.com/health/reference/rest)

## Neon migration audits

Use `neon-migration-audit` with the production ledger's exact Neon `host`,
`database`, `auditor`, public `placeholder`, and the reviewed client's
`query_sha256`. Bind the Production `/agents/migration-audit` folder's
`DATABASE_URL` to that dedicated auditor role. Existing dedicated
`NEON_MIGRATION_AUDIT_DSN` registrations remain supported. The broker
accepts the fixed, parameter-free ledger
and permission check on `POST /sql`. It verifies the returned role, database,
read-only transaction setting, and permission flags before returning the
ledger to the app's checker. Keep the existing ten-minute lease and command
sandbox.

## Parsefood reporting

Use the `parsefood-reporting` route with a virtual loopback `endpoint`, a private
Unix `relay_socket` path, and the client's public `placeholder`. Omit `ssh` and
`scheduling` from the macOS registration. Set `source` to the registered
Parsefood `DATABASE_URL` record and cap sessions at 600 seconds. The client
continues to use the loopback HTTP address through the proxy.

The broker accepts only `GET /v1/reporting/check` and the bounded JSON forms of
`POST /v1/reporting/daily` for daily totals, pending items, timeline days, one
catalog entry, and the active food index. The index request accepts only
`{"dataset":"foods"}` and returns canonical names and IDs for the registered
profile. The broker forwards the credential only to the same user's private
Unix socket. Pin the reporting relay and its database policy in the launcher.
The relay owns the exact database destination, profile, TLS verification, and
fixed read-only queries. The launcher can start it for the duration of a request.

## Sentry issue readers

Use `sentry-issues-read` with the reviewed `organization`, `project_slug`,
and client `placeholder` for the standalone Sentry issue reader. Register
the existing Infisical credential for that project. The broker permits GET
for the project metadata and issue collection at `sentry.io`, checks the
project identity, and accepts only the reader's issue query parameters.
The configured metadata check and a bounded issue query verify live access.

## Local AgentBridge clients

The `agentbridge-local` route pins the local AgentBridge port, the public
bearer placeholder, and an exact list of methods, paths, and query strings.
Runvault forwards the placeholder to the existing bridge without reading a
service credential. It streams the response to the client. A client that
uses CONNECT for local HTTP still goes through the same HTTP route checks.
Model endpoint discovery supports the two reviewed OpenRouter GET templates
`/api/v1/openrouter/models/{segment}/{segment}/endpoints` and
`/api/v1/openrouter/images/models/{segment}/{segment}/endpoints` on
`localhost`, with exactly two model identifier segments and no query.

Set `keyless: true` and omit `placeholder` for a keyless client. This mode
permits GET `/api/v1/models` and POST `/api/v1/chat/completions` on the pinned
loopback endpoint. The proxy rejects incoming authorization headers and
forwards each accepted request without a provider credential.

Keep read and app profiles separate when the existing authorization
differs. Check the live model catalog and exercise streaming with a
synthetic completion when validating a client cutover.

## Scoped R2 publishing

The `r2-publisher` policy maps each approved loopback S3 endpoint to one
bucket, one public access-key placeholder, one private signing socket, and
the bucket's existing Infisical access-key and secret-key references. The
publisher sends a normal signed S3 request with placeholders. Runvault
validates its session and selects the matching bucket's signer.

Runbox starts the existing scoped signer for each bucket under the profile's
service lock. The signer validates the configured key prefix and multipart
operations before signing for R2. Runvault sends signing credentials only
over an owner-only Unix socket and streams the signer response to the client.
The `r2-publish` online probe performs only the configured bucket HEAD
requests. Verify multipart changes with a synthetic signed upload and
readback.

## ScummWEB publishing

Use a separate `scummweb-publisher` registration for `artwork` and `games`.
Each registration pins the public placeholder, the private signer socket,
and the fingerprint from the existing signing policy. Its source is the
approved ScummWEB Development `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`
pair. Runvault matches that pair to the pinned fingerprint before sending
it over the private socket. Runbox starts each signer under the existing
service lock and supplies the selected plan. Use the profiles' online checks
for HEAD-only verification of the known R2 objects.

## GradLab playback catalog

Use the `gradlab-catalog` route with the reviewed Cloudflare account and the
`control-private` bucket registration. The local broker signs only GET and
HEAD requests for the playback catalog, Run manifests, recipe documents, and
Checkpoint Monitoring state. It has no coordinator, worker issuer, bucket
listing, or object mutation operations. The trusted broker reads the existing
control-bucket signing references and the client receives only a scoped lease.

Keep the playback client on its reviewed external Runbox profile. Verify the
profile's manifest HEAD probe and read one known manifest through the catalog
socket before making it the default catalog executor.

## GradLab Hugging Face CLI

Use the `gradlab-hub` route with the reviewed Hub namespace and public
placeholder. Register the existing GradLab `HF_TOKEN` source. The broker owns
the bearer token and permits identity, model and dataset file listing, and
the ordinary Hub API calls used by the guarded small-file CLI. The broker
rejects redirects, transfers through other hosts, LFS and Xet endpoints.

A guarded publisher that uploads large files can opt in with a separate
`gradlab-hub` profile and `publication` policy. Set `repository` to the exact
repository name under the route's `owner`, `repo_type` to `model`, `dataset`, or
`space`, and `objects` to the approved Git LFS objects, each with its SHA-256
`oid` and byte `size`. An optional `collection` permits reading that exact
collection. The publisher still verifies its expected parent and complete file
inventory.

Runvault accepts signed storage URLs issued by the Hub for those objects and
binds them to the session that requested them. It permits PUT requests only to
the fixed Hub LFS storage host and keeps the Hub credential on the Hub
origin. Verify the approved publisher with its read-only preflight and exercise
large-file uploads against synthetic Hub and storage endpoints.

For a prepared regular-file commit on `main`, set `regular_files` with
`expected_parent`, the exact commit `summary`, and `files` keyed by path.
Each file pins its byte `size`, full `sha256`, and `sample_sha256` for the
first 512 bytes sent by the Hub SDK. The broker checks every preupload and
commit against the approved inventory. Set `collection_change` to append
the exact repository to the configured existing public collection. Optional
`note` pins the appended note, and `first` permits moving that exact Space
to the front after the Hub identifies its item in the same lease.

For a Hub identity check, use `hugging-face-identity` with the expected
`owner`, the client `placeholder` and the existing scoped `HF_TOKEN` source.
The broker permits `GET https://huggingface.co/api/whoami-v2` without a query
string. It verifies the returned account and sends only the account name to
the client. Keep uploader and transfer configuration in their own profiles.

## Hugging Face repository reads

Use `hugging-face-read` for the existing personal Hub read grant. The policy
pins the `owner`, `token_name`, public `placeholder`, and registered
`HF_TOKEN` source. The broker admits GET and HEAD on `huggingface.co`,
supports ranged file reads and same-origin redirects, and checks the account
and exact repository-read permissions on identity requests. Use a separate
reviewed profile for transfers through other hosts.

For file downloads register a separate `hugging-face-read` broker with
`pinned_downloads: true`, a dedicated issuer, proxy and CA. This narrows
access to GET identity, owner-scoped model and dataset metadata for an exact
40-character commit, and raw or resolved files under that commit. The
broker accepts one signed Hub storage redirect for a resolved file after
checking the revision, linked digest and size. It sends a new request to
the US Hub Xet bridge on `us.aws.cdn.hf.co` without Hub credentials. It
rejects other storage hosts, further redirects and ranges. Signed URLs
stay inside the broker. Use a digest-verifying client and a bounded lease.
Existing read and write policies retain their same-origin behavior.

Use `hugging-face-write` for the established personal writer. It preserves
the same origin and streams Hub request bodies. Before a write, Runvault
checks the account, token name and exact personal repository permissions.
Verify writes against a synthetic Hub and use the read-only identity probe
for the registered live credential. Use a scoped publisher for transfers
that need signed URLs on additional hosts.

## Hugging Face dataset publishing

Use `hugging-face-publisher` for a reviewed dataset gateway. The policy pins
the logical loopback `endpoint`, private Unix `socket`, Hub `owner`, client
`placeholder`, and existing scoped `HF_TOKEN` source. The gateway still
selects one dataset per command and validates repository creation, commit
contents, and single and multipart LFS transfers. Enable
`replace_dataset_shards` only for a gateway that verifies the observed
parent commit and restricts deletions to replaced generated shards.

Set `benchmark_dataset` to the exact dataset name for a benchmark gateway.
Runvault limits metadata, LFS, commit and version-tag requests to that dataset.
The gateway checks the approved publication plan, including file hashes and
the parent commit, then accepts one commit and one version tag for that commit.
Keep the account identity and public parent probes available separately. A
future upload needs its own approved stage, plan and digest.

Run the gateway on the private socket with the same SDK-facing endpoint.
Runvault forwards credentials only over that socket. The SDK keeps its
public marker, and the gateway rewrites LFS destinations to local handles.
Keep the approved sandbox, service lock, storage-host list, and session
lifetime. Verify writes and LFS handoffs with a synthetic upstream. The live
probe uses the gateway's account-only mode and returns only account identity.

## Cloudflare deployment relay

Use separate `cloudflare-relay` policies for the dedicated Cloudflare account
and Worker. The read policy verifies token status, subscription plan metadata,
and the names and types of the Worker's stored bindings. Register the existing
`CLOUDFLARE_API_TOKEN` source for the account.

The deployment policy also accepts the existing deployer's code upload with
strict binding inheritance, followed by its Worker subdomain settings request.
Runvault checks the expected upload modules and inherited bindings. Operation
approval still applies to live deployments. Use the actual deployer with a
synthetic provider to verify writes and use `--check` or `--dry-run` for live
verification.

## Gmail-to-Obsidian webhook

Use the `gmail-obsidian-webhook` policy with the SHA-256 of the approved Apps
Script deployment path, the existing `WEBHOOK_PROXY_TOKEN` source, and the
client's public placeholder. The broker accepts one JSON POST for `check` or
`flush` and follows Google's response redirect with one credential-free GET.
Only authentication status or import counts return to the client.

Keep the client sandbox and private receipt directory. Verify `flush` against
a synthetic Apps Script response. Live `check` verifies authentication without
accessing Gmail or Drive. A live import needs its own approval.

## GradLab YouTube replay

The `youtube-replay` route pins the channel, OAuth client identity,
two existing Secret Manager records, and a private relay socket. It binds
one channel-verified OAuth leaf to the Runvault lease for the lifetime
of a replay. The existing per-command relay validates the resumable
upload and returns only its local handle to the uploader.

The online probe uses an identity-only relay. Verify resumable upload
behavior against a synthetic provider before enabling the live profile.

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

For long-lived GradLab observation, use a separate `dstack-follow`
registration and lease capped at eight hours. It accepts the project's
`POST /api/runs/list` and GET or HEAD requests for the registered R2 buckets.
This broker has one lease policy. It rejects worker and observer credential
issuance, dstack secret management and admission.

For Modal app protection, a separate `dstack-follow` registration can set
`scheduling.read_scope: modal-protection`. It allows only the control bucket's
Run listing and Run manifest reads. It cannot reach dstack or either other
bucket. Use the complete inventory to protect existing evaluator apps.

A separate `dstack-follow` registration with
`scheduling.read_scope: cloud-backends` accepts only an empty POST to the
registered dstack project's metadata endpoint. It returns backend names
and exposes no coordinator member records, credential fields, or storage.

An admission registration can set `scheduling.dedicated: true` to admit
single-worker image tasks. Use a separate reviewed registration. It requires
the dedicated supervisor command, an attempt-bound credential reference and
manifest URI, and a finite duration below 85,800 seconds. This setting must
be paired with a released GradLab worker image that supports direct R2.

## Private stdin bootstrap

A trusted supervisor starts the following command and provides one bounded JSON object on a private stdin pipe, then closes the pipe. Keep the payload out of shell arguments, environment variables, files, shell history, crash dumps and logs.

```sh
runvault agent-vault proxy --socket /private/issuer/control.sock
```

| JSON field | Meaning |
| --- | --- |
| `policy` | Complete reviewed policy object |
| `authentication` | `kind: universal-auth` with `client_id` and `client_secret`, or `kind: access-token` with `access_token` and remaining `valid_seconds` from 1 through 3600. The TubeScribe routes use [hosted workload authentication](#tubescribe-hosted-workload-authentication). |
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
