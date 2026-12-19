<p align="center">
  <img src="logo.png" alt="Runvault" width="192" />
  <br />
  <!-- repo-tagline:start -->
  <strong>🔐 Give agents scoped access without sharing service keys 🔑</strong>
  <!-- repo-tagline:end -->
</p>

<p align="center">
  <a href="https://github.com/tsilva/runvault/blob/main/README.md#try-it-locally"><img src="https://img.shields.io/badge/Python%20%28tests%29-3.11%2B-blue" alt="Python (tests) 3.11+" /></a>
</p>

# Runvault

Runvault is a local Rust proxy for operators who run agents and automation. A trusted launcher requests a short-lived session. The proxy checks each request against a fixed policy and authenticates matching requests without exposing long-lived service keys.

The first use case is checking a GradLab allocation. A client can ask for the status of a specific dstack run. The proxy rejects a request to stop the run, change the project or add a second operation. It returns only the project, run name and status.

## Try it locally

Use a Unix host with a recent stable Rust toolchain, Cargo and Python 3.11 or newer. The test starts a temporary local origin and broker. All credentials are synthetic. Cargo needs network access to fetch dependencies on the first run.

```sh
git clone https://github.com/tsilva/runvault.git
cd runvault
cargo test --locked
```

Look for `actual_cli_proxy_and_tls ... ok`. The test uses the compiled CLI, opens an authenticated TLS tunnel for service discovery, verifies credential injection against a loopback origin, and confirms that a revoked session is rejected. A separate test checks machine login and scoped secret reads against a local imitation of Infisical Secret Manager.

To build and inspect the CLI, run the following commands.

```sh
cargo build --release --locked
./target/release/runvault --help
```

## Scope

Runvault supports selected Agent Vault CLI and HTTP operations. It handles dstack allocation status and exact-path HTTPS JSON reads. A separate [GradLab scheduling policy](docs/usage.md#gradlab-shared-scheduling) admits bounded shared workers and issues temporary Cloudflare R2 credentials. Workers and observers can then use R2 directly. The trusted broker reads the parent keys from Infisical Secret Manager and caches them in memory for up to 30 seconds.

Runvault assumes a trusted host. Any process able to use the issuer socket can request the configured grant. Isolate that socket from untrusted workloads. The proxy alone cannot stop a process with unrestricted network access from contacting other services.

See the [operator guide](docs/usage.md) for bootstrap, policy, trust boundaries and compatibility limits. The [example policy](examples/status-policy.json) contains synthetic identifiers and no credentials.
