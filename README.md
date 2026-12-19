# pqassay

[![self-test](https://github.com/roei10101/pqassay/actions/workflows/self-test.yml/badge.svg?branch=main)](https://github.com/roei10101/pqassay/actions/workflows/self-test.yml?query=branch%3Amain)
[![release](https://img.shields.io/github/v/release/roei10101/pqassay?include_prereleases&sort=semver)](https://github.com/roei10101/pqassay/releases)
[![license](https://img.shields.io/github/license/roei10101/pqassay)](LICENSE)

**A pull request gate that proves a post-quantum migration actually works,
before it is merged.**

pqassay builds the application from the pull request, starts it in an
isolated container, and runs real TLS and SSH handshakes against it with the
implementations your users run: OpenSSL 3.5, 4.1 and 3.0, Go, rustls,
Java 27 and 21, BoringSSL (Chrome's TLS library), OpenSSH 10.2, 9.6 and 8.9,
Dropbear, PuTTY and libssh. The verdict, the reason and, when it can find
one, a fix that it has already tested land in the pull request.

> **Status: beta (v0.1.3).** The checks work and are tested, but the
> configuration format and the report layout may still change before 1.0.
> Everything this page claims is backed by an example in [`examples/`](examples) that the
> self-test runs on every change; anything not listed under
> [What is tested](docs/checks.md#what-is-tested) has not been tested.
> Items marked *(unreleased)* are on `main` and not yet in a tagged
> release.

**Contents:**
[Why](#why) ·
[What a report looks like](#what-a-report-looks-like) ·
[How it works](#how-it-works) ·
[What it checks](#what-it-checks) ·
[Quick start](#quick-start) ·
[Beyond the gate](#beyond-the-gate) ·
[Configuration](#configuration) ·
[Action inputs and outputs](#action-inputs-and-outputs) ·
[Security](#how-it-treats-your-code) ·
[Limits](#limits) ·
[FAQ](#faq) ·
[Documentation](#documentation)

## Why

A migration to `X25519MLKEM768` can pass every unit test and still break in
production, because the bugs are between two TLS stacks, not inside one.
These are the mistakes pqassay is built to catch, each with the example in
this repository that it must fail on:

| What goes wrong | Who it hurts | Example |
| --- | --- | --- |
| The hybrid group is spelled or configured so that no real client negotiates it | everyone: the migration silently does nothing | [`broken-interop`](examples/broken-interop), [`node-https-broken-ecdh-curve`](examples/node-https-broken-ecdh-curve) |
| The classical fallback is dropped | every client that has not migrated yet is locked out | [`broken-no-fallback`](examples/broken-no-fallback) |
| The group order lets clients that support the hybrid end up classical | the migration is skipped for clients that could use it | [`broken-downgrade`](examples/broken-downgrade) |
| The fallback works with OpenSSL but not with other stacks | Go, rustls or BoringSSL (Chrome) clients | [`broken-openssl-only-fallback`](examples/broken-openssl-only-fallback), [`broken-drops-p256`](examples/broken-drops-p256) |
| A NIST-curve hybrid chosen for compliance | only Go clients get post-quantum key exchange | [`broken-nist-hybrid-only`](examples/broken-nist-hybrid-only) |
| An ML-DSA certificate without a classical one | Go and Java clients cannot connect | [`broken-mldsa-only`](examples/broken-mldsa-only) |
| An SSH server derives the wrong hybrid secret, or offers ML-KEM but not `sntrup761x25519` | every client, or OpenSSH 9.x clients stay classical | [`ssh-broken-hybrid-secret`](examples/ssh-broken-hybrid-secret), [`ssh-weak-no-ntru`](examples/ssh-weak-no-ntru) |
| A client exits 0 although the handshake failed | errors are hidden from monitoring | [`client-broken-ignores-errors`](examples/client-broken-ignores-errors) |

Three ways to check a migration, and what each one sees:

| | Searches the code for algorithm names | Scans the deployed host | **pqassay** |
| --- | --- | --- | --- |
| When | before merge | after deployment | **before merge** |
| Sees what is actually negotiated | no | yes, with one client | **yes, with every reference client and server** |
| Clients that have not migrated (fallback) | no | depends on the scanner | **OpenSSL 3.0, Go, rustls, Java 21, BoringSSL without PQC** |
| Application as a client, and SSH | partly | no | **yes, both roles, TLS and SSH** |
| Tells you which line to change | sometimes | no | **yes, and tests the fix first** |

A person or an AI coding agent can write the migration; the gate is the same
([how to gate agent pull requests](docs/ai-agents.md)).

## What a report looks like

An excerpt of a real report, from the self-test run of the
[`broken-no-fallback`](examples/broken-no-fallback) example on
2026-12-18 (a server that offers only `X25519MLKEM768`, checked in
[monitor mode](docs/monitoring.md), hence "endpoint"). Rows are shortened
with `…`; nothing else was changed:

> **Result: ❌ the endpoint does not pass the post-quantum checks.**
>
> | Check | Result | Parameters | What happened |
> | --- | --- | --- | --- |
> | Server: Interoperability with OpenSSL 3.5 (hybrid only) | ✅ Pass | ML-KEM-768 (NIST category 3) | TLS 1.3 handshake completed with X25519MLKEM768. |
> | Server: Classic fallback for a client without PQC (OpenSSL 3.0) | ❌ Fail | - | A client without post-quantum support cannot connect. |
> | Server: No downgrade when both sides support the hybrid group | ✅ Pass | ML-KEM-768 (NIST category 3) | Default OpenSSL 3.5 client negotiated X25519MLKEM768. |
> | … | | | |
> | Server: Go crypto/tls client without PQC (GODEBUG=tlsmlkem=0) | ❌ Fail | - | Cannot connect with a client without post-quantum support. |
> | Server: rustls client without PQC (X25519, P-256, P-384) | ❌ Fail | - | Cannot connect with a client without post-quantum support. |
> | Server: Java 21 LTS client (no PQC) | ❌ Fail | - | Cannot connect with a client without post-quantum support. |
> | Server: BoringSSL client, default settings (as in Chrome) | ✅ Pass | ML-KEM-768 (NIST category 3) | TLS 1.3 with X25519MLKEM768. |
> | … | | | |
>
> **❌ Fail: Server: Classic fallback for a client without PQC (OpenSSL 3.0)**
>
> An OpenSSL 3.0 client, which supports only classical key exchange, could
> not complete a handshake. Clients that have not migrated yet are locked
> out. Keep a classical group (for example X25519) available after
> X25519MLKEM768, e.g. the OpenSSL group list "X25519MLKEM768 / X25519:P-256".

Every failure also gets the reference peer's exact errors, the configuration
lines that look responsible (also marked in the pull request's "Files
changed" view), how the run was tested (peer versions and image digests) and
the command that reproduces it on your machine. When pqassay finds a fix
that makes the run pass, the report adds it as a patch and the pull request
gets it as a one-click suggested change.

## How it works

```mermaid
flowchart LR
    PR["Pull request"] --> B["Build the app image<br/>(PR code is only a<br/>docker build context)"]
    B --> C["Known-answer controls:<br/>every client is checked<br/>against servers with a<br/>known answer"]
    C --> M["Handshakes in an isolated<br/>network: OpenSSL 3.5 / 4.1 / 3.0,<br/>Go, rustls, Java, BoringSSL,<br/>OpenSSH, Dropbear, PuTTY, libssh"]
    M --> V{"Pass?"}
    V -- yes --> R["Report comment,<br/>CBOM, SARIF,<br/>evidence pack"]
    V -- no --> F["Rewrite the responsible<br/>setting, rebuild,<br/>run every check again"]
    F --> R
```

1. **Build.** The application is built from the pull request with its own
   Dockerfile. In the recommended secure mode the workflow and `pqassay.yml`
   come from the base branch, so a pull request cannot switch the gate off.
2. **Control** *(unreleased)*. Before the application is judged, every
   client pqassay uses connects to two reference servers whose answer is
   known. A wrong answer makes the run inconclusive instead of passing or
   failing your code.
3. **Probe.** Reference clients connect to your server (or reference servers
   wait for your client) with and without post-quantum support, with
   different group orders, and with deliberately invalid hybrid key shares.
4. **Explain and fix.** Each failure is explained in plain language. pqassay
   then looks for the setting that causes it, changes it in a copy of the
   code, rebuilds and runs every check again. Only a change that makes the
   run pass, with no check getting worse, is offered. pqassay never commits.

## What it checks

| Role of your application | Checks | Peers |
| --- | --- | --- |
| TLS 1.3 server | hybrid interoperability, classic fallback, no downgrade, key-share preference, rejects invalid hybrid key shares, fresh key exchange on resumption, ClientHello split across TCP segments, ML-DSA certificate fallback, certificate chain *(unreleased)*, optional policy group or CNSA 2.0 profile *(unreleased)*, optional handshake size and time budget, optional reverse proxy in the path, STARTTLS for PostgreSQL *(unreleased)* | OpenSSL 3.5, 4.1 and 3.0, Go, rustls, Java 27 and 21, BoringSSL |
| TLS 1.3 client | interoperability, classic fallback, prefers the hybrid, rejects invalid hybrid key shares, no classical retry after a failed handshake, optional policy group; exit code must match what the server saw | the same, as servers |
| SSH server | `mlkem768x25519-sha256` interoperability, classic fallback, no downgrade, OpenSSH 9.x clients | OpenSSH 10.2, 9.6, 8.9, Go `x/crypto/ssh`, Dropbear 2025/2020, PuTTY 0.83, libssh 0.12/0.11 |
| SSH client | interoperability, classic fallback, prefers post-quantum | OpenSSH 10.2 and 8.9, Go, Dropbear, libssh |
| Known-answer tests (optional) | ML-KEM-512/768/1024 and X25519 against Wycheproof vectors, and the TLS and SSH hybrid combiners, through a small JSON harness | none |

Details, peer versions and the exact pass rules: [docs/checks.md](docs/checks.md).

pqassay does not need to know your language: anything that runs in a Linux
container works. The [support matrix](docs/support-matrix.md) records, for
Go, Python, Node.js, Deno, Bun, .NET, Java, Kotlin/Spring, Rust, PHP, Ruby,
Elixir/Erlang, gRPC, Swift, C/C++, nginx, Apache, HAProxy, Envoy, Caddy,
Traefik, OpenSSH and paramiko, from which version the hybrid is on by
default and which setting usually removes it. Every row has a good and a
broken example among the more than 130 in [`examples/`](examples)
([list](docs/examples.md)).

## Quick start

1. Make sure your server builds with Docker and starts on its own
   ([quick start for nginx](docs/quickstart.md)).
2. Add `pqassay.yml`:

   ```yaml
   version: 0
   server:
     dockerfile: Dockerfile
     context: .
     port: 8443
   ```

3. Try it locally (Docker and Python 3.10+):

   ```sh
   git clone --depth 1 --branch v0.1.3 https://github.com/roei10101/pqassay /tmp/pqassay
   python3 /tmp/pqassay/checks/pqassay.py --config pqassay.yml
   ```

   The exit code is 0 when the checks pass, 1 when they fail and 2 on an
   error, such as a configuration problem or an inconclusive run.

4. Add `.github/workflows/pqassay.yml`. This is secure mode: the workflow and
   `pqassay.yml` come from the base branch, and the pull request's code is
   only used as a `docker build` context, so a pull request cannot switch the
   gate off ([docs/usage.md](docs/usage.md) explains it and the simpler
   `pull_request` mode):

   ```yaml
   name: pqassay
   on: pull_request_target
   permissions:
     contents: read
     pull-requests: write
   jobs:
     pqassay:
       runs-on: ubuntu-24.04
       timeout-minutes: 15
       steps:
         - uses: actions/checkout@v7          # base revision: trusted
           with:
             persist-credentials: false
         - uses: actions/checkout@v7          # pull request: untrusted
           with:
             ref: ${{ github.event.pull_request.head.sha }}
             path: .pqassay-pr
             persist-credentials: false
         - uses: roei10101/pqassay@v0
           with:
             source: .pqassay-pr
   ```

   Every pull request then gets one comment with the result, updated on each
   push. A run takes 2 to 6 minutes, most of it building your image. To
   block merging on a failure, make the `pqassay` job a required status
   check in the branch protection rules. For production, pin the action to
   a commit SHA ([pinning](docs/usage.md#pinning-the-version)).

## Beyond the gate

| | What you get | Turn it on | Docs |
| --- | --- | --- | --- |
| **Verified fixes** | The setting that breaks the run is rewritten (nginx, Apache, HAProxy, Caddy, Envoy, Traefik, `openssl.cnf`, Go, Node, Python, Java, Erlang/Elixir, OpenSSL group lists in C, OpenSSH); a Debian base image too old for the hybrid is upgraded, and *(unreleased)* Node.js, Python `cryptography` pins and rustls's `ring` provider too. A fix is offered only after a full re-run passes | on by default (`suggest-fixes`) | [usage](docs/usage.md#verified-fixes) |
| **What the pull request changed** | The base branch is checked too, and the report says which checks the pull request fixed or broke and how the handshake size changed | `compare-base: "true"` | [usage](docs/usage.md#show-what-the-pull-request-changed) |
| **Code scanning** | Failed and warned checks as alerts on the configuration lines, in the Security tab | `code-scanning: "true"` | [usage](docs/usage.md#code-scanning-sarif) |
| **CBOM** | A CycloneDX 1.7 cryptography bill of materials of what was actually negotiated | always written | [usage](docs/usage.md#cbom) |
| **Evidence pack** | Commit, run, peers, every check and the observed cryptographic inventory, with `SHA256SUMS`; optionally signed with a GitHub artifact attestation *(unreleased)* and verifiable offline | `evidence: "true"`, `sign: "true"` | [usage](docs/usage.md#evidence-pack), [signed evidence](docs/signed-evidence.md) |
| **Compliance report** | The checks mapped to 36 cited requirements of NSA CNSA 2.0, OMB M-26-15, NIST (FIPS 203, SP 800-227, IR 8547), RFC 10024 and RFC 10042, the EU roadmap and the UK NCSC timelines, including what the run does not prove; Markdown, HTML and PDF ([sample](docs/sample-compliance/compliance.md)) | `compliance: all` | [compliance](docs/compliance.md) |
| **Monitoring** | The TLS server checks against a live endpoint on a schedule, with one issue kept open while it fails | `endpoint: example.com` | [monitoring](docs/monitoring.md) |
| **AI coding agents** | An MCP server, so the agent runs the checks before it opens the pull request | `.mcp.json` | [MCP](docs/mcp.md), [agents](docs/ai-agents.md) |

## Configuration

`pqassay.yml` describes how to build and start each part of your
application. One role is enough; all of them can be combined:

```yaml
version: 0
strict: false              # true turns warnings into failures
server:                    # your application as a TLS server
  dockerfile: Dockerfile
  port: 8443
client:                    # your application as a TLS client
  dockerfile: Dockerfile.client
ssh-server:                # your application as an SSH server
  dockerfile: Dockerfile.ssh
  port: 2222
ssh-client:                # your application as an SSH client
  dockerfile: Dockerfile.ssh-client
kat:                       # known-answer test harness
  dockerfile: Dockerfile.kat
```

Every key, including policy groups, budgets, proxies and STARTTLS, is in
[docs/usage.md](docs/usage.md). Unknown or misspelled keys are errors, and a
[JSON schema](schema/pqassay.schema.json) gives completion in editors that
use the YAML language server.

## Action inputs and outputs

<details><summary>Inputs</summary>

| Input | Default | What it does |
| --- | --- | --- |
| `config` | `pqassay.yml` | Path to `pqassay.yml`, relative to the repository root. |
| `source` | | Secure mode: directory with a separate checkout of the pull request's code. |
| `compare-base` | `false` | With `source`: also check the base revision and show what the pull request changed. |
| `comment` | `true` | `true` posts or updates the report comment; `artifact` uploads the result for the fork comment workflow; `false` does neither. |
| `suggest-fixes` | `true` | Look for a fix when checks fail, verify it with a full re-run and offer it. |
| `timeout-minutes` | `12` | Stop with an error report after this long and remove the containers. |
| `endpoint` | | Monitor mode: check a live TLS server (`HOST` or `HOST:PORT`) instead of building an application. |
| `monitor-issue` | `false` | Monitor mode: keep one issue open while the endpoint fails. |
| `evidence` | `false` | Upload the evidence pack as a workflow artifact. |
| `evidence-artifact-name` | `pqassay-evidence` | Name of the evidence artifact. |
| `evidence-retention-days` | `90` | Days to keep the evidence artifact. |
| `compliance` | | Add a compliance report: `cnsa2`, `omb`, `nist`, `ietf`, `eu`, `uk` (comma-separated) or `all`. |
| `compliance-pdf` | `true` | `false` skips the PDF copy of the compliance report. |
| `sign` | `false` | Sign the evidence pack with a GitHub artifact attestation *(unreleased)*. |
| `code-scanning` | `false` | Upload failed and warned checks to GitHub code scanning. |
| `github-token` | `github.token` | Token used only for the comment and the monitoring issue; never given to the application. |

</details>

<details><summary>Outputs</summary>

| Output | What it is |
| --- | --- |
| `result` | `pass`, `fail` or `error` |
| `report-path` | the Markdown report |
| `json-path` | the JSON result ([schema](schema/result.schema.json)) |
| `cbom-path` | the CycloneDX CBOM |
| `sarif-path` | the SARIF 2.1.0 log |
| `evidence-path` | the evidence pack directory |

</details>

The full descriptions are in [action.yml](action.yml).

## How it treats your code

The application runs in a container with no route out of an internal Docker
network, no capabilities, a read-only file system and no secrets. The GitHub
token is only given to the step that posts the comment. Output from the pull
request cannot add Markdown to the comment or run workflow commands. See
[docs/usage.md](docs/usage.md#how-it-runs-your-code) and the
[threat model](docs/threat-model.md); report vulnerabilities as described in
[SECURITY.md](SECURITY.md).

## Limits

- TLS 1.3 only; `X25519MLKEM768` unless a policy group is set. SSH covers key
  exchange only.
- The downgrade checks look at what honest peers negotiate; they do not
  simulate an active attacker.
- ML-DSA is checked for the server's handshake signature, for full chains
  only with `require-signature`, and for client certificates only with
  `client-certificate: required` (server role). The certificate chain check
  *(unreleased)* reads the chain the server sends but does not validate it
  against a root store.
- Known-answer tests run only if the repository provides a harness.

The full list is in [docs/checks.md](docs/checks.md#known-limitations).

## FAQ

**Does it run my code on the runner?** No. The pull request's code is only a
`docker build` context. The built image runs in a container with no network
route out, no capabilities and no secrets.

**Do I need to change my application?** No. It needs a Dockerfile that
starts the server (or runs the client) on its own; see the
[quick start](docs/quickstart.md).

**Which language or server do you support?** Any that runs in a Linux
container. The [support matrix](docs/support-matrix.md) lists the stacks
with tested examples.

**How long does a run take?** 2 to 6 minutes on GitHub's runners, most of
it building your image. The reference peers are prebuilt images pinned by
digest.

**What about pull requests from forks?** Secure mode is designed for them,
because `pull_request_target` runs the base branch's workflow. In the
simpler `pull_request` mode, a separate workflow posts the comment
([forks](docs/usage.md#pull-requests-from-forks-in-simple-mode)). Neither
has been exercised on a real fork pull request yet.

**Can a pull request turn the gate off?** Not in secure mode: the workflow
and `pqassay.yml` come from the base branch.

**Will it ever push to my branch?** No. Fixes are offered as a patch and as
suggested changes that a person applies.

**What if a reference peer itself misbehaves?** The known-answer controls
*(unreleased)* catch it: the run ends as inconclusive (exit code 2) rather
than blaming your code.

## Documentation

- [docs/quickstart.md](docs/quickstart.md): nginx in five minutes
- [docs/usage.md](docs/usage.md): configuration, workflows (secure, simple,
  forks), pinning, outputs, reference images
- [docs/checks.md](docs/checks.md): every check, peer and rule
- [docs/examples.md](docs/examples.md): every example and its expected result
- [docs/support-matrix.md](docs/support-matrix.md): which languages, runtimes
  and servers offer the hybrid by default, from which version, and what
  breaks it
- [docs/monitoring.md](docs/monitoring.md): scheduled checks of a live
  endpoint
- [docs/compliance.md](docs/compliance.md): the compliance report for
  auditors
- [docs/signed-evidence.md](docs/signed-evidence.md): signing the evidence
  pack and verifying it offline, with the trust model
- [docs/ai-agents.md](docs/ai-agents.md) and [docs/mcp.md](docs/mcp.md):
  gating migrations written by AI coding agents
- [docs/threat-model.md](docs/threat-model.md): what pqassay trusts and why
- [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md),
  [SECURITY.md](SECURITY.md)

## License

Apache License 2.0. See [LICENSE](LICENSE).
