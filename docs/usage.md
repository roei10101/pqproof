# Using pqassay

New here? [The quick start](quickstart.md) walks through checking an
nginx server in five minutes.

Add `pqassay.yml` to your repository:

```yaml
version: 0
strict: false              # optional; true turns warnings into failures
# profile: cnsa2           # optional; requires ML-KEM-1024 (docs/checks.md)
server:
  dockerfile: Dockerfile   # builds an image that starts your TLS server
  context: .
  port: 4433               # port the server listens on inside the container
  # require-group: SecP384r1MLKEM1024   # optional policy group (docs/checks.md)
  # require-signature: mldsa87           # optional ML-DSA signature policy
  # client-certificate: required         # optional; mutual TLS (see below)
  # require-signature: mldsa87           # optional ML-DSA signature policy
  # startup-timeout: 120   # optional; seconds to wait for the port (default 30)
  # max-handshake-bytes: 14000   # optional performance budget (docs/checks.md)
  # max-handshake-ms: 50         # optional performance budget (docs/checks.md)
  # starttls: postgres     # optional; postgres or mysql: the server upgrades to TLS inside its protocol
client:                    # optional; the client role
  dockerfile: Dockerfile.client
  context: .
ssh-server:                # optional; the application as an SSH server
  dockerfile: Dockerfile.ssh
  context: .
  port: 2222               # port the SSH server listens on inside the container
ssh-client:                # optional; the application as an SSH client
  dockerfile: Dockerfile.ssh-client
  context: .
kat:                       # optional; known-answer test harness
  dockerfile: Dockerfile.kat
  context: .
upstream:                  # optional; the application behind a reverse proxy
  dockerfile: Dockerfile.app   # (server: is then the proxy)
  port: 9443
  # host: app              # name the proxy uses to reach it (default: app)
  # path: /                # HTTP path requested through the proxy
```

At least one of `server`, `client`, `ssh-server`, `ssh-client` and `kat` is
required. `dockerfile` and `context` default to `Dockerfile` and the directory
of `pqassay.yml`; paths are relative to that directory and must stay inside
the repository.
`startup-timeout` (server roles only, 1 to 600 seconds, default 30) is how
long pqassay waits for the application to accept TCP connections on `port`
after its container starts; raise it for servers that take long to start,
such as a JVM or one that loads data first. The checks themselves start only
once the port accepts connections, so a higher value costs nothing when the
server is quick.
`upstream` (needs `server`) is the application behind a TLS-terminating
reverse proxy; the server role then builds the proxy, the check
`server.proxy-forwarding` sends a request through it, and
`server.proxy-upstream-group` reads which groups the proxy offers the
application; see
[Behind a reverse proxy](checks.md#behind-a-reverse-proxy-optional).
`starttls` (TLS server role only) is for servers that do not speak TLS from
the first byte but upgrade inside their own protocol; see
[STARTTLS servers](checks.md#starttls-servers-optional). It cannot be
combined with `max-handshake-ms` or `client-certificate`, whose probes speak
TLS (and, for mutual TLS, HTTP) from the first byte.
`max-handshake-bytes` and `max-handshake-ms` (TLS server role only) set a
performance budget and turn on the check `server.performance`; see
[Performance budget](checks.md#performance-budget-optional).
Instead of `dockerfile` and `context`, any role can name a prebuilt image
with `image:`; see [Testing a prebuilt image](#testing-a-prebuilt-image).
Unknown or repeated keys are errors, with a suggestion for likely typos, so a
misspelled option never goes unnoticed.

For completion and checking in editors that use the YAML language server
(VS Code, JetBrains, Neovim), start the file with:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/roei10101/pqassay/main/schema/pqassay.schema.json
```

With `client-certificate: required` (server role), pqassay tests a server
that requires client certificates (mutual TLS). It creates throwaway client
CAs for each run and starts the server with them:

| Variable | Value |
| --- | --- |
| `PQASSAY_CLIENT_CA_FILE` | PEM file with the client CAs to trust (`/pqassay/client-ca.pem`): one P-256 CA and one ML-DSA-65 CA |

Configure the server to trust exactly that file as its client CA list (for
nginx: `ssl_client_certificate /pqassay/client-ca.pem;`). Every OpenSSL probe
then presents a P-256 client certificate, two checks are added (see
[checks.md](checks.md#mutual-tls-client-certificates-optional)), and the
peer matrix keeps only the peers that can present a certificate (Go and
OpenSSL 4.1).

The client image is run
once per check with these environment variables, and must connect once and
exit 0 only if the TLS handshake succeeded:

| Variable | Value |
| --- | --- |
| `PQASSAY_HOST` | host name of the reference server (matches its certificate) |
| `PQASSAY_PORT` | its port |
| `PQASSAY_CA_FILE` | PEM file with the certificate to trust |

The SSH client image is also run once per check. It must connect, verify the
host key, log in with the given key, and exit 0 only if that succeeded:

| Variable | Value |
| --- | --- |
| `PQASSAY_HOST`, `PQASSAY_PORT` | the reference SSH server |
| `PQASSAY_SSH_USER` | user name to log in as |
| `PQASSAY_SSH_KEY` | private ed25519 key (OpenSSH format) |
| `PQASSAY_KNOWN_HOSTS` | `known_hosts` file with the server's host key |

Add a workflow. There are two ways to run the gate.

## Recommended: secure mode (`pull_request_target`)

A gate is only useful if the pull request it checks cannot switch it off. In
secure mode the workflow, the action and `pqassay.yml` come from the base
branch, so a pull request (from a person, a fork or a migration agent) cannot
edit or skip them. The pull request's code is checked out into a separate
directory and is only used as a `docker build` context; it is never executed
on the runner and never sees the token. This mode also comments on pull
requests from forks.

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

Rules for this mode, because `pull_request_target` runs with a write token:

- Never add a step that runs code from `.pqassay-pr` on the runner (no
  `make`, `npm install`, scripts, or actions from that directory).
- Keep `persist-credentials: false` on both checkouts.
- Changes to `pqassay.yml` itself only take effect once merged into the base
  branch.

pqassay rejects a build context or Dockerfile that resolves (after following
symlinks) outside the pull request checkout, and the source-line hints ignore
symlinks.

## Time limit

Composite actions cannot put `timeout-minutes` on their own steps, so
pqassay enforces a deadline for the whole run itself: the `timeout-minutes`
input, 12 minutes by default (`"0"` turns it off). When it passes, pqassay
writes an error report (also as the PR comment), removes the containers and
networks it started and fails the step. Keep the job's own `timeout-minutes`
a few minutes higher, as in the examples above (15), so the report is
written before GitHub cancels the job. A typical run takes 2 to 6 minutes,
most of it building the application's image.

## Testing a prebuilt image

By default pqassay builds each role's image from `dockerfile` and `context`.
If your image needs more than a plain `docker build` (a build system of its
own, build arguments, a private base image, a monorepo target), build it in
an earlier step of the same job and name it with `image:` instead:

```yaml
version: 0
server:
  image: my-app:pr      # instead of dockerfile/context
  port: 8443
```

pqassay uses the image as it is on the runner's Docker daemon, or pulls it
from its registry if it is not there, and runs it under the same
restrictions as an image it built itself. `image` cannot be combined with
`dockerfile` or `context` in the same role, and `compare-base` needs a build
for the base revision, so it is refused with `image`. File and line hints
for failing checks, and [verified fixes](#verified-fixes), come from a build
context, so a role with `image` gets neither; the other roles of the same
configuration still do.

In secure mode, the step that builds the pull request's image runs the pull
request's code: give it no secrets and no write token, exactly as pqassay
does for its own builds, for example:

```yaml
      - name: Build the pull request's image (untrusted code: no secrets)
        run: docker build --tag my-app:pr .pqassay-pr
      - uses: roei10101/pqassay@v0
        with:
          source: .pqassay-pr
```

To take the network away from the build as well, build with
`docker build --network none` (every dependency must then come from the
build context or a cached base image).

## Verified fixes

When checks fail, pqassay looks for the setting that most likely causes it
and tries to fix it (input `suggest-fixes`, on by default; `--suggest-fixes`
on the command line). It knows the key exchange settings of nginx
(`ssl_ecdh_curve`, `ssl_conf_command Groups`, `ssl_protocols` without TLSv1.3), Apache
(`SSLOpenSSLConfCmd Curves|Groups`, `SSLProtocol` without TLSv1.3), HAProxy
(`ssl-default-bind-curves`, `curves` on a `bind` line), `openssl.cnf`
(`Groups =`), Caddy (`curves`), Envoy (`ecdh_curves`), Traefik and Go
(`curvePreferences`, `CurvePreferences`, `MaxVersion` below TLS 1.3), Node
(`ecdhCurve`), Python (`set_ecdh_curve`, `set_groups`, `maximum_version` below
TLS 1.3), Perl (`SSL_ecdh_curve`), Java (`jdk.tls.namedGroups`), Erlang/Elixir
(`supported_groups`), PostgreSQL 18+ (`ssl_groups`), OpenSSL group lists in C
(`#define ...GROUPS`, `SSL_CTX_set1_groups_list`) and a TLS 1.2 maximum in C
(`SSL_CTX_set_max_proto_version`), and OpenSSH (`KexAlgorithms`,
`-o KexAlgorithms=`).

A change is offered only after it was verified: pqassay applies it to a copy
of the code, rebuilds the application and runs every check again. It counts
as a fix only if the run then passes and no check that passed before got
worse. The report then shows a patch for `git apply`, and with `comment:
"true"` pqassay also posts it as a GitHub suggested change on the line, so a
reviewer can apply it with one click. pqassay never commits anything.

- GitHub allows suggestions only on lines the pull request changed. A fix
  for another line is only in the report.
- If no setting matches, or the change does not make the checks pass (for
  example because the TLS library itself is too old), the report says that
  no verified fix was found, and shows what was tried, marked as not
  verified.
- Rewrites keep the classical groups you had, put `X25519MLKEM768` first in
  its own group tuple (OpenSSL) or first in the list, and add `X25519` and
  `P-256` (or `curve25519-sha256` and `sntrup761x25519` for SSH) when they
  are missing. With `require-group`, the policy group goes first. If an
  OpenSSL-style list with group tuples does not pass (BoringSSL-based stacks
  such as Bun do not accept tuples), pqassay tries the same list once more
  as one plain list. Lists
  with syntax pqassay does not fully understand (`DEFAULT`, `?`, `*`, `-`,
  OpenSSH `+`/`-`/`^`) are left alone.
- When the TLS library in the base image is too old, pqassay upgrades the
  `FROM` line of the role's Dockerfile: Debian bookworm tags (OpenSSL 3.0)
  become trixie (OpenSSL 3.5); Eclipse Temurin before 25.0.5 becomes the
  Temurin 25 line of the same variant (and the JDK in a final-stage `maven`
  or `gradle` tag); Erlang/OTP before 29 in the `elixir` and `erlang`
  images becomes OTP 29; Envoy before 1.40 becomes the 1.40 line; .NET 10
  runtime images on Ubuntu 24.04, Debian or Azure Linux (OpenSSL 3.0 or
  3.3) become `10.0-resolute` (Ubuntu 26.04, OpenSSL 3.5); Deno before
  2.4.2 becomes the current Deno image of the same flavour; Node.js before
  22 (bundled OpenSSL 3.0) becomes Node 24 LTS.
- Library pins in pip requirements files are upgraded the same way:
  `cryptography` before 48 (no ML-KEM, so paramiko silently leaves
  `mlkem768x25519-sha256` out) becomes the newest release from PyPI.
  Hash-pinned lines stay hash-pinned, with the hashes of the new release's
  files for the same platforms. Rust crates that build rustls with the
  `ring` crypto provider (no ML-KEM) switch to `aws-lc-rs`, rustls'
  default: the Cargo.toml feature, the `rustls::crypto::ring` paths in the
  code, and Cargo.lock, which cargo regenerates in the Dockerfile's own
  Rust image (existing pins kept). If the lock file cannot be regenerated,
  nothing of the switch is offered; the lock file part is only in the
  report's patch, not posted as suggestions. A line pinned by digest stays pinned: pqassay
  looks up the digest of the new tag in the registry (`docker buildx
  imagetools inspect`) and drops the upgrade if it cannot. Configuration
  changes are always tried first; the image is upgraded only if they are
  not enough.
- Verifying adds one more run of the checks, only when they fail. It is
  skipped, and the report says so, when not enough of `timeout-minutes` is
  left.
- Pull requests from forks: the fork comment workflow says whether the run
  found a verified fix; the patch itself stays in the job summary, because
  the comment uses nothing from the pull request.

Every fix template has a broken example it must fix, verified end to end in
CI (`tests/autofix_expected.json`).

## Show what the pull request changed

In secure mode the base revision is already checked out, so pqassay can run
the same checks on it and compare:

```yaml
      - uses: roei10101/pqassay@v0
        with:
          source: .pqassay-pr
          compare-base: "true"
```

The report then opens with a line such as "Compared with the base branch, this
PR introduces 1 new failure(s), fixes 2 failure(s)" and adds a Base branch
column to the table. Failures that already exist on the base branch are listed
as such, so a reviewer can tell a regression from an old problem. Where a
peer still connects but agrees on a different group or SSH method than on
the base branch, the row says so, for example "✅ Pass (now classical:
`X25519`)" next to "✅ Pass, `X25519MLKEM768`", and the opening line counts
the peers the PR moves from post-quantum to classical (or the other way). The pass or
fail result still depends only on the pull request's own checks, and if the
base branch cannot be checked (for example, it has no `pqassay.yml` yet) the
comparison is left out. This roughly doubles the run time. The base revision is
built from the base branch's own code, which is trusted in this mode.

## Simple: `pull_request`

```yaml
name: pqassay
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  pqassay:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false   # keeps the token out of the build context
      - uses: roei10101/pqassay@v0
```

This is the usual setup and needs no extra care, but the pull request controls
the workflow file and `pqassay.yml`, so it can change or skip the gate, and
pull requests from forks get a read-only token, so no comment is posted (the
report is still in the job summary; the next section shows how to comment
anyway). Use it when every pull request author is trusted.

## Pull requests from forks in simple mode

A `pull_request` run for a fork gets a read-only token, so it cannot
comment. Two workflows solve that without giving the fork's code a write
token: the first runs the checks and uploads the result, the second runs in
your repository's context and posts it.

```yaml
# .github/workflows/pqassay.yml
name: pqassay
on: pull_request
permissions:
  contents: read
jobs:
  pqassay:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: roei10101/pqassay@v0
        with:
          comment: artifact
```

```yaml
# .github/workflows/pqassay-comment.yml
name: pqassay comment
on:
  workflow_run:
    workflows: [pqassay]
    types: [completed]
permissions:
  actions: read
  pull-requests: write
jobs:
  comment:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: roei10101/pqassay/fork-comment@v0
```

The second workflow never checks out or runs code from the pull request, and
trusts nothing in the uploaded result: it posts only if the pull request's
head is the commit the run tested, and the comment holds only the overall
result and each check's id and status, which are validated against fixed
values. The explanations stay in the first run's job summary, which the
comment links to. Like the rest of simple mode, the pull request can still
change the first workflow and so its own result; use secure mode when that
matters.

## Pinning the version

The examples above use `@v0`, which follows the latest 0.x release
([CHANGELOG.md](../CHANGELOG.md)). To make sure the gate cannot change under
you, pin the action by its full commit SHA instead, with the version in a
comment:

```yaml
      - uses: roei10101/pqassay@<full commit SHA>   # v0.1.3
```

Use `@v0` if you prefer to get fixes without updating the workflow.
Releases are made only from `main` after the full
self-test passes ([docs/releasing.md](releasing.md)).

Run locally (requires Docker and Python 3.10+):

```sh
python3 checks/pqassay.py --config path/to/pqassay.yml
```

Every report ends with these commands, filled in for the run, so a developer
can rerun a failing check on their own machine.

## Outputs

The action sets `result` (`pass`, `fail` or `error`), `report-path` (the
Markdown report, also written to the job summary), `json-path` and
`cbom-path` (see [CBOM](#cbom)), `sarif-path` (see
[Code scanning](#code-scanning-sarif)) and `evidence-path` (see
[Evidence pack](#evidence-pack)). The JSON
follows [`schema/result.schema.json`](../schema/result.schema.json) and carries
`schema_version`. The version only changes when a field is removed or changes
meaning, so tools can rely on it. Check ids such as `server.interop` and
`client.fallback` are stable.

Every check also carries `level`: the post-quantum parameter sets its
handshake used, with their NIST security categories (FIPS 203 and FIPS 204),
for example `ML-KEM-768 (NIST category 3), ML-DSA-65 (NIST category 3)`, or
`classical key exchange (X25519)` for a classical handshake. The Markdown
report shows it in the Parameters column. It is `null` when no handshake
completed and for known-answer tests.

### CBOM

`cbom-path` points to a [CycloneDX 1.7](https://cyclonedx.org/docs/1.7/json/)
CBOM (cryptography bill of materials) of what the run observed:

- one `protocol` component per protocol, version and role (for example
  "TLS 1.3 (application as TLS server)"), with its cipher suites and groups;
- one `algorithm` component per key exchange group or SSH method the
  application negotiated, offered or accepted, and per handshake signature
  scheme the application signed with (server role) or verified (client
  role), with the primitive, family, parameter set, curve and
  NIST post-quantum security category (0 for classical algorithms);
- with a `kat:` section, one `algorithm` component per algorithm the
  known-answer tests exercised (for example ML-KEM-768), listing only the
  functions whose suite passed and the result of every suite;
- evidence for each one as properties: `pqassay:negotiated-with` names the
  check and the peer and its version, `pqassay:offered-in` and
  `pqassay:accepted-in` the check that saw it offered or accepted, and
  `pqassay:known-answer-test` the suite, its status and the vector set;
- in `metadata.properties`, the status of every check and the version of
  every peer.

It describes behaviour seen in handshakes with the reference peers, not every
algorithm in your code: something the application supports but never used
or offered in a test does not appear. It is meant as evidence for a
cryptographic inventory (for example the one OMB M-26-15 asks agencies to
keep), to merge with an inventory from source or binary scanning. Upload it
with the rest of the run:

```yaml
      - id: pqassay
        uses: roei10101/pqassay@v0
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: always()
        with:
          name: pqassay-cbom
          path: ${{ steps.pqassay.outputs.cbom-path }}
```

Locally: `python3 checks/pqassay.py --config pqassay.yml --cbom-out cbom.json`.

### Evidence pack

For auditors and compliance reviews, every run also writes an evidence pack
to the directory in `evidence-path`. With `evidence: "true"` the action
uploads it as a workflow artifact (`pqassay-evidence` unless
`evidence-artifact-name` says otherwise, kept for `evidence-retention-days`,
default 90):

```yaml
      - uses: roei10101/pqassay@v0
        with:
          evidence: "true"
```

| File | Content |
| --- | --- |
| `evidence.md` | The record: result, scope, date, repository, commit, workflow run and pqassay version; every check with its requirement, result and observation; the reference peers and their versions and image digests; the cryptographic inventory that was observed; what the run does not show; SHA-256 of the other files |
| `result.json` | The full result ([schema](../schema/result.schema.json)) |
| `report.md` | The report posted on the pull request |
| `cbom.json` | The [CBOM](#cbom) |
| `run.json` | When and where the run happened (time, repository, commit, ref, event, workflow run URL, runner OS, pqassay repository and ref) |
| `SHA256SUMS` | Checksums of all of the above; check with `sha256sum -c SHA256SUMS` |

`evidence.md` contains only text pqassay wrote; output of the application
under test stays in `result.json` and `report.md`. The checksums show that
the files belong together and were not edited after the run; they are not
signed, so on their own they do not prove which run produced them. The
workflow run URL and GitHub's artifact retention do. Runs outside GitHub
Actions record only the time.

Locally: `python3 checks/pqassay.py --config pqassay.yml --evidence-out evidence/`.

With `compliance` (for example `compliance: cnsa2,omb`, or `all`), the pack
also holds a compliance report (`compliance.md`, `.html`, `.json` and,
where Chrome is installed, `.pdf`): every requirement of the chosen
frameworks with what this run evidences, what failed, and what pqassay does
not cover. See [docs/compliance.md](compliance.md).

With `sign: "true"` (and `id-token: write`, `attestations: write`) the
action also signs the pack with a GitHub artifact attestation and adds
`attestation.sigstore.json`; `python3 checks/attestation.py verify <pack>`
checks it, offline if needed. For the strongest signature, call the
reusable workflow `roei10101/pqassay/.github/workflows/pqassay.yml` instead
of the action, so that pqassay's workflow, not yours, is the signer. See
[docs/signed-evidence.md](signed-evidence.md) for both, and for what a
signature does and does not prove.

### Code scanning (SARIF)

Every run writes a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
log to `sarif-path`. With `code-scanning: "true"` the action uploads it to
GitHub code scanning (category `pqassay`), so problems become alerts:

- each check is a rule with its stable id (`server.fallback`,
  `server.peer.go-default`, ...); a failed check is an alert of severity
  "error", a warning one of severity "warning", and a passing check closes
  the alert from an earlier run;
- an alert points at the first configuration line the report lists under
  "Where to look" (the other lines are related locations), or at line 1 of
  `pqassay.yml` when no such line was found;
- the message is the check's summary and details and the peer it was tested
  against; the full report stays in the job summary and PR comment.

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write   # for code-scanning
jobs:
  pqassay:
    runs-on: ubuntu-latest
    steps:
      # ... checkouts as in secure mode above ...
      - uses: roei10101/pqassay@v0
        with:
          source: .pqassay-pr
          code-scanning: "true"
```

Things to know:

- Code scanning is free for public repositories; private and internal
  repositories need GitHub Code Security. Without it, or without
  `security-events: write`, the upload step fails on its own and the gate's
  result does not change.
- In secure mode the action files the alerts under the pull request
  (`refs/pull/<number>/head` and its head commit), because
  `pull_request_target` itself runs on the base branch.
- In simple mode, pull requests from forks get a read-only token, so their
  upload fails; the report and comment work as before.
- A run that ended in an error (the application did not build or start) is
  not uploaded, because an analysis with no results would close every open
  alert.
- The upload does not wait for GitHub to process the log, so it adds only
  a few seconds to the run.

Locally: `python3 checks/pqassay.py --config pqassay.yml --sarif-out results.sarif`,
then view it with any SARIF viewer.

When the result is `fail`, the action also adds a warning annotation to each
line the report lists under "Where to look" (lines that look like key
exchange configuration, at most 10), so they are marked in the pull
request's "Files changed" view. The annotation text is pqassay's own; file
names from the pull request are escaped.

## How it runs your code

- Your image is built with `docker build` and started on a Docker network
  created with `--internal`, so the running application has no route outside
  that network.
- The container runs with all capabilities dropped, `no-new-privileges`, a
  read-only root filesystem (with a writable `/tmp`), and limits of 512 MB of
  memory and 256 processes. Files written to `/tmp` are kept in memory and
  count against the limit, so a database that keeps its data there needs
  small buffers (see `examples/mysql-good/my.cnf`). No environment variables
  or secrets are passed to it.
- The GitHub token is only available to the step that writes the PR comment,
  never to the step that builds and runs your application.
- `docker build` itself has network access (to install packages), as in any
  CI build.
- Output from the pull request cannot add Markdown to the comment or issue
  workflow commands to the runner.

[docs/threat-model.md](threat-model.md) explains what this protects,
from whom, and where it stops. To report a vulnerability, see
[SECURITY.md](../SECURITY.md).

## Reference images

The reference peers are built from `reference/*/Dockerfile`. To save time, a
run first tries to pull a prebuilt copy from
`ghcr.io/roei10101/pqassay/<image>:<tag>`, where the tag is a hash of that
image's build directory. A pulled image is therefore always built from the
same Dockerfile as the one in the checkout. If the tag does not exist (or the
package is not public), the image is built locally. `--no-pull` always builds.
The images are published by `.github/workflows/publish-reference.yml` on
pushes to `main`.

Under "How this was tested", the report names the source of every reference
image the run used: the registry digest it was pulled at
(`ghcr.io/roei10101/pqassay/<image>@sha256:...`) or "built locally from
`reference/<dir>`". The JSON result has the same under
`environment.reference_images`.

The publish workflow also creates a signed
[SLSA build provenance](https://slsa.dev/spec/v1.0/provenance) attestation
for each image it pushes, so you can check that a pulled image was built by
this repository's workflow from a given commit, and not pushed by hand:

```sh
gh attestation verify \
  oci://ghcr.io/roei10101/pqassay/<image>@sha256:<digest> \
  --owner roei10101
```

Use the digest from the report. Images published before attestations were
added have none; each gets one the next time its build directory changes.

Every Monday, `.github/workflows/ecosystem-watch.yml` compares the pinned
peers (Go, `golang.org/x/crypto`, rustls, Java 27 and 21, libssh, BoringSSL)
with the newest releases from each project's own feed, and lists upstream
OpenSSL, OpenSSH and Dropbear releases for information. When a peer is
behind, it keeps one issue, "Reference peer updates available", up to date,
and closes it once everything is current. Run it locally with
`python3 tools/ecosystem_watch.py`.

It also opens a pull request, `ecosystem/bump-<date>`, that rewrites the
pins it can update mechanically (`tools/bump_peers.py`): Go and the two
Temurin JDKs (tag and image digest), OpenSSL 3.5 and the newest-series peer
within their series (version and tarball SHA-256), libssh (tag and commit)
and BoringSSL (commit). Each checksum, commit and digest comes from the
project's own source. `golang.org/x/crypto`, rustls (their lock files) and
a new OpenSSL series are listed in the pull request for a person to do. The
self-test runs on the branch, and a changed result in `tests/expected.json`
is what to review. Only one bump pull request is open at a time. The
repository setting "Allow GitHub Actions to create and approve pull
requests" must be on for the pull request to be opened.
