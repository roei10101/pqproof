# What pqassay checks

Every check below ships with an example it must pass or catch
([docs/examples.md](examples.md)); the self-test runs all of them on every
pull request.

## Overview

Two protocols:

- **TLS 1.3 with the hybrid group `X25519MLKEM768`**. The application can be
  tested as a TLS **server**, as a TLS **client**, or both.
- **SSH key exchange with `mlkem768x25519-sha256`** (RFC 10042). The
  application can be tested as an SSH **server**, as an SSH **client**, or
  both.

Application as a server:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSL 3.5 client offering only `X25519MLKEM768` | TLS 1.3 handshake completes with `X25519MLKEM768` |
| Classic fallback | OpenSSL 3.0 client (no PQC) | TLS 1.3 handshake completes with a classical group |
| No downgrade | OpenSSL 3.5 client, default settings | the negotiated group is `X25519MLKEM768` |
| Key-share preference (warning; failure with `strict: true`) | OpenSSL 3.5 client listing `X25519` first but supporting `X25519MLKEM768` | the server still selects `X25519MLKEM768` |
| Rejects invalid hybrid key shares (warning; failure with `strict: true`; only if interoperability passes) | hand-built ClientHellos offering only `X25519MLKEM768`: a valid share (control), an ML-KEM key with a coefficient of 4095, and a share one byte short | the server answers both invalid shares with an alert |
| Fresh key exchange on every connection (warning; failure with `strict: true`; only if interoperability passes) | two OpenSSL 3.5 connections: the second resumes the first's session ticket and also allows resumption without a key exchange (`psk_ke`) | a resumed connection still runs a key exchange, and the server's ephemeral X25519 share differs between the connections |
| Proxy forwarding (only with an `upstream:` section, see [Behind a reverse proxy](#behind-a-reverse-proxy-optional)) | OpenSSL 3.5 client offering only `X25519MLKEM768`, sending one HTTP/1.1 request | the proxy answers with something other than a gateway error (502, 503, 504) |
| Proxy upstream group (only with `upstream:`; warning, failure with `strict: true`) | OpenSSL 3.5 server with default groups in the application's place | the proxy's ClientHello to the application offers a post-quantum group |

When the interoperability check fails, pqassay also offers each other
post-quantum group OpenSSL 3.5 implements (`SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`) on its own and names the ones
the server accepts. A server that only offers a NIST-curve hybrid, for
example for a FIPS or CNSA 2.0 policy, gets post-quantum key exchange with
Go 1.27 clients but not with BoringSSL (Chrome), rustls, Java 27 or default
OpenSSL 3.5 clients, which offer `X25519MLKEM768` only. In the client role,
the interoperability check lists the groups the application offered in its
ClientHello and explains the same case from the other side: only Go servers
accept the NIST-curve hybrids by default.

### ML-DSA certificates (application as a server)

If the server signs the handshake with ML-DSA for a default OpenSSL 3.5
client, pqassay adds one check:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Classical certificate for clients without ML-DSA | OpenSSL 3.5 client offering only classical signature algorithms | the handshake completes with a classical signature |

Most clients cannot verify ML-DSA yet. Against a server with only a
self-signed ML-DSA-65 certificate, the rustls 0.23 (aws-lc-rs) and BoringSSL
clients connect, but the Go 1.27, Java 27 and 21, and OpenSSL 3.0 clients
fail. Go 1.27 does support ML-DSA handshake signatures, but leaves ML-DSA out
of `signature_algorithms_cert` ([go.dev/issue/82536](https://go.dev/issue/82536)),
so an OpenSSL server will not send it a certificate that an ML-DSA key
signed. Checked with the pinned Go 1.27.5 peer: an ML-DSA-65 certificate
issued by a P-256 CA works, a self-signed ML-DSA-65 one does not. Serve
a classical certificate next to the ML-DSA one (OpenSSL keeps one per key
type; nginx accepts several `ssl_certificate` directives), and the TLS
library picks the one each client supports. When this check fails, the
failed fallback and peer matrix handshakes say that the certificate alone
explains them. Servers without an ML-DSA certificate get no extra probe.

### Policy: a required ML-DSA signature (optional)

A team whose policy needs post-quantum server authentication (for example
ML-DSA-87 under CNSA 2.0) names the scheme with `require-signature` in the
`server:` or `client:` section: `mldsa44`, `mldsa65` or `mldsa87`, the TLS 1.3
signature scheme names (draft-ietf-tls-mldsa), which are also OpenSSL's.

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Server: policy signature | OpenSSL 3.5 client offering the required scheme first, then the classical ones | the server signs the handshake with the required scheme |
| Client: policy signature | OpenSSL 3.5 server whose CA and certificate both use the required scheme; the application trusts only that CA | the application completes the handshake and the server's CertificateVerify used the required scheme |

The server check names the certificate's key type and the algorithm its
issuer signed it with. When the certificate was signed with ML-DSA, it adds
the Go note above: Go 1.27 clients then get the classical certificate, if
the server has one, which the certificate fallback check makes sure of.
The client check fails a client that leaves ML-DSA out of its signature
schemes (`client-mldsa-broken-sigalgs`), and, for the reason above, Go 1.27
clients. Not covered: composite ML-DSA certificates (RFC 10073; no TLS
peer pqassay uses supports them, and the TLS code points are still a
draft), and SSH (OpenSSH has no ML-DSA host keys).

### Mutual TLS: client certificates (optional)

With `client-certificate: required` in the `server:` section, the
application is started with throwaway client CAs in `$PQASSAY_CLIENT_CA_FILE`
(see [usage.md](usage.md)). Every OpenSSL probe presents a P-256 client
certificate, so the other checks keep working, and two checks are added:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Client certificate required | OpenSSL 3.5 client without a certificate, compared with the same client presenting the P-256 one | the client without a certificate is refused and the one with it is let in |
| Accepts an ML-DSA client certificate | OpenSSL 3.5 client whose certificate, CA and CertificateVerify use ML-DSA-65 | it is let in like the P-256 client; a warning otherwise, a failure with `strict: true` |

A server can refuse a client in the TLS handshake (an alert), or complete
the handshake and refuse the request: nginx with `ssl_verify_client on`
answers `400 Bad Request`. So these three probes also send an HTTP/1.0
`GET /` and record the status line. A client counts as refused when the
handshake fails or is followed by an alert within 3 seconds, or when its
HTTP answer differs from the one the P-256 client got (or it gets none). A
server that is not HTTP and refuses clients only after the handshake, in
its own protocol, looks the same as one that let them in: the check then
fails, and says what it saw. `nginx-mtls-broken-optional`
(`ssl_verify_client optional`) fails the first check;
`nginx-mtls-weak-no-mldsa` (`ssl_conf_command ClientSignatureAlgorithms`
without ML-DSA) gets the warning.

The ML-DSA check is a warning by default because few clients have ML-DSA
certificates today; a server that cannot take one, though, blocks every
client from moving to post-quantum authentication. rustls, Java and
BoringSSL peers are left out of the peer matrix in this mode (the report
lists them), since pqassay's builds of them cannot present a client
certificate. Not covered yet: the application as an mTLS client.

### Policy: a required ML-DSA signature (optional)

A team whose policy needs post-quantum server authentication (for example
ML-DSA-87 under CNSA 2.0) names the scheme with `require-signature` in the
`server:` or `client:` section: `mldsa44`, `mldsa65` or `mldsa87`, the TLS 1.3
signature scheme names (draft-ietf-tls-mldsa), which are also OpenSSL's.

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Server: policy signature | OpenSSL 3.5 client offering the required scheme first, then the classical ones | the server signs the handshake with the required scheme |
| Client: policy signature | OpenSSL 3.5 server whose CA and certificate both use the required scheme; the application trusts only that CA | the application completes the handshake and the server's CertificateVerify used the required scheme |

The server check names the certificate's key type and the algorithm its
issuer signed it with. When the certificate was signed with ML-DSA, it adds
the Go note above: Go 1.27 clients then get the classical certificate, if
the server has one, which the certificate fallback check makes sure of.
The client check fails a client that leaves ML-DSA out of its signature
schemes (`client-mldsa-broken-sigalgs`), and, for the reason above, Go 1.27
clients. Not covered: composite ML-DSA certificates (RFC 10073; no TLS
peer pqassay uses supports them, and the TLS code points are still a
draft), client certificates, and SSH (OpenSSH has no ML-DSA host keys).

### Certificate chain (application as a server)

pqassay reads the certificates the server sends to a client without ML-DSA,
which is what browsers get today (`openssl s_client -showcerts` with
classical signature algorithms), and judges each one:

| Finding | Result |
| --- | --- |
| A certificate in the chain has expired | fail |
| An RSA key shorter than 2048 bits | fail |
| A certificate signed with SHA-1 or MD5 (self-signed roots excepted) | fail |
| A CA certificate in the chain has an ECDSA P-256 key | warn (fail with `strict: true`) |
| The issuer the server does not send signed with `ecdsa-with-SHA256`, so it probably has a P-256 key | warn (fail with `strict: true`) |
| A certificate is not valid yet | fail |
| The leaf has less than 14 days or a third of its lifetime left, whichever is shorter (so short-lived certificates that renew on schedule do not warn) | warn (fail with `strict: true`) |

Chrome plans to stop trusting ECDSA P-256 CA keys on 2027-03-15 and to show
a full-page warning for sites whose chain goes through one
([Google, "Keeping HTTPS connections safe in Chrome"](https://blog.google/security/keeping-https-connections-safe-in-chrome/)). This applies only to chains
that end at a root in the Chrome Root Store; Chrome will not block P-256 CAs
of locally trusted private PKIs, which is why the finding is a warning. The
P-256 key of the leaf itself is fine. The details also list every
certificate (key, signature algorithm, expiry) and whether any of them uses
ML-DSA.

A lone self-signed certificate, which most test setups use, is not judged
and the check is left out of the report. Monitor mode runs the same check
against live endpoints, which is where certificates expire. Examples:
`nginx-cert-chain-good`, `nginx-cert-chain-weak-p256-ca` (with
`pqassay.strict.yml`), `nginx-cert-chain-broken-expired`.

### Policy: a required post-quantum group (optional)

A team whose policy needs a specific group (for example ML-KEM-1024 under a
CNSA 2.0-style policy, or a NIST-curve hybrid in a FIPS stack) names it with
`require-group` in the `server:` or `client:` section. Allowed values:
`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`,
`MLKEM1024`. pqassay then adds one check per role, and the failure names the
required and the negotiated group:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Server: policy group | OpenSSL 3.5 client offering only the required group, then one offering the required group first (with its key share), `X25519MLKEM768` and `X25519` | both handshakes use the required group |
| Client: policy group | OpenSSL 3.5 server accepting only the required group, then one accepting it, `X25519MLKEM768`, `X25519` and `P-256` and following the client's preference | the application connects and uses the required group both times |

The second probe catches a server that accepts the policy group but lists it
in a later tuple than `X25519MLKEM768`: OpenSSL then moves a client that
prefers the policy group to `X25519MLKEM768` with a HelloRetryRequest. Put
both hybrids in the first tuple, e.g. `SecP384r1MLKEM1024:X25519MLKEM768 /
X25519:P-256`: policy clients get ML-KEM-1024, and browsers and other default
clients keep `X25519MLKEM768`. The other checks are unchanged, so a server
with only the policy group still fails interoperability with the clients
that offer `X25519MLKEM768` only. A peer matrix row that negotiates the
required group passes instead of warning.

### Profile: CNSA 2.0 (optional)

`profile: cnsa2` at the top of `pqassay.yml` applies the key establishment
requirement of NSA's CNSA 2.0 (ML-KEM-1024) to every TLS section (`server:`,
`client:`, `endpoint:`) in one word:

```yaml
version: 0
profile: cnsa2
server:
  dockerfile: Dockerfile
  context: .
  port: 8443
```

Each TLS role then requires `MLKEM1024`, the pure ML-KEM-1024 group of NSA's
TLS profile (draft-becker-cnsa2-tls-profile, section 7.2.1), and gets the
policy group check above. A team that deploys the hybrid instead sets
`require-group: SecP384r1MLKEM1024` next to the profile; any other group is
a configuration error. The report states the profile, and every result
names the parameter level of its handshake (for example
`ML-KEM-1024 (NIST category 5)`).

In the server role and for monitored endpoints, the profile also requires
the cipher suite `TLS_AES_256_GCM_SHA384` (section 7.1 of the same draft):
the check `server.cipher-suite` offers every TLS 1.3 cipher suite with
`TLS_AES_256_GCM_SHA384` last, and passes only if the server still selects
it. A server that follows the client's order fails; nginx needs
`ssl_prefer_server_ciphers on;` and an `ssl_conf_command Ciphersuites` list
that starts with `TLS_AES_256_GCM_SHA384` (example:
`nginx-cnsa2-broken-cipher-order`).

The profile checks that CNSA 2.0 clients and servers get ML-KEM-1024 while
the others keep working (CNSA 2.0 asks web servers to "support and prefer"
it now and to use it exclusively by 2033). It does not check exclusive use:
the fallback checks still expect classical clients to connect. ML-DSA-87
certificates are not part of the profile yet. Examples: `nginx-cnsa2-good`,
`nginx-cnsa2-broken-cipher-order` and `nginx-good-migration/pqassay.cnsa2.yml`
(a server without ML-KEM-1024 that follows the client's cipher order, which
fails both).

### Peer matrix (application as a server)

A server that works with OpenSSL can still fail real clients: TLS stacks
differ in the groups they implement, the key shares they send first and how
they handle a HelloRetryRequest. One reference client is not enough to gate a
migration, so the server is also tested against these clients, one report row
each:

| Client | Version | Must get | Why it is in the matrix |
| --- | --- | --- | --- |
| Go `crypto/tls`, default settings | Go 1.27.5 | `X25519MLKEM768` over TLS 1.3 | hybrid by default since Go 1.24; much API and service traffic is Go |
| Go `crypto/tls`, `GODEBUG=tlsmlkem=0` | Go 1.27.5 | a classical group over TLS 1.3 | a Go program that has not migrated; Go implements only X25519 and P-256/384/521 and sends a P-384 key share first |
| Go `crypto/tls`, `secp256r1:secp384r1` only | Go 1.27.5 | a classical group over TLS 1.3 | clients in FIPS mode and many embedded stacks offer only NIST curves (X25519 was not FIPS-approved before SP 800-186), so a server whose only classical group is X25519 locks them out |
| Go `crypto/tls`, ClientHello sent as two TCP segments (200 bytes, then the rest after 200 ms) | Go 1.27.5 | `X25519MLKEM768` over TLS 1.3 | a hybrid ClientHello is about 1.2 to 1.6 KB, so on real networks it can arrive in several reads; a server or middlebox that expects it in one read breaks only for post-quantum clients |
| rustls, default settings (aws-lc-rs) | rustls 0.23.49 | `X25519MLKEM768` over TLS 1.3 | sends a key share for the hybrid group only, so the server's HelloRetryRequest path is exercised |
| rustls, `X25519:secp256r1:secp384r1` | rustls 0.23.49 | a classical group over TLS 1.3 | a rustls program that has not migrated; no X448 or ffdhe groups |
| Java (SunJSSE), default settings | Java 27.0.1 | `X25519MLKEM768` over TLS 1.3 | hybrid first by default since Java 27 (JEP 527) |
| Java (SunJSSE), default settings | Java 21.0.13 LTS | a classical group over TLS 1.3 | the most widely deployed JDK; no post-quantum groups |
| BoringSSL, default settings | commit `7ed38a89a1a4` | `X25519MLKEM768` over TLS 1.3 | the TLS library of Chrome and Android; sends X25519MLKEM768 and X25519 key shares, like Chrome |
| BoringSSL, `X25519:P-256:P-384` | commit `7ed38a89a1a4` | a classical group over TLS 1.3 | a browser or service that has not enabled post-quantum key exchange |
| OpenSSL, default settings | OpenSSL 4.1.1 (upstream) | `X25519MLKEM768` over TLS 1.3 | the newest OpenSSL series, whose defaults reach distributions and runtimes next; unlike 3.5 its default client also accepts `SecP256r1MLKEM768` |

A failed handshake, TLS 1.2 or a classical group for a hybrid-capable client
is a failure. For a client without post-quantum support, a failed handshake
is a failure and TLS 1.2 or an unrecognised group is a warning. Every peer is
a small `tls-probe` program under `reference/` that acts as a client
(`-connect`) or a server (`-accept`) and prints one line of JSON per handshake
(`ok`, `version`, `group`, `hello_retry_request`, `error`); it runs in the same
isolated container setup as the OpenSSL peers.
The Java probe reads the negotiated group from the JDK's own handshake debug
log, because JSSE has no API for it.

### Peer matrix (application as a client)

The same TLS stacks also run as servers, and the client application connects
to each of them once, one report row each:

| Server | Version | Must get | Why it is in the matrix |
| --- | --- | --- | --- |
| Go `crypto/tls`, default settings | Go 1.27.5 | `X25519MLKEM768` over TLS 1.3 | imposes its own preference for the hybrid group, with a HelloRetryRequest if needed |
| Go `crypto/tls`, `GODEBUG=tlsmlkem=0` | Go 1.27.5 | a classical group over TLS 1.3 | a Go server that has not migrated; only X25519 and P-256/384/521 |
| rustls, default settings (aws-lc-rs) | rustls 0.23.49 | `X25519MLKEM768` over TLS 1.3 | imposes its own order (X25519MLKEM768, P-384, X25519, P-256) |
| rustls, `X25519:secp256r1:secp384r1` | rustls 0.23.49 | a classical group over TLS 1.3 | a rustls server that has not migrated; no X448 or ffdhe groups |
| Java (SunJSSE), default settings | Java 27.0.1 | `X25519MLKEM768` over TLS 1.3 | follows the client's order of groups |
| Java (SunJSSE), default settings | Java 21.0.13 LTS | a classical group over TLS 1.3 | the most widely deployed JDK; no post-quantum groups |
| BoringSSL, default settings | commit `7ed38a89a1a4` | `X25519MLKEM768` over TLS 1.3 | prefers the hybrid group, with a HelloRetryRequest if needed |
| BoringSSL, `X25519:P-256:P-384` | commit `7ed38a89a1a4` | a classical group over TLS 1.3 | a BoringSSL server that has not migrated |
| OpenSSL, default settings | OpenSSL 4.1.1 (upstream) | `X25519MLKEM768` over TLS 1.3 | the newest OpenSSL series; prefers the hybrid group in its own tuple, with a HelloRetryRequest if needed |

The rules are those of the server-role matrix, plus the rule shared by all
client-role checks: the application's exit code must agree with what the
server saw.

Application as a client:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSL 3.5 server accepting only `X25519MLKEM768` | the client completes a TLS 1.3 handshake with `X25519MLKEM768` |
| Classic fallback | OpenSSL 3.0 server (no PQC) | the client completes a TLS 1.3 handshake with a classical group |
| Prefers the hybrid group | OpenSSL 3.5 server supporting both, following the client's preference | the negotiated group is `X25519MLKEM768` |
| Rejects invalid hybrid key shares (warning; failure with `strict: true`) | hand-built ServerHellos selecting `X25519MLKEM768`: a valid share (control), a share one byte short, and an all-zero X25519 key | the client aborts after both invalid shares |
| No classical retry (warning; failure with `strict: true`) | the same ServerHellos | after rejecting an invalid share, the client does not connect again without offering `X25519MLKEM768` |

For the client role, the group and the completion of the handshake are read
from the reference server's protocol trace (`openssl s_server -trace`). The
client's exit code must agree with it: a client that exits 0 without a
completed handshake fails, so swallowed errors are caught.

A HelloRetryRequest is named in the result in both roles: a check that passes
only after one says "after a HelloRetryRequest (one extra round trip)" and
explains why the first ClientHello was not enough. The client-role hybrid
preference check also tells two causes of a classical result apart: a group
list with a classical group first, and a list with `X25519MLKEM768` first
whose first ClientHello still carries only a classical key share (OpenSSL
`X25519MLKEM768:*X25519:P-256`). Servers that follow the client's order and
avoid the extra round trip, such as an OpenSSL server with one tuple or a
Java 27 server, accept that classical share (example:
`client-broken-classical-keyshare`).

### Session resumption and key share freshness

The other checks each make one connection. This one makes two from one
OpenSSL 3.5 client with `-trace`: the first keeps the session ticket the
server sends (waiting at most 5 seconds for one), the second resumes with it
and, like some clients, also offers `psk_ke`, resumption without a key
exchange. It warns when:

- the server resumes in `psk_ke` mode. The resumed connection has no
  forward secrecy, and is only as quantum-resistant as the handshake that
  created the ticket. OpenSSL servers do this only with the `AllowNoDHEKEX`
  and `PreferNoDHEKEX` options (example: `nginx-weak-psk-resumption`);
- the X25519 half of the server's `X25519MLKEM768` share (its last 32 bytes,
  draft-ietf-tls-ecdhe-mlkem section 4.2) is the same in both connections,
  which means the server reuses its ephemeral key.

A server that sends no ticket, or does not resume, passes: every connection
then runs a full handshake. Most clients only offer `psk_dhe_ke`, so `psk_ke`
affects only the clients that allow it; that is why both findings are
warnings. Reuse of the ML-KEM half cannot happen on the server side: its
ciphertext comes from a fresh encapsulation to the client's key.

### Performance budget (optional)

Every report on a TLS server also has a collapsed "Handshake size" table:
the bytes the client and the server sent in each OpenSSL handshake, as
`openssl s_client` counts them, and how much the hybrid handshake adds over
the classical fallback (the OpenSSL 3.0 client, so other extensions differ
too). It needs no configuration; the budget below turns size into a check.

Post-quantum handshakes are bigger: the `X25519MLKEM768` shares add about
2.3 KB, and an ML-DSA certificate chain adds kilobytes per certificate. Set a
budget in the `server:` section and pqassay checks every pull request against
it (`server.performance`, a failure when over budget):

```yaml
server:
  port: 4433
  max-handshake-bytes: 14000   # 500 to 1000000
  max-handshake-ms: 50         # 0.1 to 60000
```

- **Size**: the bytes an OpenSSL 3.5 client with default settings (hybrid key
  exchange, ML-DSA signatures accepted) reads during the handshake, which is
  the server's whole flight: ServerHello with its key share, certificate
  chain, CertificateVerify and Finished. Session tickets come later and are
  not counted. 14,000 bytes keeps the flight inside a typical TCP initial
  congestion window (10 segments, RFC 6928, about 14,600 bytes); above that,
  clients wait an extra round trip. One ML-DSA-65 certificate next to an
  ECDSA one comes to about 10.2 KB, an ML-DSA-65 leaf with an ML-DSA-65
  intermediate to about 15.8 KB.
- **Time**: the median of 50 full handshakes (no resumption, TCP connect
  included) from a Go 1.27 client with its default, hybrid settings, run
  after all other probes so nothing competes for the CPU. When the first run
  is over budget, a second run is made and the faster one counts, so one
  noisy moment on a shared CI machine does not fail the check. The report
  also shows the 95th percentile and the median with classical `X25519`
  only, the cost of the hybrid key exchange on that machine. The numbers
  come from the CI machine and a local Docker network: compare them between
  runs, not with production latency.

With `compare-base` (secure mode), the report also says when a pull request
changes the server's handshake size by at least 10% and 500 bytes, with or
without a budget.

A budget that cannot be measured is a warning, for example a time budget for
a server the Go client cannot connect to (Go 1.27 does not accept ML-DSA
certificates, so give such a server a classical certificate too). Examples:
`perf-good-mldsa-leaf`, `perf-broken-mldsa-chain` and
`perf-broken-slow-handshake`.

### Behind a reverse proxy (optional)

When clients reach the application through nginx, HAProxy, Envoy or another
TLS-terminating proxy, the server checks test the proxy, not the
application. A migration can pass all of them and still break production on
the second leg: the application now requires the hybrid group and the
proxy's upstream TLS settings offer only classical groups, or the other way
round. Describe both containers and pqassay runs them together:

```yaml
server:                  # the proxy that clients connect to
  dockerfile: Dockerfile
  port: 8443
upstream:                # the application behind it
  dockerfile: Dockerfile.app
  port: 9443             # port the application listens on in its container
  host: app              # name the proxy uses for it (default: app)
  path: /                # HTTP path to request (default: /)
  # startup-timeout: 30
```

The upstream container starts first, with the same restrictions as the
application (internal network, no secrets, read-only root file system), and
is reachable from the proxy as `host`. Every server check then runs against
the proxy as usual, and `server.proxy-forwarding` sends `GET path` over a
hybrid TLS 1.3 handshake through it:

- **Pass**: an HTTP response that is not a gateway error. A 404 or 500 from
  the application counts as a pass: the request got through.
- **Fail**: 502, 503 or 504 (the proxy could not get an answer from the
  application), no HTTP response at all, or no handshake. The report quotes
  the proxy's log lines about its upstream, which usually name the failed
  handshake.

The request is plain HTTP/1.1, so proxies for other protocols (gRPC, raw TCP)
are not supported yet.

`server.proxy-forwarding` only shows that requests get through. To see what
the proxy itself offers on the second leg, pqassay then starts the proxy a
second time, with an OpenSSL 3.5 `s_server -trace` (default groups,
`X25519MLKEM768` preferred) in the application's place under the same name
and port, and sends one more request. `server.proxy-upstream-group` reads the
proxy's ClientHello from the trace:

- **Pass**: the proxy offered a post-quantum group (the report names it and
  the group they agreed on).
- **Warning** (failure with `strict: true`): it offered only classical
  groups, so traffic behind the proxy can be recorded now and decrypted
  later; or it sent plain HTTP instead of TLS, which can be fine when the
  proxy and the application share a host or a trusted network.
- **Warning, also with `strict: true`**: no connection reached the reference
  server, so there is nothing to judge (for example `path` is routed
  elsewhere).

The reference server's certificate is a throwaway one for `host`: a proxy
that verifies its upstream's certificate rejects it, but its ClientHello,
and so the result, comes before that. Examples: `proxy-good`,
`proxy-broken-upstream-groups` and `proxy-weak-upstream-classical`.

### STARTTLS servers (optional)

Some servers negotiate TLS inside their own protocol instead of from the
first byte. Name the protocol in the `server:` section and every OpenSSL
probe upgrades the connection first (`openssl s_client -starttls`):

```yaml
server:
  port: 5432
  starttls: postgres
```

| Protocol | Upgrade | Tested with |
| --- | --- | --- |
| `postgres` | `SSLRequest` | PostgreSQL 18 and 17 on OpenSSL 3.5: examples `postgres-good`, `postgres-broken-groups`, `postgres-broken-17` |
| `mysql` | the SSL flag in the client's handshake response | MySQL 26.10 and 9.7 on OpenSSL 3.5, MariaDB 11.8 on OpenSSL 3.0: examples `mysql-good`, `mysql-broken-97`, `mariadb-broken-official` |

Over STARTTLS the interoperability, fallback, downgrade, key-share
preference, session, policy and ML-DSA certificate checks run as usual. The
peer matrix (Go, rustls, Java, BoringSSL), the invalid hybrid key share
probes and the handshake time budget are left out, because those clients
speak TLS from the first byte; the report's scope says so. Only protocols
pqassay has tested against a real server are accepted.

Mail servers (`smtp`, `imap`) are not supported yet. Postfix, the usual SMTP
server, refuses to start in pqassay's container: its start-up changes file
ownership, which needs capabilities the application does not get
(`--cap-drop ALL`; Postfix 3.10 reports "chown ... Operation not permitted"
and "Postfix integrity check failed"). pqassay keeps these restrictions
rather than loosen them for one server.

When no handshake gets past the upgrade (the client never sends a
ClientHello), the run ends with an error instead of failed checks, because
nothing was learnt about TLS. The message says why where it can: PostgreSQL
answers the `SSLRequest` with "N" when `ssl` is off, and MySQL and MariaDB
end the connection before TLS when the client's address matches no account
("Host ... is not allowed to connect"), so a test server needs an account for
any host (`'%'`).

PostgreSQL 18 takes a group list in `ssl_groups`, with OpenSSL's tuple
syntax: `ssl_groups = 'X25519MLKEM768 / X25519:P-256'`. Before 18, the
setting was `ssl_ecdh_curve` and took a single curve, so a PostgreSQL 17
server cannot offer the hybrid group even on OpenSSL 3.5 (it refuses to
start with `ssl_ecdh_curve = X25519MLKEM768`: "ECDH: unrecognized curve
name"; example `postgres-broken-17`).

MySQL 26.7 and later, built with OpenSSL 3.5 as the official `mysql` image
is, prefer the hybrid group by default and keep classical groups as fallback
(server variable `tls_kex`, empty by default; `force_pqc` refuses classical
clients). MySQL 9.7 LTS has no such setting: on the same OpenSSL 3.5.10 it
accepted only P-256, P-384 and P-521, also with an OpenSSL configuration file
that lists `X25519MLKEM768` (example `mysql-broken-97`). The official
`mariadb` image (11.8 and 12) is built on Ubuntu 24.04 with OpenSSL 3.0, which
has no post-quantum key exchange; MariaDB has no group setting either, so it
offers the hybrid group only when built against OpenSSL 3.5 (example
`mariadb-broken-official`).

### Invalid hybrid key shares

Real peers never send an invalid share, so these probes are built byte by
byte (`reference/go-tls/hybridshare.go` and `servershare.go`). RFC 8446
(sections 4.2.8 and 7.4.2) and the hybrid ML-KEM specification require the
receiver to abort with an alert; FIPS 203 (section 7.2) requires the check
on the ML-KEM encapsulation key. A valid share is sent first as a control:
if the application rejects that too, the result is inconclusive (a warning)
rather than a pass or a failure.

- Server role: the server gets an encapsulation key with one coefficient
  of 4095 and a share of 1215 instead of 1216 bytes. OpenSSL 3.5, Go 1.27
  and BoringSSL answer both with `illegal_parameter`. Java 27.0.1
  (SunJSSE) rejects the bad coefficient but answers the short share with a
  ServerHello for `X25519MLKEM768`, so the Java server example warns.
- Client role: the client gets a ciphertext of 1119 instead of 1120 bytes
  and an all-zero X25519 key, which makes the X25519 shared secret all
  zeros. OpenSSL 3.5, Go 1.27, Java 27, BoringSSL and wolfSSL 5.9.4 all
  abort. These checks run only when the client's first ClientHello carries
  an `X25519MLKEM768` key share; a client that lists `X25519` first sends no
  hybrid share and the checks are left out.
- Classical retry (client role): if the client rejects the invalid share
  and then connects again offering only classical groups, anyone on the
  network path can get a classical key exchange by breaking the first
  handshake. Retrying with `X25519MLKEM768` still offered is fine.

Application as an SSH server:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSH 10.2 client offering only `mlkem768x25519-sha256` | the key exchange completes with `mlkem768x25519-sha256` |
| Classic fallback | OpenSSH 8.9 client without `sntrup761x25519` (classical methods only) | the key exchange completes with a classical method |
| No downgrade | OpenSSH 10.2 client, default settings | the negotiated method is post-quantum |
| OpenSSH 9.x clients (warning; failure with `strict: true`) | OpenSSH 9.6 client, default settings (`sntrup761x25519` hybrid, no ML-KEM) | the negotiated method is post-quantum |

An SSH key exchange counts as completed only when the reference client logs
`SSH2_MSG_SERVICE_ACCEPT`, the first message the server sends under the new
keys. A server that negotiates `mlkem768x25519-sha256` but derives the wrong
shared secret therefore fails, and the report says so. The clients never log
in. In SSH the client's preference order decides (RFC 4253, section 7.1), so
the server's order of `KexAlgorithms` cannot downgrade a client; what can is a
server list without any post-quantum method, which the downgrade check catches.

The SSH server is also tested against Go `golang.org/x/crypto/ssh`
(v0.62.0, built with Go 1.27.5), Dropbear, PuTTY and libssh, one report row each:

| Client | Must get | Why it is in the matrix |
| --- | --- | --- |
| Go `x/crypto/ssh`, default settings | `mlkem768x25519-sha256` | Go's default list puts ML-KEM first; no `sntrup761x25519`, so a server that only added sntrup leaves Go clients classical |
| Go `x/crypto/ssh` without ML-KEM | a classical method | a Go program that has not migrated; it knows only ECDH (P-256/384/521), `curve25519-sha256` and `diffie-hellman-group14`, no group16/18 or group exchange |
| Dropbear 2025.89 (Ubuntu 26.04), default settings | a post-quantum method | the SSH implementation of most embedded Linux systems; offers `sntrup761x25519-sha512` first, then `mlkem768x25519-sha256`, an independent implementation of both |
| Dropbear 2020.81 (Ubuntu 22.04) | a classical method | embedded devices that will not be updated: `curve25519`, ECDH and `diffie-hellman-group14` only |
| PuTTY 0.83 `plink` (Ubuntu 26.04), default settings | a post-quantum method | the most widely used SSH client on Windows, with its own implementation of every hybrid; offers `sntrup761x25519-sha512` first, then `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384` and `mlkem768nistp256-sha256` |
| libssh 0.12.2 (built from the upstream tag), default settings | a post-quantum method | the C library behind many non-OpenSSH programs (curl's SFTP/SCP, KDE, GNOME, libvirt, Ansible's pylibssh); prefers `mlkem768x25519-sha256`, an independent implementation on OpenSSL's ML-KEM |
| libssh 0.11.3 (Ubuntu 26.04 LTS package) | a classical method | libssh-based software on the current LTS release has no post-quantum key exchange at all |

The Go and libssh probes stop right after the key exchange (when the server
answers the "none" authentication request, the first message under the new
keys), so they never log in, and print one line of JSON with the negotiated
method.

Dropbear and PuTTY can neither log the key exchange method under its SSH
name nor configure it on the command line, so they run
behind `ssh-relay` (`reference/ssh-relay/relay`), a TCP relay that copies
every byte unchanged and records the two KEXINIT proposals, which are sent in
clear text. The method is the first one on the client's list that the server
also offers (RFC 4253, section 7.1). The key exchange counts as completed
only when the peer's own messages show that it got past it: Dropbear's
"No auth methods could be used" or password prompt, or its server log of
an authentication attempt; PuTTY's password prompt or "No supported
authentication methods available". PuTTY accepts the host key once
without storing it. Dropbear 2020.81 cannot turn off password
authentication, so it tries a few empty passwords, which the server under
test sees as failed logins.

Application as an SSH client:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSH 10.2 sshd accepting only `mlkem768x25519-sha256` | the client logs in after a key exchange with `mlkem768x25519-sha256` |
| Classic fallback | OpenSSH 8.9 sshd without `sntrup761x25519` | the client logs in after a classical key exchange |
| Prefers post-quantum | OpenSSH 10.2 sshd, default settings | the negotiated method is post-quantum |

For the SSH client role, the method, the completion of the key exchange and
the login are read from sshd's own debug log. As for TLS, the client's exit
code must agree with it.

The SSH client also connects to Go `golang.org/x/crypto/ssh`, Dropbear and
libssh servers, one report row each:

| Server | Must get | Why it is in the matrix |
| --- | --- | --- |
| Go `x/crypto/ssh`, default settings | `mlkem768x25519-sha256` | Go has no `sntrup761x25519`, so a client that offers only sntrup as its post-quantum method gets a classical key exchange from Go servers |
| Go `x/crypto/ssh` without ML-KEM | a classical method | a Go server that has not migrated; no group16/18 or group exchange |
| Dropbear 2025.89, default settings | a post-quantum method | embedded Linux servers; supports both `sntrup761x25519` and `mlkem768x25519` |
| Dropbear 2020.81 | a classical method | embedded devices that will not be updated; no group16/18 |
| libssh 0.12.2 (built from the upstream tag), default settings | a post-quantum method | the C library behind many non-OpenSSH servers and appliances; prefers `mlkem768x25519-sha256`, an independent implementation on OpenSSL's ML-KEM |
| libssh 0.11.3 (Ubuntu 26.04 LTS package) | a classical method | libssh-based servers on the current LTS release has no post-quantum key exchange at all |

The Go and libssh servers let the application log in with its key and
answer every command with exit status 0 without running anything; they
report the method and whether the login succeeded as JSON. Dropbear runs unprivileged behind
`ssh-relay`, and the login is read from its log.

The downgrade checks look at which group or method honest peers end up with.
They do not simulate an active attacker on the network.

### Known-answer tests (optional)

A handshake with honest peers never sends an encapsulation key that fails
the ML-KEM modulus check, a modified ciphertext that needs implicit
rejection, or a low-order X25519 point. If your repository implements or
wraps these primitives itself, add a `kat:` harness and pqassay feeds it
the [Wycheproof](https://github.com/C2SP/wycheproof) test vectors
(vendored and pinned by checksum in [`kat/vectors`](../kat/vectors/wycheproof)):

| Check | Vectors | Passes when |
| --- | --- | --- |
| ML-KEM-768 key generation | 100 seeds | the encapsulation key from each 64-byte seed matches FIPS 203 |
| ML-KEM-768 encapsulation | 265, 132 of them invalid | ciphertext and shared secret match for fixed randomness; keys that fail the modulus check or have the wrong length are rejected |
| ML-KEM-768 decapsulation | 201, 40 of them invalid | the shared secret matches, including implicit rejection of modified ciphertexts; malformed keys and ciphertexts are rejected |
| ML-KEM-1024 key generation, encapsulation, decapsulation | 100, 269 (136 invalid), 202 (40 invalid) | as for ML-KEM-768; the size of CNSA 2.0 and of the NIST-curve hybrids `SecP384r1MLKEM1024` and `mlkem1024nistp384-sha384` |
| ML-KEM-512 key generation, encapsulation, decapsulation | 100, 261 (128 invalid), 200 (40 invalid) | as for ML-KEM-768; in FIPS 203, though no hybrid uses it |
| X25519 | 518 | the shared secret matches RFC 7748, including twist and low-order points (rejecting those marked acceptable is allowed) |
| TLS `X25519MLKEM768` combiner, client and server side | 24 and 23 ([combiner vectors](../kat/vectors/combiner)) | the shared secret is the ML-KEM-768 secret followed by the X25519 secret, shares are split in that order, a modified ML-KEM ciphertext gives the implicit-rejection secret, and low-order X25519 keys, wrongly sized shares and keys failing the modulus check are refused |
| SSH `mlkem768x25519-sha256` combiner, client and server side | 24 and 23 | as for TLS, with the secret SHA-256 of the concatenation (RFC 10042) |

The harness is a container that reads one JSON request per line on stdin and
writes one JSON response per line on stdout, in any order, matched by `id`.
Byte strings are hex:

| Request | Response |
| --- | --- |
| `{"id": "…", "op": "mlkem768.keygen", "seed": "…"}` | `{"id": "…", "ek": "…"}` |
| `{"id": "…", "op": "mlkem768.encaps", "ek": "…", "m": "…"}` | `{"id": "…", "c": "…", "k": "…"}` |
| `{"id": "…", "op": "mlkem768.decaps", "seed": "…", "c": "…"}` | `{"id": "…", "k": "…"}` |
| `{"id": "…", "op": "x25519", "private": "…", "public": "…"}` | `{"id": "…", "shared": "…"}` |
| `{"id": "…", "op": "x25519mlkem768.decaps", "seed": "…", "x25519_private": "…", "share": "…"}` | `{"id": "…", "k": "…"}` |
| `{"id": "…", "op": "x25519mlkem768.encaps", "client_share": "…", "m": "…", "x25519_private": "…"}` | `{"id": "…", "server_share": "…", "k": "…"}` |

ML-KEM-1024 and ML-KEM-512 use the same three requests with `mlkem1024.` and
`mlkem512.` instead of `mlkem768.`. The SSH combiner uses the two combiner
requests with `mlkem768x25519-sha256.` instead of `x25519mlkem768.`. In the
combiner requests, `seed` is the client's 64-byte ML-KEM-768 seed, `share`
the server's share (ML-KEM ciphertext then X25519 public key),
`client_share` the client's share (encapsulation key then X25519 public
key), `m` the 32-byte ML-KEM encapsulation randomness and `x25519_private`
the side's own X25519 private key.

Answer `{"id": "…", "error": "…"}` for a rejected input and
`{"id": "…", "unsupported": true}` for an operation your code does not
implement; a check whose operation is unsupported for every vector is left
out of the report. The harness runs once, with no network, a read-only file
system and no capabilities. [`examples/kat-good`](../examples/kat-good) is a
complete harness on the Go standard library (no ML-KEM-512 there), and
[`examples/kat-good-openssl`](../examples/kat-good-openssl) one in C on
OpenSSL 3.5 with all three sizes. pqassay never computes these
values itself: every expected value comes from the vector files. The
combiner vectors come from OpenSSL 3.5's own `X25519MLKEM768` KEM and its
SHA-256 ([how](../kat/vectors/combiner/README.md)); the Go standard library
harness in `kat-good` passes all of them.

In an application, a wrong hybrid combiner (for example the wrong
concatenation order or hash) also fails the interoperability checks,
because the reference peers derive a different shared secret. The combiner
checks are for code that has no handshake to test, such as a library that
implements the hybrid itself: `kat-broken-combiner-order` and
`kat-broken-ssh-sha3` fail them.

The result is a single comment on the pull request with pass/fail, an
explanation for every failure, and the source lines that look like TLS group
or SSH key exchange configuration.

### Root cause: system OpenSSL too old

When a TLS role is set, pqassay reads the package database of the built
application image (dpkg, including distroless `status.d`, and apk) without
running it, and names the system OpenSSL in the report ("How this was
tested"). If the interop check fails and that OpenSSL is older than 3.5,
the first release with ML-KEM and `X25519MLKEM768`, the failure says so
and points to a newer base image. The hint is only a lead: runtimes that
bundle their own TLS library (Go, Node.js, Java, rustls) do not use the
system OpenSSL, and images without a package database (scratch, static
binaries) get no hint. Example: `php-apache-broken-bookworm` (Debian 12,
OpenSSL 3.0).

## What is tested

Every run starts with known-answer controls. Before the application is
judged, each client that tests a TLS server (the OpenSSL 3.5 reference
client, the OpenSSL 3.0 legacy client and every client of the peer matrix)
connects to two OpenSSL 3.5 servers whose answer is known: a migrated one
(`X25519MLKEM768 / X25519:secp256r1:secp384r1`), where hybrid-capable clients
must get `X25519MLKEM768` and the others a classical group, and a
classical-only one, where every client must get a classical group and the
client that offers only `X25519MLKEM768` must fail. If any control gives
another answer, the run stops as inconclusive (`overall: error`, the error
starts with `inconclusive:` and lists the controls that failed) instead of
passing or failing the application. The report lists the controls under "How
this was tested".

The servers that test the application as a client (the interoperability,
fallback and hybrid preference servers, and every server of the peer matrix)
are controlled the same way. Two OpenSSL clients connect to each of them: an
OpenSSL 3.5 client that offers only `X25519MLKEM768`, which must get it from
every server that supports it and fail elsewhere, and an OpenSSL 3.0 client,
which must get a classical group from every server that accepts one. What
the server reports about each connection is read exactly as it is read for
the application, and must agree both with the known answer and with what the
control client itself saw.

Tests of pqassay itself:

- Unit tests for parsing real `openssl s_client` output and for each check's
  decision logic: `python3 -m unittest discover -s tests`.
- Parsing of real `openssl s_server -trace` output from OpenSSL 3.5 and 3.0,
  including a HelloRetryRequest.
- Parsing of real `ssh -vv` logs from OpenSSH 10.2, 9.6 and 8.9: completed,
  refused, unreachable, and a wrong hybrid secret; and of real `sshd` logs from
  OpenSSH 10.2 and 8.9.
- Parsing of real output of the Go, rustls and Java TLS peers and of the Go
  SSH peer (client and server), of real `ssh-relay` reports for Dropbear
  2025.89 and 2020.81 (both roles) and PuTTY 0.83, of the libssh peer, and the peer matrix decision logic.
- Known-answer test logic (expected values, rejections, missing and
  unsupported answers) and the checksum pinning of the vector files.
- End-to-end runs of every example against OpenSSL 3.5.10 (built from the
  upstream release),
  OpenSSL 3.0.2 (Ubuntu 22.04), the peer matrix (Go 1.27.5, rustls 0.23.49,
  Java 27.0.1, Java 21.0.13, BoringSSL 7ed38a89a1a4,
  OpenSSL 4.1.1), and OpenSSH 10.2p1,
  9.6p1 and 8.9p1 (Ubuntu 26.04, 24.04, 22.04), Go `x/crypto/ssh` v0.62.0
  Dropbear 2025.89 and 2020.81, PuTTY 0.83, and libssh 0.12.2 and 0.11.3:
  `python3 tests/run_examples.py`.
- A mutation corpus of 30 TLS servers, each the good migration with one key
  exchange setting changed (group list, order, tuples, server preference,
  protocol versions). For each one, [`tests/mutants/mutants.json`](../tests/mutants/mutants.json)
  records which real clients it breaks, worked out from how those clients
  behave. Every mutant that breaks a client must fail and every harmless one
  must pass; the job summary shows the confusion matrix:
  `python3 tests/run_mutants.py`.

## Known limitations

- Only TLS 1.3, and `X25519MLKEM768` unless `require-group` names another
  group; for SSH, only key exchange, with
  OpenSSH, Go `x/crypto/ssh`, Dropbear, PuTTY (client only) and libssh as
  reference implementations.
- For TLS 1.2 handshakes in the client role, finite-field DHE groups are
  not reported (TLS 1.2 sends the raw parameters, not a group name).
- In simple mode, pull requests from forks get a comment only through the
  fork comment workflow, and that comment shows results without the
  explanations. Neither secure mode nor the fork comment workflow has been
  exercised on a real fork pull request yet.
- BoringSSL has no releases; the peer is a pinned commit of its main branch.
- ML-DSA certificates: without `require-signature`, they are checked in
  the server role only, and only for the handshake signature (the reference
  clients do not validate the server's chain). With `require-signature`, the
  client role is checked against a full ML-DSA chain. The certificate chain
  check reads the chain the server sends but does not validate it against a
  root store: it cannot tell a public CA from a private one, and it does not
  check names or revocation. Composite (hybrid) ML-DSA certificates are not covered, because
  OpenSSL 3.5 offers only `mldsa44`, `mldsa65` and `mldsa87` in TLS. Client
  certificates (mutual TLS) are checked in the server role only, with
  `client-certificate: required`.
- Not covered yet: liboqs as a peer, and ACVP vectors. Known-answer tests
  cover ML-KEM-512, ML-KEM-768, ML-KEM-1024 and X25519, and only for
  repositories that provide a `kat:` harness.
