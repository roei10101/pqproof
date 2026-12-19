#!/usr/bin/env python3
"""pqassay: post-quantum (ML-KEM hybrid) migration checks for TLS and SSH.

Builds the application under test from its pqassay.yml, starts it in an
isolated Docker network and runs TLS handshakes against it from reference
peers:

  * OpenSSL 3.5 LTS (reference/openssl-3.5), built from the upstream release,
    which supports X25519MLKEM768
  * OpenSSL 3.0 (reference/legacy), which has no post-quantum key exchange

`ssh-server:` and `ssh-client:` sections add SSH key exchange checks against
OpenSSH; see ssh_kex.py.

The result is written as JSON and as a Markdown report. Exit status:
0 = all checks passed (warnings allowed), 1 = at least one check failed,
2 = pqassay could not run the checks (configuration or infrastructure).

Only the Python standard library and the docker CLI are required.
"""

from __future__ import annotations

import argparse
import calendar
import difflib
import functools
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

# Check modules (ssh_kex) import this module as "pqassay". When it runs as a
# script it is "__main__"; registering it under its own name keeps a single
# copy, so exceptions and data classes are shared.
if __name__ == "__main__":
    sys.modules.setdefault("pqassay", sys.modules[__name__])

HYBRID_GROUP = "X25519MLKEM768"
# Other post-quantum groups OpenSSL 3.5 implements. When the application does
# not accept HYBRID_GROUP, pqassay tries each of these to explain why.
OTHER_HYBRID_GROUPS = ("SecP256r1MLKEM768", "SecP384r1MLKEM1024")
PURE_MLKEM_GROUPS = ("MLKEM768", "MLKEM1024")
# Groups a policy may require (pqassay.yml "require-group"). HYBRID_GROUP is
# checked anyway; the others are what policies such as CNSA 2.0 (ML-KEM-1024)
# or a FIPS-only stack (NIST curves) ask for.
POLICY_GROUPS = (HYBRID_GROUP, *OTHER_HYBRID_GROUPS, *PURE_MLKEM_GROUPS)
# Handshake signatures a policy may require (pqassay.yml "require-signature"),
# by their TLS 1.3 SignatureScheme names (draft-ietf-tls-mldsa), which are
# also OpenSSL's names. CNSA 2.0 asks for ML-DSA-87.
POLICY_SIGNATURES = ("mldsa44", "mldsa65", "mldsa87")
# TLS 1.3 signature algorithms without ML-DSA, for the certificate fallback
# probe: an OpenSSL 3.5 client that cannot verify ML-DSA signatures.
CLASSICAL_SIGALGS = ":".join((
    "ECDSA+SHA256", "ECDSA+SHA384", "ECDSA+SHA512", "ed25519", "ed448",
    "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
    "rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512",
    "RSA+SHA256", "RSA+SHA384", "RSA+SHA512",
))
# Groups a TLS stack may legitimately use for a classical fallback.
CLASSICAL_GROUPS = {
    "X25519", "X448", "secp256r1", "prime256v1", "P-256", "secp384r1",
    "P-384", "secp521r1", "P-521", "ffdhe2048", "ffdhe3072", "ffdhe4096",
    "ffdhe6144", "ffdhe8192", "brainpoolP256r1tls13", "brainpoolP384r1tls13",
    "brainpoolP512r1tls13",
}
REPO_ROOT = Path(__file__).resolve().parent.parent
REPORT_MARKER = "<!-- pqassay-report -->"
# Prebuilt reference images, published by .github/workflows/publish-reference.yml.
# The tag is derived from the build directory's content, so a pulled image
# always matches the Dockerfile in this checkout; if no such tag exists, the image is
# built locally instead.
REFERENCE_REGISTRY = "ghcr.io/roei10101/pqassay"


@dataclass(frozen=True)
class ReferenceImage:
    """A reference peer image: built from reference/<directory>, optionally
    from one named stage (target) of a multi-stage Dockerfile."""

    directory: str
    target: str | None = None

    @property
    def name(self) -> str:
        """Image name in the registry (the target, or else the directory)."""
        return self.target or self.directory


REFERENCE_IMAGES = {
    "reference": ReferenceImage("openssl-3.5"),
    "legacy": ReferenceImage("legacy"),
    # Peer matrix: TLS stacks other than OpenSSL, each wrapped in a small
    # "tls-probe" program that prints one JSON line per handshake.
    "go-tls": ReferenceImage("go-tls"),
    "rustls": ReferenceImage("rustls"),
    "java27": ReferenceImage("java", "java27"),
    "java21": ReferenceImage("java", "java21"),
    "boringssl": ReferenceImage("boringssl"),
    "openssl-4.1": ReferenceImage("openssl-4.1"),
    # SSH: OpenSSH clients (and, for the SSH client role, servers).
    "openssh-10": ReferenceImage("openssh-10"),
    "openssh-9.6": ReferenceImage("openssh-9.6"),
    "openssh-8.9": ReferenceImage("openssh-8.9"),
    "go-ssh": ReferenceImage("go-ssh"),
    "dropbear-2025": ReferenceImage("ssh-relay", "dropbear-2025"),
    "dropbear-2020": ReferenceImage("ssh-relay", "dropbear-2020"),
    "putty-0.83": ReferenceImage("ssh-relay", "putty-0.83"),
    "libssh-0.12": ReferenceImage("libssh", "libssh-0.12"),
    "libssh-0.11": ReferenceImage("libssh", "libssh-0.11"),
}
SSH_PEER_NAMES = ("openssh-10", "openssh-9.6", "openssh-8.9", "go-ssh", "dropbear-2025",
                  "dropbear-2020", "putty-0.83", "libssh-0.12", "libssh-0.11")
# Local tag prefix for the peer matrix images ("pqassay/peer:go-tls", ...).
PEER_IMAGE_PREFIX = "pqassay/peer:"


@dataclass(frozen=True)
class PeerProfile:
    """One peer of the matrix: a TLS stack and how it is configured.

    In SERVER_PEER_PROFILES the peer is a client and the application is the
    server; in CLIENT_PEER_PROFILES the peer is a server. expects is what a
    correctly migrated application must end up with against this peer:
    "hybrid" (the peer supports X25519MLKEM768, so it must be used) or
    "classical" (the peer has no post-quantum support, so the application
    must still connect, over TLS 1.3 with a classical group).
    """

    id: str
    image: str                   # key in REFERENCE_IMAGES
    label: str
    expects: str                 # "hybrid" or "classical"
    why: str                     # why this client is in the matrix
    args: tuple[str, ...] = ()
    env: tuple[str, ...] = ()    # KEY=VALUE pairs for the peer container


# The server-role peer matrix. A single reference client cannot soundly
# gate a migration: TLS stacks differ in the groups they implement, the key
# shares they send first and how they handle a HelloRetryRequest. Each
# profile below is here because it behaves differently from the OpenSSL
# peers in at least one of these ways.
SERVER_PEER_PROFILES = [
    PeerProfile(
        id="go-default", image="go-tls", expects="hybrid",
        label="Go crypto/tls client, default settings",
        why="Go has offered X25519MLKEM768 by default since Go 1.24; much server-to-server "
            "and API traffic is Go."),
    PeerProfile(
        id="go-classical", image="go-tls", expects="classical",
        label="Go crypto/tls client without PQC (GODEBUG=tlsmlkem=0)",
        env=("GODEBUG=tlsmlkem=0",),
        why="A Go program that has not migrated. Go implements only X25519, P-256, P-384 "
            "and P-521, and its first key share is P-384."),
    PeerProfile(
        id="go-nist-only", image="go-tls", expects="classical",
        label="Go crypto/tls client with NIST curves only (P-256, P-384)",
        args=("-groups", "secp256r1:secp384r1"),
        why="Clients in FIPS mode and many embedded and hardware TLS stacks offer only NIST "
            "curves: X25519 was not approved for FIPS 140 before SP 800-186 (2023), and "
            "many validated modules still lack it. A server whose only classical group is "
            "X25519 locks them out."),
    PeerProfile(
        id="go-split-clienthello", image="go-tls", expects="hybrid",
        label="Go crypto/tls client, ClientHello in two TCP segments",
        args=("-split-first-write", "200"),
        why="A hybrid ClientHello is about 1.5 KB (1.8 KB from Chrome), so on real networks "
            "it often arrives in two TCP segments. Servers, proxies and SNI routers that "
            "expect the whole ClientHello from one read drop these clients (tldr.fail). "
            "This client sends its first 200 bytes, pauses 200 ms, then sends the rest."),
    PeerProfile(
        id="rustls-default", image="rustls", expects="hybrid",
        label="rustls client, default settings (aws-lc-rs)",
        why="rustls sends a key share for X25519MLKEM768 only, so a server without the "
            "hybrid group must complete a HelloRetryRequest."),
    PeerProfile(
        id="rustls-classical", image="rustls", expects="classical",
        label="rustls client without PQC (X25519, P-256, P-384)",
        args=("-groups", "X25519:secp256r1:secp384r1"),
        why="A rustls program that has not migrated. rustls implements no X448 or "
            "finite-field (ffdhe) groups."),
    PeerProfile(
        id="java27-default", image="java27", expects="hybrid",
        label="Java 27 client, default settings",
        why="Java 27 offers X25519MLKEM768 first by default (JEP 527)."),
    PeerProfile(
        id="java21-default", image="java21", expects="classical",
        label="Java 21 LTS client (no PQC)",
        why="Java 21 is the most widely deployed JDK and has no post-quantum TLS groups."),
    PeerProfile(
        id="boringssl-default", image="boringssl", expects="hybrid",
        label="BoringSSL client, default settings (as in Chrome)",
        why="BoringSSL is the TLS library of Chrome and Android. It sends key shares for "
            "X25519MLKEM768 and X25519."),
    PeerProfile(
        id="boringssl-classical", image="boringssl", expects="classical",
        label="BoringSSL client without PQC (X25519, P-256, P-384)",
        args=("-groups", "X25519:P-256:P-384"),
        why="BoringSSL's groups before post-quantum key exchange, as used by browsers that "
            "have not enabled it. BoringSSL implements no X448 or ffdhe groups."),
    PeerProfile(
        id="openssl41-default", image="openssl-4.1", expects="hybrid",
        label="OpenSSL 4.1 client, default settings",
        why="The newest OpenSSL series, built from the upstream release. The main reference "
            "stays on the 3.5 LTS; this client checks the application against defaults that "
            "will reach distributions and runtimes next."),
]

# The client-role peer matrix: the same TLS stacks as servers. They differ in
# whose preference wins and in when they send a HelloRetryRequest, which
# exercises paths of the application's TLS client that the OpenSSL servers
# do not.
CLIENT_PEER_PROFILES = [
    PeerProfile(
        id="go-default", image="go-tls", expects="hybrid",
        label="Go crypto/tls server, default settings",
        why="A Go server prefers X25519MLKEM768 over the client's order and asks for it "
            "with a HelloRetryRequest if the client sent no hybrid key share."),
    PeerProfile(
        id="go-classical", image="go-tls", expects="classical",
        label="Go crypto/tls server without PQC (GODEBUG=tlsmlkem=0)",
        env=("GODEBUG=tlsmlkem=0",),
        why="A Go server that has not migrated. It implements only X25519, P-256, P-384 "
            "and P-521."),
    PeerProfile(
        id="rustls-default", image="rustls", expects="hybrid",
        label="rustls server, default settings (aws-lc-rs)",
        why="rustls servers follow their own order (X25519MLKEM768, P-384, X25519, P-256) "
            "and use a HelloRetryRequest to get it."),
    PeerProfile(
        id="rustls-classical", image="rustls", expects="classical",
        label="rustls server without PQC (X25519, P-256, P-384)",
        args=("-groups", "X25519:secp256r1:secp384r1"),
        why="A rustls server that has not migrated. rustls implements no X448 or "
            "finite-field (ffdhe) groups."),
    PeerProfile(
        id="java27-default", image="java27", expects="hybrid",
        label="Java 27 server, default settings",
        why="A Java 27 server supports X25519MLKEM768 (JEP 527) and follows the client's "
            "order of groups."),
    PeerProfile(
        id="java21-default", image="java21", expects="classical",
        label="Java 21 LTS server (no PQC)",
        why="Java 21 is the most widely deployed JDK and has no post-quantum TLS groups."),
    PeerProfile(
        id="boringssl-default", image="boringssl", expects="hybrid",
        label="BoringSSL server, default settings",
        why="BoringSSL servers (Google front ends, Cloudflare and others use it) prefer "
            "X25519MLKEM768 and ask for it with a HelloRetryRequest."),
    PeerProfile(
        id="boringssl-classical", image="boringssl", expects="classical",
        label="BoringSSL server without PQC (X25519, P-256, P-384)",
        args=("-groups", "X25519:P-256:P-384"),
        why="A BoringSSL server that has not migrated. BoringSSL implements no X448 or "
            "ffdhe groups."),
    PeerProfile(
        id="openssl41-default", image="openssl-4.1", expects="hybrid",
        label="OpenSSL 4.1 server, default settings",
        why="The newest OpenSSL series, built from the upstream release. Like OpenSSL 3.5 it "
            "puts X25519MLKEM768 in its own preference tuple and asks for it with a "
            "HelloRetryRequest if the client sent no hybrid key share."),
]
PROBE_TIMEOUT_S = 30
READY_TIMEOUT_S = 30
# One readiness attempt (a TCP connection from a throwaway container).
READY_ATTEMPT_TIMEOUT_S = 20
# Upper bound for pqassay.yml "startup-timeout": long enough for a JVM or a
# server that loads data on start, short enough that a server that never
# listens still fails within the job's time.
MAX_STARTUP_TIMEOUT_S = 600

# Source patterns that usually configure TLS key exchange groups or SSH key
# exchange methods. Used only to point the reader at likely relevant lines;
# never to decide pass/fail.
CONFIG_HINT_PATTERNS = [
    r"set1_groups", r"set1_curves", r"set_groups", r"Groups\s*=",
    r"supportedGroupsTLS13\s*=",
    r"Curves\s*=", r"-groups\b", r"-curves\b", r"ssl_ecdh_curve",
    r"ssl_conf_command\s+Groups", r"[Cc]urvePreferences", r"ecdh_curve", r"ecdhCurve",
    r"SSLOpenSSLConfCmd\s+(Groups|Curves)", r"SSL_OP_CIPHER_SERVER_PREFERENCE",
    r"ServerPreference", r"\bTLS_GROUPS\b",
    # Erlang/OTP ssl (Elixir, Erlang): TLS 1.3 groups and TLS 1.2 curves.
    r"supported_groups", r"\beccs\b",
    # PostgreSQL 18+ postgresql.conf.
    r"\bssl_groups\b",
    # Caddyfile "curves" subdirective and HAProxy "curves" bind option.
    r"^\s*curves\s", r"\scurves\s+[A-Za-z]",
    # SSH: OpenSSH/Dropbear config, Go x/crypto/ssh, libssh, paramiko, Apache MINA.
    r"KexAlgorithms", r"KeyExchanges", r"SSH_BIND_OPTIONS_KEY_EXCHANGE",
    r"SSH_OPTIONS_KEY_EXCHANGE", r"disabled_algorithms", r"setKeyExchangeFactories",
]
# Files without a suffix that are worth searching.
HINT_FILE_NAMES = {"Dockerfile", "sshd_config", "ssh_config", "Caddyfile"}
HINT_FILE_SUFFIXES = {
    ".c", ".h", ".cc", ".cpp", ".hpp", ".go", ".rs", ".py", ".java", ".kt",
    ".js", ".mjs", ".cjs", ".ts", ".rb", ".php", ".cs", ".ex", ".exs", ".erl",
    ".pl", ".pm", ".hs",
    ".conf", ".cnf", ".cfg", ".ini",
    ".yml", ".yaml", ".toml", ".json", ".sh", ".env",
}


class ConfigError(Exception):
    """The user's pqassay.yml is missing or invalid."""


class InfraError(Exception):
    """pqassay itself could not run (docker, build, app start-up...)."""


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

@dataclass
class RoleConfig:
    """How to build (and for servers, reach) the application in one role."""

    # Built from dockerfile and context, or, with image set (pqassay.yml
    # "image"), a prebuilt image is used as is and both are None.
    dockerfile: Path | None
    context: Path | None
    port: int | None = None
    # TLS roles only: a post-quantum group the team's policy requires
    # (pqassay.yml "require-group"), e.g. SecP384r1MLKEM1024 for CNSA 2.0.
    require_group: str | None = None
    # Where require_group came from, for reports: "require-group" or the
    # profile that set it ("profile: cnsa2").
    require_group_source: str = "require-group"
    # TLS roles only: an ML-DSA signature scheme the policy requires
    # (pqassay.yml "require-signature"), e.g. mldsa87.
    require_signature: str | None = None
    # TLS server role only: the server requires client certificates (mTLS),
    # pqassay.yml "client-certificate: required".
    client_certificate: bool = False
    # TLS roles only: an ML-DSA signature scheme the policy requires
    # (pqassay.yml "require-signature"), e.g. mldsa87.
    require_signature: str | None = None
    # TLS server role and endpoints only: a TLS 1.3 cipher suite the server
    # must select whenever the client offers it, set by a profile (cnsa2:
    # TLS_AES_256_GCM_SHA384); see check_cipher_suite.
    require_cipher_suite: str | None = None
    # Server roles only: seconds to wait for the application to accept TCP
    # connections after its container starts (pqassay.yml "startup-timeout").
    startup_timeout: int = READY_TIMEOUT_S
    # Server role only: performance budget (pqassay.yml "max-handshake-bytes"
    # and "max-handshake-ms"), see check_performance.
    max_handshake_bytes: int | None = None
    max_handshake_ms: float | None = None
    image: str | None = None
    # TLS server role only: the application protocol that upgrades to TLS
    # (pqassay.yml "starttls"), e.g. "postgres"; None for TLS from the start.
    starttls: str | None = None


@dataclass
class UpstreamConfig:
    """The application behind a reverse proxy (pqassay.yml "upstream:"):
    the server role is then the proxy, which reaches this container by host
    on the same internal network."""

    role: RoleConfig
    host: str = "app"
    # HTTP path requested through the proxy by the check server.proxy-forwarding.
    path: str = "/"


@dataclass
class EndpointConfig:
    """A live TLS server to check (pqassay.yml "endpoint:" or --endpoint),
    for monitoring a deployment rather than testing a pull request."""

    host: str
    port: int = 443
    require_group: str | None = None
    require_group_source: str = "require-group"
    require_signature: str | None = None
    require_signature: str | None = None
    require_cipher_suite: str | None = None
    max_handshake_bytes: int | None = None
    max_handshake_ms: float | None = None
    starttls: str | None = None

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass
class Config:
    server: RoleConfig | None
    client: RoleConfig | None
    # strict: findings that are warnings by default become failures.
    strict: bool = False
    # Directory that holds the code under test; report paths are relative to it.
    source_root: Path = field(default_factory=Path.cwd)
    # The application as an SSH server (key exchange checks, ssh_kex.py).
    ssh_server: RoleConfig | None = None
    # The application as an SSH client.
    ssh_client: RoleConfig | None = None
    # Known-answer test harness (kat.py).
    kat: RoleConfig | None = None
    # A live endpoint instead of an application built from source.
    endpoint: EndpointConfig | None = None
    # A named set of requirements (pqassay.yml "profile"), e.g. "cnsa2".
    profile: str | None = None
    # The application behind the server role when that is a reverse proxy.
    upstream: UpstreamConfig | None = None


def _parse_scalar(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
        return raw[1:-1]
    return raw


def parse_config_text(text: str) -> dict:
    """Parse the small YAML subset used by pqassay.yml format version 0.

    Supported: comments, top-level "key: value", and one level of nested
    mappings indented by spaces. Anything else is rejected, so a config is
    never half-understood.
    """
    data: dict = {}
    current: dict | None = None
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.split("#", 1)[0].rstrip() if "#" in line else line.rstrip()
        if not stripped.strip():
            continue
        if "\t" in line[: len(line) - len(line.lstrip())]:
            raise ConfigError(f"line {lineno}: tabs are not allowed for indentation")
        indent = len(stripped) - len(stripped.lstrip(" "))
        m = re.fullmatch(r"\s*([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)", stripped)
        if not m:
            raise ConfigError(f"line {lineno}: expected 'key: value', got {line.strip()!r}")
        key, value = m.group(1), m.group(2)
        target = data if indent == 0 else current
        if target is not None and key in target:
            # YAML parsers keep only the last of two equal keys; a second
            # server: section must not silently replace the first.
            raise ConfigError(f"line {lineno}: duplicate key '{key}'")
        if indent == 0:
            if value == "":
                current = {}
                data[key] = current
            else:
                data[key] = _parse_scalar(value)
                current = None
        else:
            if current is None:
                raise ConfigError(f"line {lineno}: unexpected indentation")
            if value == "":
                raise ConfigError(f"line {lineno}: nesting deeper than one level is not supported")
            current[key] = _parse_scalar(value)
    return data


def _unknown_keys_message(where: str, unknown: set[str], allowed: set[str]) -> str:
    parts = []
    for key in sorted(unknown):
        close = difflib.get_close_matches(key, sorted(allowed), n=1, cutoff=0.6)
        parts.append(f"'{key}'" + (f" (did you mean '{close[0]}'?)" if close else ""))
    return (f"unknown keys {where}: {', '.join(parts)}. "
            f"Allowed: {', '.join(sorted(allowed))}")


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _load_role(base: Path, root: Path, name: str, section: object,
               needs_port: bool) -> RoleConfig:
    if not isinstance(section, dict):
        raise ConfigError(f"'{name}' must be a section with indented keys")
    allowed = ROLE_KEYS[name]
    unknown = set(section) - allowed
    if unknown:
        raise ConfigError(_unknown_keys_message(f"in '{name}'", unknown, allowed))
    image = section.get("image")
    if image is not None:
        if "dockerfile" in section or "context" in section:
            raise ConfigError(f"'{name}': use either 'image' (a prebuilt image) or "
                              "'dockerfile'/'context' (pqassay builds it), not both")
        if not IMAGE_RE.fullmatch(image):
            raise ConfigError(f"'{name}.image' is not a Docker image reference: {image!r}")
        context = dockerfile = None
    else:
        context, dockerfile = _load_build(base, root, name, section)
    port = None
    if needs_port:
        try:
            port = int(section.get("port", ""))
        except ValueError:
            raise ConfigError(f"'{name}.port' must be an integer") from None
        if not 1 <= port <= 65535:
            raise ConfigError(f"'{name}.port' must be between 1 and 65535")
    require_group = section.get("require-group")
    _check_require_group(name, require_group)
    client_certificate = section.get("client-certificate")
    if client_certificate not in (None, "required"):
        raise ConfigError(f"'{name}.client-certificate' must be 'required' (the server asks "
                          f"every client for a certificate), got {client_certificate!r}")
    require_signature = section.get("require-signature")
    _check_require_signature(name, require_signature)
    require_signature = section.get("require-signature")
    _check_require_signature(name, require_signature)
    startup_timeout = READY_TIMEOUT_S
    if "startup-timeout" in section:
        raw = section["startup-timeout"]
        try:
            startup_timeout = int(raw)
        except ValueError:
            raise ConfigError(f"'{name}.startup-timeout' must be a whole number of seconds, "
                              f"got {raw!r}") from None
        if not 1 <= startup_timeout <= MAX_STARTUP_TIMEOUT_S:
            raise ConfigError(f"'{name}.startup-timeout' must be between 1 and "
                              f"{MAX_STARTUP_TIMEOUT_S} seconds, got {startup_timeout}")
    max_bytes = _budget(section, name, "max-handshake-bytes", int, 500, 1_000_000)
    max_ms = _budget(section, name, "max-handshake-ms", float, 0.1, 60_000)
    starttls = section.get("starttls")
    if starttls is not None:
        if starttls not in STARTTLS_PROTOCOLS:
            raise ConfigError(f"'{name}.starttls' must be one of "
                              f"{', '.join(STARTTLS_PROTOCOLS)}, got {starttls!r}")
        if max_ms is not None:
            raise ConfigError(f"'{name}.max-handshake-ms' cannot be combined with "
                              "'starttls': the handshake timing client speaks TLS only")
        if client_certificate is not None:
            raise ConfigError(f"'{name}.client-certificate' cannot be combined with "
                              "'starttls': the client certificate probes speak HTTP")
    return RoleConfig(dockerfile=dockerfile, context=context, port=port,
                      require_group=require_group, require_signature=require_signature,
                      client_certificate=client_certificate == "required",
                      startup_timeout=startup_timeout,
                      max_handshake_bytes=max_bytes, max_handshake_ms=max_ms,
                      starttls=starttls, image=image)


# A Docker image reference: [registry[:port]/]name[:tag][@sha256:digest].
# Docker itself checks the details; this keeps out anything a shell or the
# docker CLI could read as an option or a second argument.
IMAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}")


def _load_build(base: Path, root: Path, name: str, section: dict) -> tuple[Path, Path]:
    """The role's build context and Dockerfile, checked to be inside root."""
    context = (base / section.get("context", ".")).resolve()
    dockerfile = (base / section.get("dockerfile", "Dockerfile")).resolve()
    # resolve() follows symlinks, so a context that is (or passes through) a
    # symlink out of the source tree is caught here. Otherwise a pull request
    # could send arbitrary runner files to docker build as the build context.
    for label, target in (("build context", context), ("Dockerfile", dockerfile)):
        if not _inside(target, root):
            raise ConfigError(f"{name}: the {label} must be inside {root}, got {target}")
    if not context.is_dir():
        raise ConfigError(f"{name}: build context is not a directory: {context}")
    if not dockerfile.is_file():
        raise ConfigError(f"{name}: Dockerfile not found: {dockerfile}")
    return context, dockerfile


def _budget(section: dict, role: str, key: str, kind: type, low: float, high: float):
    if key not in section:
        return None
    raw = section[key]
    try:
        value = kind(raw)
    except ValueError:
        what = "a whole number" if kind is int else "a number"
        raise ConfigError(f"'{role}.{key}' must be {what}, got {raw!r}") from None
    if not low <= value <= high:
        raise ConfigError(f"'{role}.{key}' must be between {low:g} and {high:g}, got {raw}")
    return value


TOP_LEVEL_KEYS = {"version", "server", "client", "ssh-server", "ssh-client", "kat", "strict",
                  "endpoint", "upstream", "profile"}

# Profiles (pqassay.yml "profile"): one word that sets the requirements of a
# standard. cnsa2 = NSA CNSA 2.0: ML-KEM-1024 key establishment. The default
# required group is pure MLKEM1024, as in NSA's TLS profile
# (draft-becker-cnsa2-tls-profile, section 7.2.1); a team that deploys the
# hybrid can set require-group: SecP384r1MLKEM1024 instead.
PROFILES = {"cnsa2": {"groups": ("MLKEM1024", "SecP384r1MLKEM1024"),
                      "default_group": "MLKEM1024",
                      # draft-becker-cnsa2-tls-profile, section 7.1.
                      "cipher_suite": "TLS_AES_256_GCM_SHA384",
                      "label": "CNSA 2.0 (ML-KEM-1024)"}}


def _apply_profile(profile: str | None, name: str,
                   role: RoleConfig | EndpointConfig | None) -> None:
    """Give a TLS role the profile's required group, or check that the
    group it sets itself meets the profile."""
    if profile is None or role is None:
        return
    spec = PROFILES[profile]
    role.require_cipher_suite = spec.get("cipher_suite")
    if role.require_group is None:
        role.require_group = spec["default_group"]
        role.require_group_source = f"profile: {profile}"
    elif role.require_group not in spec["groups"]:
        raise ConfigError(f"'profile: {profile}' requires ML-KEM-1024, but '{name}.require-group' "
                          f"is {role.require_group}; use {' or '.join(spec['groups'])}, or "
                          "remove require-group to get the profile's default "
                          f"({spec['default_group']})")


def _load_profile(data: dict) -> str | None:
    if "profile" not in data:
        return None
    profile = str(data["profile"])
    if profile not in PROFILES:
        raise ConfigError(f"'profile' must be one of {', '.join(PROFILES)}, got {profile!r}")
    if not {"server", "client", "endpoint"} & set(data):
        raise ConfigError(f"'profile: {profile}' sets TLS requirements and needs a 'server:', "
                          "'client:' or 'endpoint:' section")
    return profile
# Keys of each section; schema/pqassay.schema.json must list the same.
ROLE_KEYS = {"server": {"dockerfile", "context", "image", "port", "require-group",
                        "require-signature", "startup-timeout", "client-certificate",
                        "max-handshake-bytes", "max-handshake-ms", "starttls"},
             "client": {"dockerfile", "context", "image", "require-group", "require-signature"},
             "ssh-server": {"dockerfile", "context", "image", "port", "startup-timeout"},
             "ssh-client": {"dockerfile", "context", "image"},
             "kat": {"dockerfile", "context", "image"},
             "upstream": {"dockerfile", "context", "port", "startup-timeout", "host", "path"},
             "endpoint": {"host", "port", "require-group", "require-signature",
                          "max-handshake-bytes", "max-handshake-ms"}}

# Application protocols whose upgrade to TLS pqassay performs before the
# handshake (openssl s_client -starttls). Only protocols tested end to end
# with a real server are listed.
STARTTLS_PROTOCOLS = ("postgres", "mysql")

# A DNS name or an IPv4 address; nothing a shell or docker could read as an
# option or a second argument.
HOST_RE = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                     r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?")


def _check_host(host: str, where: str) -> str:
    if not HOST_RE.fullmatch(host):
        raise ConfigError(f"{where} must be a host name or IPv4 address, got {host!r}")
    return host.rstrip(".")


# Container names the server role already uses on its network.
RESERVED_HOSTS = {"app-under-test", "localhost"}
# An HTTP request path: no spaces, control characters or a second line.
REQUEST_PATH_RE = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,199}")


def _load_upstream(base: Path, root: Path, section: object) -> UpstreamConfig:
    role = _load_role(base, root, "upstream", section, True)
    host = _check_host(section.get("host", "app"), "'upstream.host'")
    if "." in host or host.lower() in RESERVED_HOSTS:
        raise ConfigError("'upstream.host' must be a single name other than "
                          f"{', '.join(sorted(RESERVED_HOSTS))}, got {host!r}")
    path = section.get("path", "/")
    if not REQUEST_PATH_RE.fullmatch(path):
        raise ConfigError(f"'upstream.path' must be an HTTP path starting with '/', got {path!r}")
    return UpstreamConfig(role=role, host=host, path=path)


def _check_require_group(name: str, value: str | None) -> None:
    if value is not None and value not in POLICY_GROUPS:
        close = difflib.get_close_matches(value, POLICY_GROUPS, n=1, cutoff=0.6)
        raise ConfigError(f"'{name}.require-group' must be one of {', '.join(POLICY_GROUPS)}, "
                          f"got {value!r}"
                          + (f" (did you mean '{close[0]}'?)" if close else ""))


def _check_require_signature(name: str, value: str | None) -> None:
    if value is not None and value not in POLICY_SIGNATURES:
        close = difflib.get_close_matches(value.lower().replace("-", ""),
                                          POLICY_SIGNATURES, n=1, cutoff=0.6)
        raise ConfigError(f"'{name}.require-signature' must be one of "
                          f"{', '.join(POLICY_SIGNATURES)}, got {value!r}"
                          + (f" (did you mean '{close[0]}'?)" if close else ""))


def _load_endpoint(section: object) -> EndpointConfig:
    if not isinstance(section, dict):
        raise ConfigError("'endpoint' must be a section with indented keys")
    allowed = ROLE_KEYS["endpoint"]
    unknown = set(section) - allowed
    if unknown:
        raise ConfigError(_unknown_keys_message("in 'endpoint'", unknown, allowed))
    if "host" not in section:
        raise ConfigError("'endpoint.host' is required")
    host = _check_host(str(section["host"]), "'endpoint.host'")
    try:
        port = int(section.get("port", 443))
    except ValueError:
        raise ConfigError("'endpoint.port' must be an integer") from None
    if not 1 <= port <= 65535:
        raise ConfigError("'endpoint.port' must be between 1 and 65535")
    require_group = section.get("require-group")
    _check_require_group("endpoint", require_group)
    require_signature = section.get("require-signature")
    _check_require_signature("endpoint", require_signature)
    return EndpointConfig(
        host=host, port=port, require_group=require_group,
        require_signature=require_signature,
        max_handshake_bytes=_budget(section, "endpoint", "max-handshake-bytes", int, 500,
                                    1_000_000),
        max_handshake_ms=_budget(section, "endpoint", "max-handshake-ms", float, 0.1, 60_000))


def parse_endpoint(text: str) -> EndpointConfig:
    """--endpoint HOST[:PORT] (port 443 by default)."""
    host, port = text.rsplit(":", 1) if ":" in text else (text, "443")
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ConfigError(f"--endpoint port must be between 1 and 65535, got {port!r}")
    return EndpointConfig(host=_check_host(host, "--endpoint"), port=int(port))


def load_config(path: Path, source_root: Path | None = None) -> Config:
    """Load pqassay.yml.

    Without source_root, paths in the file are relative to the file itself and
    must stay inside the current working directory (or, for a file outside it,
    inside the file's own directory).

    With source_root (secure mode), the configuration file comes from the
    trusted base revision, while the code under test is a separate checkout of
    the pull request at source_root. Paths are then resolved against the same
    relative directory inside source_root, and must stay inside it.
    """
    if not path.is_file():
        raise ConfigError(f"configuration file not found: {path}")
    data = parse_config_text(path.read_text(encoding="utf-8"))
    unknown = set(data) - TOP_LEVEL_KEYS
    if unknown:
        raise ConfigError(_unknown_keys_message("at the top level", unknown, TOP_LEVEL_KEYS))
    if str(data.get("version")) != "0":
        raise ConfigError("'version: 0' is required (only format version 0 exists)")
    strict_raw = str(data.get("strict", "false")).lower()
    if strict_raw not in ("true", "false"):
        raise ConfigError("'strict' must be true or false")
    profile = _load_profile(data)
    if "endpoint" in data:
        others = {"server", "client", "ssh-server", "ssh-client", "kat", "upstream"} & set(data)
        if others:
            raise ConfigError("'endpoint:' checks a live server and cannot be combined with "
                              f"{', '.join(sorted(others))}; use a separate configuration "
                              "file for monitoring")
        endpoint = _load_endpoint(data["endpoint"])
        _apply_profile(profile, "endpoint", endpoint)
        return Config(server=None, client=None, strict=strict_raw == "true",
                      endpoint=endpoint, profile=profile)
    if not {"server", "client", "ssh-server", "ssh-client", "kat"} & set(data):
        raise ConfigError("at least one of the 'server:', 'client:', 'ssh-server:', "
                          "'ssh-client:', 'kat:' or 'endpoint:' sections is required")
    if source_root is None:
        base = path.resolve().parent
        root = Path.cwd().resolve()
        if not _inside(base, root):
            root = base
    else:
        root = source_root.resolve()
        if not root.is_dir():
            raise ConfigError(f"source directory not found: {source_root}")
        try:
            relative_dir = path.resolve().parent.relative_to(Path.cwd().resolve())
        except ValueError:
            raise ConfigError("with --source, the configuration file must be inside the "
                              "current working directory") from None
        base = root / relative_dir
    if not _inside(base.resolve(), root):
        raise ConfigError(f"the configuration file must be inside {root}")
    server = (_load_role(base, root, "server", data["server"], True)
              if "server" in data else None)
    client = (_load_role(base, root, "client", data["client"], False)
              if "client" in data else None)
    ssh_server = (_load_role(base, root, "ssh-server", data["ssh-server"], True)
                  if "ssh-server" in data else None)
    ssh_client = (_load_role(base, root, "ssh-client", data["ssh-client"], False)
                  if "ssh-client" in data else None)
    kat = _load_role(base, root, "kat", data["kat"], False) if "kat" in data else None
    _apply_profile(profile, "server", server)
    _apply_profile(profile, "client", client)
    upstream = None
    if "upstream" in data:
        if server is None:
            raise ConfigError("'upstream:' is the application behind a reverse proxy and "
                              "needs a 'server:' section for the proxy")
        upstream = _load_upstream(base, root, data["upstream"])
    return Config(server=server, client=client, strict=strict_raw == "true",
                  source_root=root, ssh_server=ssh_server, ssh_client=ssh_client, kat=kat,
                  upstream=upstream, profile=profile)


# --------------------------------------------------------------------------
# Docker helpers
# --------------------------------------------------------------------------

# Every docker call is bounded, so nothing the application does can keep a
# job running indefinitely; calls that need longer pass their own timeout.
DOCKER_DEFAULT_TIMEOUT_S = 300
# One docker build (base image pulls included). The slowest example builds
# take about six minutes on a GitHub-hosted runner.
BUILD_TIMEOUT_S = 900
# Lines of a timed-out command's output to keep in the error, so that it
# shows where the command stopped.
TIMEOUT_TAIL_LINES = 40


class DockerTimeout(InfraError):
    """A docker command ran past its timeout. output is the end of what it
    wrote until then (see TIMEOUT_TAIL_LINES)."""

    def __init__(self, message: str, output: str = "") -> None:
        super().__init__(message)
        self.output = output


# Named containers and networks this process created and has not removed
# yet, so that the run deadline (see main) can clean them up.
_LIVE_RESOURCES: dict[str, set[str]] = {"container": set(), "network": set()}
_LIVE_LOCK = threading.Lock()


def _track_resources(args: tuple[str, ...]) -> None:
    with _LIVE_LOCK:
        if args[:1] == ("run",) and "--name" in args:
            _LIVE_RESOURCES["container"].add(args[args.index("--name") + 1])
        elif args[:2] == ("network", "create"):
            _LIVE_RESOURCES["network"].add(args[-1])
        elif args[:2] == ("rm", "--force"):
            _LIVE_RESOURCES["container"].difference_update(args[2:])
        elif args[:2] == ("network", "rm"):
            _LIVE_RESOURCES["network"].difference_update(args[2:])


def remove_live_resources() -> None:
    """Best effort: remove the containers and networks still running."""
    with _LIVE_LOCK:
        containers = sorted(_LIVE_RESOURCES["container"])
        networks = sorted(_LIVE_RESOURCES["network"])
    for kind, names, rm in (("container", containers, ["rm", "--force"]),
                            ("network", networks, ["network", "rm"])):
        if names:
            try:
                subprocess.run(["docker", *rm, *names], capture_output=True, timeout=60)
            except (OSError, subprocess.TimeoutExpired):
                log(f"could not remove {kind}s {', '.join(names)}")


def docker(*args: str, timeout: float | None = None, check: bool = True,
           stdin: str | None = None) -> subprocess.CompletedProcess:
    _track_resources(args)
    cmd = ["docker", *args]
    if timeout is None:
        timeout = DOCKER_DEFAULT_TIMEOUT_S
    try:
        proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True,
                              timeout=timeout)
    except FileNotFoundError:
        raise InfraError("the docker CLI is not installed") from None
    except subprocess.TimeoutExpired as exc:
        message = f"docker command timed out after {timeout:g}s: {' '.join(cmd[:4])} ..."
        tail = _partial_output_tail(exc)
        if tail:
            message += "\nlast output before the timeout:\n" + tail
        raise DockerTimeout(message, tail) from exc
    if check and proc.returncode != 0:
        tail = (proc.stderr + proc.stdout).strip().splitlines()[-60:]
        raise InfraError(f"docker {args[0]} failed:\n" + "\n".join(tail))
    return proc


def check_docker() -> None:
    """Fail early, with a message that says what to fix, when Docker cannot
    be used: no CLI, or a daemon that is not running or not reachable.
    Without this the first build fails with "docker build failed" and the
    daemon's connection error, which reads like a problem with the
    application's Dockerfile."""
    try:
        proc = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                              capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        raise InfraError("Docker is not installed: pqassay needs the docker CLI and a "
                         "running Docker daemon (GitHub's Ubuntu runners have both)") from None
    except subprocess.TimeoutExpired:
        raise InfraError("the Docker daemon did not answer within 30 seconds") from None
    if proc.returncode != 0 or not proc.stdout.strip():
        detail = (proc.stderr.strip().splitlines() or ["no output"])[-1]
        raise InfraError("cannot reach the Docker daemon; start Docker (or check "
                         f"DOCKER_HOST and your permissions) and run again: {detail}")


def _partial_output_tail(exc: subprocess.TimeoutExpired) -> str:
    """The last TIMEOUT_TAIL_LINES lines a timed-out command wrote, stderr
    first (docker build writes its progress there)."""
    parts = []
    for stream in (exc.stderr, exc.stdout):
        if isinstance(stream, bytes):
            stream = stream.decode(errors="replace")
        if stream:
            parts.append(stream)
    return "\n".join("\n".join(parts).strip().splitlines()[-TIMEOUT_TAIL_LINES:])


PROBE_ATTEMPTS = 2


def docker_run_probe(*args: str, timeout: float, stdin: str | None = None
                     ) -> subprocess.CompletedProcess:
    """`docker run --rm ARGS` for one probe container, retried once if it
    times out. On shared CI runners a single handshake occasionally stalls
    for the whole timeout (seen with a cold JVM under load); a second
    attempt tells such a stall from an application that always hangs, which
    still ends in DockerTimeout. The container gets a name so that a
    timed-out one is removed instead of left running."""
    for attempt in range(1, PROBE_ATTEMPTS + 1):
        name = f"pqassay-probe-{uuid.uuid4().hex[:12]}"
        try:
            proc = docker("run", "--rm", "--name", name, *args, timeout=timeout,
                          check=False, stdin=stdin)
            # --rm removed it; stop tracking it for the run-deadline cleanup.
            with _LIVE_LOCK:
                _LIVE_RESOURCES["container"].discard(name)
            return proc
        except DockerTimeout:
            docker("rm", "--force", name, timeout=30, check=False)
            if attempt == PROBE_ATTEMPTS:
                raise
            log(f"a probe did not finish within {timeout:.0f}s; retrying it once")
    raise AssertionError("unreachable")

def log(message: str) -> None:
    """Progress output for CI logs; the report itself goes to stdout."""
    print(f"[pqassay] {message}", file=sys.stderr, flush=True)


# Registries that serve the Docker official images under the same digests.
# Dockerfiles that declare ARG PQASSAY_BASE_REGISTRY get the next one when a
# registry refuses or rate-limits the pull; digest pins keep the result
# identical.
BASE_REGISTRIES = ["mirror.gcr.io/library", "public.ecr.aws/docker/library",
                   "docker.io/library"]
REGISTRY_ERROR_RE = re.compile(
    r"toomanyrequests|429 Too Many Requests|failed to resolve source metadata|"
    r"failed to authorize|failed to fetch oauth token|unexpected status code|"
    r"i/o timeout|TLS handshake timeout|connection reset", re.I)


# apt fails with these while a distribution mirror is being updated; the
# same build usually works half a minute later. Acquire::Retries does not
# cover them, and they also hit the user's own Dockerfiles.
MIRROR_SYNC_RE = re.compile(
    r"Mirror sync in progress|Hash Sum mismatch|File has unexpected size", re.I)
MIRROR_SYNC_RETRIES = 2
MIRROR_SYNC_WAIT_S = 30

# A build step killed by SIGSEGV (exit code 139). Compilers and package
# managers occasionally crash on a loaded CI runner (swift-package crashed in
# libdispatch while two Swift images built side by side); a real build error
# exits with its own code. One retry tells the two apart.
BUILD_CRASH_RE = re.compile(r"did not complete successfully: exit code: 139\b")
BUILD_CRASH_RETRIES = 1


def build_image(tag: str, context: Path, dockerfile: Path | None = None,
                target: str | None = None, build_args: dict[str, str] | None = None,
                build_contexts: dict[str, Path] | None = None) -> None:
    """docker build, retrying on registry errors, package mirror syncs and a
    crashed build step. build_contexts are named contexts (docker build
    --build-context NAME=DIR); one with a stage's name replaces that stage."""
    sync_retries = crash_retries = 0
    while True:
        try:
            return _build_image_once(tag, context, dockerfile, target, build_args,
                                     build_contexts)
        except InfraError as exc:
            if MIRROR_SYNC_RE.search(str(exc)) and sync_retries < MIRROR_SYNC_RETRIES:
                sync_retries += 1
                log(f"a package mirror was mid-sync while building {tag}; retrying in "
                    f"{MIRROR_SYNC_WAIT_S}s ({sync_retries + 1}/{MIRROR_SYNC_RETRIES + 1})")
                time.sleep(MIRROR_SYNC_WAIT_S)
            elif BUILD_CRASH_RE.search(str(exc)) and crash_retries < BUILD_CRASH_RETRIES:
                crash_retries += 1
                log(f"a build step crashed (SIGSEGV) while building {tag}; retrying once")
            else:
                raise


def _build_image_once(tag: str, context: Path, dockerfile: Path | None,
                      target: str | None, build_args: dict[str, str] | None = None,
                      build_contexts: dict[str, Path] | None = None) -> None:
    """docker build, retrying with another base registry on registry errors."""
    started = time.monotonic()
    log(f"building {tag} from {context}")
    attempts = BASE_REGISTRIES + BASE_REGISTRIES[:1]
    for attempt, registry in enumerate(attempts, start=1):
        args = ["build", "--progress=plain", "--tag", tag,
                "--build-arg", f"PQASSAY_BASE_REGISTRY={registry}"]
        if dockerfile is not None:
            args += ["--file", str(dockerfile)]
        if target is not None:
            args += ["--target", target]
        for key, value in (build_args or {}).items():
            args += ["--build-arg", f"{key}={value}"]
        for name, path in (build_contexts or {}).items():
            args += ["--build-context", f"{name}={path}"]
        args.append(str(context))
        try:
            proc = docker(*args, timeout=BUILD_TIMEOUT_S)
        except InfraError as exc:
            if attempt == len(attempts) or not REGISTRY_ERROR_RE.search(str(exc)):
                raise
            log(f"registry error with {registry}; retrying with "
                f"{attempts[attempt]} (attempt {attempt + 1}/{len(attempts)})")
            time.sleep(5 * attempt)
            continue
        elapsed = time.monotonic() - started
        log(f"built {tag} in {elapsed:.1f}s")
        if elapsed >= SLOW_BUILD_S:
            for seconds, step in slowest_build_steps(proc.stderr + proc.stdout):
                log(f"  {seconds:7.1f}s  {step}")
        return


def use_prebuilt_image(tag: str, image: str, allow_pull: bool) -> None:
    """Make a prebuilt application image (pqassay.yml "image") available
    under tag: from the local Docker daemon, or pulled from its registry."""
    if docker("image", "inspect", "--format", "{{.Id}}", image, timeout=60,
              check=False).returncode != 0:
        if not allow_pull:
            raise InfraError(f"the image {image} is not on this Docker daemon (and pulling "
                             "is turned off)")
        log(f"pulling {image}")
        pulled = docker("pull", "--quiet", image, timeout=600, check=False)
        if pulled.returncode != 0:
            raise InfraError(f"the image {image} is not on this Docker daemon and could not "
                             f"be pulled: {(pulled.stderr or pulled.stdout).strip()[-500:]}")
    docker("tag", image, tag, timeout=60)
    image_id = docker("image", "inspect", "--format", "{{.Id}}", image, timeout=60).stdout
    log(f"using the prebuilt image {image} ({image_id.strip()[:19]})")


# A build at least this slow logs its slowest steps, so that a slow CI run
# shows whether the time went to a base image pull, a package download or
# the build itself.
SLOW_BUILD_S = 120
SLOW_BUILD_STEPS = 3
BUILD_STEP_RE = re.compile(r"^#(\d+) (\[.*)$")
BUILD_DONE_RE = re.compile(r"^#(\d+) DONE (\d+(?:\.\d+)?)s$")


def slowest_build_steps(progress: str, count: int = SLOW_BUILD_STEPS) -> list[tuple[float, str]]:
    """The slowest steps of a `docker build --progress=plain` log, as
    (seconds, step) pairs, slowest first. A step is named by its first line,
    e.g. "[build 4/6] RUN mvn -q -B dependency:go-offline" (cut at 100
    characters); base image pulls are steps too."""
    names: dict[str, str] = {}
    done: dict[str, float] = {}
    for line in progress.splitlines():
        line = line.strip()
        if m := BUILD_STEP_RE.match(line):
            names.setdefault(m.group(1), m.group(2)[:100])
        elif m := BUILD_DONE_RE.match(line):
            done[m.group(1)] = float(m.group(2))
    steps = sorted(((secs, names[n]) for n, secs in done.items() if n in names),
                   key=lambda step: -step[0])
    return steps[:count]


def reference_image_tag(name: str) -> str:
    """Registry reference for a prebuilt reference image, e.g.
    ghcr.io/roei10101/pqassay/openssl-3.5:<16 hex digits>. The tag is a hash of
    every file in the image's build directory, names included, so images built
    from different targets of one directory share a tag but not a name."""
    image = REFERENCE_IMAGES[name]
    root = REPO_ROOT / "reference" / image.directory
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return f"{REFERENCE_REGISTRY}/{image.name}:{digest.hexdigest()[:16]}"


# Where each reference image of this run came from, by REFERENCE_IMAGES key:
# "<registry image>@sha256:..." when pulled, or the build directory when
# built locally. Reported under "How this was tested".
REFERENCE_SOURCES: dict[str, str] = {}


def pulled_digest(remote: str) -> str | None:
    """The registry digest reference (name@sha256:...) of a pulled image."""
    proc = docker("image", "inspect", "--format", "{{json .RepoDigests}}", remote,
                  timeout=60, check=False)
    try:
        digests = json.loads(proc.stdout) if proc.returncode == 0 else []
    except json.JSONDecodeError:
        return None
    name = remote.rsplit(":", 1)[0]
    return next((d for d in digests or [] if d.startswith(name + "@sha256:")), None)


def ensure_reference_image(name: str, local_tag: str, allow_pull: bool) -> None:
    """Pull the prebuilt image for this exact Dockerfile, or build it locally."""
    image = REFERENCE_IMAGES[name]
    if allow_pull:
        remote = reference_image_tag(name)
        started = time.monotonic()
        pulled = docker("pull", "--quiet", remote, timeout=300, check=False)
        if pulled.returncode == 0:
            docker("tag", remote, local_tag)
            log(f"pulled {remote} in {time.monotonic() - started:.1f}s")
            REFERENCE_SOURCES[name] = pulled_digest(remote) or remote
            return
        log(f"no prebuilt image {remote}; building it")
    build_image(local_tag, REPO_ROOT / "reference" / image.directory, target=image.target)
    REFERENCE_SOURCES[name] = "built locally from reference/" + image.directory + (
        f" (target {image.target})" if image.target else "")


# Image label naming the upstream release tag a reference image was built
# from (reference/openssl-3.5); images from distribution packages have none.
UPSTREAM_TAG_LABEL = "io.pqassay.upstream-tag"


def openssl_version(image: str) -> str:
    """`openssl version` of an image, e.g. "OpenSSL 3.5.10 1 Dec 2026", plus
    the upstream tag it was built from when the image carries one."""
    proc = docker("run", "--rm", "--network", "none", image, "version", timeout=60)
    version = proc.stdout.strip()
    inspect = docker("image", "inspect", "--format",
                     f'{{{{index .Config.Labels "{UPSTREAM_TAG_LABEL}"}}}}', image,
                     timeout=60, check=False)
    tag = inspect.stdout.strip() if inspect.returncode == 0 else ""
    if tag and tag != "<no value>":
        version += f" (built from upstream tag {tag})"
    return version


# --------------------------------------------------------------------------
# Probes
# --------------------------------------------------------------------------

@dataclass
class Probe:
    """One TLS handshake between a reference peer and the application.

    role is the application's role: for "server" the reference peer runs
    openssl s_client with peer_args; for "client" it runs openssl s_server
    with peer_args and the application connects to it.
    """

    peer: str            # "reference", "legacy" or a peer matrix profile id
    peer_args: list[str]
    role: str = "server"
    handshake_ok: bool = False
    protocol: str | None = None
    group: str | None = None
    cipher: str | None = None
    errors: list[str] = field(default_factory=list)
    raw_tail: str = ""
    # Client role only: the application's exit code and output, and the
    # groups of any further handshakes the application completed.
    app_exit: int | None = None
    app_output: str = ""
    other_groups: list[str] = field(default_factory=list)
    # Server role interop only: the other post-quantum groups the application
    # accepted when HYBRID_GROUP alone failed (see OTHER_HYBRID_GROUPS).
    accepted_pq_groups: list[str] = field(default_factory=list)
    # Client role, OpenSSL servers only: the groups in the application's first
    # ClientHello (supported_groups), in its order of preference.
    offered_groups: list[str] = field(default_factory=list)
    # Client role, OpenSSL servers only: how many ClientHellos the server
    # received from the application (None: not counted).
    client_hellos: int | None = None
    # OpenSSL peers only: the server's handshake signature, e.g. "mldsa65" or
    # "ecdsa_secp256r1_sha256" (server role: as s_client reports it; client
    # role: the reference server's CertificateVerify).
    signature: str | None = None
    # Server role, OpenSSL clients only: the server certificate's key type
    # and the algorithm its issuer signed it with, as s_client shows them,
    # e.g. "ML-DSA-65 key, signed with ecdsa-with-SHA256".
    certificate: str = ""
    # Server role, mTLS client certificate probes only: the first line of the
    # application's answer to an HTTP/1.0 request, e.g. "HTTP/1.1 200 OK".
    app_response: str = ""
    # Server role, OpenSSL clients only: the server certificate's key type
    # and the algorithm its issuer signed it with, as s_client shows them,
    # e.g. "ML-DSA-65 key, signed with ecdsa-with-SHA256".
    certificate: str = ""
    peer_desc: str = ""
    # Peer matrix only: what the peer reported about itself, e.g.
    # "go1.27.5 crypto/tls", and whether a HelloRetryRequest was needed.
    peer_version: str = ""
    hello_retry_request: bool = False
    # OpenSSL s_client only: bytes the client read and wrote up to the end of
    # a successful handshake ("SSL handshake has read N bytes and written M").
    handshake_bytes_read: int | None = None
    handshake_bytes_written: int | None = None
    # Server role, certificate chain probe only: one dict per certificate the
    # server sent, leaf first (see parse_chain_output).
    chain: list[dict] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.peer_desc or self.peer not in ("reference", "legacy"):
            return
        name = "OpenSSL 3.5" if self.peer == "reference" else "OpenSSL 3.0 (no PQC)"
        tool = "s_client" if self.role == "server" else "s_server"
        args = " ".join(self.peer_args) if self.peer_args else "(default groups)"
        self.peer_desc = f"{name} `{tool} {args}`"


def parse_s_client(output: str, probe: Probe) -> None:
    """Fill a Probe from `openssl s_client` output.

    s_client prints "Protocol: TLSv1.3" even when the handshake fails, so the
    handshake is only considered successful when a real cipher was agreed.
    """
    m = re.search(r"^New, (\S+), Cipher is (\S+)", output, re.M)
    if m and m.group(2) != "(NONE)":
        probe.handshake_ok = True
        probe.protocol = m.group(1).rstrip(",")
        probe.cipher = m.group(2)
    m = re.search(r"^Negotiated TLS1\.3 group: (\S+)", output, re.M)
    if m and m.group(1) != "<NULL>":
        probe.group = m.group(1)
    m = re.search(r"^Peer signature type: (\S+)", output, re.M)
    if m:
        probe.signature = m.group(1)
    # Certificate chain, first entry (the server's own certificate):
    #    a:PKEY: ML-DSA-65, 15616 (bit); sigalg: ecdsa-with-SHA256
    m = re.search(r"^\s+a:PKEY: ([^,;]+)[^;]*; sigalg: (\S+)", output, re.M)
    if m:
        probe.certificate = f"{m.group(1).strip()} key, signed with {m.group(2)}"
    if probe.group is None:
        # "Server Temp Key: X25519, 253 bits", but for NIST curves and
        # finite-field groups "ECDH, prime256v1, 256 bits" / "DH, ffdhe2048, ...":
        # there the second field is the group.
        m = re.search(r"^(?:Peer|Server) Temp Key: ([^,\s]+)(?:, ([^,\s]+), \d+ bits)?",
                      output, re.M)
        if m:
            probe.group = m.group(2) if m.group(1) in ("ECDH", "DH") and m.group(2) \
                else m.group(1)
    m = re.search(r"^SSL handshake has read (\d+) bytes and written (\d+) bytes", output, re.M)
    if m and probe.handshake_ok:
        probe.handshake_bytes_read = int(m.group(1))
        probe.handshake_bytes_written = int(m.group(2))
    for line in output.splitlines():
        if re.search(r":error:|alert|handshake failure|connect:errno", line):
            probe.errors.append(line.strip())
    probe.raw_tail = "\n".join(output.strip().splitlines()[-25:])


# mTLS (pqassay.yml "client-certificate: required" in the server section).
# While a server-role run is in mTLS mode, MTLS_CLIENT_DIR holds throwaway
# client certificates (one subdirectory per identity, see MTLS_IDENTITIES)
# that every OpenSSL probe and the Go and OpenSSL 4.1 peers present.
MTLS_CLIENT_DIR: Path | None = None
MTLS_MOUNT = "/pqassay-client"
# The client certificates pqassay presents: P-256 for every probe, and an
# ML-DSA-65 one for the check that the server accepts post-quantum clients.
MTLS_IDENTITIES = {"classical": ("ec", "-pkeyopt", "ec_paramgen_curve:P-256"),
                   "mldsa": ("mldsa65",)}
# Peer matrix images that can present a client certificate.
MTLS_PEER_IMAGES = ("go-tls", "openssl-4.1")
# In TLS 1.3 the client's handshake ends before the server has checked the
# client certificate, and a server that rejects it sends an alert right
# after. With stdin closed, s_client would often exit before reading it, so
# in mTLS mode stdin stays open until a session ticket or an alert arrives,
# for at most 3 seconds. No alert in that time counts as accepted, so a slow
# server can only make a rejection look like an acceptance, never the
# reverse.
MTLS_S_CLIENT_SCRIPT = """out=$(mktemp)
for i in $(seq 30); do
  grep -qE 'Session Ticket arrived|alert|:error:' "$out" && break
  sleep 0.1
done | openssl s_client "$@" >"$out" 2>&1
cat "$out"
"""
# The same for the client certificate checks, which also send an HTTP/1.0
# request ($1 is the Host) and wait for the answer: many servers (nginx with
# ssl_verify_client on, for one) complete the handshake without a valid
# client certificate and refuse the request instead (nginx: 400).
MTLS_HTTP_SCRIPT = """out=$(mktemp)
host=$1
shift
{ printf 'GET / HTTP/1.0\\r\\nHost: %s\\r\\n\\r\\n' "$host"
  for i in $(seq 30); do
    grep -qE 'HTTP/[0-9]|alert|:error:|closed' "$out" && break
    sleep 0.1
  done; } | openssl s_client "$@" >"$out" 2>&1
cat "$out"
"""
# mTLS probes: s_client's stdout and stderr go to one file, so its own
# lines ("read R BLOCK") can be interleaved with the answer; not anchored.
HTTP_STATUS_RE = re.compile(r"(HTTP/\d(?:\.\d)? [1-5]\d\d[^\r\n]*)")


def _mtls_identity_args(identity: str | None) -> tuple[list[str], list[str]]:
    """(docker run arguments, s_client arguments) to present a client
    certificate in mTLS mode; empty when not in mTLS mode or identity is None."""
    if MTLS_CLIENT_DIR is None or identity is None:
        return [], []
    return (["--volume", f"{MTLS_CLIENT_DIR}:{MTLS_MOUNT}:ro"],
            ["-cert", f"{MTLS_MOUNT}/{identity}/cert.pem",
             "-key", f"{MTLS_MOUNT}/{identity}/key.pem"])


def run_probe(network: str, image: str, peer: str, host: str, port: int,
              client_args: list[str], identity: str | None = "classical",
              http_request: bool = False) -> Probe:
    probe = Probe(peer=peer, peer_args=client_args)
    s_client = ["-connect", f"{host}:{port}", "-servername", host, *client_args]
    if MTLS_CLIENT_DIR is None:
        proc = docker_run_probe(
            "-i", "--network", network, "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", image, "s_client", *s_client,
            timeout=PROBE_TIMEOUT_S, stdin="",
        )
        parse_s_client(proc.stdout + "\n" + proc.stderr, probe)
        return probe
    volume, cert_args = _mtls_identity_args(identity)
    script = [MTLS_HTTP_SCRIPT, "mtls-probe", host] if http_request \
        else [MTLS_S_CLIENT_SCRIPT, "mtls-probe"]
    proc = docker_run_probe(
        "--network", network, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        *volume, "--entrypoint", "bash", image, "-c", *script,
        *s_client, *cert_args, timeout=PROBE_TIMEOUT_S,
    )
    parse_s_client(proc.stdout + "\n" + proc.stderr, probe)
    if http_request and (m := HTTP_STATUS_RE.search(proc.stdout)):
        probe.app_response = m.group(1).strip()
    if probe.handshake_ok and any(re.search(r"alert(?! close notify)", e) for e in probe.errors):
        # The handshake completed on the client's side, then the server
        # refused the connection (typically: the client certificate).
        probe.handshake_ok = False
    return probe


def parse_probe_json(output: str, probe: Probe) -> None:
    """Fill a Probe from the one-line JSON a tls-probe peer prints.

    Format (shared by every non-OpenSSL peer under reference/):
    {"peer": str, "ok": bool, "version": str, "group": str, "cipher": str,
     "hello_retry_request": bool, "error": str}; optional keys may be absent.
    """
    probe.raw_tail = "\n".join(output.strip().splitlines()[-25:])
    line = next((ln for ln in reversed(output.splitlines()) if ln.startswith("{")), None)
    try:
        data = json.loads(line) if line else None
    except json.JSONDecodeError:
        data = None
    if not isinstance(data, dict):
        probe.errors.append("the reference peer printed no result (see the output below)")
        probe.errors += output.strip().splitlines()[-5:]
        return
    probe.peer_version = str(data.get("peer", ""))
    probe.handshake_ok = data.get("ok") is True
    probe.hello_retry_request = data.get("hello_retry_request") is True
    if probe.handshake_ok:
        probe.protocol = data.get("version")
        probe.group = data.get("group")
        probe.cipher = data.get("cipher")
    if data.get("error"):
        probe.errors.append(str(data["error"]))


def peer_image_tag(name: str) -> str:
    return PEER_IMAGE_PREFIX + name


def run_peer_probe(network: str, profile: PeerProfile, host: str, port: int) -> Probe:
    """One handshake from a peer matrix client to the application (server role)."""
    probe = Probe(peer=profile.id, peer_args=list(profile.args))
    settings = " ".join([*profile.env, *profile.args]) or "default settings"
    probe.peer_desc = f"{profile.label} (`{settings}`)"
    env_args = [arg for pair in profile.env for arg in ("--env", pair)]
    volume, cert_args = _mtls_identity_args("classical")
    # The peers take -client-cert/-client-key where s_client takes -cert/-key.
    cert_args = [a.replace("-cert", "-client-cert").replace("-key", "-client-key")
                 if a.startswith("-") else a for a in cert_args]
    proc = docker_run_probe(
        "--network", network, "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp",
        *env_args, *volume, peer_image_tag(profile.image),
        "-connect", f"{host}:{port}", "-servername", host, *profile.args, *cert_args,
        timeout=PROBE_TIMEOUT_S,
    )
    parse_probe_json(proc.stdout + "\n" + proc.stderr, probe)
    return probe


# OpenSSL trace names for classical groups -> the names used in reports.
TRACE_GROUP_NAMES = {
    "ecdh_x25519": "X25519", "ecdh_x448": "X448", "secp256r1 (P-256)": "secp256r1",
    "secp384r1 (P-384)": "secp384r1", "secp521r1 (P-521)": "secp521r1",
}
# IANA codepoints of the post-quantum groups, for traces of OpenSSL versions
# that print them as "UNKNOWN (<codepoint>)".
PQ_GROUP_CODEPOINTS = {
    512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024",
    4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024",
}
RECORD_RE = re.compile(r"^(Sent|Received) (?:TLS )?Record")
MESSAGE_RE = re.compile(r"^\s{4}(\w+), Length=")


def parse_server_trace(trace: str) -> list[dict]:
    """Split `openssl s_server -trace` output into handshakes.

    Returns one dict per ClientHello the server received, in order:
    {"group": key_share group the server chose, "tls13": bool, "completed":
    True once the client's Finished message was received, "offered": the
    client's supported_groups}, plus "hello_retry_request": True when the
    server sent one. A ClientHello that answers a HelloRetryRequest is
    counted as part of the same handshake.
    Works with the trace formats of OpenSSL 3.0 and 3.5.
    """
    handshakes: list[dict] = []
    direction = None
    message = None
    in_groups = False
    for line in trace.splitlines():
        m = RECORD_RE.match(line)
        if m:
            direction, message, in_groups = m.group(1), None, False
            continue
        if direction == "Received" and message == "ClientHello" and handshakes:
            if "extension_type=" in line:
                # Only the first ClientHello: after a HelloRetryRequest the
                # client repeats the list.
                in_groups = ("extension_type=supported_groups(10)" in line
                             and not handshakes[-1]["offered"])
                continue
            m = re.match(r"^\s+(\S.*?) \((\d+)\)\s*$", line)
            if in_groups and m:
                name, codepoint = m.group(1).strip(), int(m.group(2))
                if name == "UNKNOWN":
                    name = PQ_GROUP_CODEPOINTS.get(codepoint, f"unknown ({codepoint})")
                name = TRACE_GROUP_NAMES.get(name, re.sub(r" \(P-\d+\)$", "", name))
                handshakes[-1].setdefault("offered_next", []).append(name)
                continue
        m = MESSAGE_RE.match(line)
        if m:
            message = m.group(1)
            if direction == "Received" and message == "ClientHello":
                # The second ClientHello after a HelloRetryRequest belongs to
                # the same handshake.
                if handshakes:
                    handshakes[-1]["offered"] = (handshakes[-1]["offered"]
                                                 or handshakes[-1].pop("offered_next", []))
                if not (handshakes and handshakes[-1].pop("hrr", False)):
                    handshakes.append({"group": None, "tls13": False, "completed": False,
                                       "offered": []})
            elif direction == "Received" and message == "Finished" and handshakes:
                handshakes[-1]["completed"] = True
            continue
        if handshakes and direction == "Sent" and message == "ServerKeyExchange":
            # TLS 1.2 and older: the (EC)DHE group is named here, not in a
            # key_share. Finite-field DHE without a named group stays None.
            m = re.search(r"^\s+named_curve: (.+?) \(\d+\)\s*$", line)
            if m:
                name = m.group(1).strip()
                handshakes[-1]["group"] = TRACE_GROUP_NAMES.get(
                    name, re.sub(r" \(P-\d+\)$", "", name))
            continue
        if handshakes and direction == "Sent" and message == "CertificateVerify":
            m = re.search(r"^\s+Signature Algorithm: (\S+) \(0x[0-9a-fA-F]+\)\s*$", line)
            if m:
                handshakes[-1]["signature"] = m.group(1)
            continue
        if not handshakes or direction != "Sent" or message != "ServerHello":
            continue
        m = re.search(r"^\s+server_version=0x30([0-3]) ", line)
        if m:
            handshakes[-1]["legacy_version"] = f"TLSv1.{int(m.group(1)) - 1}" \
                if m.group(1) != "0" else "SSLv3"
        # A HelloRetryRequest is traced as a ServerHello whose key_share holds
        # only the 2-byte group id, without a key.
        if re.search(r"extension_type=key_share\(51\), length=2\s*$", line):
            handshakes[-1]["hrr"] = True  # consumed by the next ClientHello
            handshakes[-1]["hello_retry_request"] = True
        m = re.search(r"NamedGroup: (.+?) \(\d+\)\s*$", line)
        if m:
            name = m.group(1).strip()
            handshakes[-1]["group"] = TRACE_GROUP_NAMES.get(name, name)
        elif re.search(r"^\s+TLS 1\.3 \(772\)\s*$", line):
            handshakes[-1]["tls13"] = True
    for h in handshakes:
        h["offered"] = h["offered"] or h.pop("offered_next", [])
        h.pop("offered_next", None)
        # ServerHello.server_version is 0x0303 in TLS 1.3 too (the real
        # version is in supported_versions), so it only counts without it.
        legacy = h.pop("legacy_version", None)
        if not h["tls13"] and legacy:
            h["version"] = legacy
    return handshakes


def fill_client_probe(probe: Probe, trace: str, app_exit: int, app_output: str) -> None:
    probe.app_exit = app_exit
    probe.app_output = "\n".join(app_output.strip().splitlines()[-25:])
    handshakes = parse_server_trace(trace)
    probe.client_hellos = len(handshakes)
    if handshakes:
        probe.offered_groups = handshakes[0]["offered"]
    completed = [h for h in handshakes if h["completed"]]
    if completed:
        first = completed[0]
        probe.handshake_ok = True
        probe.protocol = "TLSv1.3" if first["tls13"] else first.get("version", "TLSv1.2 or older")
        probe.group = first["group"]
        probe.signature = first.get("signature")
        probe.hello_retry_request = bool(first.get("hello_retry_request"))
        probe.other_groups = [h["group"] or "unknown" for h in completed[1:]]
    elif handshakes:
        probe.errors.append(f"the server received {len(handshakes)} ClientHello(s) but no "
                            "handshake completed")
    else:
        probe.errors.append("the server never received a ClientHello from the application")
    for line in trace.splitlines():
        if re.search(r":error:|description=(?!close notify)", line):
            probe.errors.append(line.strip())
    probe.raw_tail = "\n".join(trace.strip().splitlines()[-25:])


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

@dataclass
class CheckResult:
    id: str              # "<role>.<check>", e.g. "server.interop"
    title: str
    status: str          # pass | fail | warn
    summary: str
    details: str
    probe: dict


def _is_hybrid(group: str | None) -> bool:
    return group == HYBRID_GROUP


def _is_pq(group: str | None) -> bool:
    return bool(group) and "MLKEM" in group.upper()


def check_interop(p: Probe) -> CheckResult:
    title = "Server: Interoperability with OpenSSL 3.5 (hybrid only)"
    if not p.handshake_ok:
        status, summary = "fail", f"Handshake failed when the client offered only {HYBRID_GROUP}."
        details = (f"An OpenSSL 3.5 client that offers only {HYBRID_GROUP} could not complete "
                   "a TLS handshake with the application. The server does not accept the "
                   f"standard hybrid group {HYBRID_GROUP} (codepoint 0x11EC). Check that it is "
                   "enabled in the server's group list and that it is spelled exactly "
                   f"'{HYBRID_GROUP}' (pure 'MLKEM768' or draft Kyber groups are different "
                   "groups and do not interoperate with it).")
        details += " " + _other_pq_groups_note(p.accepted_pq_groups)
    elif p.protocol != "TLSv1.3":
        status, summary = "fail", f"Connected with {p.protocol}, not TLS 1.3."
        details = "Hybrid ML-KEM key exchange is only defined for TLS 1.3."
    elif not _is_hybrid(p.group):
        status, summary = "fail", f"Negotiated {p.group or 'an unknown group'} instead of {HYBRID_GROUP}."
        details = "The client offered only the hybrid group, but a different group was reported."
    else:
        status, summary = "pass", f"TLS 1.3 handshake completed with {HYBRID_GROUP}."
        details = ""
    return CheckResult("server.interop", title, status, summary, details, asdict(p))


def _other_pq_groups_note(groups: list[str], role: str = "server") -> str:
    """Explain the other post-quantum groups the application supports instead
    of HYBRID_GROUP: those a server accepted, or those a client offered."""
    hybrid = [g for g in groups if g in OTHER_HYBRID_GROUPS]
    pure = [g for g in groups if g in PURE_MLKEM_GROUPS]
    if role == "server":
        it, verb, peers, peer_verb, sep = "The server", "accepts", "clients", "offer", " / "
    else:
        it, verb, peers, peer_verb, sep = "The client", "offers", "servers", "accept", ":"
    if not groups:
        tried = ", ".join((*OTHER_HYBRID_GROUPS, *PURE_MLKEM_GROUPS))
        return (f"It does not {verb[:-1]} any other post-quantum group OpenSSL 3.5 implements "
                f"({tried}) either.")
    notes = []
    if hybrid:
        # Verified with OpenSSL 3.5.5, Go 1.27.5, rustls 0.23.49, Java 27.0.1
        # and BoringSSL 7ed38a89a1a4 in both roles, each with default settings.
        notes.append(
            f"{it} does {verb[:-1]} {_join(hybrid)}: a standard hybrid group that pairs "
            "ML-KEM with a NIST curve instead of X25519. Of the reference "
            f"{peers}, only Go {peer_verb}s it by default; BoringSSL (Chrome's TLS library), "
            f"rustls, Java 27 and a default OpenSSL 3.5 {peers[:-1]} {peer_verb} "
            f"{HYBRID_GROUP} only, so they fall back to a classical group or fail (see the "
            "peer matrix rows). If a policy needs the NIST-curve group (CNSA 2.0, for "
            f"example, requires ML-KEM-1024), keep it and add {HYBRID_GROUP} before it, "
            f"e.g. \"{HYBRID_GROUP}:{hybrid[0]}{sep}X25519:P-256\".")
    if pure:
        notes.append(
            f"{it} {verb} {_join(pure)}: pure ML-KEM without a classical component. "
            f"None of the reference {peers} {peer_verb}s pure ML-KEM by default. "
            f"Offer {HYBRID_GROUP} as well (first, unless a policy requires pure ML-KEM).")
    return " ".join(notes)


def _join(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def check_fallback(p: Probe) -> CheckResult:
    title = "Server: Classic fallback for a client without PQC (OpenSSL 3.0)"
    if not p.handshake_ok:
        status = "fail"
        summary = "A client without post-quantum support cannot connect."
        details = ("An OpenSSL 3.0 client, which supports only classical key exchange, could not "
                   "complete a handshake. Clients that have not migrated yet are locked out. Keep "
                   f"a classical group (for example X25519) available after {HYBRID_GROUP}, "
                   f"e.g. the OpenSSL group list \"{HYBRID_GROUP} / X25519:P-256\".")
    elif _is_pq(p.group):
        status = "fail"
        summary = f"Legacy client reported a post-quantum group ({p.group})."
        details = "This should be impossible for OpenSSL 3.0; please report it as a pqassay bug."
    elif p.protocol != "TLSv1.3":
        status = "warn"
        summary = f"Legacy client connected, but with {p.protocol} and {p.group or 'an unknown group'}."
        details = ("The fallback works, but not over TLS 1.3. pqassay only judges TLS 1.3, so this "
                   "result is reported without being judged.")
    elif p.group not in CLASSICAL_GROUPS:
        status = "warn"
        summary = f"Legacy client connected with an unrecognised group ({p.group})."
        details = "The handshake succeeded, but pqassay does not recognise the reported group."
    else:
        status = "pass"
        summary = f"Legacy client connected over TLS 1.3 with {p.group}."
        details = ""
    return CheckResult("server.fallback", title, status, summary, details, asdict(p))


def check_downgrade(p: Probe, server_has_hybrid: bool = True) -> CheckResult:
    """server_has_hybrid is False when the interop check showed the server
    does not accept HYBRID_GROUP; the cause is then not a group order."""
    title = "Server: No downgrade when both sides support the hybrid group"
    if not p.handshake_ok:
        status = "fail"
        summary = "Handshake failed for a default OpenSSL 3.5 client."
        details = "A client with the OpenSSL 3.5 default group list could not connect at all."
    elif not _is_hybrid(p.group) and not server_has_hybrid:
        status = "fail"
        summary = f"Negotiated {p.group or 'an unknown group'}: the server does not accept {HYBRID_GROUP}."
        details = ("An OpenSSL 3.5 client with its default settings offers "
                   f"{HYBRID_GROUP} first, but the server does not accept it (see the "
                   "interoperability check), so the connection used a classical group.")
    elif not _is_hybrid(p.group):
        status = "fail"
        summary = f"Negotiated {p.group or 'an unknown group'} although both sides support {HYBRID_GROUP}."
        details = ("An OpenSSL 3.5 client with its default settings prefers and sends a key share "
                   f"for {HYBRID_GROUP}, and the server supports it, yet the connection used a "
                   "classical group. The usual cause is a server group order that lists a "
                   "classical group first while server preference is enabled "
                   "(SSL_OP_CIPHER_SERVER_PREFERENCE or equivalent). Put the hybrid group first, "
                   f"ideally in its own tuple: \"{HYBRID_GROUP} / X25519:P-256\".")
    else:
        status = "pass"
        summary = f"Default OpenSSL 3.5 client negotiated {HYBRID_GROUP}."
        details = ""
    return CheckResult("server.downgrade", title, status, summary, details, asdict(p))


def policy_offer(required: str) -> str:
    """Group list of a client that follows the policy but stays compatible:
    the required group first (with the only key share), then the usual ones."""
    groups = [required] + [g for g in (HYBRID_GROUP, "X25519") if g != required]
    return ":".join(groups)


# The TLS 1.3 cipher suites of RFC 8446 that OpenSSL enables by default.
TLS13_CIPHER_SUITES = ("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256",
                       "TLS_AES_256_GCM_SHA384")


def cipher_offer(required: str) -> str:
    """Cipher suite list of a client that supports the required suite but
    prefers every other one: only a server that imposes its own order
    selects the required suite."""
    return ":".join([*(c for c in TLS13_CIPHER_SUITES if c != required), required])


def check_cipher_suite(required: str, p: Probe) -> CheckResult:
    """The server selects the required cipher suite when the client offers
    it, even as the client's last choice (CNSA 2.0 TLS profile, section 7.1)."""
    title = f"Server: Selects {required} when the client offers it"
    offer = cipher_offer(required)
    preferred = offer.split(":")[0]
    if not p.handshake_ok:
        return CheckResult(
            "server.cipher-suite", title, "fail",
            f"Could not connect offering {offer.replace(':', ', ')}.",
            "The client offered every TLS 1.3 cipher suite, with the required one last, and "
            "the policy group, X25519MLKEM768 and X25519 as groups; the other checks show "
            "whether the server accepts those groups."
            + (f" Errors: {'; '.join(p.errors[:3])}" if p.errors else ""), asdict(p))
    if p.cipher == required:
        return CheckResult(
            "server.cipher-suite", title, "pass",
            f"Selected {required} although the client preferred {preferred}.", "", asdict(p))
    return CheckResult(
        "server.cipher-suite", title, "fail",
        f"Selected {p.cipher or 'an unknown cipher suite'}: the server follows the client's "
        f"order, so a client that prefers {preferred} does not get {required}.",
        f"The profile requires {required} whenever the client offers it (NSA's CNSA 2.0 TLS "
        "profile, draft-becker-cnsa2-tls-profile, section 7.1). The client offered "
        f"{offer.replace(':', ', ')}. Make the server impose its own order with {required} "
        "first, or allow only that suite. nginx: `ssl_prefer_server_ciphers on;` and "
        f"`ssl_conf_command Ciphersuites {required}:TLS_CHACHA20_POLY1305_SHA256:"
        "TLS_AES_128_GCM_SHA256;`. OpenSSL API: SSL_OP_CIPHER_SERVER_PREFERENCE with "
        f"SSL_CTX_set_ciphersuites(\"{required}:...\").", asdict(p))


def check_policy_group(required: str, only: Probe, preferred: Probe,
                       source: str = "require-group") -> CheckResult:
    """The server must accept the group the policy requires, and must not talk
    a client that prefers it into another group."""
    title = f"Server: Policy group {required}"
    probe = only
    fix = (f"List {required} in the same tuple as {HYBRID_GROUP}, or before it, e.g. the "
           f"OpenSSL group list \"{required}:{HYBRID_GROUP} / X25519:P-256\". Both hybrid "
           f"groups then work, and each client gets the one it prefers.")
    if not only.handshake_ok:
        status = "fail"
        summary = f"The policy requires {required}, but the server does not accept it."
        details = (f"pqassay.yml requires {required} ({source}). An OpenSSL 3.5 client "
                   f"that offers only {required} could not complete a handshake. " + fix)
    elif only.protocol != "TLSv1.3" or only.group != required:
        status = "fail"
        summary = (f"The policy requires {required}; a client offering only it got "
                   f"{only.protocol}, group {only.group or 'unknown'}.")
        details = "The policy group is only defined for TLS 1.3. " + fix
    elif not preferred.handshake_ok:
        probe = preferred
        status = "fail"
        summary = f"Handshake failed for a client that offers {policy_offer(required)}."
        details = (f"The server accepts {required} on its own, but a client that prefers it and "
                   f"also offers {HYBRID_GROUP} and X25519 could not connect.")
    elif preferred.group != required:
        probe = preferred
        status = "fail"
        summary = (f"The policy requires {required}, but a client that prefers it was given "
                   f"{preferred.group or 'an unknown group'}.")
        details = (f"An OpenSSL 3.5 client offered {policy_offer(required)}, with its key share "
                   f"for {required}. The server accepts {required} (a client offering only it "
                   f"connects), yet it chose {preferred.group or 'another group'}"
                   + (" after a HelloRetryRequest" if preferred.hello_retry_request else "")
                   + ". The server's group order puts that group in an earlier tuple (or "
                   "server preference is on), so clients that follow the policy are moved off "
                   f"it. " + fix)
    else:
        status = "pass"
        summary = f"Accepts {required}, and a client that prefers it gets it."
        details = ""
    return CheckResult("server.policy-group", title, status, summary, details, asdict(probe))


def check_client_policy_group(required: str, only: Probe, preferred: Probe,
                              source: str = "require-group") -> CheckResult:
    """The client must offer the group the policy requires and use it whenever
    the server leaves the choice to the client."""
    title = f"Client: Policy group {required}"
    probe = only
    offered = f" The application offered: {', '.join(only.offered_groups)}." \
        if only.offered_groups else ""
    common = _client_outcome(only)
    if common:
        status, summary, details = common
    elif not only.handshake_ok:
        status = "fail"
        summary = (f"The policy requires {required}, but the client could not connect to a "
                   "server that accepts only it.")
        details = (f"pqassay.yml requires {required} ({source}). An OpenSSL 3.5 server "
                   f"that accepts only {required} could not complete a handshake with the "
                   f"application, so the client does not offer it.{offered} Add {required} to "
                   f"the client's group list, first: \"{policy_offer(required)}:P-256\".")
    elif only.protocol != "TLSv1.3" or only.group != required:
        status = "fail"
        summary = f"Connected with {only.protocol}, group {only.group or 'unknown'}."
        details = f"The server accepts only {required} over TLS 1.3."
    else:
        probe = preferred
        common = _client_outcome(preferred)
        groups = [preferred.group or "unknown", *preferred.other_groups]
        if common:
            status, summary, details = common
        elif not preferred.handshake_ok:
            status = "fail"
            summary = f"Could not connect to a server that accepts {required} and {HYBRID_GROUP}."
            details = "Unexpected: the client connects when the server accepts only the policy group."
        elif any(g != required for g in groups):
            status = "fail"
            summary = (f"The policy requires {required}, but the client chose "
                       f"{', '.join(groups)} when the server let it pick.")
            details = (f"The server accepted {required}, {HYBRID_GROUP}, X25519 and P-256 in one "
                       "tuple and followed the client's preference. The client supports "
                       f"{required} (it connects to a server that accepts only that group), yet "
                       "it preferred another group, so the policy group is used only when the "
                       f"server insists. List {required} first and send its key share: "
                       f"\"{policy_offer(required)}:P-256\".")
            if preferred.offered_groups:
                details += f" The application offered: {', '.join(preferred.offered_groups)}."
        else:
            status, summary, details = "pass", f"Offers {required} and prefers it.", ""
    return CheckResult("client.policy-group", title, status, summary, details, asdict(probe))


def _is_mldsa(signature: str | None) -> bool:
    return bool(signature) and signature.lower().startswith("mldsa")


# Verified with pinned peers against an OpenSSL 3.5.5 server that has only a
# self-signed ML-DSA-65 certificate (handshake signature, not chain validation).
MLDSA_PEER_SUPPORT = ("rustls 0.23 (aws-lc-rs) and BoringSSL clients accept ML-DSA "
                      "handshake signatures; Go 1.27, Java 27 and 21, and OpenSSL 3.0 "
                      "clients do not")
# Go 1.27 offers ML-DSA in signature_algorithms but leaves it out of
# signature_algorithms_cert (https://go.dev/issue/82536), so an OpenSSL server
# does not send it a certificate that an ML-DSA key signed. Verified with the
# pinned Go 1.27.5 peer: an ML-DSA-65 server certificate signed by a P-256 CA
# works, a self-signed ML-DSA-65 one does not.
GO_MLDSA_CHAIN_NOTE = ("Go 1.27 clients accept an ML-DSA handshake signature only when the "
                       "certificate itself was signed with a classical algorithm: they do "
                       "not list ML-DSA in signature_algorithms_cert (go.dev/issue/82536), so "
                       "an OpenSSL server will not send them a certificate signed with ML-DSA")


def _certificate_signed_with_mldsa(certificate: str) -> bool:
    signer = certificate.rpartition("signed with ")[2].lower().replace("-", "")
    return signer.startswith("mldsa")


def check_policy_signature(required: str, p: Probe) -> CheckResult:
    """Server role: an OpenSSL 3.5 client that lists the required ML-DSA
    scheme first, then classical ones, must get that handshake signature
    (pqassay.yml "require-signature")."""
    title = f"Server: Policy signature {required}"
    certificate = f" The server's certificate: {p.certificate}." if p.certificate else ""
    if not p.handshake_ok:
        status = "fail"
        summary = f"Handshake failed for a client that offers {required} first."
        details = ("An OpenSSL 3.5 client offering the required signature scheme and then the "
                   "classical ones could not connect, so the signature policy cannot be judged "
                   "(see the other checks).")
    elif p.signature != required:
        status = "fail"
        summary = (f"The policy requires {required}, but the server signed with "
                   f"{p.signature or 'an unknown algorithm'}.")
        details = (f"pqassay.yml requires {required} (require-signature). An OpenSSL 3.5 "
                   f"client offering {required} first and classical signature schemes after it "
                   f"got {p.signature or 'an unknown signature'}."
                   + certificate + f" Load an {required.upper().replace('MLDSA', 'ML-DSA-')} "
                   "certificate and key next to the classical ones (OpenSSL: once more "
                   "SSL_CTX_use_certificate_chain_file and SSL_CTX_use_PrivateKey_file; nginx: "
                   "a second ssl_certificate and ssl_certificate_key pair); the TLS library "
                   "then uses it for every client that supports it.")
    else:
        status = "pass"
        summary = f"Signs with {required} for a client that supports it." + (
            f" Certificate: {p.certificate}." if p.certificate else "")
        details = ""
        if _certificate_signed_with_mldsa(p.certificate):
            details = (GO_MLDSA_CHAIN_NOTE + ". Such clients get the classical certificate, "
                       "if the server has one (see the certificate check).")
    return CheckResult("server.policy-signature", title, status, summary, details, asdict(p))


def check_client_policy_signature(required: str, p: Probe) -> CheckResult:
    """Client role: the application must complete a handshake with a server
    whose CA and certificate both use the required ML-DSA parameter set."""
    title = f"Client: Policy signature {required}"
    common = _client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = (f"The policy requires {required}, but the client could not connect to a "
                   f"server whose certificate chain uses {required}.")
        details = (f"pqassay.yml requires {required} (require-signature). An OpenSSL 3.5 server "
                   f"with a {required} certificate, issued by a {required} CA that the "
                   "application was told to trust ($PQASSAY_CA_FILE), could not complete a "
                   "handshake with it. The client must offer "
                   f"{required} in signature_algorithms and in signature_algorithms_cert (if it "
                   "sends that extension), and its certificate verifier must support ML-DSA. "
                   "OpenSSL 3.5 and later, BoringSSL and rustls 0.23.44 or later (aws-lc-rs) do "
                   "this by default. " + GO_MLDSA_CHAIN_NOTE + ".")
    elif p.signature != required:
        status = "fail"
        summary = f"Connected, but the server's signature was {p.signature or 'not seen'}."
        details = f"The reference server has only a {required} certificate; please report this."
    else:
        status = "pass"
        summary = f"Verifies a {required} certificate chain and handshake signature."
        details = ""
    return CheckResult("client.policy-signature", title, status, summary, details, asdict(p))


def check_cert_fallback(p: Probe, pq_signature: str | None) -> CheckResult:
    """Run only when the server signed with ML-DSA for a default OpenSSL 3.5
    client: a client without ML-DSA must still get a classical signature."""
    title = "Server: Classical certificate for clients without ML-DSA"
    if not p.handshake_ok:
        status = "fail"
        summary = (f"The server signs with {pq_signature} and has no certificate for clients "
                   "without ML-DSA.")
        details = ("A default OpenSSL 3.5 client got an ML-DSA signature, but the same client "
                   "offering only classical signature algorithms (ECDSA, RSA-PSS, RSA, EdDSA) "
                   "could not connect. Most clients cannot verify ML-DSA yet: "
                   f"{MLDSA_PEER_SUPPORT}, and no public CA issues ML-DSA certificates. Serve "
                   "a classical certificate next to the ML-DSA one; the TLS library then picks "
                   "the one each client supports. With OpenSSL, load both "
                   "(SSL_CTX_use_certificate_chain_file and SSL_CTX_use_PrivateKey_file once "
                   "per key type); with nginx, use two ssl_certificate and "
                   "ssl_certificate_key pairs.")
    elif _is_mldsa(p.signature):
        status = "fail"
        summary = f"The server signed with {p.signature} although the client did not offer ML-DSA."
        details = "This should be impossible for OpenSSL 3.5; please report it as a pqassay bug."
    else:
        status = "pass"
        summary = (f"ML-DSA ({pq_signature}) for clients that support it, "
                   f"{p.signature or 'a classical signature'} for clients that do not.")
        details = ""
    return CheckResult("server.cert-fallback", title, status, summary, details, asdict(p))


def _first_error(p: Probe) -> str:
    return f" The client saw: {p.errors[0]}" if p.errors else ""


def _mtls_refused(p: Probe, baseline: Probe) -> str:
    """How the server refused probe p, or "" if it let it in. baseline is
    the same probe with the classical client certificate. A server can
    refuse in the handshake (an alert), or complete it and refuse the
    request: a different HTTP answer, or none where baseline got one."""
    if not p.handshake_ok:
        return "in the TLS handshake" + (f" ({p.errors[0]})" if p.errors else "")
    if baseline.app_response and p.app_response != baseline.app_response:
        answer = f"'{p.app_response}'" if p.app_response else "no answer"
        return (f"after the handshake: {answer} to an HTTP request, where the client with "
                f"the classical certificate got '{baseline.app_response}'")
    return ""


def check_client_certificate_required(no_cert: Probe, baseline: Probe,
                                      skipped_peers: list[str]) -> CheckResult:
    """mTLS mode: a client without a certificate must be refused, while the
    same client with the throwaway P-256 certificate (baseline) gets in."""
    title = "Server: Client certificate required (mTLS)"
    refused = _mtls_refused(no_cert, baseline)
    if not baseline.handshake_ok:
        status = "fail"
        summary = "Clients were refused even with a valid certificate."
        details = ("An OpenSSL 3.5 client presented a P-256 certificate issued by a CA from "
                   "$PQASSAY_CLIENT_CA_FILE and could not connect. Load that file as the "
                   "trusted client CA (nginx: ssl_client_certificate; OpenSSL: "
                   "SSL_CTX_load_verify_locations; Go: tls.Config.ClientCAs)."
                   + _first_error(baseline))
    elif not refused:
        status = "fail"
        summary = "A client without a certificate was let in."
        answer = (f" Both got '{baseline.app_response}' to an HTTP request."
                  if baseline.app_response else "")
        details = ("pqassay.yml says client-certificate: required, but an OpenSSL 3.5 client "
                   "that sent no certificate completed the handshake, was not refused within "
                   "3 seconds, and was treated like the client with a certificate." + answer +
                   " Make the certificate mandatory: nginx 'ssl_verify_client on' (not "
                   "'optional'), OpenSSL SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, "
                   "Go tls.RequireAndVerifyClientCert.")
    else:
        status = "pass"
        summary = "Refuses clients without a certificate, lets the test client certificate in."
        details = f"A client without a certificate was refused {refused}."
    if skipped_peers:
        details = (f"{details} Peers that cannot present a client certificate were left out of "
                   f"the peer matrix: {', '.join(skipped_peers)}.").strip()
    return CheckResult("server.client-certificate-required", title, status, summary, details,
                       asdict(no_cert))


def check_mldsa_client_auth(p: Probe, baseline: Probe, strict: bool = False) -> CheckResult:
    """mTLS mode: a client whose certificate, CA and CertificateVerify use
    ML-DSA-65 should be let in like the classical one. Warning by default:
    hardly any client has an ML-DSA certificate yet, but a server that
    cannot take one blocks the move to post-quantum client authentication."""
    title = "Server: Accepts an ML-DSA client certificate (mTLS)"
    bad = "fail" if strict else "warn"
    severity = (" This repository sets 'strict: true' in pqassay.yml, so this is a failure."
                if strict else " Warning only: few clients have ML-DSA certificates today. "
                "Set 'strict: true' in pqassay.yml to treat it as a failure.")
    refused = _mtls_refused(p, baseline)
    if not baseline.handshake_ok:
        status = bad
        summary = "Not judged: the server refused the classical client certificate too."
        details = "See the client certificate check." + severity
    elif not refused:
        status, summary, details = "pass", "Lets in a client that authenticates with ML-DSA-65.", ""
    else:
        status = bad
        summary = "Refused a client certificate that uses ML-DSA-65."
        details = (f"An OpenSSL 3.5 client with an ML-DSA-65 certificate, issued by an "
                   f"ML-DSA-65 CA from $PQASSAY_CLIENT_CA_FILE, was refused {refused}, while "
                   "the same client with a P-256 certificate got in. The server must offer "
                   "ML-DSA in the signature_algorithms of its CertificateRequest, and its "
                   "certificate verifier must support ML-DSA. OpenSSL 3.5 and later does both "
                   "by default; look for a SignatureAlgorithms or ClientSignatureAlgorithms "
                   "setting (nginx: ssl_conf_command) that leaves ML-DSA out, or a TLS library "
                   "older than OpenSSL 3.5." + severity)
    return CheckResult("server.mldsa-client-auth", title, status, summary, details, asdict(p))
# NIST security categories (FIPS 203 section 8, FIPS 204 section 4) of the
# post-quantum parameter sets, for the parameter level in every result.
MLKEM_CATEGORIES = {"512": 1, "768": 3, "1024": 5}
MLDSA_CATEGORIES = {"44": 2, "65": 3, "87": 5}
MLKEM_NAME_RE = re.compile(r"mlkem(512|768|1024)", re.IGNORECASE)
MLDSA_NAME_RE = re.compile(r"ml-?dsa-?(44|65|87)", re.IGNORECASE)


def parameter_level(probe: dict) -> str | None:
    """The post-quantum parameter sets a completed handshake used, e.g.
    "ML-KEM-768 (NIST category 3), ML-DSA-65 (NIST category 3)", or
    "classical key exchange (X25519)". None when there was no handshake."""
    if probe.get("role") == "kat" or not probe.get("handshake_ok"):
        return None
    group = probe.get("group")
    if not group:
        return None
    parts = []
    kem = MLKEM_NAME_RE.search(group)
    if kem:
        parts.append(f"ML-KEM-{kem.group(1)} (NIST category {MLKEM_CATEGORIES[kem.group(1)]})")
    elif "sntrup761" in group:
        parts.append("sntrup761 (not a NIST parameter set)")
    else:
        parts.append(f"classical key exchange ({group})")
    dsa = MLDSA_NAME_RE.search(probe.get("signature") or "")
    if dsa:
        parts.append(f"ML-DSA-{dsa.group(1)} (NIST category {MLDSA_CATEGORIES[dsa.group(1)]})")
    return ", ".join(parts)
# Prints every certificate the server sends to a client without ML-DSA, the
# way a browser sees the chain today, as `openssl x509 -text` without the hex
# dumps. Arguments: host, port, then extra s_client arguments.
CHAIN_MAX_CERTS = 10
CHAIN_SCRIPT = r"""set -u
host=$1; port=$2; shift 2
openssl s_client -connect "$host:$port" -servername "$host" -showcerts "$@" \
  </dev/null >/tmp/chain.txt 2>/tmp/chain.err
awk '/-----BEGIN CERTIFICATE-----/{n++; f="/tmp/cert" n ".pem"}
     f{print > f}
     /-----END CERTIFICATE-----/{close(f); f=""}' /tmp/chain.txt
i=1
while [ -f "/tmp/cert$i.pem" ] && [ "$i" -le {CHAIN_MAX_CERTS} ]; do
  echo "=== pqassay certificate $i"
  openssl x509 -in "/tmp/cert$i.pem" -noout -text -nameopt RFC2253 \
    -certopt no_sigdump,no_serial,no_version | grep -v '^ *[0-9a-f][0-9a-f]:'
  i=$((i+1))
done
echo "=== pqassay s_client"
cat /tmp/chain.txt /tmp/chain.err | grep -v '^[A-Za-z0-9+/=]*$'
""".replace("{CHAIN_MAX_CERTS}", str(CHAIN_MAX_CERTS))
CHAIN_CERT_MARKER = "=== pqassay certificate "
CHAIN_END_MARKER = "=== pqassay s_client"


def _cert_field(text: str, pattern: str) -> str | None:
    match = re.search(pattern, text, re.MULTILINE)
    return match.group(1).strip() if match else None


def _cert_time(value: str | None) -> str | None:
    """OpenSSL's "Jan  6 18:41:49 2027 GMT" as ISO 8601 UTC, or None."""
    if not value:
        return None
    try:
        parsed = time.strptime(" ".join(value.split()), "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", parsed)


def _epoch(iso: str) -> int:
    return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))


def parse_certificate_text(text: str) -> dict:
    """The facts the chain check needs from one `openssl x509 -text` dump:
    subject, issuer, key ("EC P-256", "RSA 2048", "ML-DSA-65", "ED25519"),
    signature algorithm, notBefore and notAfter (ISO 8601, UTC, None if
    unreadable) and whether it is a CA."""
    subject = _cert_field(text, r"^\s*Subject:\s*(.*)$") or ""
    issuer = _cert_field(text, r"^\s*Issuer:\s*(.*)$") or ""
    algorithm = _cert_field(text, r"^\s*Public Key Algorithm:\s*(.*)$") or "unknown"
    bits = _cert_field(text, r"Public-Key: \((\d+) bit\)")
    curve = _cert_field(text, r"^\s*NIST CURVE:\s*(.*)$") or _cert_field(
        text, r"^\s*ASN1 OID:\s*(.*)$")
    if algorithm == "id-ecPublicKey":
        key = f"EC {curve or 'unknown curve'}"
    elif algorithm in ("rsaEncryption", "rsassaPss"):
        key = f"RSA {bits or '?'}"
    else:
        key = algorithm
    return {
        "subject": subject, "issuer": issuer, "key": key,
        "key_bits": int(bits) if bits else None,
        "signature": _cert_field(text, r"^\s*Signature Algorithm:\s*(.*)$") or "unknown",
        "not_before": _cert_time(_cert_field(text, r"^\s*Not Before\s*:\s*(.*)$")),
        "not_after": _cert_time(_cert_field(text, r"^\s*Not After\s*:\s*(.*)$")),
        "ca": bool(re.search(r"^\s*CA:TRUE", text, re.MULTILINE)),
        "self_signed": bool(subject) and subject == issuer,
    }


def parse_chain_output(output: str) -> tuple[list[dict], str]:
    """Split CHAIN_SCRIPT output into the parsed certificates (leaf first)
    and the s_client part."""
    head, _, s_client = output.partition(CHAIN_END_MARKER)
    certs = [parse_certificate_text(part) for part in head.split(CHAIN_CERT_MARKER)[1:]]
    return certs, s_client


def run_chain_probe(network: str, ref_image: str, host: str, port: int,
                    starttls: str | None = None) -> Probe:
    """The certificate chain a client without ML-DSA gets, e.g. a browser.
    With starttls, the connection is upgraded first like every OpenSSL probe.
    In mTLS mode the probe presents the classical client certificate, so a
    server that aborts handshakes without one still shows its chain."""
    tls = starttls_args(starttls)
    probe = Probe(peer="reference",
                  peer_args=[*tls, "-showcerts", "-sigalgs", CLASSICAL_SIGALGS])
    probe.peer_desc = ("OpenSSL 3.5 `s_client -showcerts` with classical signature "
                       "algorithms only, like today's browsers")
    volume, cert_args = _mtls_identity_args("classical")
    proc = docker_run_probe("--network", network, "--cap-drop", "ALL",
                            "--security-opt", "no-new-privileges", "--read-only",
                            "--tmpfs", "/tmp", *volume, "--entrypoint", "bash", ref_image,
                            "-c", CHAIN_SCRIPT, "chain-probe", host, str(port),
                            *tls, "-sigalgs", CLASSICAL_SIGALGS, *cert_args,
                            timeout=PROBE_TIMEOUT_S)
    probe.chain, s_client = parse_chain_output(proc.stdout + "\n" + proc.stderr)
    parse_s_client(s_client, probe)
    return probe


# Chrome's plan for ECDSA P-256 CA keys, from Google's post "Keeping HTTPS
# connections safe in Chrome" (December 2026): chains to a Chrome Root Store
# root through a P-256 CA key get a full-page warning from this date.
# Locally trusted private PKIs are exempt.
CHROME_P256_CA_DISTRUST = "2027-03-15"
# The leaf warns when less than this many days, or less than a third of
# its lifetime, is left, whichever is shorter: a 90-day certificate warns at
# 14 days, a 6-day one (Let's Encrypt short-lived) at 2 days, so certificates
# that renew on schedule never warn.
CERT_EXPIRY_WARN_DAYS = 14
WEAK_SIGNATURE_RE = re.compile(r"sha1|md5|md2", re.IGNORECASE)


def _cert_label(index: int, cert: dict) -> str:
    kind = "leaf" if index == 0 else ("CA" if cert.get("ca") else "certificate")
    return f"#{index + 1} ({kind}, {cert.get('subject') or 'no subject'})"


def chain_needs_check(chain: list[dict]) -> bool:
    """A lone self-signed certificate is a test setup, not a chain anyone
    trusts publicly; the chain check has nothing to judge there."""
    return len(chain) > 1 or (len(chain) == 1 and not chain[0].get("self_signed"))


def check_certificate_chain(p: Probe, strict: bool = False,
                            now: float | None = None) -> CheckResult:
    """Judge the chain a browser gets: expired or weak certificates fail,
    a P-256 CA key (Chrome distrust from 2027-03-15) warns, or fails with
    strict. Run only when chain_needs_check(p.chain)."""
    title = "Server: Certificate chain (expiry, key sizes, Chrome P-256 CA distrust)"
    now = time.time() if now is None else now
    chain = p.chain
    failures, warnings, notes = [], [], []
    for index, cert in enumerate(chain):
        label = _cert_label(index, cert)
        starts, expires = cert.get("not_before"), cert.get("not_after")
        if not starts or not expires:
            notes.append(f"The validity period of {label} could not be read, so its expiry "
                         "was not checked.")
        else:
            left = _epoch(expires) - now
            lifetime = _epoch(expires) - _epoch(starts)
            threshold = min(CERT_EXPIRY_WARN_DAYS * 86400, lifetime / 3)
            if left < 0:
                failures.append(f"{label} expired on {expires}.")
            elif _epoch(starts) > now:
                failures.append(f"{label} is not valid before {starts}.")
            elif index == 0 and left < threshold:
                warnings.append(f"{label} expires on {expires}, with less than a third of "
                                f"its lifetime or {CERT_EXPIRY_WARN_DAYS} days left; check "
                                "that renewal works.")
        bits = cert.get("key_bits")
        if cert.get("key", "").startswith("RSA") and bits is not None and bits < 2048:
            failures.append(f"{label} has an RSA {bits}-bit key; "
                            "browsers and the CA/Browser Forum require at least 2048 bits.")
        if WEAK_SIGNATURE_RE.search(cert.get("signature", "")) and not cert.get("self_signed"):
            failures.append(f"{label} is signed with {cert['signature']}, which browsers "
                            "no longer accept.")
        if index > 0 and cert.get("key") == "EC P-256":
            warnings.append(f"{label} is a CA with an ECDSA P-256 key.")
    top = chain[-1] if chain else {}
    if (chain and not top.get("self_signed") and top.get("signature") == "ecdsa-with-SHA256"
            and not any(i > 0 and c.get("key") == "EC P-256" for i, c in enumerate(chain))):
        warnings.append(f"{_cert_label(len(chain) - 1, top)} is signed with ecdsa-with-SHA256 by "
                        f"{top.get('issuer') or 'a CA'} that the server does not send; that CA "
                        "probably has an ECDSA P-256 key (SHA-256 is the hash that goes with "
                        "P-256; P-384 CAs normally sign with SHA-384).")
    p256 = any("P-256" in w or "ecdsa-with-SHA256" in w for w in warnings)
    listing = "\n".join(
        f"- {_cert_label(i, c)}: key {c.get('key')}, signed with {c.get('signature')}, "
        f"valid until {c.get('not_after') or 'unknown'}"
        for i, c in enumerate(chain))
    mldsa = any("ML-DSA" in (c.get("key") or "") for c in chain)
    readiness = ("A certificate in this chain uses ML-DSA."
                 if mldsa else
                 "No certificate in this chain uses ML-DSA, as expected today: no public CA "
                 "issues ML-DSA certificates yet, and browsers cannot verify them.")
    if failures:
        status = "fail"
        summary = failures[0] if len(failures) == 1 else \
            f"{len(failures)} problems in the certificate chain, starting with: {failures[0]}"
    elif warnings:
        status = "fail" if strict else "warn"
        summary = warnings[0]
    else:
        status = "pass"
        count = f"{len(chain)} certificates" if len(chain) != 1 else "1 certificate"
        summary = (f"{count} checked: all within their validity period, no weak key or "
                   "signature, no ECDSA P-256 CA key.")
    parts = [f"The chain the server sends to a client without ML-DSA:\n{listing}"]
    if failures:
        parts.append("Failures:\n" + "\n".join(f"- {f}" for f in failures))
    if warnings:
        parts.append("Warnings:\n" + "\n".join(f"- {w}" for w in warnings))
    if p256:
        parts.append(
            f"Chrome plans to stop trusting ECDSA P-256 CA keys on {CHROME_P256_CA_DISTRUST} "
            "and to show a full-page warning for sites whose certificate chains through one. "
            "This applies to chains that end at a root in the Chrome Root Store; Chrome will not "
            "block P-256 CAs of locally trusted private PKIs, so if this server uses a private "
            "CA, this warning does not apply to it. Fix: get the certificate from a CA whose "
            "keys are not P-256 (Google suggests a CNSA 1.0 compliant one, i.e. P-384 or "
            "RSA 3072 or larger), and reissue the chain. "
            + ("This repository sets 'strict: true', so it is a failure." if strict else
               "It is a warning; set 'strict: true' in pqassay.yml to fail on it."))
    parts.append(readiness)
    if len(chain) >= CHAIN_MAX_CERTS:
        notes.append(f"Only the first {CHAIN_MAX_CERTS} certificates the server sent were "
                     "checked.")
    parts += notes
    return CheckResult("server.certificate-chain", title, status, summary,
                       "\n\n".join(parts), asdict(p))


def _blame_mldsa_only_certificate(checks: list[CheckResult]) -> None:
    """Point failed handshakes at the certificate when the server has only an
    ML-DSA one, so they are not read as key exchange problems."""
    note = ("The server has only an ML-DSA certificate (see the certificate check), which "
            f"alone breaks handshakes with clients without ML-DSA: {MLDSA_PEER_SUPPORT}.")
    for check in checks:
        if check.status == "fail" and not check.probe["handshake_ok"] and (
                check.id == "server.fallback" or ".peer." in check.id):
            check.details = f"{check.details} {note}".strip()


def check_keyshare_preference(p: Probe, strict: bool = False,
                              server_has_hybrid: bool = True) -> CheckResult:
    title = "Server: Hybrid preferred when the client's first key share is classical"
    if p.handshake_ok and _is_hybrid(p.group):
        status = "pass"
        summary = f"Server selected {HYBRID_GROUP} although the client's only key share was X25519."
        details = ""
    elif p.handshake_ok and not server_has_hybrid:
        status = "fail" if strict else "warn"
        summary = f"Server accepted {p.group or 'an unknown group'}; it does not accept {HYBRID_GROUP} at all."
        details = (f"This check is about servers that support {HYBRID_GROUP} but take a "
                   "classical key share; this server does not support it (see the "
                   "interoperability check).")
    elif p.handshake_ok:
        status = "warn"
        summary = f"Server accepted {p.group or 'an unknown group'} although the client also supports {HYBRID_GROUP}."
        if strict:
            status = "fail"
            severity = ("This repository sets 'strict: true' in pqassay.yml, so this is "
                        "reported as a failure.")
        else:
            severity = ("This respects the client's stated preference, so it is a warning, not "
                        "a failure. Set 'strict: true' in pqassay.yml to treat it as a failure.")
        details = ("The client listed X25519 first and sent only an X25519 key share, but also "
                   f"advertised {HYBRID_GROUP}. The server took the classical key share instead "
                   f"of requesting {HYBRID_GROUP} with a HelloRetryRequest. " + severity +
                   " With OpenSSL 3.5, putting the hybrid group in its own tuple "
                   f"(\"{HYBRID_GROUP} / X25519:P-256\") makes the server prefer it.")
    else:
        status = "fail" if strict else "warn"
        summary = "Handshake failed for a client preferring X25519 but supporting the hybrid group."
        details = "Unexpected: this client supports both a classical and the hybrid group."
    return CheckResult("server.keyshare-preference", title, status, summary, details, asdict(p))


SHARE_MODES = ("valid", "bad-coefficient", "short")
SHARE_MODE_TEXT = {
    "bad-coefficient": "an ML-KEM encapsulation key with a coefficient of 4095 (not below "
                       "q = 3329), which FIPS 203 requires an implementation to reject",
    "short": "a key share one byte too short (1215 instead of 1216 bytes)",
}


def run_hybrid_share_probes(network: str, host: str, port: int) -> tuple[Probe, dict]:
    """Hand-built ClientHellos with a valid and two invalid X25519MLKEM768
    shares (reference/go-tls/hybridshare.go). Returns the probe for the
    report and the parsed answer per mode."""
    def one(mode: str) -> tuple[str, dict, str]:
        proc = docker_run_probe("--network", network, "--cap-drop", "ALL",
                                "--security-opt", "no-new-privileges", "--read-only",
                                peer_image_tag("go-tls"), "-connect", f"{host}:{port}",
                                "-servername", host, "-hybrid-share", mode,
                                timeout=PROBE_TIMEOUT_S)
        out = proc.stdout + proc.stderr
        line = next((ln for ln in reversed(out.splitlines()) if ln.startswith("{")), "")
        try:
            data = json.loads(line) if line else {}
        except json.JSONDecodeError:
            data = {}
        return mode, data if isinstance(data, dict) else {}, out.strip()

    with ThreadPoolExecutor(max_workers=len(SHARE_MODES)) as pool:
        results = list(pool.map(one, SHARE_MODES))
    probe = Probe(peer="go-hybrid-share", peer_args=["-hybrid-share", "valid|bad-coefficient|short"])
    probe.peer_desc = ("hand-built TLS 1.3 ClientHello offering only "
                       f"{HYBRID_GROUP} (Go, reference/go-tls/hybridshare.go)")
    probe.raw_tail = "\n".join(out for _, _, out in results)[-4000:]
    answers = {mode: data for mode, data, _ in results}
    probe.peer_version = answers.get("valid", {}).get("peer", "")
    return probe, answers


# Full handshakes per timing run of the performance budget (bench.go).
BENCH_HANDSHAKES = 50
# TCP initial congestion window of most servers (RFC 6928: 10 segments of
# about 1460 bytes). A server flight larger than this needs an extra round
# trip before the client can finish the handshake.
INITCWND_BYTES = 14600


def run_bench_probe(network: str, host: str, port: int, groups: str | None = None) -> dict:
    """BENCH_HANDSHAKES full handshakes from the Go peer (reference/go-tls/
    bench.go): median and p95 time, group and byte counts, as a dict."""
    extra = ["-groups", groups] if groups else []
    proc = docker_run_probe("--network", network, "--cap-drop", "ALL",
                            "--security-opt", "no-new-privileges", "--read-only",
                            peer_image_tag("go-tls"), "-connect", f"{host}:{port}",
                            "-servername", host, "-bench", str(BENCH_HANDSHAKES), *extra,
                            timeout=PROBE_TIMEOUT_S + BENCH_HANDSHAKES)
    out = proc.stdout + proc.stderr
    line = next((ln for ln in reversed(out.splitlines()) if ln.startswith("{")), "")
    try:
        data = json.loads(line) if line else {}
    except json.JSONDecodeError:
        data = {}
    if not isinstance(data, dict) or "ok" not in data:
        data = {"ok": False, "error": _clean_line(out.strip().splitlines()[-1]) if out.strip()
                else "the Go probe printed no result"}
    return data


def measure_handshake_time(network: str, host: str, port: int,
                           budget_ms: float) -> tuple[dict, dict | None]:
    """Timing for the performance budget: the default (hybrid) handshake,
    measured a second time when the first run is over budget, so that one
    noisy moment on a shared CI machine does not fail the check (the faster
    run counts), and a classical X25519 run for comparison."""
    timing = run_bench_probe(network, host, port)
    if not timing.get("ok"):
        return timing, None
    if timing.get("median_ms", 0) > budget_ms:
        again = run_bench_probe(network, host, port)
        if again.get("ok") and again.get("median_ms", float("inf")) < timing["median_ms"]:
            timing = again
        timing = dict(timing, runs=2)
    classical = run_bench_probe(network, host, port, "X25519")
    return timing, classical if classical.get("ok") else None


def _fmt_bytes(n: int) -> str:
    return f"{n:,} bytes"


def check_performance(downgrade: Probe, max_bytes: int | None, max_ms: float | None,
                      timing: dict | None, classical: dict | None) -> CheckResult:
    """The application's handshake against the budget in pqassay.yml.

    Size: what an OpenSSL 3.5 client with default settings (hybrid key
    exchange, ML-DSA accepted) reads during the handshake, i.e. the server's
    whole flight: ServerHello with the 1,120-byte hybrid share, certificate
    chain and CertificateVerify. Time: median of full handshakes from a Go
    client, TCP connect included, on the test machine.
    """
    title = "Server: Handshake size and time within the budget"
    facts, problems, unmeasured = [], [], []
    perf: dict = {"max_handshake_bytes": max_bytes, "max_handshake_ms": max_ms,
                  "handshake_bytes": downgrade.handshake_bytes_read}
    if max_bytes is not None:
        size = downgrade.handshake_bytes_read
        if size is None:
            unmeasured.append("the handshake size (the OpenSSL 3.5 client did not complete "
                              "a handshake)")
        else:
            sig = f", signed with {downgrade.signature}" if downgrade.signature else ""
            facts.append(f"The server sent {_fmt_bytes(size)} during the handshake "
                         f"({downgrade.group or 'unknown group'}{sig}); budget "
                         f"{_fmt_bytes(max_bytes)}.")
            if size > max_bytes:
                problems.append(f"handshake size {_fmt_bytes(size)} is over the budget of "
                                f"{_fmt_bytes(max_bytes)}")
            if size > INITCWND_BYTES:
                facts.append(f"That is more than a typical TCP initial congestion window "
                             f"(about {_fmt_bytes(INITCWND_BYTES)}), so clients wait an extra "
                             "round trip before they can finish the handshake.")
    if max_ms is not None:
        if not timing or not timing.get("ok"):
            reason = (timing or {}).get("error") or "no result"
            unmeasured.append(f"the handshake time (the Go client could not connect: {reason})")
        else:
            perf.update({k: timing.get(k) for k in ("median_ms", "p95_ms", "handshakes", "group")})
            line = (f"Median full handshake {timing['median_ms']:.1f} ms (95th percentile "
                    f"{timing['p95_ms']:.1f} ms) over {timing['handshakes']} handshakes with "
                    f"{timing.get('group') or 'the default group'}; budget {max_ms:g} ms.")
            if classical:
                perf["classical_median_ms"] = classical.get("median_ms")
                line += (f" With classical X25519 only: {classical['median_ms']:.1f} ms.")
            facts.append(line)
            if timing["median_ms"] > max_ms:
                problems.append(f"median handshake time {timing['median_ms']:.1f} ms is over "
                                f"the budget of {max_ms:g} ms")
    probe = asdict(downgrade)
    probe["performance"] = perf
    note = ("Times are measured on the machine that runs pqassay, over a local Docker "
            "network, so compare them between runs, not with production latency.")
    if problems:
        summary = "Over budget: " + "; ".join(problems) + "."
        details = " ".join(facts)
        if any("size" in p for p in problems):
            details += (" Large handshakes usually come from the certificate chain: ML-DSA "
                        "public keys and signatures are kilobytes each. Consider an ML-DSA-44 "
                        "or classical chain for the parts clients do not need to be "
                        "post-quantum yet, or fewer intermediate certificates (certificate "
                        "compression does not help much: ML-DSA keys and signatures look "
                        "random).")
        if any("time" in p for p in problems):
            details += " " + note
        return CheckResult("server.performance", title, "fail", summary, details.strip(), probe)
    if unmeasured:
        summary = "Could not measure " + _join(unmeasured) + "."
        return CheckResult("server.performance", title, "warn", summary,
                           " ".join(facts + [note if max_ms is not None else ""]).strip(), probe)
    return CheckResult("server.performance", title, "pass", "Within the budget.",
                       " ".join(facts + ([note] if max_ms is not None else [])), probe)


def _share_answer(data: dict) -> str:
    response = data.get("response") or "no answer"
    if response == "alert":
        return f"alert {data.get('alert', '')}".strip()
    if response in ("server_hello", "hello_retry_request"):
        return f"{response.replace('_', ' ')} selecting {data.get('group') or 'an unknown group'}"
    return response


def check_hybrid_share_validation(probe: Probe, answers: dict, strict: bool = False) -> CheckResult:
    """Run only when the server accepts HYBRID_GROUP: invalid hybrid key
    shares must end the handshake (RFC 8446 4.2.8, FIPS 203 7.2)."""
    title = "Server: Rejects invalid hybrid key shares"
    control = answers.get("valid", {})
    accepted = [m for m in SHARE_MODES[1:]
                if answers.get(m, {}).get("response") in ("server_hello", "hello_retry_request")]
    if control.get("response") != "server_hello" or control.get("group") != HYBRID_GROUP:
        status = "fail" if strict else "warn"
        summary = ("Inconclusive: the server did not accept pqassay's hand-built ClientHello "
                   f"with a valid share ({_share_answer(control)}).")
        details = ("The server completes handshakes with real clients, but answered the "
                   "minimal ClientHello this probe builds differently, so the answers to the "
                   "invalid shares cannot be judged. Please report this as a pqassay issue.")
        probe.errors.append(f"valid share: {_share_answer(control)}")
    elif accepted:
        status = "fail" if strict else "warn"
        what = "; ".join(f"{SHARE_MODE_TEXT[m]}: {_share_answer(answers[m])}" for m in accepted)
        summary = (f"The server continued the handshake after an invalid {HYBRID_GROUP} key "
                   f"share ({', '.join(accepted)}).")
        details = (f"pqassay sent ClientHellos that offer only {HYBRID_GROUP}. The server "
                   f"answered {what}. RFC 8446 (section 4.2.8) and the hybrid ML-KEM "
                   "specification require the server to abort with an alert, and FIPS 203 "
                   "requires the encapsulation key check; a server that goes on uses input "
                   "it should have rejected. Real clients do not send such shares, so this "
                   "does not break interoperability; it shows that the TLS stack does not "
                   "validate the hybrid share. "
                   + ("This repository sets 'strict: true', so it is a failure." if strict else
                      "It is a warning; set 'strict: true' in pqassay.yml to fail on it.")
                   + " Update the TLS library, or report it to its maintainers.")
        for m in accepted:
            probe.errors.append(f"{m} share: {_share_answer(answers[m])}")
    else:
        status = "pass"
        summary = ("Invalid hybrid key shares end the handshake ("
                   + "; ".join(f"{m}: {_share_answer(answers.get(m, {}))}"
                               for m in SHARE_MODES[1:]) + ").")
        details = ""
    probe.handshake_ok = False
    return CheckResult("server.hybrid-share-validation", title, status, summary, details,
                       asdict(probe))


# Two connections from one OpenSSL 3.5 client: the first stores the session
# ticket the server sends (waiting up to 5 seconds for one, and no longer
# once it has arrived), the second resumes with it and, like some clients,
# also allows resumption without a key exchange (psk_ke). Without a ticket
# the second connection is a plain full handshake. Both run with -trace, so
# the server's key share of each connection is in the output.
SESSION_MARKER = "=== pqassay: second connection ==="
SESSION_SCRIPT = f"""set -u
cd /tmp
for i in $(seq 50); do [ -s sess.pem ] && break; sleep 0.1; done |
  openssl s_client -connect "$1:$2" -servername "$1" -sess_out sess.pem -trace "${{@:3}}" 2>&1
echo "{SESSION_MARKER}"
if [ -s sess.pem ]; then
  openssl s_client -connect "$1:$2" -servername "$1" -sess_in sess.pem \\
    -allow_no_dhe_kex -trace "${{@:3}}" </dev/null 2>&1
else
  openssl s_client -connect "$1:$2" -servername "$1" -trace "${{@:3}}" </dev/null 2>&1
fi
"""


def parse_session_connection(output: str) -> dict:
    """What one `s_client -trace` connection shows about session handling:
    whether it was resumed, whether the server sent tickets, and the
    server's key share (group and hex) in its ServerHello, if any."""
    info = {"resumed": bool(re.search(r"^Reused, TLSv1\.3", output, re.M)),
            "completed": bool(re.search(r"^(New|Reused), TLSv1\.3, Cipher is (?!\(NONE\))",
                                        output, re.M)),
            "ticket": "NewSessionTicket" in output,
            "share_group": None, "share": None}
    m = re.search(r"^\s*ServerHello, Length=\d+\n(.*?)(?=^Received TLS Record|^Sent TLS Record|\Z)",
                  output, re.M | re.S)
    if m:
        hello = m.group(1)
        g = re.search(r"extension_type=key_share\(51\).*?NamedGroup: (\S+).*?"
                      r"key_exchange:\s+\(len=\d+\): ([0-9A-Fa-f]+)", hello, re.S)
        if g:
            info["share_group"], info["share"] = g.group(1), g.group(2).upper()
    return info


def starttls_args(protocol: str | None) -> list[str]:
    """s_client arguments that upgrade the connection to TLS first."""
    return ["-starttls", protocol] if protocol else []


# s_client's byte count when a handshake fails. It counts the protocol's
# upgrade request (PostgreSQL's SSLRequest is 8 bytes; the MySQL exchange is
# not counted), but never reaches TLS_CLIENT_HELLO_MIN_BYTES unless a
# ClientHello was sent: below it, the upgrade to TLS never happened.
HANDSHAKE_WRITTEN_RE = re.compile(r"^SSL handshake has read \d+ bytes and written (\d+) bytes",
                                  re.M)
TLS_CLIENT_HELLO_MIN_BYTES = 100
# What s_client prints when the MySQL greeting is not one it can upgrade.
# An error packet instead of a greeting (for example "Host ... is not allowed
# to connect") shows up as "Only MySQL protocol version 10 is supported."
STARTTLS_MESSAGE_RE = re.compile(
    r"^(?:Only MySQL protocol version 10 is supported\.|MySQL packet too short\.|"
    r"MySQL server handshake packet is broken\.|MySQL server does not support SSL\.|"
    r"Cannot confirm server version\..*)$", re.M)
STARTTLS_REFUSAL_HINTS = {
    "postgres": ("PostgreSQL answers the SSLRequest with \"N\" when ssl is off: check that "
                 "the server has ssl = on and a certificate and key"),
    "mysql": ("MySQL and MariaDB end the connection before TLS when the client's address "
              "matches no account (\"Host ... is not allowed to connect\"): give the "
              "test server an account for any host ('%'), as examples/mysql-good does, "
              "and check that it has a certificate and key"),
}


def starttls_refusal(protocol: str | None, probes: list["Probe"]) -> str | None:
    """Why no probe got as far as the TLS handshake, or None when at least one
    did: then the results are about TLS, not about the upgrade."""
    if not protocol or not probes:
        return None
    for p in probes:
        m = HANDSHAKE_WRITTEN_RE.search(p.raw_tail)
        if p.handshake_ok or not m or int(m.group(1)) >= TLS_CLIENT_HELLO_MIN_BYTES:
            return None
    said = sorted({m.group(0) for p in probes for m in STARTTLS_MESSAGE_RE.finditer(p.raw_tail)})
    reason = f" (s_client: {' '.join(said)})" if said else ""
    return (f"the server did not upgrade the connection to TLS over {protocol} STARTTLS{reason}; "
            + STARTTLS_REFUSAL_HINTS[protocol])


def run_session_probe(network: str, ref_image: str, host: str, port: int,
                      starttls: str | None = None) -> tuple[Probe, list[dict]]:
    # In mTLS mode both connections present the classical client certificate.
    volume, cert_args = _mtls_identity_args("classical")
    proc = docker_run_probe("--network", network, "--cap-drop", "ALL",
                            "--security-opt", "no-new-privileges", "--read-only",
                            "--tmpfs", "/tmp", *volume, "--entrypoint", "bash", ref_image,
                            "-c", SESSION_SCRIPT, "session-probe", host, str(port),
                            *starttls_args(starttls), *cert_args,
                            timeout=PROBE_TIMEOUT_S)
    out = proc.stdout + "\n" + proc.stderr
    first, _, second = out.partition(SESSION_MARKER)
    probe = Probe(peer="reference", peer_args=["-sess_out", "then", "-sess_in", "-allow_no_dhe_kex"])
    probe.peer_desc = ("OpenSSL 3.5 `s_client`, two connections: the second resumes the "
                       "first's session and also allows resumption without a key exchange")
    parse_s_client(second, probe)
    if not probe.group:
        # A resumption without a key exchange negotiates no group.
        probe.group = None
    return probe, [parse_session_connection(first), parse_session_connection(second)]


# The X25519 half of an X25519MLKEM768 server share: the last 32 bytes
# (draft-ietf-tls-ecdhe-mlkem, section 4.2: ciphertext, then X25519 share).
def _server_x25519_half(conn: dict) -> str | None:
    if conn.get("share_group") != HYBRID_GROUP or not conn.get("share"):
        return None
    return conn["share"][-64:]


def check_session_keys(probe: Probe, conns: list[dict], strict: bool = False) -> CheckResult:
    """Every connection, resumed or not, runs a fresh key exchange.

    Run only when the server accepts HYBRID_GROUP. Two findings, both
    warnings by default: resumption in psk_ke mode (no key exchange, so no
    forward secrecy for that connection) and the same ephemeral X25519
    share in two connections.
    """
    title = "Server: Fresh key exchange on every connection, including resumed ones"
    first, second = (conns + [{}, {}])[:2]
    severity = ("This repository sets 'strict: true', so it is a failure." if strict else
                "It is a warning; set 'strict: true' in pqassay.yml to fail on it.")
    problems, notes = [], []
    if not first.get("completed") or not second.get("completed"):
        status = "fail" if strict else "warn"
        summary = "Inconclusive: one of two consecutive connections did not complete."
        details = ("The server completes single handshakes with this client, but not two in "
                   "a row with session resumption, so session handling cannot be judged.")
        probe.errors.append("first connection " + ("completed" if first.get("completed")
                                                    else "failed"))
        return CheckResult("server.session-keys", title, status, summary, details, asdict(probe))
    if second.get("resumed") and not second.get("share_group"):
        problems.append("resumed")
    halves = [_server_x25519_half(c) for c in (first, second)]
    if halves[0] and halves[0] == halves[1]:
        problems.append("reused")
    if not first.get("ticket"):
        notes.append("the server sent no session ticket, so every connection is a full "
                     "handshake")
    elif not second.get("resumed"):
        notes.append("the server sent a session ticket but did not resume with it")
    else:
        notes.append(f"the resumed connection ran a new {second['share_group']} key exchange")
    if halves[0] and halves[1] and halves[0] != halves[1]:
        notes.append("the server's X25519 share differed between the two connections")
    if not problems:
        summary = "; ".join(notes)
        return CheckResult("server.session-keys", title, "pass",
                           summary[0].upper() + summary[1:] + ".", "", asdict(probe))
    status = "fail" if strict else "warn"
    parts, advice = [], []
    if "resumed" in problems:
        parts.append("resumed a session without a key exchange (psk_ke)")
        advice.append(
            "When a client allows it, this server resumes sessions in psk_ke mode: the "
            "connection's keys come only from the earlier session, with no new key exchange. "
            "Its traffic is only as quantum-resistant as the handshake that created the "
            f"ticket (here {first.get('share_group') or 'unknown'}), and it has no forward "
            "secrecy: anyone who "
            "later learns the session ticket key or the resumption secret can decrypt it. "
            "Most clients only offer psk_dhe_ke, so this affects the clients that also "
            "offer psk_ke. In OpenSSL this comes from the AllowNoDHEKEX and PreferNoDHEKEX "
            "options (nginx: ssl_conf_command Options); remove them.")
        probe.errors.append("second connection: resumed with no key_share in the ServerHello")
    if "reused" in problems:
        parts.append("sent the same X25519 share in two connections")
        advice.append(
            "The server's ephemeral X25519 share was identical in two connections. Reusing "
            "it weakens forward secrecy for the classical half of the hybrid key exchange "
            "and makes the connections linkable to each other. Generate "
            "a new key share for every handshake (most TLS libraries do unless configured "
            "to cache ephemeral keys).")
        probe.errors.append("X25519 share repeated: " + (halves[0] or "")[:16] + "...")
    summary = "The server " + " and ".join(parts) + "."
    details = " ".join(advice) + " " + severity
    return CheckResult("server.session-keys", title, status, summary, details, asdict(probe))


CLIENT_SHARE_MODES = ("valid", "short", "zero-x25519")
CLIENT_SHARE_MODE_TEXT = {
    "short": "a key share one byte too short (1119 instead of 1120 bytes)",
    "zero-x25519": "an all-zero X25519 public key, which makes the X25519 shared secret "
                   "all zeros (RFC 8446, section 7.4.2, requires the client to abort)",
}
# Answers of the hand-built server (reference/go-tls/servershare.go) that
# mean the client went on with the handshake, and those that mean it stopped.
SHARE_ACCEPTED = ("waiting", "closed_late")
SHARE_REJECTED = ("alert", "closed")


def _client_share_answer(data: dict) -> str:
    response = data.get("response") or "no answer"
    if response == "alert":
        return f"alert {data.get('alert', '')}".strip()
    return {"waiting": "kept waiting for the server's next message",
            "closed_late": "closed the connection only after waiting "
                           f"{data.get('elapsed_ms', '?')} ms",
            "closed": "closed the connection without an alert"}.get(response, response)


def check_client_hybrid_share_validation(probe: Probe, answers: dict,
                                         strict: bool = False) -> CheckResult | None:
    """Invalid hybrid key shares from the server must end the client's
    handshake (RFC 8446 4.2.8 and 7.4.2). None when the application sent no
    X25519MLKEM768 key share, so there was nothing to answer."""
    title = "Client: Rejects invalid hybrid key shares"
    control = answers.get("valid", {})
    if control.get("response") in (None, "no_hybrid_share", "no_client_hello"):
        return None
    accepted = [m for m in CLIENT_SHARE_MODES[1:]
                if answers.get(m, {}).get("response") in SHARE_ACCEPTED]
    severity = ("This repository sets 'strict: true', so it is a failure." if strict else
                "It is a warning; set 'strict: true' in pqassay.yml to fail on it.")
    if control.get("response") not in SHARE_ACCEPTED:
        status = "fail" if strict else "warn"
        summary = ("Inconclusive: the application did not accept pqassay's hand-built "
                   f"ServerHello with a valid share ({_client_share_answer(control)}).")
        details = ("A correct ServerHello for the application's own key share should leave "
                   "it waiting for the server's encrypted messages. The application ended "
                   "the handshake instead, so its answers to the invalid shares cannot be "
                   "judged. If it completes handshakes with real servers, please report this "
                   "as a pqassay issue.")
        probe.errors.append(f"valid share: {_client_share_answer(control)}")
    elif accepted:
        status = "fail" if strict else "warn"
        what = "; ".join(f"{CLIENT_SHARE_MODE_TEXT[m]}: the application "
                         f"{_client_share_answer(answers[m])}" for m in accepted)
        summary = (f"The application went on after an invalid {HYBRID_GROUP} key share from "
                   f"the server ({', '.join(accepted)}).")
        details = (f"pqassay answered the application's ClientHello with ServerHellos that "
                   f"select {HYBRID_GROUP} and carry an invalid share. For {what}. RFC 8446 "
                   "(sections 4.2.8 and 7.4.2) and the hybrid ML-KEM specification require "
                   "the client to abort with an alert; a client that goes on derives keys "
                   "from input it should have rejected. OpenSSL 3.5, Go, Java 27, BoringSSL "
                   "and wolfSSL all reject these shares, so this usually points to a custom "
                   "or outdated TLS stack. " + severity)
        for m in accepted:
            probe.errors.append(f"{m} share: {_client_share_answer(answers[m])}")
    else:
        status = "pass"
        summary = ("Invalid hybrid key shares from the server end the handshake ("
                   + "; ".join(f"{m}: {_client_share_answer(answers.get(m, {}))}"
                               for m in CLIENT_SHARE_MODES[1:]) + ").")
        details = ""
    probe.handshake_ok = False
    return CheckResult("client.hybrid-share-validation", title, status, summary, details,
                       asdict(probe))


def check_client_classical_retry(probe: Probe, answers: dict,
                                 strict: bool = False) -> CheckResult | None:
    """After a hybrid handshake fails, the client must not try again without
    the hybrid group: an active attacker could then force a classical key
    exchange by breaking the first handshake. None when there was no
    hybrid handshake to break."""
    title = "Client: No classical retry after a failed hybrid handshake"
    if answers.get("valid", {}).get("response") in (None, "no_hybrid_share", "no_client_hello"):
        return None
    retried = [m for m in CLIENT_SHARE_MODES[1:]
               if answers.get(m, {}).get("response") in SHARE_REJECTED
               and "no_hybrid_share" in answers.get(m, {}).get("retries", [])]
    if retried:
        status = "fail" if strict else "warn"
        summary = (f"After rejecting an invalid {HYBRID_GROUP} share, the application "
                   f"connected again without offering {HYBRID_GROUP} ({', '.join(retried)}).")
        details = ("A client that falls back to classical groups when a hybrid handshake "
                   "fails can be downgraded by anyone on the network path: breaking the "
                   "first handshake (here with an invalid key share, but a reset connection "
                   "works too) is enough to get a classical key exchange, which a future "
                   "quantum computer can break. Report the failure instead of retrying, or "
                   f"retry with {HYBRID_GROUP} still offered. "
                   + ("This repository sets 'strict: true', so it is a failure." if strict else
                      "It is a warning; set 'strict: true' in pqassay.yml to fail on it."))
        probe.errors.append("retried without the hybrid group after: " + ", ".join(retried))
    else:
        status = "pass"
        summary = ("The application did not retry without the hybrid group after a failed "
                   "hybrid handshake.")
        details = ""
    probe.handshake_ok = False
    return CheckResult("client.no-classical-retry", title, status, summary, details,
                       asdict(probe))


def check_peer(profile: PeerProfile, p: Probe, policy_group: str | None = None) -> CheckResult:
    """Judge one peer matrix handshake against what the profile expects.

    p.role is the application's role; for "client", the rules shared by all
    client-role checks (exit code must agree with the handshake) come first.
    policy_group is the role's require-group: getting it is what the policy
    wants, so it is not reported as "post-quantum, but not X25519MLKEM768".
    """
    role = p.role
    title = f"{role.capitalize()}: against a {profile.label}" if role == "client" \
        else f"Server: {profile.label}"
    peer_kind = "server" if role == "client" else "client"
    retry = " after a HelloRetryRequest" if p.hello_retry_request else ""
    common = _client_outcome(p) if role == "client" else None
    if common:
        status, summary, details = common
    elif profile.expects == "hybrid":
        if not p.handshake_ok:
            status, summary = "fail", "Handshake failed."
            details = (f"This {peer_kind} supports {HYBRID_GROUP} by default, but could not "
                       f"complete a TLS handshake with the application. {profile.why} An "
                       f"application that works with the OpenSSL peers can still fail with this "
                       f"{peer_kind}, for example if it mishandles a HelloRetryRequest or the "
                       "key shares this peer sends or asks for.")
        elif p.protocol != "TLSv1.3":
            status, summary = "fail", f"Connected with {p.protocol}, not TLS 1.3."
            details = "Hybrid ML-KEM key exchange is only defined for TLS 1.3."
        elif policy_group and p.group == policy_group and p.group != HYBRID_GROUP:
            status = "pass"
            summary = f"TLS 1.3 with {p.group}{retry}, the group the policy requires."
            details = ""
        elif _is_pq(p.group) and not _is_hybrid(p.group):
            status = "warn"
            summary = f"Negotiated {p.group}{retry}: post-quantum, but not {HYBRID_GROUP}."
            details = (f"This connection is protected by {p.group}, which this {peer_kind} "
                       f"also supports. Most other {peer_kind}s offer only {HYBRID_GROUP}; "
                       "see the other rows of the peer matrix.")
        elif not _is_hybrid(p.group):
            status = "fail"
            summary = f"Negotiated {p.group or 'an unknown group'}{retry}, not {HYBRID_GROUP}."
            details = (f"This {peer_kind} supports {HYBRID_GROUP} by default, yet the "
                       "connection used a classical group. Either the application does not "
                       "offer the hybrid group, or it prefers a classical group"
                       + (", or its first ClientHello carried a key share only for a classical "
                          "group, which this server accepts rather than asking for a hybrid "
                          "share with a HelloRetryRequest (see the downgrade check). "
                          if role == "client" else ". ")
                       + profile.why)
        elif p.hello_retry_request:
            status = "pass"
            summary = f"TLS 1.3 with {HYBRID_GROUP}{retry} (one extra round trip)."
            details = (
                f"{HYBRID_GROUP} was reached only after a HelloRetryRequest: one extra network "
                "round trip on every new connection (RFC 8446, section 4.1.4). "
                + ("This client sent no key share for a group in the application's first "
                   f"group tuple. If that tuple holds {HYBRID_GROUP} and the client sent only "
                   "a classical key share, the extra round trip is the price of post-quantum "
                   "protection for it (see the key-share preference check). Otherwise put "
                   f"{HYBRID_GROUP} in the first tuple, e.g. the OpenSSL group list "
                   f"\"{HYBRID_GROUP} / X25519:P-256\"."
                   if role == "server" else
                   "The application's first ClientHello carried no key share that this server "
                   f"accepts first. Send a key share for {HYBRID_GROUP} in the first "
                   "ClientHello (OpenSSL sends one for the first group of the list, unless the "
                   "list marks other groups with '*')."))
        else:
            status, summary, details = "pass", f"TLS 1.3 with {HYBRID_GROUP}{retry}.", ""
    else:
        if not p.handshake_ok:
            status = "fail"
            summary = f"Cannot connect with a {peer_kind} without post-quantum support."
            details = (f"{profile.why} It could not complete a handshake with the application, "
                       f"so {peer_kind}s like it are unreachable. This can happen even when the "
                       "OpenSSL 3.0 fallback check passes: OpenSSL implements more classical "
                       "groups (X448, ffdhe*) than most other TLS stacks. Keep X25519 and "
                       f"P-256 available after {HYBRID_GROUP}, e.g. the OpenSSL group list "
                       f"\"{HYBRID_GROUP}{' / ' if role == 'server' else ':'}X25519:P-256\".")
        elif _is_pq(p.group):
            status = "fail"
            summary = f"Reported a post-quantum group ({p.group})."
            details = (f"This {peer_kind} is configured without post-quantum groups, so this "
                       "should be impossible; please report it as a pqassay bug.")
        elif p.protocol != "TLSv1.3":
            status = "warn"
            summary = f"Connected, but with {p.protocol}."
            details = ("The fallback works, but not over TLS 1.3. pqassay only judges TLS 1.3, "
                       "so this result is reported without being judged.")
        elif p.group not in CLASSICAL_GROUPS:
            status = "warn"
            summary = f"Connected with an unrecognised group ({p.group})."
            details = "The handshake succeeded, but pqassay does not recognise the reported group."
        else:
            status, summary, details = "pass", f"Connected over TLS 1.3 with {p.group}{retry}.", ""
    return CheckResult(f"{role}.peer.{profile.id}", title, status, summary, details, asdict(p))


def _client_outcome(p: Probe) -> tuple[str, str, str] | None:
    """Failures shared by all client-role checks, or None if the handshake is usable."""
    if p.handshake_ok and p.app_exit not in (0, None):
        return ("fail", f"The handshake completed, but the application exited with code {p.app_exit}.",
                "The reference server saw a completed handshake, yet the application reported "
                "failure. pqassay requires the client to exit 0 after a successful connection.")
    if not p.handshake_ok and p.app_exit == 0:
        return ("fail", "The application exited 0, but no TLS handshake completed.",
                "The reference server never received the client's Finished message, so the "
                "application's success cannot be confirmed. pqassay does not trust an exit code "
                "alone.")
    if p.client_hellos == 0:
        if p.app_exit == APP_TIMED_OUT:
            ended = f"was stopped after {PROBE_TIMEOUT_S}s"
        else:
            ended = f"exited with code {p.app_exit}"
        return ("fail", "The application did not start a TLS handshake with the reference server.",
                f"The application {ended}, and the reference server ({p.peer_desc}) received no "
                "ClientHello from it, so this check could not see which groups it offers. "
                f"It must connect to $PQASSAY_HOST:$PQASSAY_PORT ({SERVER_HOST}:{SERVER_PORT}) "
                "once. Its output is below.")
    return None


# A HelloRetryRequest costs every such connection one extra round trip
# before any application data (RFC 8446, section 4.1.4).
HRR_CLIENT_NOTE = (
    "The application reached {group} only after a HelloRetryRequest: its first ClientHello "
    "carried no {group} key share, so the server had to ask for one, which costs one extra "
    "network round trip on every new connection to a post-quantum server (RFC 8446, "
    "section 4.1.4). Send a key share for {group} in the first ClientHello. OpenSSL sends "
    "one for the first group of the list, unless the list marks other groups with '*': "
    "use \"{group}:X25519:P-256\".")


def _hrr_client_suffix(p: Probe) -> tuple[str, str]:
    """(summary suffix, details) naming a HelloRetryRequest that the
    application, as a client, needed to reach the hybrid group."""
    if not p.hello_retry_request:
        return "", ""
    return (", after a HelloRetryRequest (one extra round trip)",
            HRR_CLIENT_NOTE.format(group=HYBRID_GROUP))


def check_client_interop(p: Probe) -> CheckResult:
    title = "Client: interoperability with an OpenSSL 3.5 server (hybrid only)"
    common = _client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = f"Could not connect to a server that accepts only {HYBRID_GROUP}."
        details = (f"An OpenSSL 3.5 server that accepts only {HYBRID_GROUP} could not complete "
                   "a handshake with the application. The client does not offer the standard "
                   f"hybrid group {HYBRID_GROUP} (codepoint 0x11EC). Check its group list and "
                   f"the exact spelling '{HYBRID_GROUP}' (pure 'MLKEM768' or draft Kyber groups "
                   "are different groups).")
        if p.offered_groups:
            details += f" The application offered: {', '.join(p.offered_groups)}."
            other = [g for g in p.offered_groups
                     if g in (*OTHER_HYBRID_GROUPS, *PURE_MLKEM_GROUPS)]
            if other:
                details += " " + _other_pq_groups_note(other, "client")
    elif p.protocol != "TLSv1.3" or not _is_hybrid(p.group):
        status = "fail"
        summary = f"Connected with {p.protocol}, group {p.group or 'unknown'}."
        details = f"The server accepts only {HYBRID_GROUP} over TLS 1.3."
    else:
        suffix, details = _hrr_client_suffix(p)
        status, summary = "pass", f"TLS 1.3 handshake completed with {HYBRID_GROUP}{suffix}."
    return CheckResult("client.interop", title, status, summary, details, asdict(p))


def check_client_fallback(p: Probe) -> CheckResult:
    title = "Client: classic fallback against a server without PQC (OpenSSL 3.0)"
    common = _client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = "Cannot connect to a server without post-quantum support."
        details = ("The application could not complete a handshake with an OpenSSL 3.0 server, "
                   "which supports only classical key exchange. Servers that have not migrated "
                   f"are unreachable. Keep classical groups after {HYBRID_GROUP} in the client's "
                   f"list, e.g. \"{HYBRID_GROUP}:X25519:P-256\".")
    elif p.protocol != "TLSv1.3":
        with_group = f" ({p.group})" if p.group else ""
        status, summary = "warn", f"Connected, but with {p.protocol}{with_group}."
        details = "The fallback works, but not over TLS 1.3, which is all pqassay judges."
    elif p.group not in CLASSICAL_GROUPS:
        status, summary = "warn", f"Connected with an unrecognised group ({p.group})."
        details = "The handshake succeeded, but pqassay does not recognise the reported group."
    else:
        status, summary, details = "pass", f"Connected over TLS 1.3 with {p.group}.", ""
    return CheckResult("client.fallback", title, status, summary, details, asdict(p))


def check_client_downgrade(p: Probe) -> CheckResult:
    title = "Client: prefers the hybrid group when the server supports both"
    common = _client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = "Could not connect to a server that supports both hybrid and classical groups."
        details = "Unexpected: this server accepts X25519MLKEM768, X25519 and P-256."
    elif not _is_hybrid(p.group) and p.offered_groups and HYBRID_GROUP not in p.offered_groups:
        status = "fail"
        summary = f"Negotiated {p.group or 'unknown'}: the client does not offer {HYBRID_GROUP}."
        details = (f"The server prefers {HYBRID_GROUP}, but the application offered only "
                   f"{', '.join(p.offered_groups)} (see the interoperability check), so the "
                   "connection used a classical group.")
    elif not _is_hybrid(p.group) or any(not _is_hybrid(g) for g in p.other_groups):
        groups = ", ".join([p.group or "unknown", *p.other_groups])
        status = "fail"
        summary = f"Negotiated {groups} although both sides support {HYBRID_GROUP}."
        if (p.offered_groups and p.offered_groups[0] == HYBRID_GROUP
                and not p.hello_retry_request and not p.other_groups):
            # The group list is in the right order and the server picked a
            # classical group without a HelloRetryRequest, so it chose a group
            # the client had already sent a key share for.
            details = ("The server was configured to follow the client's preference. The "
                       f"application lists {HYBRID_GROUP} first, but its first ClientHello "
                       "carried a key share only for a classical group, so the server accepted "
                       "that share instead of asking for a hybrid one with a HelloRetryRequest. "
                       f"Send a key share for {HYBRID_GROUP} in the first ClientHello "
                       "(in OpenSSL group syntax, do not mark only a classical group with '*').")
        else:
            details = ("The server was configured to follow the client's preference, and the "
                       f"client ended up with a classical group although it supports "
                       f"{HYBRID_GROUP}. The client lists a classical group before the hybrid one "
                       f"(or retried with a classical group). List {HYBRID_GROUP} first.")
    else:
        suffix, details = _hrr_client_suffix(p)
        status, summary = "pass", f"Negotiated {HYBRID_GROUP}{suffix}."
    return CheckResult("client.downgrade", title, status, summary, details, asdict(p))


# --------------------------------------------------------------------------
# Source hints
# --------------------------------------------------------------------------

def find_config_hints(root: Path, source_root: Path, limit: int = 15) -> list[str]:
    pattern = re.compile("|".join(CONFIG_HINT_PATTERNS))
    hints: list[str] = []
    for path in sorted(root.rglob("*")):
        if len(hints) >= limit:
            break
        # Never follow symlinks: in secure mode the tree comes from the pull
        # request and a link could point at files of the runner.
        if path.is_symlink() or not path.is_file() or ".git" in path.parts:
            continue
        if any(parent.is_symlink() for parent in path.parents if _inside(parent, root)):
            continue
        if path.suffix.lower() not in HINT_FILE_SUFFIXES and path.name not in HINT_FILE_NAMES:
            continue
        try:
            if path.stat().st_size > 512 * 1024:
                continue
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, start=1):
            if pattern.search(line):
                # Paths relative to the repository root, as they appear in
                # the pull request diff.
                try:
                    rel = path.relative_to(source_root)
                except ValueError:
                    rel = path.relative_to(root)
                hints.append(f"{rel}:{lineno}: {line.strip()[:160]}")
                if len(hints) >= limit:
                    break
    return hints


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

# Messages that a server prints when the container's restrictions stop it
# (see _hardened_run_args), and what to change.
READ_ONLY_RE = re.compile(r"Read-only file system", re.I)
NOT_PERMITTED_RE = re.compile(r"Operation not permitted|setgid|setuid|chown\(", re.I)


def startup_hints(output: str, exit_code: str, oom_killed: bool) -> list[str]:
    """Why a container that exits during start-up may have been stopped by
    pqassay's restrictions rather than by a bug, so the report says what to
    change instead of leaving users to guess."""
    hints = []
    if oom_killed or exit_code == "137":
        hints.append("the container was killed, most likely for running out of memory: "
                     f"pqassay limits the application to {APP_MEMORY_LIMIT_MB} MB, and files "
                     "written to /tmp (a memory-backed tmpfs) count against that limit.")
    if READ_ONLY_RE.search(output):
        hints.append("the root file system is read-only; only /tmp is writable. Point "
                     "pid, cache and temporary files to /tmp (for nginx: pid, "
                     "client_body_temp_path and the other *_temp_path directives).")
    if NOT_PERMITTED_RE.search(output):
        hints.append("the container runs with every Linux capability dropped, so it "
                     "cannot switch users, change file owners or bind with special "
                     "privileges. Run the server as an unprivileged user from the start "
                     "(USER in the Dockerfile), e.g. the nginx-unprivileged image pattern.")
    return hints


def wait_until_ready(network: str, probe_image: str, app: str, host: str, port: int,
                     timeout_s: int = READY_TIMEOUT_S) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        state = docker("inspect", "--format", "{{.State.Running}} {{.State.ExitCode}} "
                       "{{.State.OOMKilled}}", app, check=False)
        running, _, rest = state.stdout.strip().partition(" ")
        if running != "true":
            logs = docker("logs", "--tail", "30", app, check=False)
            output = (logs.stdout + logs.stderr).strip()
            exit_code, _, oom = rest.partition(" ")
            hints = startup_hints(output, exit_code, oom == "true")
            raise InfraError(f"the application container exited during start-up "
                             f"(exit code {exit_code or 'unknown'}):\n{output}"
                             + "".join(f"\n\nHint: {hint}" for hint in hints))
        name = f"pqassay-ready-{uuid.uuid4().hex[:12]}"
        try:
            proc = docker("run", "--rm", "--name", name, "--network", network,
                          "--entrypoint", "bash", probe_image,
                          "-c", f"exec 3<>/dev/tcp/{host}/{port}",
                          timeout=READY_ATTEMPT_TIMEOUT_S, check=False)
        except DockerTimeout:
            # One attempt can stall on a loaded runner (a slow container
            # start, or a connection attempt the application does not answer
            # yet). That means "not ready yet", like a refused connection:
            # remove the attempt and try again until the deadline.
            docker("rm", "--force", name, timeout=30, check=False)
            continue
        if proc.returncode == 0:
            return
        time.sleep(1)
    hint = ("" if timeout_s >= MAX_STARTUP_TIMEOUT_S else
            "; if it needs longer to start, raise 'startup-timeout' in pqassay.yml")
    raise InfraError(f"the application did not accept TCP connections on port {port} "
                     f"within {timeout_s} seconds{hint}")


# Memory of every application container. /tmp is a tmpfs, so files written
# there count against it too (docs/usage.md).
APP_MEMORY_LIMIT_MB = 512


def _hardened_run_args() -> list[str]:
    """docker run flags applied to every application container."""
    return ["--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "256", "--memory", f"{APP_MEMORY_LIMIT_MB}m",
            "--read-only", "--tmpfs", "/tmp"]


def accepted_pq_groups(network: str, ref_image: str, host: str, port: int,
                       starttls: str | None = None) -> list[str]:
    """The other post-quantum groups the server accepts, each offered alone."""
    groups = (*OTHER_HYBRID_GROUPS, *PURE_MLKEM_GROUPS)
    with ThreadPoolExecutor(max_workers=len(groups)) as pool:
        probes = list(pool.map(
            lambda g: run_probe(network, ref_image, "reference", host, port,
                                [*starttls_args(starttls), "-groups", g]),
            groups))
    return [g for g, probe in zip(groups, probes)
            if probe.handshake_ok and probe.protocol == "TLSv1.3" and probe.group == g]


def run_server_role(role: RoleConfig, ref_image: str, legacy_image: str,
                    app_image: str, strict: bool, upstream: UpstreamConfig | None = None,
                    upstream_image: str | None = None) -> tuple[list[CheckResult], str]:
    run_id = uuid.uuid4().hex[:12]
    network = f"pqassay-{run_id}"
    app = f"pqassay-app-{run_id}"
    behind = f"pqassay-upstream-{run_id}"
    host = "app-under-test"
    # --internal: no route to the outside world. The app can only talk to the
    # reference peers on this network (and, behind a proxy, to its upstream).
    global MTLS_CLIENT_DIR
    mtls_tmp = tempfile.TemporaryDirectory(prefix="pqassay-mtls-") \
        if role.client_certificate else None
    profiles = server_peer_profiles(role)
    app_args: list[str] = []
    if mtls_tmp is not None:
        client_dir, app_dir = Path(mtls_tmp.name) / "client", Path(mtls_tmp.name) / "app"
        client_dir.mkdir()
        app_dir.mkdir()
        make_client_certificates(ref_image, client_dir, app_dir)
        MTLS_CLIENT_DIR = client_dir
        app_args = ["--volume", f"{app_dir}:/pqassay:ro",
                    "--env", "PQASSAY_CLIENT_CA_FILE=/pqassay/client-ca.pem"]
        # Only these peers can present a client certificate; the others
        # would only show that the server asks for one.
        profiles = [prof for prof in profiles if prof.image in MTLS_PEER_IMAGES]
    docker("network", "create", "--internal", network)
    try:
        if upstream is not None:
            # The application behind the proxy starts first, so that the
            # proxy can resolve and reach it when it starts.
            docker("run", "--detach", "--name", behind, "--network", network,
                   "--network-alias", upstream.host, *_hardened_run_args(), upstream_image,
                   timeout=120)
            started = time.monotonic()
            wait_until_ready(network, ref_image, behind, upstream.host, upstream.role.port,
                             upstream.role.startup_timeout)
            log(f"server role: upstream ready after {time.monotonic() - started:.1f}s")
        docker("run", "--detach", "--name", app, "--network", network,
               "--network-alias", host, *_hardened_run_args(), *app_args, app_image,
               timeout=120)
        started = time.monotonic()
        wait_until_ready(network, ref_image, app, host, role.port, role.startup_timeout)
        log(f"server role: application ready after {time.monotonic() - started:.1f}s")
        checks = probe_tls_server(network, host, role.port, role, ref_image, legacy_image,
                                  strict, profiles=profiles, mtls=mtls_tmp is not None)
        if upstream is not None:
            forwarding = run_forwarding_probe(network, ref_image, host, role.port,
                                              upstream.path)
        app_logs = docker("logs", "--tail", "50", app, check=False)
        log_text = (app_logs.stdout + app_logs.stderr).strip()
        if upstream is not None:
            checks.append(check_proxy_forwarding(*forwarding, upstream,
                                                 upstream_log_lines(log_text)))
            behind_logs = docker("logs", "--tail", "30", behind, check=False)
            log_text = "\n".join(filter(None, [
                log_text, "--- upstream ---",
                (behind_logs.stdout + behind_logs.stderr).strip()]))
    finally:
        docker("rm", "--force", app, *([behind] if upstream is not None else []),
               check=False)
        docker("network", "rm", network, check=False)
        MTLS_CLIENT_DIR = None
        if mtls_tmp is not None:
            mtls_tmp.cleanup()
    if upstream is not None:
        trace = run_proxy_upstream_probe(role, upstream, ref_image, app_image)
        checks.append(check_proxy_upstream_group(trace, upstream, strict))
    return checks, log_text


def run_proxy_upstream_probe(role: RoleConfig, upstream: UpstreamConfig, ref_image: str,
                             proxy_image: str) -> str:
    """The proxy again, this time with OpenSSL 3.5 `s_server -trace` in the
    application's place, under the same name and port. One request through
    the proxy makes it connect upstream; returns the reference server's trace,
    which shows what the proxy offered (or that it did not speak TLS)."""
    run_id = uuid.uuid4().hex[:12]
    # A network of its own: Docker's DNS could otherwise still resolve the
    # upstream name to the application's removed container for a moment.
    network = f"pqassay-{run_id}"
    proxy, reference = f"pqassay-app-{run_id}", f"pqassay-upstream-{run_id}"
    with tempfile.TemporaryDirectory(prefix="pqassay-") as tmp:
        server_dir, ca_dir = Path(tmp) / "server", Path(tmp) / "ca"
        server_dir.mkdir()
        ca_dir.mkdir()
        make_server_certificate(ref_image, server_dir, ca_dir, host=upstream.host)
        docker("network", "create", "--internal", network)
        try:
            docker("run", "--detach", "--name", reference, "--network", network,
                   "--network-alias", upstream.host, "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges",
                   "--volume", f"{server_dir}:/pqassay:ro",
                   # Unbuffered, so the whole trace reaches the logs.
                   "--entrypoint", "stdbuf", ref_image, "-o0", "-e0", "openssl",
                   "s_server", "-accept", str(upstream.role.port), "-www", "-trace",
                   "-cert", "/pqassay/cert.pem", "-key", "/pqassay/key.pem", timeout=60)
            wait_for_listening_server(reference)
            docker("run", "--detach", "--name", proxy, "--network", network,
                   "--network-alias", "app-under-test", *_hardened_run_args(), proxy_image,
                   timeout=120)
            wait_until_ready(network, ref_image, proxy, "app-under-test", role.port,
                             role.startup_timeout)
            run_forwarding_probe(network, ref_image, "app-under-test", role.port,
                                 upstream.path)
            logs = docker("logs", reference, check=False)
            return logs.stdout + logs.stderr
        finally:
            docker("rm", "--force", proxy, reference, check=False)
            docker("network", "rm", network, check=False)


def check_proxy_upstream_group(trace: str, upstream: UpstreamConfig,
                               strict: bool = False) -> CheckResult:
    title = "Server: Proxy uses a post-quantum group towards the application"
    target = f"{upstream.host}:{upstream.role.port}"
    handshakes = parse_server_trace(trace)
    offered = handshakes[0]["offered"] if handshakes else []
    negotiated = handshakes[0]["group"] if handshakes else None
    first = handshakes[0] if handshakes else {}
    # On this leg the proxy is the TLS client, so the probe is a client one.
    p = Probe(peer="reference", peer_args=[], role="client",
              handshake_ok=bool(first.get("completed")), group=negotiated,
              protocol=("TLSv1.3" if first.get("tls13") else first.get("version")),
              offered_groups=offered,
              peer_desc="OpenSSL 3.5 `s_server -trace` in place of the application",
              raw_tail="\n".join(trace.strip().splitlines()[-25:]))
    p.errors = [line.strip() for line in trace.splitlines() if ":error:" in line]
    probe = asdict(p)
    weak = "fail" if strict else "warn"
    severity = ("This repository sets 'strict: true' in pqassay.yml, so this is a failure."
                if strict else "Requests still work, so this is a warning; set 'strict: true' "
                "in pqassay.yml to treat it as a failure.")
    how = (f"pqassay started the proxy again with an OpenSSL 3.5 server in place of the "
           f"application ({target}, default groups, {HYBRID_GROUP} preferred) and sent one "
           "request through it.")
    if any(_is_pq(g) for g in offered):
        got = f"; they agreed on {negotiated}" if negotiated else ""
        return CheckResult(
            "server.proxy-upstream-group", title, "pass",
            f"The proxy offered {_join([g for g in offered if _is_pq(g)])} to the "
            f"application{got}.", how, probe)
    if offered:
        return CheckResult(
            "server.proxy-upstream-group", title, weak,
            f"The proxy offered only classical groups to the application "
            f"({_join(offered)}), so the connection behind it has no post-quantum key "
            "exchange.",
            how + " Its ClientHello listed no post-quantum group: traffic between the "
            "proxy and the application can be recorded now and decrypted later, even "
            "though clients reach the proxy with the hybrid group. Look at the proxy's "
            "upstream TLS settings (nginx proxy_ssl_conf_command Groups, HAProxy curves "
            "on the server line, Envoy upstream ecdh_curves) and at the TLS library it "
            "uses. " + severity, probe)
    if re.search(r":http request:", trace):
        return CheckResult(
            "server.proxy-upstream-group", title, weak,
            "The proxy sends requests to the application as plain HTTP, without TLS.",
            how + " The server received an HTTP request instead of a TLS ClientHello. "
            "That is common when the proxy and the application share a host or a "
            "trusted network; otherwise the connection behind the proxy has no "
            "protection at all, post-quantum or classical. " + severity, probe)
    return CheckResult(
        "server.proxy-upstream-group", title, "warn",
        "The proxy did not open a connection to the application during the probe, so "
        "its upstream groups are unknown.",
        how + " The reference server received no ClientHello. The proxy may route this "
        f"path ({upstream.path}) elsewhere, or reach the application under another "
        "name than 'upstream.host'.", probe)


# What a reverse proxy answers when it cannot get a response from upstream.
GATEWAY_ERRORS = {502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout"}


# Forwarding probe: stdout alone, so the status line starts a line of its
# own; anchored, so text such as a certificate subject never counts.
# Group 1 is the status code.
PROXY_STATUS_RE = re.compile(r"^HTTP/1\.[01] (\d{3})[^\r\n]*", re.M)


def run_forwarding_probe(network: str, ref_image: str, host: str, port: int,
                         path: str) -> tuple[Probe, str | None]:
    """One HTTP request through the proxy over a hybrid handshake; returns
    the probe and the response's status line (None without a response)."""
    probe = Probe(peer="reference", peer_args=["-groups", HYBRID_GROUP])
    request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    # In mTLS mode the proxy asks for a client certificate: present the
    # classical one, as a real client of the migrated proxy would.
    volume, cert_args = _mtls_identity_args("classical")
    proc = docker_run_probe(
        "-i", "--network", network, "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", *volume, ref_image,
        "s_client", "-connect", f"{host}:{port}", "-servername", host,
        "-groups", HYBRID_GROUP, "-ign_eof", *cert_args,
        timeout=PROBE_TIMEOUT_S, stdin=request,
    )
    parse_s_client(proc.stdout + "\n" + proc.stderr, probe)
    # stdout alone: stderr lines can interleave with the response.
    return probe, http_status_line(proc.stdout)


def http_status_line(s_client_stdout: str) -> str | None:
    """The first HTTP status line in s_client's output, without line end."""
    m = PROXY_STATUS_RE.search(s_client_stdout)
    return m.group(0).strip() if m else None


# Proxy log lines about the connection to the application, never about the
# clients' side (pqassay's own probes, including invalid key shares, make
# the proxy log failed client handshakes too: HAProxy "https/1: SSL
# handshake failure", nginx "while SSL handshaking" without "upstream").
UPSTREAM_LOG_RE = re.compile(
    # nginx: "... while SSL handshaking to upstream, client: ..."
    r"\bupstream\b"
    # HAProxy health checks: "Server app/app is DOWN, reason: Layer6 invalid
    # response, info: \"SSL handshake failure\"" and what follows from it.
    r"|\bServer \S+/\S+ is DOWN\b|\bbackend '?[^'\s]+'? has no server available"
    # HAProxy httplog: "https~ app/app 0/0/-1/-1/3010 503 217 - - SC-- ...",
    # a gateway error with the backend/server that was tried.
    r"|\s\S+/\S+ (?:[-+]?\d+/){4}[-+]?\d+ 50[234] ")
# HAProxy prints its alerts and warnings twice: with this prefix on stderr
# and without it in the log.
HAPROXY_LEVEL_PREFIX_RE = re.compile(r"^\[(?:NOTICE|WARNING|ALERT)\]\s+\(\d+\) : ")


def upstream_log_lines(log_text: str, limit: int = 3) -> list[str]:
    """The proxy's last log lines about the connection to the application
    (UPSTREAM_LOG_RE), each once."""
    lines: list[str] = []
    for line in log_text.splitlines():
        line = HAPROXY_LEVEL_PREFIX_RE.sub("", line.strip())
        if UPSTREAM_LOG_RE.search(line) and line not in lines:
            lines.append(line)
    return [_clip_line(line) for line in lines[-limit:]]


def _clip_line(line: str, limit: int = 400) -> str:
    return line if len(line) <= limit else line[:limit] + " ..."


def check_proxy_forwarding(p: Probe, status_line: str | None, upstream: UpstreamConfig,
                           proxy_log: list[str] | None = None) -> CheckResult:
    title = "Server: Requests reach the application behind the proxy"
    target = f"{upstream.host}:{upstream.role.port}"
    if not p.handshake_ok:
        return CheckResult(
            "server.proxy-forwarding", title, "fail",
            "The proxy did not complete a hybrid handshake, so no request could be sent "
            "through it.",
            "See server.interop for the handshake. Fix that first; this check then "
            f"sends GET {upstream.path} through the proxy to {target}.", asdict(p))
    probe = {**asdict(p), "http_status": status_line}
    if status_line is None:
        return CheckResult(
            "server.proxy-forwarding", title, "fail",
            f"The handshake with the proxy succeeded, but GET {upstream.path} got no HTTP "
            "response.",
            "The proxy closed the connection without an HTTP/1.1 answer. The check "
            "speaks HTTP/1.1 over TLS; a proxy that forwards another protocol is not "
            "supported yet.", probe)
    code = int(PROXY_STATUS_RE.match(status_line).group(1))
    if code in GATEWAY_ERRORS:
        return CheckResult(
            "server.proxy-forwarding", title, "fail",
            f"The proxy completed a hybrid handshake but answered GET {upstream.path} with "
            f"\"{status_line}\": it could not get a response from the application at "
            f"{target}.",
            "Every TLS check above only reaches the proxy. A post-quantum migration often "
            "breaks the second leg instead: the application now requires the hybrid group "
            "and the proxy's upstream TLS settings (for example nginx "
            "proxy_ssl_conf_command Groups, HAProxy curves on the server line) offer only "
            "classical groups, or the other way round."
            + ("\n\nThe proxy logged:\n" + "\n".join(proxy_log) if proxy_log else ""),
            probe)
    return CheckResult(
        "server.proxy-forwarding", title, "pass",
        f"GET {upstream.path} through the proxy got \"{status_line}\" from {target}.",
        "The proxy forwarded the request and returned the application's answer.", probe)


def probe_tls_server(network: str, host: str, port: int, role: RoleConfig,
                     ref_image: str, legacy_image: str, strict: bool,
                     invalid_shares: bool = True,
                     profiles: list[PeerProfile] | None = None,
                     mtls: bool = False) -> list[CheckResult]:
    """Every TLS server check against host:port, reachable on network: the
    application in its container, or a live endpoint (monitor mode, where
    invalid_shares is False so that no malformed ClientHello is sent).
    profiles narrows the peer matrix; mtls adds the client certificate
    probes (the server requires client certificates).

    With role.starttls, every OpenSSL probe first upgrades the connection
    (s_client -starttls). The Go, rustls, Java and BoringSSL peers and the
    hand-built ClientHellos speak TLS from the first byte, so they are left
    out and the report's scope says so."""
    profiles = server_peer_profiles(role) if profiles is None else profiles
    starttls = role.starttls
    tls = starttls_args(starttls)
    started = time.monotonic()
    interop = run_probe(network, ref_image, "reference", host, port,
                        [*tls, "-groups", HYBRID_GROUP])
    fallback = run_probe(network, legacy_image, "legacy", host, port, tls)
    downgrade = run_probe(network, ref_image, "reference", host, port, tls)
    keyshare = run_probe(network, ref_image, "reference", host, port,
                         [*tls, "-groups", f"X25519:{HYBRID_GROUP}"])
    refusal = starttls_refusal(starttls, [interop, fallback, downgrade, keyshare])
    if refusal:
        raise InfraError(refusal)
    if not interop.handshake_ok:
        interop.accepted_pq_groups = accepted_pq_groups(network, ref_image, host, port,
                                                        starttls)
    policy = None
    if role.require_group:
        policy = (run_probe(network, ref_image, "reference", host, port,
                            [*tls, "-groups", role.require_group]),
                  run_probe(network, ref_image, "reference", host, port,
                            [*tls, "-groups", policy_offer(role.require_group)]))
    # A client that follows the signature policy: the required ML-DSA scheme
    # first, then the classical ones it can also verify.
    signature_policy = None
    if role.require_signature:
        signature_policy = run_probe(
            network, ref_image, "reference", host, port,
            [*tls, "-sigalgs", f"{role.require_signature}:{CLASSICAL_SIGALGS}"])
    # A client that follows the signature policy: the required ML-DSA scheme
    # first, then the classical ones it can also verify.
    signature_policy = None
    if role.require_signature:
        signature_policy = run_probe(
            network, ref_image, "reference", host, port,
            [*tls, "-sigalgs", f"{role.require_signature}:{CLASSICAL_SIGALGS}"])
    # A client that offers the required cipher suite last: the server must
    # still select it (server preference). It offers the policy group first
    # and the usual groups after it, so that a missing group (the policy
    # group check) does not hide how the server picks cipher suites.
    cipher = None
    if role.require_cipher_suite:
        groups = policy_offer(role.require_group) if role.require_group else None
        cipher = run_probe(network, ref_image, "reference", host, port,
                           [*tls, *(["-groups", groups] if groups else []),
                            "-ciphersuites", cipher_offer(role.require_cipher_suite)])
    # Only servers that sign with ML-DSA need a classical certificate too.
    cert_fallback = None
    if _is_mldsa(downgrade.signature):
        cert_fallback = run_probe(network, ref_image, "reference", host, port,
                                  [*tls, "-sigalgs", CLASSICAL_SIGALGS])
    mtls_probes = None
    if mtls:
        # The same reference client without a certificate, and with an
        # ML-DSA-65 one (signs CertificateVerify with mldsa65).
        mtls_probes = tuple(run_probe(network, ref_image, "reference", host, port, [],
                                      identity=identity, http_request=True)
                            for identity in (None, "classical", "mldsa"))
    chain = run_chain_probe(network, ref_image, host, port, starttls)
    log(f"server role: OpenSSL probes finished in {time.monotonic() - started:.1f}s")
    # Invalid hybrid shares only mean something for a server that accepts
    # the hybrid group at all.
    share_check = (run_hybrid_share_probes(network, host, port)
                   if interop.handshake_ok and invalid_shares and not starttls else None)
    session = (run_session_probe(network, ref_image, host, port, starttls)
               if interop.handshake_ok else None)
    started = time.monotonic()
    # The peers are independent of each other: run them concurrently.
    with ThreadPoolExecutor(max_workers=4) as pool:
        peer_probes = list(pool.map(
            lambda prof: run_peer_probe(network, prof, host, port), profiles))
    if profiles:
        log(f"server role: peer matrix finished in {time.monotonic() - started:.1f}s")
    # Timed after everything else, so no other probe competes for the CPU.
    timing = (None, None)
    if role.max_handshake_ms is not None:
        started = time.monotonic()
        timing = measure_handshake_time(network, host, port, role.max_handshake_ms)
        log(f"server role: handshake timing finished in {time.monotonic() - started:.1f}s")
    has_hybrid = interop.handshake_ok
    checks = [check_interop(interop), check_fallback(fallback),
              check_downgrade(downgrade, has_hybrid),
              check_keyshare_preference(keyshare, strict, has_hybrid)]
    if share_check is not None:
        checks.append(check_hybrid_share_validation(*share_check, strict))
    if session is not None:
        checks.append(check_session_keys(*session, strict))
    if policy is not None:
        checks.append(check_policy_group(role.require_group, *policy,
                                         source=role.require_group_source))
    if signature_policy is not None:
        checks.append(check_policy_signature(role.require_signature, signature_policy))
    if signature_policy is not None:
        checks.append(check_policy_signature(role.require_signature, signature_policy))
    if cipher is not None:
        checks.append(check_cipher_suite(role.require_cipher_suite, cipher))
    if cert_fallback is not None:
        checks.append(check_cert_fallback(cert_fallback, downgrade.signature))
    if mtls_probes is not None:
        skipped = [prof.id for prof in SERVER_PEER_PROFILES if prof not in profiles]
        checks.append(check_client_certificate_required(mtls_probes[0], mtls_probes[1],
                                                        skipped))
        checks.append(check_mldsa_client_auth(mtls_probes[2], mtls_probes[1], strict))
    if chain_needs_check(chain.chain):
        checks.append(check_certificate_chain(chain, strict))
    if role.max_handshake_bytes is not None or role.max_handshake_ms is not None:
        checks.append(check_performance(downgrade, role.max_handshake_bytes,
                                        role.max_handshake_ms, *timing))
    checks += [check_peer(prof, probe, role.require_group)
               for prof, probe in zip(profiles, peer_probes)]
    if cert_fallback is not None and not cert_fallback.handshake_ok:
        _blame_mldsa_only_certificate(checks)
    return checks


# s_client output when the endpoint itself cannot be reached, as opposed to
# a TLS failure.
UNREACHABLE_RE = re.compile(r"connect:errno|BIO_lookup|Name or service not known|"
                            r"Temporary failure in name resolution|Connection refused|"
                            r"Connection timed out|No route to host|Network is unreachable")


def run_endpoint(endpoint: EndpointConfig, ref_image: str, legacy_image: str,
                 strict: bool) -> list[CheckResult]:
    """The TLS server checks against a live endpoint (monitor mode).

    The probes run on a Docker network with outside access, since the
    endpoint is on the internet; nothing from a pull request runs in this
    mode. No malformed ClientHello is sent, so the run does not look like an
    attack to the endpoint's firewall.
    """
    network = f"pqassay-endpoint-{uuid.uuid4().hex[:12]}"
    docker("network", "create", network)
    try:
        first = run_probe(network, ref_image, "reference", endpoint.host, endpoint.port, [])
        if not first.handshake_ok:
            text = "\n".join([first.raw_tail, *first.errors])
            m = UNREACHABLE_RE.search(text)
            if m:
                line = next((ln for ln in text.splitlines() if m.group(0) in ln), m.group(0))
                raise InfraError(f"cannot reach {endpoint.address}: {_clean_line(line)}")
        return probe_tls_server(network, endpoint.host, endpoint.port, endpoint, ref_image,
                                legacy_image, strict, invalid_shares=False)
    finally:
        docker("network", "rm", network, check=False)


SERVER_HOST = "pqassay-server"


def wait_for_listening_server(name: str) -> None:
    """Wait until s_server prints ACCEPT, without opening a connection to it.

    A TCP readiness probe would show up in the trace as a broken handshake.
    """
    deadline = time.monotonic() + READY_TIMEOUT_S
    while time.monotonic() < deadline:
        logs = docker("logs", name, check=False)
        if "ACCEPT" in logs.stdout + logs.stderr:
            return
        state = docker("inspect", "--format", "{{.State.Running}}", name, check=False)
        if state.stdout.strip() != "true":
            raise InfraError("the reference server exited during start-up:\n"
                             + (logs.stdout + logs.stderr).strip()[-2000:])
        time.sleep(0.2)
    raise InfraError(f"the reference server did not start within {READY_TIMEOUT_S} seconds")

SERVER_PORT = 4433


# run_client_app's exit code for an application that was stopped because it
# did not exit within PROBE_TIMEOUT_S.
APP_TIMED_OUT = -1
# Creating and starting an application container (docker's own work, not
# the application's).
APP_START_TIMEOUT_S = 120


def run_client_app(network: str, app_image: str, ca_dir: Path) -> tuple[int, str]:
    """Run the application once against the reference server; (exit code, output).

    The container is created and started first, and PROBE_TIMEOUT_S counts
    from the moment it runs: on a busy machine docker itself can take many
    seconds to create a container and attach it to the probe's network, and
    that time is not the application's. The container is always removed
    afterwards, also when the application outlives its timeout (stopping a
    docker CLI does not stop its container).
    """
    name = f"pqassay-app-{uuid.uuid4().hex[:12]}"
    docker("create", "--name", name, "--network", network, *_hardened_run_args(),
           "--env", f"PQASSAY_HOST={SERVER_HOST}",
           "--env", f"PQASSAY_PORT={SERVER_PORT}",
           "--env", "PQASSAY_CA_FILE=/pqassay/ca.pem",
           "--volume", f"{ca_dir}:/pqassay:ro", app_image, timeout=APP_START_TIMEOUT_S)
    try:
        started = time.monotonic()
        start = docker("start", name, timeout=APP_START_TIMEOUT_S, check=False)
        start_s = time.monotonic() - started
        if start.returncode != 0:
            # For example an entrypoint that does not exist: the
            # application's problem, reported like a failed run.
            return start.returncode, (start.stdout + start.stderr).strip()
        try:
            waited = docker("wait", name, timeout=PROBE_TIMEOUT_S)
            exit_code = int(waited.stdout.strip())
        except DockerTimeout:
            exit_code = APP_TIMED_OUT
        logs = docker("logs", name, check=False)
        output = logs.stdout + logs.stderr
        if exit_code == APP_TIMED_OUT:
            output = (output.rstrip() + "\n[pqassay] the application did not exit within "
                      f"{PROBE_TIMEOUT_S}s (its container took {start_s:.1f}s to start)").strip()
        return exit_code, output
    finally:
        docker("rm", "--force", name, timeout=30, check=False)


def run_client_probe(peer_image: str, peer: str, server_args: list[str],
                     app_image: str, server_dir: Path, ca_dir: Path) -> Probe:
    """Start a reference server, let the application connect once, read the trace.

    Every probe gets its own network. The reference server always has the
    same alias, and on a shared network Docker's DNS can briefly still
    resolve it to the previous probe's removed container, which makes the
    application hang or talk to nothing.
    """
    probe = Probe(peer=peer, peer_args=server_args, role="client")
    run_id = uuid.uuid4().hex[:12]
    network, name = f"pqassay-{run_id}", f"pqassay-server-{run_id}"
    docker("network", "create", "--internal", network)
    try:
        return _run_client_probe_on(network, name, probe, peer_image, server_args,
                                    app_image, server_dir, ca_dir)
    finally:
        docker("rm", "--force", name, check=False)
        docker("network", "rm", network, check=False)


def start_openssl_trace_server(network: str, name: str, peer_image: str,
                               server_args: list[str], server_dir: Path) -> None:
    """Start the OpenSSL reference server of a client-role probe (s_server
    with -trace, so that the offered and negotiated groups can be read from
    its logs) and wait until it listens."""
    docker("run", "--detach", "--name", name, "--network", network,
           "--network-alias", SERVER_HOST, "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges",
           "--volume", f"{server_dir}:/pqassay:ro",
           # s_server writes its trace through stdio; without stdbuf the end of
           # the handshake stays in the buffer and never reaches the logs.
           "--entrypoint", "stdbuf", peer_image, "-o0", "-e0", "openssl",
           "s_server", "-accept", str(SERVER_PORT), "-www", "-trace",
           "-cert", "/pqassay/cert.pem", "-key", "/pqassay/key.pem", *server_args,
           timeout=60)
    wait_for_listening_server(name)


def _run_client_probe_on(network: str, name: str, probe: Probe, peer_image: str,
                         server_args: list[str], app_image: str, server_dir: Path,
                         ca_dir: Path) -> Probe:
    start_openssl_trace_server(network, name, peer_image, server_args, server_dir)
    app_exit, app_output = run_client_app(network, app_image, ca_dir)
    trace = docker("logs", name, check=False)
    fill_client_probe(probe, trace.stdout + trace.stderr, app_exit, app_output)
    return probe


def fill_client_peer_probe(probe: Probe, server_output: str, app_exit: int,
                           app_output: str) -> None:
    """Fill a client-role Probe from a tls-probe server's output (one JSON
    line per connection the application made)."""
    probe.app_exit = app_exit
    probe.app_output = "\n".join(app_output.strip().splitlines()[-25:])
    results = []
    for line in server_output.splitlines():
        if line.startswith("{"):
            one = Probe(peer=probe.peer, peer_args=[], role="client")
            parse_probe_json(line, one)
            results.append(one)
    completed = [r for r in results if r.handshake_ok]
    if completed:
        first = completed[0]
        probe.handshake_ok = True
        probe.protocol, probe.group, probe.cipher = first.protocol, first.group, first.cipher
        probe.hello_retry_request = first.hello_retry_request
        probe.peer_version = first.peer_version
        probe.other_groups = [r.group or "unknown" for r in completed[1:]]
    elif results:
        probe.peer_version = results[0].peer_version
        probe.errors.append(f"the server saw {len(results)} connection(s) from the application "
                            "but no handshake completed")
        for r in results:
            probe.errors += r.errors
    else:
        probe.errors.append("the server never received a connection from the application")
    probe.raw_tail = "\n".join(server_output.strip().splitlines()[-25:])


def start_peer_server(network: str, name: str, profile: PeerProfile, server_dir: Path) -> None:
    """Start the peer matrix server of a client-role probe (it prints one
    JSON line per connection) and wait until it listens."""
    env_args = [arg for pair in profile.env for arg in ("--env", pair)]
    docker("run", "--detach", "--name", name, "--network", network,
           "--network-alias", SERVER_HOST, "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp",
           "--volume", f"{server_dir}:/pqassay:ro", *env_args,
           peer_image_tag(profile.image), "-accept", str(SERVER_PORT),
           "-cert", "/pqassay/cert.pem", "-key", "/pqassay/key.pem", *profile.args,
           timeout=60)
    wait_for_listening_server(name)


def run_client_peer_probe(profile: PeerProfile, app_image: str,
                          server_dir: Path, ca_dir: Path) -> Probe:
    """Start a peer matrix server, let the application connect once, read its report.

    Like run_client_probe, every probe gets its own network.
    """
    probe = Probe(peer=profile.id, peer_args=list(profile.args), role="client")
    settings = " ".join([*profile.env, *profile.args]) or "default settings"
    probe.peer_desc = f"{profile.label} (`{settings}`)"
    run_id = uuid.uuid4().hex[:12]
    network, name = f"pqassay-{run_id}", f"pqassay-server-{run_id}"
    docker("network", "create", "--internal", network)
    try:
        start_peer_server(network, name, profile, server_dir)
        app_exit, app_output = run_client_app(network, app_image, ca_dir)
        output = docker("logs", name, check=False)
        fill_client_peer_probe(probe, output.stdout + output.stderr, app_exit, app_output)
    finally:
        docker("rm", "--force", name, check=False)
        docker("network", "rm", network, check=False)
    return probe


def run_client_share_probe(mode: str, app_image: str, ca_dir: Path) -> tuple[str, dict, int, str]:
    """Start the hand-built ServerHello server (reference/go-tls/servershare.go)
    for one share mode, let the application run once, and return (mode, the
    server's answer for the first connection with "retries" listing the
    answers for any later ones, app exit, output)."""
    run_id = uuid.uuid4().hex[:12]
    network, name = f"pqassay-{run_id}", f"pqassay-server-{run_id}"
    docker("network", "create", "--internal", network)
    try:
        docker("run", "--detach", "--name", name, "--network", network,
               "--network-alias", SERVER_HOST, "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges", "--read-only",
               peer_image_tag("go-tls"), "-accept", str(SERVER_PORT), "-hybrid-share", mode,
               timeout=60)
        wait_for_listening_server(name)
        # The handshake never reaches the certificate, but the application
        # gets the same CA file as in every other probe.
        app_exit, app_output = run_client_app(network, app_image, ca_dir)
        output = docker("logs", name, check=False)
    finally:
        docker("rm", "--force", name, check=False)
        docker("network", "rm", network, check=False)
    connections = []
    for line in output.stdout.splitlines():
        if line.startswith("{"):
            try:
                one = json.loads(line)
            except json.JSONDecodeError:
                one = None
            connections.append(one if isinstance(one, dict) else {})
    # The first connection answers the share; later ones are the
    # application's retries, which check_client_classical_retry judges.
    data = dict(connections[0]) if connections else {}
    data["retries"] = [c.get("response", "") for c in connections[1:]]
    return mode, data, app_exit, (output.stdout + output.stderr).strip()


EC_P256_KEY = ("ec", "-pkeyopt", "ec_paramgen_curve:P-256")


def make_server_certificate(ref_image: str, server_dir: Path, ca_dir: Path,
                            host: str = SERVER_HOST,
                            key: tuple[str, ...] = EC_P256_KEY) -> None:
    """Create a throwaway CA and a server certificate for host it signed,
    both with the key type in key (`openssl req -newkey` arguments; P-256 by
    default).

    The client trusts the CA (ca_dir/ca.pem); the reference servers use the
    server certificate (server_dir/cert.pem, key.pem). A single self-signed
    certificate would be simpler, but webpki (rustls) rightly rejects a CA
    certificate used as the server's own ("CaUsedAsEndEntity"), and OpenSSL
    marks a self-signed `req -x509` certificate as a CA.
    """
    with tempfile.TemporaryDirectory(prefix="pqassay-ca-") as tmp:
        # The CA key stays out of every container but these two.
        run_as = ["run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
                  "--volume", f"{tmp}:/ca", "--volume", f"{server_dir}:/out", ref_image]
        docker(*run_as, "req", "-x509", "-newkey", *key,
               "-nodes", "-keyout", "/ca/ca-key.pem", "-out", "/ca/ca.pem", "-days", "2",
               "-subj", "/CN=pqassay throwaway test CA",
               # Python 3.13+ verifies with VERIFY_X509_STRICT by default,
               # which rejects a CA certificate without a key usage
               # extension ("CA cert does not include key usage extension").
               "-addext", "basicConstraints=critical,CA:TRUE",
               "-addext", "keyUsage=critical,keyCertSign,cRLSign", timeout=60)
        docker(*run_as, "req", "-x509", "-CA", "/ca/ca.pem", "-CAkey", "/ca/ca-key.pem",
               "-newkey", *key, "-nodes",
               "-keyout", "/out/key.pem", "-out", "/out/cert.pem", "-days", "2",
               "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}",
               "-addext", "basicConstraints=critical,CA:FALSE",
               "-addext", "keyUsage=critical,digitalSignature",
               "-addext", "extendedKeyUsage=serverAuth", timeout=60)
        (ca_dir / "ca.pem").write_bytes((Path(tmp) / "ca.pem").read_bytes())
    (server_dir / "key.pem").chmod(0o644)  # read by the peer containers' own users


def make_client_certificates(ref_image: str, client_dir: Path, app_dir: Path) -> None:
    """Create the throwaway client certificates for mTLS mode.

    For each MTLS_IDENTITIES entry: a CA and a client certificate it signed,
    both with that key type, in client_dir/<identity>/{cert,key}.pem. The
    application gets every CA in app_dir/client-ca.pem
    ($PQASSAY_CLIENT_CA_FILE), so a server that rejects the ML-DSA client
    does so by choice (or for lack of support), not for want of a trust
    anchor.
    """
    cas = []
    for identity, key in MTLS_IDENTITIES.items():
        out = client_dir / identity
        out.mkdir()
        with tempfile.TemporaryDirectory(prefix="pqassay-client-ca-") as tmp:
            run_as = ["run", "--rm", "--network", "none",
                      "--user", f"{os.getuid()}:{os.getgid()}",
                      "--volume", f"{tmp}:/ca", "--volume", f"{out}:/out", ref_image]
            docker(*run_as, "req", "-x509", "-newkey", *key, "-nodes",
                   "-keyout", "/ca/ca-key.pem", "-out", "/ca/ca.pem", "-days", "2",
                   "-subj", f"/CN=pqassay throwaway client CA ({identity})", timeout=60)
            docker(*run_as, "req", "-x509", "-CA", "/ca/ca.pem", "-CAkey", "/ca/ca-key.pem",
                   "-newkey", *key, "-nodes",
                   "-keyout", "/out/key.pem", "-out", "/out/cert.pem", "-days", "2",
                   "-subj", f"/CN=pqassay test client ({identity})",
                   "-addext", "basicConstraints=critical,CA:FALSE",
                   "-addext", "extendedKeyUsage=clientAuth", timeout=60)
            cas.append((Path(tmp) / "ca.pem").read_bytes())
        (out / "key.pem").chmod(0o644)  # read by the probe containers' own users
    (app_dir / "client-ca.pem").write_bytes(b"".join(cas))
    (app_dir / "client-ca.pem").chmod(0o644)
# (image key, s_server arguments) of the OpenSSL servers of the client role,
# in the order interop, fallback, hybrid preference. The known-answer
# controls (checks/controls.py) start the same servers.
CLIENT_ROLE_OPENSSL_SERVERS = [
    ("reference", ["-groups", HYBRID_GROUP]),
    ("legacy", []),
    # A single tuple with client preference: the client's own order decides.
    ("reference", ["-groups", f"{HYBRID_GROUP}:X25519:P-256"]),
]


def run_client_role(ref_image: str, legacy_image: str, app_image: str,
                    require_group: str | None = None, strict: bool = False,
                    require_group_source: str = "require-group",
                    require_signature: str | None = None) -> list[CheckResult]:
    with tempfile.TemporaryDirectory(prefix="pqassay-") as tmp:
        server_dir, ca_dir = Path(tmp) / "server", Path(tmp) / "ca"
        server_dir.mkdir()
        ca_dir.mkdir()
        make_server_certificate(ref_image, server_dir, ca_dir)
        # (image, peer, s_server arguments) of each OpenSSL probe.
        images = {"reference": ref_image, "legacy": legacy_image}
        openssl_probes = [(images[peer], peer, list(args))
                          for peer, args in CLIENT_ROLE_OPENSSL_SERVERS]
        if require_group:
            # The second server accepts both hybrid groups in one tuple and
            # follows the client's preference, so the client's choice shows.
            both = (f"{HYBRID_GROUP}:{require_group}:X25519:P-256"
                    if require_group != HYBRID_GROUP else f"{HYBRID_GROUP}:X25519:P-256")
            openssl_probes += [(ref_image, "reference", ["-groups", require_group]),
                               (ref_image, "reference", ["-groups", both])]
        # Every probe has its own network and reference server, so they are
        # independent and run a few at a time.
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=4) as pool:
            probes = list(pool.map(
                lambda p: run_client_probe(p[0], p[1], p[2], app_image, server_dir, ca_dir),
                openssl_probes))
        interop, fallback, downgrade = probes[:3]
        policy = tuple(probes[3:5]) if require_group else None
        log(f"client role: OpenSSL probes finished in {time.monotonic() - started:.1f}s")
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=4) as pool:
            peer_probes = list(pool.map(
                lambda prof: run_client_peer_probe(prof, app_image, server_dir, ca_dir),
                CLIENT_PEER_PROFILES))
        log(f"client role: peer matrix finished in {time.monotonic() - started:.1f}s")
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=len(CLIENT_SHARE_MODES)) as pool:
            share_runs = list(pool.map(lambda m: run_client_share_probe(m, app_image, ca_dir),
                                       CLIENT_SHARE_MODES))
        log(f"client role: hybrid share probes finished in {time.monotonic() - started:.1f}s")
        signature_probe = None
        if require_signature:
            # Its own CA, of the required ML-DSA parameter set: the
            # application trusts only that CA in this probe.
            ml_server, ml_ca = Path(tmp) / "mldsa-server", Path(tmp) / "mldsa-ca"
            ml_server.mkdir()
            ml_ca.mkdir()
            make_server_certificate(ref_image, ml_server, ml_ca, key=(require_signature,))
            signature_probe = run_client_probe(ref_image, "reference", [], app_image,
                                               ml_server, ml_ca)
            signature_probe.peer_desc = (f"OpenSSL 3.5 `s_server` with a {require_signature} "
                                         f"certificate issued by a {require_signature} CA")
    share_probe = Probe(peer="go-hybrid-share", role="client",
                        peer_args=["-hybrid-share", "|".join(CLIENT_SHARE_MODES)])
    share_probe.peer_desc = ("hand-built TLS 1.3 ServerHello selecting "
                             f"{HYBRID_GROUP} (Go, reference/go-tls/servershare.go)")
    share_probe.raw_tail = "\n".join(out for *_, out in share_runs)[-4000:]
    share_answers = {mode: data for mode, data, _, _ in share_runs}
    share_probe.peer_version = share_answers.get("valid", {}).get("peer", "")
    checks = [check_client_interop(interop), check_client_fallback(fallback),
              check_client_downgrade(downgrade)]
    for judge in (check_client_hybrid_share_validation, check_client_classical_retry):
        share_check = judge(replace(share_probe, errors=[]), share_answers, strict)
        if share_check is not None:
            checks.append(share_check)
    if policy is not None:
        checks.append(check_client_policy_group(require_group, *policy,
                                                source=require_group_source))
    if signature_probe is not None:
        checks.append(check_client_policy_signature(require_signature, signature_probe))
    checks += [check_peer(prof, probe, require_group)
               for prof, probe in zip(CLIENT_PEER_PROFILES, peer_probes)]
    return checks


def ssh_peer_images(prefix: str) -> dict[str, str]:
    """Local tags of the SSH reference clients, e.g. pqassay/ssh:openssh-10."""
    return {name: f"{prefix}:{name}" for name in SSH_PEER_NAMES}


PREPARE_JOBS = 4


def _run_side_by_side(tasks: list[tuple]) -> None:
    """Run (function, *args) tasks in threads; re-raise the first error."""
    with ThreadPoolExecutor(max_workers=PREPARE_JOBS) as pool:
        futures = [pool.submit(func, *args) for func, *args in tasks]
        errors = [f.exception() for f in futures if f.exception() is not None]
    if errors:
        raise errors[0]


def server_peer_profiles(role: RoleConfig | EndpointConfig | None) -> list[PeerProfile]:
    """The peer matrix clients that check a TLS server: none over STARTTLS,
    since they speak TLS from the first byte. probe_tls_server, the controls
    and the image list all use this, so they always agree."""
    if role is None or role.starttls:
        return []
    return SERVER_PEER_PROFILES


def required_reference_images(cfg: Config) -> list[str]:
    """Names (keys of REFERENCE_IMAGES) of the peers the configured roles use."""
    names = []
    if cfg.server is not None or cfg.client is not None or cfg.endpoint is not None:
        names += ["reference", "legacy"]
    profiles = server_peer_profiles(cfg.server or cfg.endpoint) + \
        (CLIENT_PEER_PROFILES if cfg.client is not None else [])
    names += sorted({prof.image for prof in profiles})
    if cfg.ssh_server is not None or cfg.ssh_client is not None:
        names += list(SSH_PEER_NAMES)
    return names


def explain_old_openssl(cfg: Config, app_images: dict[str, str],
                        checks: list[CheckResult], environment: dict) -> None:
    """Name the system OpenSSL of each TLS application image in the report,
    and point a failed interop check at it when it predates post-quantum
    key exchange (see tls_library.py)."""
    import tls_library  # imported here: it imports this module
    for role_name, role in (("server", cfg.server), ("client", cfg.client)):
        if role is None:
            continue
        found = tls_library.system_openssl(app_images[role_name])
        if found is None:
            continue
        environment[f"{role_name}_app_openssl"] = found.describe()
        hint = tls_library.interop_hint(found)
        for i, check in enumerate(checks):
            if hint and check.id == f"{role_name}.interop" and check.status == "fail":
                checks[i] = replace(check, details=f"{check.details}\n\n{hint}".strip())


def run_checks(cfg: Config, ref_image: str, legacy_image: str,
               app_images: dict[str, str], build: bool, allow_pull: bool = True,
               ssh_images: dict[str, str] | None = None, ensure_peers: bool = True,
               build_contexts: dict[str, Path] | None = None) -> dict:
    """Build the application images, run every configured check and return the
    result. ensure_peers=False builds only the application images and uses
    reference images already present (the verification run of autofix.py).
    build_contexts go to every application build (docker build
    --build-context NAME=DIR)."""
    tls = cfg.server is not None or cfg.client is not None or cfg.endpoint is not None
    ssh_images = ssh_images or ssh_peer_images("pqassay/ssh")
    if build:
        # Pulling the peers and building the application are independent and
        # mostly wait on the network, so they run side by side. The
        # application builds start first: they usually take the longest.
        tasks = []
        build_app = functools.partial(build_image, build_contexts=build_contexts)
        for role_name, role in (("server", cfg.server), ("client", cfg.client),
                                ("ssh-server", cfg.ssh_server),
                                ("ssh-client", cfg.ssh_client), ("kat", cfg.kat)):
            if role is not None and role.image is not None:
                tasks.append((use_prebuilt_image, app_images[role_name], role.image,
                              allow_pull))
            elif role is not None:
                tasks.append((build_app, app_images[role_name], role.context, role.dockerfile))
        if cfg.upstream is not None:
            tasks.append((build_app, app_images["upstream"], cfg.upstream.role.context,
                          cfg.upstream.role.dockerfile))
        local_tags = {"reference": ref_image, "legacy": legacy_image, **ssh_images}
        if ensure_peers:
            for name in required_reference_images(cfg):
                tasks.append((ensure_reference_image, name,
                              local_tags.get(name) or peer_image_tag(name), allow_pull))
        _run_side_by_side(tasks)
        used_images = {name: REFERENCE_SOURCES[name] for name in required_reference_images(cfg)
                       if name in REFERENCE_SOURCES}
    else:
        used_images = {}

    checks: list[CheckResult] = []
    app_log = ""
    roles = []
    control_summaries = []
    if cfg.server is not None or cfg.endpoint is not None or cfg.client is not None:
        # Prove that the clients and servers that judge the application
        # answer correctly on this machine first (ControlError otherwise).
        import controls  # imported here: it imports this module
        if cfg.server is not None or cfg.endpoint is not None:
            control_summaries.append("server role: " + controls.run_controls(
                ref_image, legacy_image, server_peer_profiles(cfg.server or cfg.endpoint)))
        if cfg.client is not None:
            control_summaries.append(
                "client role: " + controls.run_client_controls(ref_image, legacy_image))
    if cfg.server is not None:
        server_checks, app_log = run_server_role(cfg.server, ref_image, legacy_image,
                                                 app_images["server"], cfg.strict,
                                                 cfg.upstream, app_images.get("upstream"))
        checks += server_checks
        roles.append("server")
    if cfg.client is not None:
        checks += run_client_role(ref_image, legacy_image, app_images["client"],
                                  cfg.client.require_group, cfg.strict,
                                  cfg.client.require_group_source,
                                  cfg.client.require_signature)
        roles.append("client")
    scope = []
    if cfg.endpoint is not None:
        checks += run_endpoint(cfg.endpoint, ref_image, legacy_image, cfg.strict)
        scope.append(f"TLS 1.3, X25519MLKEM768, live endpoint {cfg.endpoint.address}")
    environment: dict = {}
    if tls:
        environment["reference"] = openssl_version(ref_image)
        environment["legacy"] = openssl_version(legacy_image)
    if control_summaries:
        environment["controls"] = "; ".join(control_summaries)
    # As reported by each peer matrix client or server itself.
    peers = {c.id: c.probe["peer_version"] for c in checks
             if ".peer." in c.id and c.probe["peer_version"]}
    if peers:
        environment["peers"] = peers
    if roles:
        scope.append(f"TLS 1.3, X25519MLKEM768, application as {' and '.join(roles)}")
        if cfg.server is not None and cfg.server.starttls:
            scope.append(f"server reached over STARTTLS ({cfg.server.starttls}): OpenSSL "
                         "clients only, no peer matrix or invalid key share probes")
    ssh_roles = []
    if cfg.ssh_server is not None or cfg.ssh_client is not None:
        import ssh_kex  # imported here: it imports this module
        if cfg.ssh_server is not None:
            ssh_checks, ssh_log = ssh_kex.run_ssh_server_role(
                cfg.ssh_server, ssh_images, app_images["ssh-server"], cfg.strict)
            checks += ssh_checks
            app_log = "\n".join(filter(None, [app_log, ssh_log]))
            ssh_roles.append("SSH server")
        if cfg.ssh_client is not None:
            checks += ssh_kex.run_ssh_client_role(ssh_images, app_images["ssh-client"])
            ssh_roles.append("SSH client")
        for name in SSH_PEER_NAMES:
            if name.startswith("openssh-"):
                environment[name] = ssh_kex.openssh_version(ssh_images[name])
        ssh_peers = {c.probe["peer"]: c.probe["peer_version"] for c in checks
                     if ".peer." in c.id and c.id.startswith("ssh-")
                     and c.probe["peer_version"]}
        if ssh_peers:
            environment["ssh_peers"] = ssh_peers
        scope.append(f"SSH key exchange, {ssh_kex.MLKEM_KEX}, application as "
                     + " and ".join(ssh_roles))
    if cfg.kat is not None:
        import kat  # imported here: it imports this module
        kat_checks = kat.run_kat(app_images["kat"])
        checks += kat_checks
        environment["kat_vectors"] = kat.vectors_label(kat_checks)
        scope.append("known-answer tests of ML-KEM-768 and X25519")
    if used_images:
        environment["reference_images"] = used_images
    environment["pqassay"] = tool_version()
    explain_old_openssl(cfg, app_images, checks, environment)

    # The require-group policy of each TLS role, for reports that need to
    # know what the policy checks asked for (compliance.py).
    # A monitored endpoint runs the server checks (server.* ids).
    policy = {name: {"require_group": role.require_group}
              for name, role in (("server", cfg.server or cfg.endpoint),
                                 ("client", cfg.client))
              if role is not None and role.require_group}
    statuses = {c.status for c in checks}
    # Configuration lines can only be pointed out in a build context; a
    # prebuilt image (image:) has none in the checkout.
    upstream_role = cfg.upstream.role if cfg.upstream is not None else None
    contexts = sorted({r.context for r in (cfg.server, cfg.client, cfg.ssh_server,
                                           cfg.ssh_client, cfg.kat, upstream_role)
                       if r is not None and r.context is not None})
    hints: list[str] = []
    for context in contexts:
        hints += [h for h in find_config_hints(context, cfg.source_root)
                  if h not in hints]
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "tool": "pqassay",
        "scope": "; ".join(scope),
        "strict": cfg.strict,
        **({"profile": cfg.profile} if cfg.profile else {}),
        "overall": "fail" if "fail" in statuses else "pass",
        "checks": [{**asdict(c), "level": parameter_level(c.probe)} for c in checks],
        "environment": environment,
        "config_hints": hints[:15],
        "app_log_tail": app_log[-4000:],
        **({"endpoint": cfg.endpoint.address} if cfg.endpoint is not None else {}),
        **({"policy": policy} if policy else {}),
    }


# --------------------------------------------------------------------------
# Base-branch comparison
# --------------------------------------------------------------------------

FAILING = {"fail"}


def compare_results(head: dict, base: dict) -> dict:
    """Classify each head check against the same check on the base branch.

    change is one of: "new-failure" (failing now, not failing on the base),
    "fixed" (failing on the base, not failing now), "still-failing",
    "unchanged" (not failing on either side), or "new-check" (no such
    check on the base, e.g. a role that the base configuration lacks).
    """
    if base.get("overall") == "error":
        return {"base_overall": "error", "error": base.get("error", "unknown error"),
                "changes": {}, "counts": {}}
    base_status = {c["id"]: c["status"] for c in base.get("checks", [])}
    base_probe = {c["id"]: c.get("probe") for c in base.get("checks", [])}
    changes: dict[str, dict] = {}
    counts: dict[str, int] = {}
    for check in head.get("checks", []):
        before = base_status.get(check["id"])
        now_failing = check["status"] in FAILING
        if before is None:
            change = "new-check"
        elif now_failing and before not in FAILING:
            change = "new-failure"
        elif not now_failing and before in FAILING:
            change = "fixed"
        elif now_failing:
            change = "still-failing"
        else:
            change = "unchanged"
        entry = {"base": before, "change": change}
        group_change = _group_change(base_probe.get(check["id"]), check.get("probe"))
        if group_change:
            entry.update(group_change)
            kind = group_change["group_change"]
            counts[kind] = counts.get(kind, 0) + 1
        changes[check["id"]] = entry
        counts[change] = counts.get(change, 0) + 1
    comparison = {"base_overall": base.get("overall"), "changes": changes, "counts": counts}
    size = _handshake_size_change(base_probe.get("server.downgrade"),
                                  next((c.get("probe") for c in head.get("checks", [])
                                        if c["id"] == "server.downgrade"), None))
    if size:
        comparison["handshake_bytes"] = size
    return comparison


def _handshake_size_change(before: dict | None, now: dict | None) -> dict | None:
    """The server's handshake size (OpenSSL 3.5 default client) on the base
    branch and now, when it changed by at least 10% and 500 bytes."""
    b = (before or {}).get("handshake_bytes_read")
    n = (now or {}).get("handshake_bytes_read")
    if not isinstance(b, int) or not isinstance(n, int):
        return None
    if abs(n - b) < max(500, b // 10):
        return None
    return {"base": b, "now": n}


def is_post_quantum_name(name: str | None) -> bool:
    """True for a TLS group or SSH key exchange method with ML-KEM or NTRU Prime."""
    return bool(name) and any(k in name.lower() for k in ("mlkem", "sntrup"))


def _group_change(before: dict | None, now: dict | None) -> dict | None:
    """How the negotiated group (or SSH method) of one peer changed, if it did.

    Only handshakes that completed on both sides count: a handshake that
    stopped working is already a status change. "now-classical" is the
    regression a reviewer must see even where every check still passes;
    "now-post-quantum" is what a migration is for.
    """
    if not before or not now or not before.get("handshake_ok") or not now.get("handshake_ok"):
        return None
    was, is_ = before.get("group"), now.get("group")
    if not was or not is_ or was == is_:
        return None
    if is_post_quantum_name(was) and not is_post_quantum_name(is_):
        kind = "now-classical"
    elif is_post_quantum_name(is_) and not is_post_quantum_name(was):
        kind = "now-post-quantum"
    else:
        kind = "group-changed"
    return {"group_change": kind, "base_group": was, "head_group": is_}


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

ICONS = {"pass": "✅ Pass", "fail": "❌ Fail", "warn": "⚠️ Warning", "error": "⛔ Error"}


CHANGE_NOTES = {"new-failure": " (new in this PR)", "fixed": " (fixed by this PR)"}
GROUP_CHANGE_NOTES = {"now-classical": " (now classical: {})",
                      "now-post-quantum": " (now post-quantum: {})",
                      "group-changed": " (now {})"}


def _md_text(name: str) -> str:
    """A group or method name for a table cell: plain name characters only."""
    clean = re.sub(r"[^A-Za-z0-9@._+-]", "", str(name))[:80]
    return f"`{clean}`" if clean else "?"


def _comparison_headline(comparison: dict) -> str:
    if comparison.get("base_overall") == "error":
        return ("Comparison with the base branch: not available, because the checks "
                "could not run on the base branch.")
    counts = comparison.get("counts", {})
    parts = []
    if counts.get("new-failure"):
        parts.append(f"introduces {counts['new-failure']} new failure(s)")
    if counts.get("fixed"):
        parts.append(f"fixes {counts['fixed']} failure(s)")
    if counts.get("still-failing"):
        parts.append(f"leaves {counts['still-failing']} failure(s) that already exist "
                     "on the base branch")
    if counts.get("now-classical"):
        parts.append(f"moves {counts['now-classical']} peer(s) from a post-quantum to a "
                     "classical key exchange")
    if counts.get("now-post-quantum"):
        parts.append(f"moves {counts['now-post-quantum']} peer(s) to a post-quantum key "
                     "exchange")
    if not parts:
        if counts.get("group-changed"):
            return ("Compared with the base branch: no check changed its result; "
                    f"{counts['group-changed']} peer(s) now agree on a different group."
                    + _size_note(comparison))
        return "Compared with the base branch: no check changed its result." + _size_note(comparison)
    return ("Compared with the base branch, this PR " + ", ".join(parts) + "."
            + _size_note(comparison))


def _size_note(comparison: dict) -> str:
    size = comparison.get("handshake_bytes")
    if not size:
        return ""
    verb = "grows" if size["now"] > size["base"] else "shrinks"
    return (f" It {verb} the server's handshake from {size['base']:,} to {size['now']:,} "
            "bytes (OpenSSL 3.5 client, default settings).")


# Text from the application under test (its output, build log and source
# lines) is untrusted. It only ever goes into fenced code blocks, with a
# fence longer than any backtick run in the text so it cannot close the
# block early and inject Markdown, HTML or links into the comment. Terminal
# escape sequences and other control characters are removed, and lines are
# capped so one long line cannot push the comment past GitHub's size limit.
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
MAX_LINE_CHARS = 400
MAX_BLOCK_LINES = 60


def _clean_line(line: str) -> str:
    line = _CONTROL_RE.sub("", _ANSI_RE.sub("", line.rstrip("\r")))
    if len(line) > MAX_LINE_CHARS:
        line = line[:MAX_LINE_CHARS] + " [line truncated]"
    return line


def code_block(lines) -> list[str]:
    """A fenced code block that untrusted text cannot break out of."""
    if isinstance(lines, str):
        lines = lines.splitlines()
    lines = [_clean_line(str(l)) for l in lines]
    if len(lines) > MAX_BLOCK_LINES:
        # Logs end with the part that matters, so keep the tail.
        lines = [f"[{len(lines) - MAX_BLOCK_LINES} earlier lines omitted]"] + lines[-MAX_BLOCK_LINES:]
    longest = max((len(run) for l in lines for run in re.findall(r"`+", l)), default=0)
    fence = "`" * max(3, longest + 1)
    return [fence, *lines, fence]


def _kex_list(names: list) -> str:
    """SSH algorithm names chosen by the application, made safe for a code
    span: only the characters SSH algorithm names use are kept."""
    return ",".join(re.sub(r"[^A-Za-z0-9@._+-]", "?", str(name))[:100] for name in names[:40])


TOOL_REPOSITORY = "roei10101/pqassay"
# Newest release; a test keeps it equal to the newest CHANGELOG version.
TOOL_VERSION = "0.1.3"
# Version of the JSON result format (schema/result.schema.json). Bump only
# when a field is removed or changes meaning.
RESULT_SCHEMA_VERSION = 1


def action_identity() -> tuple[str, str]:
    """The repository and ref of the running action, as in the workflow's
    uses: line, or ("", "") outside of an action.

    GITHUB_ACTION_REPOSITORY and GITHUB_ACTION_REF are empty inside the
    steps of a composite action (actions/runner#2473), so fall back to
    GITHUB_ACTION_PATH, which the runner lays out as
    <runner>/_actions/<owner>/<repo>/<ref>."""
    repo = os.environ.get("GITHUB_ACTION_REPOSITORY", "")
    ref = os.environ.get("GITHUB_ACTION_REF", "")
    if not (repo and ref):
        parts = Path(os.environ.get("GITHUB_ACTION_PATH", "")).parts
        if "_actions" in parts:
            i = len(parts) - 1 - parts[::-1].index("_actions")
            rest = parts[i + 1:]
            if len(rest) >= 3:
                repo, ref = f"{rest[0]}/{rest[1]}", "/".join(rest[2:])
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) and \
            re.fullmatch(r"[A-Za-z0-9_./-]+", ref) and not ref.startswith("-"):
        return repo, ref
    return "", ""


def tool_version() -> str:
    """Which pqassay ran: the action's repository and ref (as in the
    workflow's uses: line), or "local checkout" outside of an action."""
    repo, ref = action_identity()
    return f"{repo}@{ref}" if repo else "local checkout"


def reproduce_command(config: Path, endpoint: str | None = None) -> str:
    """Shell commands that run the same checks on a developer machine."""
    # Empty when the action is used from the same repository (uses: ./) or
    # outside of an action: then point at the newest release.
    repo, ref = action_identity()
    if not repo:
        repo, ref = TOOL_REPOSITORY, f"v{TOOL_VERSION}"
    config_arg = config.as_posix()
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", config_arg):
        config_arg = "'" + config_arg.replace("'", "'\\''") + "'"
    if re.fullmatch(r"[0-9a-f]{40}", ref):
        clone = (f"git clone https://github.com/{repo} /tmp/pqassay\n"
                 f"git -C /tmp/pqassay checkout {ref}")
    else:
        clone = f"git clone --depth 1 --branch {ref} https://github.com/{repo} /tmp/pqassay"
    if endpoint:
        try:
            target = parse_endpoint(endpoint).address
        except ConfigError:
            target = None
        if target:
            return f"{clone}\npython3 /tmp/pqassay/checks/pqassay.py --endpoint {target}"
    return f"{clone}\npython3 /tmp/pqassay/checks/pqassay.py --config {config_arg}"


def _reproduce_section(result: dict) -> list[str]:
    if not result.get("reproduce"):
        return []
    where = ("From any machine with Docker and Python 3.10 or later that can reach the "
             "endpoint:" if result.get("endpoint") else
             "From the root of your checkout of this pull request (needs Docker and "
             "Python 3.10 or later):")
    return ["<details><summary>Run these checks on your machine</summary>", "",
            where, "", *code_block(result["reproduce"]), "", "</details>", ""]


def _render_kat_problem(c: dict) -> list[str]:
    p = c["probe"]
    out = [f"### {ICONS[c['status']]}: {c['title']}", "", c["details"], "",
           f"- Test vectors: {p['peer_desc']}, {p['passed']} of {p['tested']} passed",
           f"- Harness exit code: {p['app_exit']}"]
    if p["errors"]:
        out += ["", "<details><summary>Failed test vectors</summary>", ""]
        out += code_block(p["errors"][:12])
        out += ["</details>"]
    if p["app_output"]:
        out += ["", "<details><summary>Harness output (stderr)</summary>", ""]
        out += code_block(p["app_output"].splitlines()[-15:])
        out += ["</details>"]
    return out + [""]


def _handshake_size_section(checks: list[dict]) -> list[str]:
    """A collapsed table of the bytes each side sent in the OpenSSL
    handshakes of the TLS server checks, and how much the hybrid key
    exchange adds over the classical one. Empty when no probe counted bytes
    (other roles, or every handshake failed)."""
    rows = [c for c in checks
            if c["probe"].get("handshake_bytes_written") is not None
            and c["probe"].get("handshake_bytes_read") is not None]
    if not rows:
        return []
    out = ["<details><summary>Handshake size</summary>", "",
           "Bytes of TLS records each side sent until the handshake completed, as the "
           "OpenSSL client counts them (`SSL handshake has read ... and written ...`). The "
           "server's share includes its certificate chain.", "",
           "| Check | Key exchange | Client sent | Server sent |", "| --- | --- | ---: | ---: |"]
    for c in rows:
        p = c["probe"]
        out.append(f"| {c['title']} | {_md_text(p.get('group') or 'unknown')} | "
                   f"{p['handshake_bytes_written']:,} | {p['handshake_bytes_read']:,} |")
    by_id = {c["id"]: c["probe"] for c in rows}
    hybrid, classical = by_id.get("server.interop"), by_id.get("server.fallback")
    if hybrid and classical and _is_hybrid(hybrid.get("group")) \
            and not _is_pq(classical.get("group")):
        out += ["", f"The hybrid handshake ({HYBRID_GROUP}) is "
                f"{hybrid['handshake_bytes_written'] - classical['handshake_bytes_written']:+,} "
                f"bytes from the client and "
                f"{hybrid['handshake_bytes_read'] - classical['handshake_bytes_read']:+,} bytes "
                f"from the server compared with the classical fallback handshake "
                f"({_md_text(classical.get('group') or 'unknown')}). That one comes from the "
                "OpenSSL 3.0 client, whose other extensions differ too, so the difference is "
                "mostly but not only the key shares. A hybrid ClientHello can exceed one TCP "
                "segment (about 1,460 bytes of payload on a 1,500-byte MTU path); the "
                "`go-split-clienthello` peer checks that the server copes with that."]
    out += ["", "</details>", ""]
    return out


def render_markdown(result: dict) -> str:
    endpoint = result.get("endpoint")
    heading = (f"## pqassay: post-quantum check of {endpoint}" if endpoint
               else "## pqassay: post-quantum migration check")
    out = [REPORT_MARKER, heading, ""]
    overall = result["overall"]
    if overall == "pass":
        out.append("**Result: ✅ all required checks passed.**")
    elif overall == "fail" and endpoint:
        out.append("**Result: ❌ the endpoint does not pass the post-quantum checks.**")
    elif overall == "fail":
        out.append("**Result: ❌ the migration does not work as required.**")
    else:
        out.append("**Result: ⛔ pqassay could not run the checks.** Nothing was verified.")
    out.append("")
    comparison = result.get("comparison")
    if comparison and overall != "error":
        out += [_comparison_headline(comparison), ""]
    if result.get("scope"):
        out.append(f"Scope: {result['scope']}."
                   + (" Strict mode is on." if result.get("strict") else "")
                   + (f" Profile: {PROFILES[result['profile']]['label']}."
                      if result.get("profile") in PROFILES else ""))
        out.append("")

    if overall == "error":
        out += [*code_block(result.get("error", "unknown error")), ""]
        out += _reproduce_section(result)
        return "\n".join(out) + "\n"

    changes = comparison.get("changes", {}) if comparison else {}
    if changes:
        out += ["| Check | Result | Base branch | Parameters | What happened |",
                "| --- | --- | --- | --- | --- |"]
        for c in result["checks"]:
            entry = changes.get(c["id"], {})
            before = ICONS.get(entry.get("base"), "not run")
            note = CHANGE_NOTES.get(entry.get("change"), "")
            if entry.get("group_change"):
                # Group names come from the reference peers' own output.
                before += f", {_md_text(entry['base_group'])}"
                note += GROUP_CHANGE_NOTES[entry["group_change"]].format(
                    _md_text(entry["head_group"]))
            out.append(f"| {c['title']} | {ICONS[c['status']]}{note} | {before} | "
                       f"{c.get('level') or '-'} | {c['summary']} |")
    else:
        out += ["| Check | Result | Parameters | What happened |", "| --- | --- | --- | --- |"]
        for c in result["checks"]:
            out.append(f"| {c['title']} | {ICONS[c['status']]} | {c.get('level') or '-'} | "
                       f"{c['summary']} |")
    out.append("")

    problems = [c for c in result["checks"] if c["status"] != "pass"]
    for c in problems:
        p = c["probe"]
        if p["role"] == "kat":
            out += _render_kat_problem(c)
            continue
        app_is_client = p["role"] in ("client", "ssh-client")
        peer_kind = "Server" if app_is_client else "Client"
        ssh = p["role"].startswith("ssh-")
        out += [f"### {ICONS[c['status']]}: {c['title']}", "", c["details"], ""]
        out.append(f"- Reference {peer_kind.lower()}: {p['peer_desc']}")
        if ssh:
            if p["handshake_ok"]:
                out.append(f"- Key exchange: completed, {p['group']}")
            else:
                out.append("- Key exchange: failed"
                           + (f" after agreeing on {p['group']}" if p["group"] else ""))
            if p.get("server_kex"):
                out.append(f"- Server offered: `{_kex_list(p['server_kex'])}`")
            if p.get("client_kex"):
                out.append(f"- Application offered: `{_kex_list(p['client_kex'])}`")
        else:
            if p.get("peer_version"):
                out.append(f"- Peer version: {p['peer_version']}")
            out.append(f"- Handshake: {'completed' if p['handshake_ok'] else 'failed'}"
                       + (f", {p['protocol']}, group {p['group']}" if p["handshake_ok"] else ""))
        if app_is_client and p["app_exit"] is not None:
            out.append(f"- Application exit code: {p['app_exit']}")
        if p["errors"]:
            out += ["", f"<details><summary>{peer_kind} errors</summary>", ""]
            out += code_block(p["errors"][:10])
            out += ["</details>"]
        if app_is_client and p["app_output"]:
            out += ["", "<details><summary>Application output</summary>", ""]
            out += code_block(p["app_output"].splitlines()[-15:])
            out += ["</details>"]
        out.append("")

    if problems and result.get("config_hints"):
        out += ["### Where to look", "",
                "Lines that look like key exchange configuration (found by a text search, so "
                "this list may be incomplete or include unrelated lines):", ""]
        out += code_block(result["config_hints"])
        out += [""]
    if problems:
        import autofix  # imported here: it imports this module
        out += autofix.render(result.get("fixes"))

    out += _handshake_size_section(result["checks"])
    env = result["environment"]
    labels = {"reference": "Reference TLS peer", "legacy": "Legacy TLS peer",
              "openssh-10": "SSH client", "openssh-9.6": "SSH client",
              "openssh-8.9": "SSH client", "kat_vectors": "Known-answer test vectors",
              "pqassay": "pqassay version", "controls": "Known-answer controls",
              "server_app_openssl": "System OpenSSL in the application image (server)",
              "client_app_openssl": "System OpenSSL in the application image (client)"}
    out += ["<details><summary>How this was tested</summary>", ""]
    for key, value in env.items():
        if key == "peers":
            out.append(f"- Peer matrix: {', '.join(sorted(set(value.values())))}")
        elif key == "ssh_peers":
            out.append(f"- SSH peer matrix: {', '.join(sorted(set(value.values())))}")
        elif key == "reference_images":
            out.append("- Reference images: " + ", ".join(
                f"{name} `{source}`" for name, source in sorted(value.items())))
        else:
            out.append(f"- {labels.get(key, key)}: {value}")
    out += [
        (f"- The checks connected to the live endpoint {result['endpoint']} from the "
         "machine running pqassay. No malformed handshakes were sent, so the "
         "invalid-key-share check is left out." if result.get("endpoint") else
         "- The application ran in a container on an internal Docker network with no "
         "outside network access and no secrets."),
        "- The downgrade checks look at which key exchange honest peers end up with. "
        "They do not simulate an active attacker on the network.",
        "- Certificates: the chain the server sends to a client without ML-DSA is "
        "checked (expiry, weak keys and signatures, ECDSA P-256 CA keys), unless it is a "
        "single self-signed certificate. For ML-DSA, only the server's handshake "
        "signature is checked; ML-DSA certificate chains and client certificates are "
        "not validated.",
    ]
    if "kat_vectors" not in env:
        out.append("- Known-answer tests of ML-KEM and X25519 run only when pqassay.yml "
                   "has a `kat:` harness.")
    out += ["", "</details>", ""]
    out += _reproduce_section(result)
    return "\n".join(out) + "\n"


def run_base_checks(args: argparse.Namespace, run_tag: str) -> dict:
    """Run the same checks on the base checkout. Never raises: a base branch
    that cannot be checked only disables the comparison."""
    log("running the checks on the base branch for comparison")
    try:
        base_cfg = load_config(args.config)
        return run_checks(base_cfg, args.ref_image, args.legacy_image,
                          app_image_tags("base", run_tag),
                          build=True, allow_pull=not args.no_pull,
                          ssh_images=ssh_peer_images(args.ssh_image_prefix),
                          build_contexts=dict(args.build_contexts))
    except (ConfigError, InfraError) as exc:
        log(f"base branch checks could not run: {str(exc).splitlines()[0]}")
        return {"overall": "error", "error": str(exc)}


def image_digest(ref: str) -> str | None:
    """The registry digest (sha256:...) of an image tag, without pulling it.
    For multi-platform images this is the digest of the index, the value a
    Dockerfile pins. None if the registry cannot be asked.

    The digest is computed from the manifest's exact bytes, as the registry
    does (a digest is the SHA-256 of the manifest), so nothing depends on
    the wording of a CLI's output. `imagetools inspect --raw` fetches only
    the top manifest, which keeps within registry rate limits.
    """
    try:
        proc = subprocess.run(["docker", "buildx", "imagetools", "inspect", "--raw", ref],
                              capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    try:
        manifest = json.loads(proc.stdout)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 2:
        return None
    return "sha256:" + hashlib.sha256(proc.stdout).hexdigest()


CARGO_LOCK_TIMEOUT_S = 300


def cargo_lock(pending: dict, edits: list[tuple[int, str]]) -> list[str] | None:
    """The Cargo.lock of a crate after the given Cargo.toml line edits
    (cargo_bump.py), or None. cargo updates the lock file minimally when it
    reads the changed manifest; `cargo metadata` does that and resolves
    dependencies without running any build script or other project code.
    It runs in the Rust image of the application's own Dockerfile, as the
    calling user, on a copy of the crate."""
    crate = Path(pending["dir"])
    with tempfile.TemporaryDirectory(prefix="pqassay-cargo-") as tmp:
        work = Path(tmp) / "crate"
        try:
            shutil.copytree(crate, work, symlinks=True,
                            ignore=shutil.ignore_patterns("target", ".git"))
            manifest = work / "Cargo.toml"
            lines = manifest.read_text(encoding="utf-8").splitlines()
            for line_no, new in edits:
                lines[line_no - 1] = new
            manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except (OSError, UnicodeDecodeError, IndexError, shutil.Error) as exc:
            log(f"fix: could not prepare the crate for cargo: {exc}")
            return None
        for image in pending.get("images", []):
            cmd = ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
                   "-e", "CARGO_HOME=/tmp/cargo-home", "-v", f"{work}:/crate", "-w", "/crate",
                   "--entrypoint", "cargo", image,
                   "metadata", "--format-version", "1", "--manifest-path", "/crate/Cargo.toml"]
            try:
                proc = subprocess.run(cmd, capture_output=True, timeout=CARGO_LOCK_TIMEOUT_S)
            except (OSError, subprocess.TimeoutExpired) as exc:
                log(f"fix: cargo in {image} did not finish: {exc}")
                continue
            if proc.returncode != 0:
                last = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
                log(f"fix: cargo in {image} failed: {last[0][:300]}")
                continue
            try:
                return (work / "Cargo.lock").read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError):
                return None
    return None


def build_context_arg(value: str) -> tuple[str, Path]:
    """--build-context NAME=DIR: (NAME, absolute DIR)."""
    name, sep, path = value.partition("=")
    if not sep or not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name) or not path:
        raise argparse.ArgumentTypeError(f"expected NAME=DIR, got {value!r}")
    directory = Path(path).resolve()
    if not directory.is_dir():
        raise argparse.ArgumentTypeError(f"{path} is not a directory")
    return name, directory


# Every image run_checks may build for the application, by role.
APP_IMAGE_ROLES = ("server", "client", "ssh-server", "ssh-client", "kat", "upstream")


def app_image_tags(prefix: str, run_tag: str) -> dict[str, str]:
    """Image tags for a separate build of the application (the base branch
    of compare-base, or a proposed fix), one per role in APP_IMAGE_ROLES."""
    return {role: f"pqassay/app-under-test:{prefix}-{role}-{run_tag}"
            for role in APP_IMAGE_ROLES}


def suggest_fixes(args: argparse.Namespace, cfg: Config, result: dict, run_tag: str,
                  started: float, head_run_s: float) -> dict:
    """Propose and verify a configuration fix (autofix.py). Never raises
    ConfigError or InfraError: a fix that cannot be verified is reported as such.

    The changed application is always built, also with --no-build (which
    only means the images of the unchanged application already exist); the
    reference images are the ones this run already used."""
    import autofix  # imported here: it imports this module
    log("looking for a verified configuration fix")

    def run_fixed(fixed_cfg: Config, suffix: str) -> dict:
        return run_checks(fixed_cfg, args.ref_image, args.legacy_image,
                          app_image_tags(suffix, run_tag), build=True,
                          allow_pull=not args.no_pull,
                          ssh_images=ssh_peer_images(args.ssh_image_prefix),
                          ensure_peers=False, build_contexts=dict(args.build_contexts))

    def time_left() -> float | None:
        if not args.timeout_minutes:
            return None
        return args.timeout_minutes * 60 - (time.monotonic() - started)

    import dep_bump
    fixes = autofix.propose(cfg, result, run_fixed, time_left, head_run_s,
                            resolve_digest=image_digest, resolve_pypi=dep_bump.newest_release,
                            resolve_cargo_lock=cargo_lock)
    log(f"fix: {fixes['status']}")
    return fixes


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="pqassay.yml", type=Path,
                    help="path to pqassay.yml (default: ./pqassay.yml)")
    ap.add_argument("--endpoint", default=None, metavar="HOST[:PORT]",
                    help="monitor mode: check a live TLS server (port 443 by default) "
                         "instead of building an application; --config is not read")
    ap.add_argument("--source", type=Path, default=None,
                    help="secure mode: directory with a checkout of the code under test; "
                         "the config file is read from the current (trusted) checkout")
    ap.add_argument("--compare-base", action="store_true",
                    help="with --source: also run the checks on the base checkout (the "
                         "current directory) and report what the pull request changed")
    ap.add_argument("--json-out", type=Path, help="write the JSON result here")
    ap.add_argument("--markdown-out", type=Path, help="write the Markdown report here")
    ap.add_argument("--cbom-out", type=Path,
                    help="write a CycloneDX 1.7 CBOM of the cryptography observed here")
    ap.add_argument("--sarif-out", type=Path,
                    help="write a SARIF 2.1.0 log of failed and warned checks here, "
                         "for GitHub code scanning")
    ap.add_argument("--evidence-out", type=Path,
                    help="write an evidence pack for auditors into this directory "
                         "(evidence.md, result, report, CBOM, run metadata, SHA256SUMS)")
    ap.add_argument("--compliance", default="",
                    help="with --evidence-out: add a compliance report mapping the checks to "
                         "these frameworks (comma-separated: cnsa2, omb, nist, ietf, eu, uk, "
                         "or all)")
    ap.add_argument("--compliance-pdf", action="store_true",
                    help="also print the compliance report to PDF (needs Chrome or Chromium)")
    ap.add_argument("--ref-image", default="pqassay/reference:openssl-3.5")
    ap.add_argument("--legacy-image", default="pqassay/legacy:openssl-3.0")
    ap.add_argument("--app-image", default=None,
                    help="tag for the server-role application image (or the only role)")
    ap.add_argument("--client-app-image", default=None,
                    help="tag for the client-role application image when both roles are set")
    ap.add_argument("--ssh-app-image", default=None,
                    help="tag for the ssh-server application image when other roles are set")
    ap.add_argument("--ssh-client-app-image", default=None,
                    help="tag for the ssh-client application image when other roles are set")
    ap.add_argument("--kat-app-image", default=None,
                    help="tag for the KAT harness image when other roles are set")
    ap.add_argument("--upstream-app-image", default=None,
                    help="tag for the image of the application behind the proxy "
                         "(pqassay.yml upstream:)")
    ap.add_argument("--ssh-image-prefix", default="pqassay/ssh",
                    help="local tag prefix of the SSH reference clients (<prefix>:openssh-10)")
    ap.add_argument("--no-build", action="store_true",
                    help="use existing images instead of building them")
    ap.add_argument("--no-pull", action="store_true",
                    help="always build the reference images instead of pulling prebuilt ones")
    ap.add_argument("--build-context", action="append", default=[], metavar="NAME=DIR",
                    type=build_context_arg, dest="build_contexts",
                    help="a named build context for every application build, including "
                         "the builds that verify a fix (docker build --build-context); "
                         "repeatable")
    ap.add_argument("--print-reference-tags", action="store_true",
                    help="print the registry tags of the reference images and exit")
    ap.add_argument("--suggest-fixes", action="store_true",
                    help="when checks fail, look for a key exchange setting to change, verify "
                         "the change by rebuilding and re-running every check, and put the "
                         "verified patch in the report (see checks/autofix.py)")
    ap.add_argument("--timeout-minutes", type=float, default=0,
                    help="stop with an error report if the whole run takes longer "
                         "(default: no limit; every single step is bounded anyway)")
    args = ap.parse_args(argv)
    args.compliance_frameworks = []
    if args.compliance.strip():
        import compliance  # checks/ is on sys.path when run as a script
        if not args.evidence_out:
            ap.error("--compliance needs --evidence-out: the report is part of the evidence pack")
        try:
            args.compliance_frameworks = compliance.resolve_frameworks(
                args.compliance, compliance.load_mapping())
        except compliance.MappingError as exc:
            args.compliance_error = str(exc)

    if args.print_reference_tags:
        # "<build directory> <registry tag> [<target>]", one image per line.
        try:
            for name, image in REFERENCE_IMAGES.items():
                print(" ".join(filter(None, [image.directory, reference_image_tag(name),
                                             image.target])))
        except BrokenPipeError:  # e.g. piped into head
            sys.stderr.close()
        return 0
    if args.no_build and not args.app_image:
        ap.error("--no-build requires --app-image")
    if args.compare_base and (args.source is None or args.no_build):
        ap.error("--compare-base requires --source and cannot be used with --no-build")
    if args.timeout_minutes < 0:
        ap.error("--timeout-minutes must not be negative")
    run_tag = uuid.uuid4().hex[:12]
    started = time.monotonic()
    deadline = None
    if args.timeout_minutes:
        deadline = threading.Timer(args.timeout_minutes * 60, _deadline_reached, (args,))
        deadline.daemon = True
        deadline.start()
    try:
        if getattr(args, "compliance_error", None):
            raise ConfigError(args.compliance_error)
        if args.endpoint:
            if args.source or args.compare_base:
                raise ConfigError("--endpoint cannot be combined with --source or --compare-base")
            cfg = Config(server=None, client=None, endpoint=parse_endpoint(args.endpoint))
        else:
            cfg = load_config(args.config, args.source)
            if args.compare_base and any(
                    r is not None and r.image is not None
                    for r in (cfg.server, cfg.client, cfg.ssh_server, cfg.ssh_client, cfg.kat)):
                raise ConfigError("compare-base builds the base revision, which a prebuilt "
                                  "'image' cannot stand for; use dockerfile/context, or turn "
                                  "compare-base off")
        server_image = args.app_image or f"pqassay/app-under-test:server-{run_tag}"
        client_image = (args.client_app_image
                        or (args.app_image if cfg.server is None else None)
                        or f"pqassay/app-under-test:client-{run_tag}")
        ssh_image = (args.ssh_app_image
                     or (args.app_image if cfg.server is None and cfg.client is None else None)
                     or f"pqassay/app-under-test:ssh-server-{run_tag}")
        if args.no_build and cfg.server and cfg.client and not args.client_app_image:
            raise ConfigError("--no-build with both roles requires --client-app-image")
        only_ssh_client = not (cfg.server or cfg.client or cfg.ssh_server)
        ssh_client_image = (args.ssh_client_app_image
                            or (args.app_image if only_ssh_client else None)
                            or f"pqassay/app-under-test:ssh-client-{run_tag}")
        if (args.no_build and cfg.ssh_server and (cfg.server or cfg.client)
                and not args.ssh_app_image):
            raise ConfigError("--no-build with ssh-server and a TLS role requires "
                              "--ssh-app-image")
        if args.no_build and cfg.ssh_client and not only_ssh_client \
                and not args.ssh_client_app_image:
            raise ConfigError("--no-build with ssh-client and another role requires "
                              "--ssh-client-app-image")
        only_kat = not (cfg.server or cfg.client or cfg.ssh_server or cfg.ssh_client)
        kat_image = (args.kat_app_image or (args.app_image if only_kat else None)
                     or f"pqassay/app-under-test:kat-{run_tag}")
        if args.no_build and cfg.kat and not only_kat and not args.kat_app_image:
            raise ConfigError("--no-build with kat and another role requires --kat-app-image")
        upstream_image = (args.upstream_app_image
                          or f"pqassay/app-under-test:upstream-{run_tag}")
        if args.no_build and cfg.upstream and not args.upstream_app_image:
            raise ConfigError("--no-build with an upstream: section requires "
                              "--upstream-app-image")
        check_docker()
        result = run_checks(cfg, args.ref_image, args.legacy_image,
                            {"server": server_image, "client": client_image,
                             "ssh-server": ssh_image, "ssh-client": ssh_client_image,
                             "kat": kat_image, "upstream": upstream_image},
                            build=not args.no_build, allow_pull=not args.no_pull,
                            ssh_images=ssh_peer_images(args.ssh_image_prefix),
                            build_contexts=dict(args.build_contexts))
        head_run_s = time.monotonic() - started
        code = 0 if result["overall"] == "pass" else 1
        if args.compare_base:
            result["comparison"] = compare_results(
                result, run_base_checks(args, run_tag))
        # A live endpoint (monitor mode) has no source to change.
        if args.suggest_fixes and code == 1 and cfg.endpoint is None:
            result["fixes"] = suggest_fixes(args, cfg, result, run_tag, started, head_run_s)
    except (ConfigError, InfraError) as exc:
        kind = ("configuration error" if isinstance(exc, ConfigError)
                else getattr(exc, "kind", "error"))
        result = {"schema_version": RESULT_SCHEMA_VERSION, "tool": "pqassay",
                  "overall": "error",
                  "scope": "",
                  "error": f"{kind}: {exc}", "checks": []}
        code = 2
        if args.endpoint:
            try:
                result["endpoint"] = parse_endpoint(args.endpoint).address
            except ConfigError:
                pass

    with _OUTPUT_LOCK:
        if deadline is not None:
            deadline.cancel()
        write_outputs(args, result)
    return code


# Held while the outputs are written, so a run that finishes just as its
# deadline passes writes exactly one report.
_OUTPUT_LOCK = threading.Lock()


def write_outputs(args: argparse.Namespace, result: dict) -> None:
    result["reproduce"] = reproduce_command(args.config, getattr(args, "endpoint", None))
    markdown = render_markdown(result)
    if args.json_out:
        args.json_out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.markdown_out:
        args.markdown_out.write_text(markdown, encoding="utf-8")
    cbom_doc = None
    if args.cbom_out or args.evidence_out:
        import cbom  # checks/ is on sys.path when run as a script
        application = os.environ.get("GITHUB_REPOSITORY") or \
            args.config.resolve().parent.name
        cbom_doc = cbom.build_cbom(result, application)
    if args.cbom_out:
        args.cbom_out.write_text(json.dumps(cbom_doc, indent=2) + "\n", encoding="utf-8")
    if args.sarif_out:
        import sarif
        args.sarif_out.write_text(json.dumps(sarif.build_sarif(
            result, args.config.as_posix(), TOOL_VERSION), indent=2) + "\n", encoding="utf-8")
    if args.evidence_out:
        import evidence
        env = dict(os.environ)
        # The action passes github.action_repository/action_ref, which are
        # empty inside composite actions (see action_identity).
        repo, ref = action_identity()
        if repo and not (env.get("PQASSAY_TOOL_REPOSITORY") and env.get("PQASSAY_TOOL_REF")):
            env["PQASSAY_TOOL_REPOSITORY"], env["PQASSAY_TOOL_REF"] = repo, ref
        evidence.write_pack(args.evidence_out, result, markdown, cbom_doc, env,
                            compliance_frameworks=getattr(args, "compliance_frameworks", None),
                            compliance_pdf=getattr(args, "compliance_pdf", False))
    sys.stdout.write(markdown)
    sys.stdout.flush()
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(markdown)


def _deadline_reached(args: argparse.Namespace) -> None:
    """Timer thread: the whole run took longer than --timeout-minutes.

    Writes an error report, removes the containers and networks this run
    started and ends the process with exit code 2 (error), without waiting
    for the docker commands still in flight.
    """
    if not _OUTPUT_LOCK.acquire(blocking=False):
        return  # the run finished and is writing its own report
    log(f"the run exceeded --timeout-minutes {args.timeout_minutes:g}; stopping")
    remove_live_resources()
    result = {"schema_version": RESULT_SCHEMA_VERSION, "tool": "pqassay",
              "overall": "error", "scope": "", "checks": [],
              "error": (f"error: the run did not finish within {args.timeout_minutes:g} "
                        "minutes (timeout-minutes) and was stopped. This usually means a "
                        "slow image build or a hanging application; the log above shows "
                        "the last step that ran.")}
    try:
        write_outputs(args, result)
    finally:
        os._exit(2)


if __name__ == "__main__":
    sys.exit(main())
