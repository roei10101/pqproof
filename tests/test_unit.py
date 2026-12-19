"""Unit tests for checks/pqassay.py that do not need Docker.

Run with: python3 -m unittest discover -s tests
"""

import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import pqassay  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def probe_from_fixture(name, peer="reference", args=()):
    p = pqassay.Probe(peer=peer, peer_args=list(args))
    pqassay.parse_s_client((FIXTURES / name).read_text(), p)
    return p


class ParseSClientTest(unittest.TestCase):
    def test_hybrid_handshake(self):
        p = probe_from_fixture("s_client-3.5-hybrid-ok.txt")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.protocol, "TLSv1.3")
        self.assertEqual(p.group, "X25519MLKEM768")

    def test_classical_handshake_on_3_5(self):
        p = probe_from_fixture("s_client-3.5-classic-ok.txt")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "X25519")

    def test_classical_handshake_on_3_0(self):
        p = probe_from_fixture("s_client-3.0-classic-ok.txt", peer="legacy")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.protocol, "TLSv1.3")
        self.assertEqual(p.group, "X25519")

    def test_nist_curve_on_3_0_and_3_5(self):
        # For NIST curves s_client prints "ECDH, prime256v1, 256 bits" and
        # 3.5 prints no "Negotiated TLS1.3 group" line.
        for name, peer in (("s_client-3.0-p256-ok.txt", "legacy"),
                           ("s_client-3.5-p256-ok.txt", "reference")):
            p = probe_from_fixture(name, peer=peer)
            self.assertTrue(p.handshake_ok, name)
            self.assertEqual(p.group, "prime256v1", name)
            self.assertIn(p.group, pqassay.CLASSICAL_GROUPS)

    def test_failed_handshake_is_not_success(self):
        # s_client still prints "Protocol: TLSv1.3" here; it must not count.
        p = probe_from_fixture("s_client-3.0-handshake-failure.txt", peer="legacy")
        self.assertFalse(p.handshake_ok)
        self.assertIsNone(p.group)
        self.assertTrue(any("handshake failure" in e for e in p.errors))

    def test_empty_output_is_failure(self):
        p = pqassay.Probe(peer="reference", peer_args=[])
        pqassay.parse_s_client("", p)
        self.assertFalse(p.handshake_ok)


class MldsaCertificateTest(unittest.TestCase):
    def test_signature_is_parsed(self):
        p = pqassay.Probe(peer="reference", peer_args=[])
        pqassay.parse_s_client((FIXTURES / "s_client-3.5-mldsa65.txt").read_text(), p)
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.signature, "mldsa65")

    def test_cert_fallback(self):
        classical = ok_probe("X25519MLKEM768")
        classical.signature = "ecdsa_secp256r1_sha256"
        check = pqassay.check_cert_fallback(classical, "mldsa65")
        self.assertEqual(check.status, "pass")
        self.assertIn("ecdsa_secp256r1_sha256", check.summary)
        missing = pqassay.check_cert_fallback(failed_probe(), "mldsa65")
        self.assertEqual(missing.status, "fail")
        self.assertIn("two ssl_certificate", missing.details)
        impossible = ok_probe("X25519MLKEM768")
        impossible.signature = "mldsa65"
        self.assertEqual(pqassay.check_cert_fallback(impossible, "mldsa65").status, "fail")

    def test_failed_handshakes_point_at_an_mldsa_only_certificate(self):
        def result(check_id, status, ok):
            return pqassay.CheckResult(check_id, "t", status, "s", "d", {"handshake_ok": ok})
        checks = [result("server.fallback", "fail", False),
                  result("server.peer.go-default", "fail", False),
                  result("server.peer.rustls-default", "pass", True),
                  result("server.downgrade", "fail", True)]
        pqassay._blame_mldsa_only_certificate(checks)
        self.assertIn("only an ML-DSA certificate", checks[0].details)
        self.assertIn("only an ML-DSA certificate", checks[1].details)
        self.assertEqual(checks[2].details, "d")
        self.assertEqual(checks[3].details, "d")


class ParseServerTraceTest(unittest.TestCase):
    def parse(self, name):
        return pqassay.parse_server_trace((FIXTURES / name).read_text())

    def test_hybrid_after_hello_retry_request_is_one_handshake(self):
        self.assertEqual(self.parse("s_server-3.5-hybrid-after-hrr.txt"),
                         [{"group": "X25519MLKEM768", "tls13": True, "completed": True,
                           "offered": ["X25519", "X25519MLKEM768"],
                           # From the server's CertificateVerify.
                           "signature": "ecdsa_secp256r1_sha256",
                           "hello_retry_request": True}])

    def test_hello_retry_request_reaches_the_client_probe(self):
        p = pqassay.Probe(peer="reference", peer_args=[], role="client")
        pqassay.fill_client_probe(
            p, (FIXTURES / "s_server-3.5-hybrid-after-hrr.txt").read_text(), 0, "")
        self.assertTrue(p.hello_retry_request)
        p = pqassay.Probe(peer="legacy", peer_args=[], role="client")
        pqassay.fill_client_probe(
            p, (FIXTURES / "s_server-3.0-classic-ok.txt").read_text(), 0, "")
        self.assertFalse(p.hello_retry_request)

    def test_classical_on_3_0(self):
        self.assertEqual(self.parse("s_server-3.0-classic-ok.txt"),
                         [{"group": "X25519", "tls13": True, "completed": True,
                           # OpenSSL 3.0 prints X25519MLKEM768 as "UNKNOWN (4588)".
                           "offered": ["X25519MLKEM768", "X25519", "secp256r1", "X448",
                                       "secp384r1", "secp521r1", "ffdhe2048", "ffdhe3072"],
                           "signature": "ecdsa_secp256r1_sha256"}])

    def test_p384_on_3_0_is_a_known_classical_group(self):
        # A rustls client against the OpenSSL 3.0 fallback server: the trace
        # names the group "secp384r1 (P-384)", which must not be reported as
        # an unrecognised group.
        handshakes = self.parse("s_server-3.0-rustls-p384.txt")
        self.assertEqual(handshakes[0]["group"], "secp384r1")
        self.assertIn(handshakes[0]["group"], pqassay.CLASSICAL_GROUPS)

    def test_tls12_reports_version_and_named_curve(self):
        # s_client -tls1_2 -groups P-256 against the 3.5 reference server: the
        # group is in the ServerKeyExchange, not in a key_share.
        self.assertEqual(self.parse("s_server-3.5-tls12-p256.txt"),
                         [{"group": "secp256r1", "tls13": False, "completed": True,
                           "offered": ["secp256r1"], "version": "TLSv1.2"}])
        p = pqassay.Probe(peer="legacy", peer_args=[], role="client")
        pqassay.fill_client_probe(
            p, (FIXTURES / "s_server-3.5-tls12-p256.txt").read_text(), 0, "")
        self.assertEqual((p.protocol, p.group), ("TLSv1.2", "secp256r1"))
        check = pqassay.check_client_fallback(p)
        self.assertEqual(check.status, "warn")
        self.assertEqual(check.summary, "Connected, but with TLSv1.2 (secp256r1).")

    def test_no_shared_group(self):
        self.assertEqual(self.parse("s_server-3.0-no-shared-group.txt"),
                         [{"group": None, "tls13": False, "completed": False,
                           "offered": ["X25519MLKEM768"]}])

    def test_client_offering_a_nist_curve_hybrid_is_explained(self):
        # A real OpenSSL 3.5 client with -groups SecP256r1MLKEM768:X25519:P-256
        # against the interop server, which accepts only X25519MLKEM768.
        p = pqassay.Probe(peer="reference", peer_args=[], role="client")
        pqassay.fill_client_probe(
            p, (FIXTURES / "s_server-3.5-nist-hybrid-client.txt").read_text(), 1, "")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.offered_groups, ["SecP256r1MLKEM768", "X25519", "secp256r1"])
        check = pqassay.check_client_interop(p)
        self.assertEqual(check.status, "fail")
        self.assertIn("offered: SecP256r1MLKEM768, X25519, secp256r1", check.details)
        self.assertIn("The client does offer SecP256r1MLKEM768", check.details)
        self.assertIn("only Go accepts it by default", check.details)
        self.assertIn('"X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256"', check.details)

    def test_client_downgrade_names_a_missing_hybrid_group(self):
        p = pqassay.Probe(peer="reference", peer_args=[], role="client", handshake_ok=True,
                           protocol="TLSv1.3", group="X25519", app_exit=0,
                           offered_groups=["SecP256r1MLKEM768", "X25519", "secp256r1"])
        check = pqassay.check_client_downgrade(p)
        self.assertEqual(check.status, "fail")
        self.assertIn("does not offer X25519MLKEM768", check.summary)
        p.offered_groups = ["X25519", "X25519MLKEM768"]
        self.assertIn("both sides support", pqassay.check_client_downgrade(p).summary)
        self.assertIn("lists a classical group before",
                      pqassay.check_client_downgrade(p).details)

    def test_client_downgrade_names_a_classical_key_share(self):
        # Hybrid first in supported_groups, classical result without a
        # HelloRetryRequest: the first ClientHello had only a classical share.
        p = pqassay.Probe(peer="reference", peer_args=[], role="client", handshake_ok=True,
                           protocol="TLSv1.3", group="X25519", app_exit=0,
                           offered_groups=["X25519MLKEM768", "X25519", "secp256r1"])
        check = pqassay.check_client_downgrade(p)
        self.assertEqual(check.status, "fail")
        self.assertIn("key share only for a classical group", check.details)
        self.assertNotIn("lists a classical group before", check.details)

    def test_exit_code_alone_is_not_trusted(self):
        p = pqassay.Probe(peer="legacy", peer_args=[], role="client")
        pqassay.fill_client_probe(
            p, (FIXTURES / "s_server-3.0-no-shared-group.txt").read_text(), 0, "")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(pqassay.check_client_fallback(p).status, "fail")


def ok_probe(group, protocol="TLSv1.3", peer="reference", role="server", app_exit=None,
             other_groups=()):
    return pqassay.Probe(peer=peer, peer_args=[], role=role, handshake_ok=True,
                         protocol=protocol, group=group, cipher="TLS_AES_256_GCM_SHA384",
                         app_exit=app_exit, other_groups=list(other_groups))


def failed_probe(peer="reference", role="server", app_exit=None):
    return pqassay.Probe(peer=peer, peer_args=[], role=role, app_exit=app_exit)


class CheckLogicTest(unittest.TestCase):
    def test_interop(self):
        self.assertEqual(pqassay.check_interop(ok_probe("X25519MLKEM768")).status, "pass")
        self.assertEqual(pqassay.check_interop(failed_probe()).status, "fail")
        self.assertEqual(pqassay.check_interop(ok_probe("X25519")).status, "fail")
        self.assertEqual(pqassay.check_interop(ok_probe("MLKEM768")).status, "fail")
        self.assertEqual(pqassay.check_interop(ok_probe("X25519MLKEM768", "TLSv1.2")).status, "fail")

    def test_interop_names_the_other_pq_groups_the_server_accepts(self):
        probe = failed_probe()
        probe.accepted_pq_groups = ["SecP256r1MLKEM768"]
        check = pqassay.check_interop(probe)
        self.assertEqual(check.status, "fail")
        self.assertIn("does accept SecP256r1MLKEM768", check.details)
        self.assertIn('"X25519MLKEM768:SecP256r1MLKEM768 / X25519:P-256"', check.details)
        self.assertNotIn("pure ML-KEM without", check.details)

        probe.accepted_pq_groups = ["MLKEM768", "MLKEM1024"]
        details = pqassay.check_interop(probe).details
        self.assertIn("accepts MLKEM768 and MLKEM1024: pure ML-KEM", details)
        self.assertNotIn("NIST curve", details)

        probe.accepted_pq_groups = []
        details = pqassay.check_interop(probe).details
        self.assertIn("does not accept any other post-quantum group", details)
        self.assertIn("SecP384r1MLKEM1024", details)

    def test_checks_after_a_failed_interop_name_the_real_cause(self):
        downgrade = pqassay.check_downgrade(ok_probe("X25519"), server_has_hybrid=False)
        self.assertEqual(downgrade.status, "fail")
        self.assertIn("does not accept X25519MLKEM768", downgrade.summary)
        self.assertNotIn("both sides", downgrade.summary)
        keyshare = pqassay.check_keyshare_preference(ok_probe("X25519"), server_has_hybrid=False)
        self.assertEqual(keyshare.status, "warn")
        self.assertIn("does not accept X25519MLKEM768 at all", keyshare.summary)

    def test_fallback(self):
        self.assertEqual(pqassay.check_fallback(ok_probe("X25519", peer="legacy")).status, "pass")
        self.assertEqual(pqassay.check_fallback(ok_probe("secp256r1", peer="legacy")).status, "pass")
        self.assertEqual(pqassay.check_fallback(failed_probe("legacy")).status, "fail")
        self.assertEqual(pqassay.check_fallback(ok_probe("X25519", "TLSv1.2", "legacy")).status, "warn")
        self.assertEqual(pqassay.check_fallback(ok_probe("weird", peer="legacy")).status, "warn")

    def test_downgrade(self):
        self.assertEqual(pqassay.check_downgrade(ok_probe("X25519MLKEM768")).status, "pass")
        self.assertEqual(pqassay.check_downgrade(ok_probe("X25519")).status, "fail")
        self.assertEqual(pqassay.check_downgrade(ok_probe(None)).status, "fail")
        self.assertEqual(pqassay.check_downgrade(failed_probe()).status, "fail")

    def test_keyshare_preference_warns_by_default(self):
        self.assertEqual(pqassay.check_keyshare_preference(ok_probe("X25519MLKEM768")).status, "pass")
        self.assertEqual(pqassay.check_keyshare_preference(ok_probe("X25519")).status, "warn")
        self.assertEqual(pqassay.check_keyshare_preference(failed_probe()).status, "warn")

    def test_keyshare_preference_fails_in_strict_mode(self):
        check = pqassay.check_keyshare_preference
        self.assertEqual(check(ok_probe("X25519MLKEM768"), strict=True).status, "pass")
        self.assertEqual(check(ok_probe("X25519"), strict=True).status, "fail")
        self.assertEqual(check(failed_probe(), strict=True).status, "fail")


class ClientCheckLogicTest(unittest.TestCase):
    def test_interop(self):
        check = pqassay.check_client_interop
        self.assertEqual(check(ok_probe("X25519MLKEM768", role="client", app_exit=0)).status, "pass")
        self.assertEqual(check(failed_probe(role="client", app_exit=1)).status, "fail")
        self.assertEqual(check(ok_probe("X25519MLKEM768", "TLSv1.2 or older", role="client",
                                        app_exit=0)).status, "fail")

    def test_no_clienthello_is_not_blamed_on_the_group_list(self):
        # The server saw no ClientHello: the check cannot know which groups
        # the application offers, so it must not say it lacks the hybrid one.
        for app_exit, ended in ((pqassay.APP_TIMED_OUT, "was stopped after"),
                                (1, "exited with code 1")):
            p = pqassay.Probe(peer="reference", peer_args=["-groups", "X25519MLKEM768"],
                              role="client")
            pqassay.fill_client_probe(p, "ACCEPT\n", app_exit, "cannot connect")
            self.assertEqual(p.client_hellos, 0)
            for check in (pqassay.check_client_interop, pqassay.check_client_fallback,
                          pqassay.check_client_downgrade):
                result = check(p)
                with self.subTest(check=result.id, app_exit=app_exit):
                    self.assertEqual(result.status, "fail")
                    self.assertIn("did not start a TLS handshake", result.summary)
                    self.assertIn(ended, result.details)
                    self.assertNotIn("does not offer", result.details)

    def run_app(self, wait=None, start_code=0):
        """run_client_app against a fake docker; wait is the exit code, or
        None for an application that does not exit in time."""
        import subprocess
        from unittest import mock
        calls = []

        def fake_docker(*args, **kwargs):
            calls.append((args, kwargs.get("timeout")))
            if args[0] == "start":
                return subprocess.CompletedProcess(args, start_code, "", "no such file")
            if args[0] == "wait":
                if wait is None:
                    raise pqassay.DockerTimeout("docker command timed out")
                return subprocess.CompletedProcess(args, 0, f"{wait}\n", "")
            if args[0] == "logs":
                return subprocess.CompletedProcess(args, 0, "connecting...\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")
        with mock.patch.object(pqassay, "docker", fake_docker):
            exit_code, output = pqassay.run_client_app("net", "app", Path("/ca"))
        return exit_code, output, calls

    def test_application_timeout_counts_from_its_start(self):
        exit_code, output, calls = self.run_app(wait=None)
        self.assertEqual(exit_code, pqassay.APP_TIMED_OUT)
        self.assertIn("connecting...", output)
        self.assertRegex(output, r"did not exit within 30s \(its container took [0-9.]+s to start\)")
        commands = [args[0] for args, _ in calls]
        self.assertEqual(commands, ["create", "start", "wait", "logs", "rm"])
        timeouts = {args[0]: timeout for args, timeout in calls}
        self.assertEqual(timeouts["wait"], pqassay.PROBE_TIMEOUT_S)
        self.assertEqual(timeouts["start"], pqassay.APP_START_TIMEOUT_S)
        name = calls[0][0][calls[0][0].index("--name") + 1]
        self.assertEqual(calls[-1][0], ("rm", "--force", name))

    def test_application_exit_code_and_output(self):
        exit_code, output, calls = self.run_app(wait=3)
        self.assertEqual((exit_code, output), (3, "connecting...\n"))
        self.assertEqual(calls[-1][0][:2], ("rm", "--force"))

    def test_container_that_cannot_start_is_reported_and_removed(self):
        exit_code, output, calls = self.run_app(start_code=127)
        self.assertEqual((exit_code, output), (127, "no such file"))
        self.assertEqual([args[0] for args, _ in calls], ["create", "start", "rm"])

    def test_exit_code_must_match_handshake(self):
        check = pqassay.check_client_interop
        # Handshake completed but the app says it failed.
        self.assertEqual(check(ok_probe("X25519MLKEM768", role="client", app_exit=1)).status, "fail")
        # App says success but no handshake completed.
        self.assertEqual(check(failed_probe(role="client", app_exit=0)).status, "fail")

    def test_fallback(self):
        check = pqassay.check_client_fallback
        self.assertEqual(check(ok_probe("X25519", peer="legacy", role="client", app_exit=0)).status, "pass")
        self.assertEqual(check(failed_probe("legacy", role="client", app_exit=1)).status, "fail")
        self.assertEqual(check(ok_probe("X25519", "TLSv1.2 or older", "legacy", "client", 0)).status, "warn")

    def test_downgrade(self):
        check = pqassay.check_client_downgrade
        self.assertEqual(check(ok_probe("X25519MLKEM768", role="client", app_exit=0)).status, "pass")
        self.assertEqual(check(ok_probe("X25519", role="client", app_exit=0)).status, "fail")
        # A later reconnection with a classical group is also a downgrade.
        self.assertEqual(check(ok_probe("X25519MLKEM768", role="client", app_exit=0,
                                        other_groups=["X25519"])).status, "fail")


class SecureModeConfigTest(unittest.TestCase):
    """--source: trusted config from the base checkout, code from the PR checkout."""

    def setUp(self):
        import os
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.base, self.pr = root / "base", root / "pr"
        for tree in (self.base, self.pr):
            (tree / "app").mkdir(parents=True)
            (tree / "app" / "Dockerfile").write_text(f"FROM scratch # {tree.name}\n")
        self.config = self.base / "app" / "pqassay.yml"
        self.config.write_text("version: 0\nserver:\n  port: 4433\n")
        self.old_cwd = os.getcwd()
        os.chdir(self.base)
        self.addCleanup(os.chdir, self.old_cwd)

    def test_paths_resolve_in_the_pull_request_checkout(self):
        cfg = pqassay.load_config(Path("app/pqassay.yml"), self.pr)
        self.assertEqual(cfg.server.dockerfile, (self.pr / "app" / "Dockerfile").resolve())
        self.assertEqual(cfg.source_root, self.pr.resolve())

    def test_context_escaping_the_checkout_is_rejected(self):
        self.config.write_text("version: 0\nserver:\n  port: 1\n  context: ../..\n")
        with self.assertRaises(pqassay.ConfigError):
            pqassay.load_config(Path("app/pqassay.yml"), self.pr)

    def test_symlinked_context_is_rejected(self):
        outside = Path(self.tmp.name) / "runner-files"
        outside.mkdir()
        (outside / "Dockerfile").write_text("FROM scratch\n")
        (self.pr / "app" / "ctx").symlink_to(outside)
        self.config.write_text("version: 0\nserver:\n  port: 1\n  context: ctx\n"
                               "  dockerfile: ctx/Dockerfile\n")
        with self.assertRaises(pqassay.ConfigError):
            pqassay.load_config(Path("app/pqassay.yml"), self.pr)

    def test_hints_skip_symlinks(self):
        secret = Path(self.tmp.name) / "secret.conf"
        secret.write_text("Groups = X25519\n")
        (self.pr / "app" / "leak.conf").symlink_to(secret)
        (self.pr / "app" / "real.conf").write_text("Groups = X25519MLKEM768\n")
        hints = pqassay.find_config_hints(self.pr / "app", self.pr.resolve())
        self.assertEqual(hints, ["app/real.conf:1: Groups = X25519MLKEM768"])


def probe_outputs():
    """Real tls-probe output lines captured from the Go, rustls and Java peers."""
    return (FIXTURES / "tls-probe-real-outputs.jsonl").read_text().splitlines()


def peer_probe(line, profile_id="go-default"):
    p = pqassay.Probe(peer=profile_id, peer_args=[])
    pqassay.parse_probe_json(line, p)
    return p


PROFILES = {prof.id: prof for prof in pqassay.SERVER_PEER_PROFILES}


class ParseProbeJsonTest(unittest.TestCase):
    def test_hybrid_handshake(self):
        p = peer_probe(probe_outputs()[0])
        self.assertTrue(p.handshake_ok)
        self.assertEqual((p.protocol, p.group), ("TLSv1.3", "X25519MLKEM768"))
        self.assertEqual(p.peer_version, "go1.27.5 crypto/tls")
        self.assertFalse(p.hello_retry_request)

    def test_failed_handshake_keeps_the_error(self):
        p = peer_probe(probe_outputs()[1])
        self.assertFalse(p.handshake_ok)
        self.assertIsNone(p.group)
        self.assertEqual(p.errors, ["remote error: tls: handshake failure"])

    def test_hello_retry_request(self):
        p = peer_probe(probe_outputs()[2])
        self.assertTrue(p.hello_retry_request)
        self.assertEqual(p.group, "X25519")

    def test_json_line_after_other_output(self):
        p = peer_probe("Picked up JAVA_TOOL_OPTIONS: -Dx=y\n" + probe_outputs()[3])
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "X448")

    def test_no_json_is_a_failure_not_a_crash(self):
        for output in ["", "exec format error", "{not json", "[1, 2]"]:
            p = peer_probe(output)
            self.assertFalse(p.handshake_ok)
            self.assertTrue(p.errors)

    def test_boringssl_error(self):
        p = peer_probe(probe_outputs()[5], "boringssl-classical")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.peer_version, "BoringSSL 7ed38a89a1a4")
        self.assertIn("NO_SHARED_GROUP", p.errors[0])

    def test_ok_must_be_literally_true(self):
        p = peer_probe('{"peer": "x", "ok": "yes", "group": "X25519MLKEM768"}')
        self.assertFalse(p.handshake_ok)
        self.assertIsNone(p.group)


class PeerCheckLogicTest(unittest.TestCase):
    def test_profiles_are_well_formed(self):
        self.assertEqual(len(PROFILES), len(pqassay.SERVER_PEER_PROFILES), "duplicate id")
        for prof in pqassay.SERVER_PEER_PROFILES:
            self.assertIn(prof.expects, ("hybrid", "classical"))
            self.assertIn(prof.image, pqassay.REFERENCE_IMAGES)
            self.assertNotIn(prof.image, ("reference", "legacy"))
            self.assertTrue(prof.why)
        # The matrix must contain both kinds of client.
        self.assertEqual({p.expects for p in PROFILES.values()}, {"hybrid", "classical"})

    def check(self, profile_id, line):
        return pqassay.check_peer(PROFILES[profile_id], peer_probe(line, profile_id))

    def test_hybrid_client_with_another_pq_group_warns(self):
        line = ('{"peer":"go1.27.5 crypto/tls","ok":true,"version":"TLSv1.3",'
                '"group":"SecP256r1MLKEM768","cipher":"TLS_AES_128_GCM_SHA256",'
                '"hello_retry_request":true}')
        check = self.check("go-default", line)
        self.assertEqual(check.status, "warn")
        self.assertIn("post-quantum, but not X25519MLKEM768", check.summary)

    def test_hybrid_client(self):
        out = probe_outputs()
        self.assertEqual(self.check("go-default", out[0]).status, "pass")
        self.assertEqual(self.check("go-default", out[1]).status, "fail")
        classical = self.check("rustls-default", out[2])
        self.assertEqual(classical.status, "fail")
        self.assertIn("after a HelloRetryRequest", classical.summary)
        self.assertEqual(self.check("java27-default", out[4]).status, "fail")  # TLS 1.2

    def test_classical_client(self):
        out = probe_outputs()
        self.assertEqual(self.check("java21-default", out[3]).status, "pass")
        self.assertEqual(self.check("go-classical", out[2]).status, "pass")
        locked_out = self.check("go-classical", out[1])
        self.assertEqual(locked_out.status, "fail")
        self.assertIn("OpenSSL 3.0 fallback check passes", locked_out.details)
        self.assertEqual(self.check("java21-default", out[4]).status, "warn")  # TLS 1.2
        self.assertEqual(self.check("go-classical", out[0]).status, "fail")  # PQ group: bug

    def test_check_ids(self):
        result = self.check("rustls-classical", probe_outputs()[2])
        self.assertEqual(result.id, "server.peer.rustls-classical")


CLIENT_PROFILES = {prof.id: prof for prof in pqassay.CLIENT_PEER_PROFILES}


def client_peer_probe(server_output, app_exit, profile_id="go-default"):
    p = pqassay.Probe(peer=profile_id, peer_args=[], role="client")
    pqassay.fill_client_peer_probe(p, server_output, app_exit, "app output")
    return p


class ClientPeerMatrixTest(unittest.TestCase):
    def test_profiles_are_well_formed(self):
        self.assertEqual(len(CLIENT_PROFILES), len(pqassay.CLIENT_PEER_PROFILES))
        for prof in pqassay.CLIENT_PEER_PROFILES:
            self.assertIn(prof.expects, ("hybrid", "classical"))
            self.assertIn(prof.image, pqassay.REFERENCE_IMAGES)
            self.assertTrue(prof.why)

    def test_first_completed_handshake_is_judged(self):
        out = probe_outputs()
        p = client_peer_probe("ACCEPT\n" + out[1] + "\n" + out[0] + "\n" + out[2], 0)
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "X25519MLKEM768")
        self.assertEqual(p.other_groups, ["X25519"])
        self.assertEqual(p.peer_version, "go1.27.5 crypto/tls")

    def test_no_connection(self):
        p = client_peer_probe("ACCEPT\n", 1)
        self.assertFalse(p.handshake_ok)
        self.assertIn("never received a connection", p.errors[0])

    def test_failed_handshakes_keep_the_server_errors(self):
        p = client_peer_probe("ACCEPT\n" + probe_outputs()[1], 1)
        self.assertFalse(p.handshake_ok)
        self.assertIn("remote error: tls: handshake failure", p.errors)

    def test_checks(self):
        out = probe_outputs()
        hybrid = CLIENT_PROFILES["go-default"]
        classical = CLIENT_PROFILES["go-classical"]
        ok = pqassay.check_peer(hybrid, client_peer_probe(out[0], 0))
        self.assertEqual((ok.id, ok.status), ("client.peer.go-default", "pass"))
        # Exit code 0 without a completed handshake is never trusted.
        lying = pqassay.check_peer(classical, client_peer_probe(out[1], 0, "go-classical"))
        self.assertEqual(lying.status, "fail")
        self.assertIn("exited 0", lying.summary)
        locked_out = pqassay.check_peer(classical, client_peer_probe(out[1], 1, "go-classical"))
        self.assertEqual(locked_out.status, "fail")
        self.assertIn("X25519MLKEM768:X25519:P-256", locked_out.details)  # client syntax
        downgraded = pqassay.check_peer(hybrid, client_peer_probe(out[2], 0))
        self.assertEqual(downgraded.status, "fail")


class ReferenceTagTest(unittest.TestCase):
    def test_tags_are_content_addressed(self):
        import re
        for name in pqassay.REFERENCE_IMAGES:
            tag = pqassay.reference_image_tag(name)
            self.assertRegex(tag, r"^ghcr\.io/roei10101/pqassay/[a-z0-9.-]+:[0-9a-f]{16}$")
            self.assertEqual(tag, pqassay.reference_image_tag(name))
        self.assertNotEqual(pqassay.reference_image_tag("reference"),
                            pqassay.reference_image_tag("legacy"))

    def test_targets_of_one_directory_get_distinct_names(self):
        java21 = pqassay.reference_image_tag("java21")
        java27 = pqassay.reference_image_tag("java27")
        self.assertNotEqual(java21, java27)
        # Same build directory, so the same content hash.
        self.assertEqual(java21.rsplit(":", 1)[1], java27.rsplit(":", 1)[1])


class WaitUntilReadyTest(unittest.TestCase):
    """A readiness attempt that times out means "not ready yet": the wait
    goes on until its deadline instead of aborting the run."""

    def run_with(self, outcomes, timeout_s=30):
        import subprocess
        from unittest import mock
        calls = []

        def fake_docker(*args, **kwargs):
            calls.append(args)
            if args[0] == "inspect":
                return subprocess.CompletedProcess(args, 0, "true\n", "")
            if args[0] == "rm":
                return subprocess.CompletedProcess(args, 0, "", "")
            # The last outcome repeats.
            outcome = outcomes.pop(0) if len(outcomes) > 1 else outcomes[0]
            if outcome == "timeout":
                raise pqassay.DockerTimeout("docker command timed out after 20s")
            return subprocess.CompletedProcess(args, outcome, "", "")
        with mock.patch.object(pqassay, "docker", fake_docker), \
                mock.patch.object(pqassay.time, "sleep", lambda s: None):
            pqassay.wait_until_ready("net", "probe", "app", "app", 4433, timeout_s)
        return calls

    def test_stalled_attempt_is_removed_and_retried(self):
        calls = self.run_with(["timeout", 1, 0])
        runs = [c for c in calls if c[0] == "run"]
        self.assertEqual(len(runs), 3)
        stalled = runs[0][runs[0].index("--name") + 1]
        self.assertIn(("rm", "--force", stalled), calls)

    def test_exit_during_start_up_names_an_out_of_memory_kill(self):
        import subprocess
        from unittest import mock
        oom = ("Hint: the container was killed, most likely for running out of memory: "
               "pqassay limits the application to 512 MB, and files written to /tmp")
        for state, killed in (("false 137 true", True), ("false 1 false", False)):
            def fake_docker(*args, **kwargs):
                out = state + "\n" if args[0] == "inspect" else "InnoDB initialization"
                return subprocess.CompletedProcess(args, 0, out, "")
            with self.subTest(state=state), mock.patch.object(pqassay, "docker", fake_docker), \
                    self.assertRaises(pqassay.InfraError) as ctx:
                pqassay.wait_until_ready("net", "probe", "app", "app", 3306, 5)
            self.assertIn("InnoDB initialization", str(ctx.exception))
            self.assertEqual(oom in str(ctx.exception), killed)
        self.assertIn("512m", pqassay._hardened_run_args())

    def test_deadline_still_ends_the_wait(self):
        with self.assertRaises(pqassay.InfraError) as ctx:
            self.run_with([1], timeout_s=0.05)
        self.assertIn("did not accept TCP connections", str(ctx.exception))


class BuildContextTest(unittest.TestCase):
    def test_build_context_arg(self):
        import argparse
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(pqassay.build_context_arg(f"maven-repo={tmp}"),
                             ("maven-repo", Path(tmp).resolve()))
            for bad in ("maven-repo", "=x", f"Bad Name={tmp}", "maven-repo=/nonexistent/dir"):
                with self.subTest(value=bad), self.assertRaises(argparse.ArgumentTypeError):
                    pqassay.build_context_arg(bad)

    def test_application_builds_get_the_build_contexts(self):
        # The fix verification (autofix.py) builds through run_checks, so
        # the contexts must reach the application builds there.
        import tempfile
        from unittest import mock
        seen = []
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Dockerfile").write_text("FROM scratch\n")
            (Path(tmp) / "pqassay.yml").write_text(
                "version: 0\nserver:\n  dockerfile: Dockerfile\n  port: 4433\n")
            cfg = pqassay.load_config(Path(tmp) / "pqassay.yml")
        def fake_build(*args, **kwargs):
            seen.append(kwargs.get("build_contexts"))
            raise RuntimeError("stop after the builds")
        with mock.patch.object(pqassay, "build_image", fake_build):
            with self.assertRaises(RuntimeError):
                pqassay.run_checks(cfg, "ref", "legacy", {"server": "app"}, build=True,
                                   ensure_peers=False,
                                   build_contexts={"maven-repo": Path("/m2")})
        self.assertEqual(seen, [{"maven-repo": Path("/m2")}])


class SlowBuildStepsTest(unittest.TestCase):
    def test_slowest_steps_named_by_their_first_line(self):
        progress = "\n".join([
            "#1 [internal] load build definition from Dockerfile",
            "#1 DONE 0.0s",
            "#5 [build 1/4] FROM mirror.gcr.io/library/maven:3.10.3@sha256:d83a",
            "#5 resolve mirror.gcr.io/library/maven:3.10.3 0.2s done",
            "#5 DONE 412.7s",
            "#9 [build 3/4] RUN mvn -q -B dependency:go-offline",
            "#9 DONE 30.1s",
            "#10 [build 4/4] RUN mvn -q -B -o package -DskipTests",
            "#10 DONE 55.0s",
        ])
        self.assertEqual(pqassay.slowest_build_steps(progress), [
            (412.7, "[build 1/4] FROM mirror.gcr.io/library/maven:3.10.3@sha256:d83a"),
            (55.0, "[build 4/4] RUN mvn -q -B -o package -DskipTests"),
            (30.1, "[build 3/4] RUN mvn -q -B dependency:go-offline"),
        ])

    def test_no_steps(self):
        self.assertEqual(pqassay.slowest_build_steps(""), [])


class DockerTimeoutTest(unittest.TestCase):
    """A timed-out docker command reports the end of what it wrote, so a
    stalled build shows the step it stalled in."""

    def run_timeout(self, stdout, stderr):
        import subprocess
        from unittest import mock

        def fake_run(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"], stdout, stderr)
        with mock.patch.object(pqassay.subprocess, "run", fake_run):
            with self.assertRaises(pqassay.DockerTimeout) as ctx:
                pqassay.docker("build", "--progress=plain", ".", timeout=900)
        return str(ctx.exception)

    def test_partial_output_tail_is_reported(self):
        log = "\n".join(f"#7 step {i}" for i in range(100))
        message = self.run_timeout(None, log.encode())
        self.assertIn("timed out after 900s: docker build --progress=plain .", message)
        self.assertIn("#7 step 99", message)
        self.assertIn(f"#7 step {100 - pqassay.TIMEOUT_TAIL_LINES}", message)
        self.assertNotIn(f"#7 step {99 - pqassay.TIMEOUT_TAIL_LINES}\n", message)

    def test_no_output(self):
        message = self.run_timeout(None, None)
        self.assertNotIn("last output", message)


class ProbeRetryTest(unittest.TestCase):
    """docker_run_probe retries a timed-out probe once and removes it."""

    def run_with(self, outcomes):
        import subprocess
        from unittest import mock
        calls = []

        def fake_docker(*args, **kwargs):
            calls.append(args)
            if args[0] == "rm":
                return subprocess.CompletedProcess(args, 0, "", "")
            outcome = outcomes.pop(0)
            if outcome == "timeout":
                raise pqassay.DockerTimeout("docker command timed out: docker run --rm ...")
            return subprocess.CompletedProcess(args, 0, outcome, "")
        with mock.patch.object(pqassay, "docker", fake_docker), \
                mock.patch.object(pqassay, "log", lambda m: None):
            try:
                return pqassay.docker_run_probe("img", "-connect", "h:1", timeout=5), calls
            except pqassay.DockerTimeout as exc:
                return exc, calls

    def test_first_attempt_succeeds(self):
        proc, calls = self.run_with(["ok"])
        self.assertEqual(proc.stdout, "ok")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:3], ("run", "--rm", "--name"))

    def test_stall_is_retried_and_removed(self):
        proc, calls = self.run_with(["timeout", "ok"])
        self.assertEqual(proc.stdout, "ok")
        name = calls[0][3]
        self.assertEqual(calls[1], ("rm", "--force", name))
        self.assertNotEqual(calls[2][3], name)

    def test_application_that_always_hangs_is_still_an_error(self):
        exc, calls = self.run_with(["timeout", "timeout"])
        self.assertIsInstance(exc, pqassay.InfraError)
        self.assertEqual([c[0] for c in calls], ["run", "rm", "run", "rm"])


class OpensslVersionTest(unittest.TestCase):
    """openssl_version adds the upstream tag label of source-built images."""

    def version(self, label: str, inspect_rc: int = 0) -> str:
        import subprocess
        from unittest import mock

        def fake_docker(*args, **kwargs):
            if args[0] == "run":
                return subprocess.CompletedProcess(args, 0, "OpenSSL 3.5.10 1 Dec 2026\n", "")
            return subprocess.CompletedProcess(args, inspect_rc, label + "\n", "")
        with mock.patch.object(pqassay, "docker", fake_docker):
            return pqassay.openssl_version("img")

    def test_source_build_names_its_tag(self):
        self.assertEqual(self.version("openssl-3.5.10"),
                         "OpenSSL 3.5.10 1 Dec 2026 (built from upstream tag openssl-3.5.10)")

    def test_package_build_has_no_tag(self):
        self.assertEqual(self.version("<no value>"), "OpenSSL 3.5.10 1 Dec 2026")
        self.assertEqual(self.version("", inspect_rc=1), "OpenSSL 3.5.10 1 Dec 2026")

    def test_reference_dockerfile_pins_version_and_checksum(self):
        import re
        text = (pqassay.REPO_ROOT / "reference" / "openssl-3.5" / "Dockerfile").read_text()
        self.assertRegex(text, r"(?m)^ARG OPENSSL_VERSION=3\.5\.\d+$")
        self.assertRegex(text, r"(?m)^ARG OPENSSL_SHA256=[0-9a-f]{64}$")
        self.assertIn('echo "${OPENSSL_SHA256}  /src/openssl.tar.gz" | sha256sum -c -', text)
        self.assertIn(f'{pqassay.UPSTREAM_TAG_LABEL}="openssl-${{OPENSSL_VERSION}}"', text)
        self.assertTrue(re.search(r"enable-ssl-trace", text))


class CompareBaseTest(unittest.TestCase):
    @staticmethod
    def result(**statuses):
        checks = [pqassay.check_interop(ok_probe("X25519MLKEM768"))]
        out = []
        for cid, status in statuses.items():
            c = pqassay.asdict(checks[0])
            c["id"], c["status"] = "server." + cid.replace("_", "-"), status
            out.append(c)
        overall = "fail" if any(c["status"] == "fail" for c in out) else "pass"
        return {"overall": overall, "checks": out, "scope": "test", "strict": False,
                "environment": {"reference": "ref", "legacy": "legacy"}}

    def test_classifies_each_check(self):
        head = self.result(interop="pass", fallback="fail", downgrade="fail",
                           keyshare_preference="warn")
        base = self.result(interop="fail", fallback="pass", downgrade="fail")
        cmp = pqassay.compare_results(head, base)
        changes = {k: v["change"] for k, v in cmp["changes"].items()}
        self.assertEqual(changes, {
            "server.interop": "fixed",
            "server.fallback": "new-failure",
            "server.downgrade": "still-failing",
            "server.keyshare-preference": "new-check",
        })
        self.assertEqual(cmp["counts"], {"fixed": 1, "new-failure": 1,
                                         "still-failing": 1, "new-check": 1})

    def test_warning_is_not_a_failure(self):
        head = self.result(keyshare_preference="warn")
        base = self.result(keyshare_preference="pass")
        cmp = pqassay.compare_results(head, base)
        self.assertEqual(cmp["changes"]["server.keyshare-preference"]["change"], "unchanged")

    def test_footer_states_what_certificates_are_checked(self):
        footer = pqassay.render_markdown(self.result(interop="pass"))
        self.assertIn("the chain the server sends to a client without ML-DSA is checked",
                      footer)
        self.assertIn("ML-DSA certificate chains and client certificates are not validated",
                      footer)
        self.assertNotIn("not certificate chains", footer)

    def test_base_error_disables_comparison(self):
        head = self.result(interop="pass")
        cmp = pqassay.compare_results(head, {"overall": "error", "error": "no config"})
        self.assertEqual(cmp["base_overall"], "error")
        self.assertEqual(cmp["changes"], {})
        head["comparison"] = cmp
        report = pqassay.render_markdown(head)
        self.assertIn("not available", report)
        self.assertNotIn("Base branch |", report)

    def test_report_shows_base_column_and_headline(self):
        head = self.result(interop="pass", fallback="fail")
        base = self.result(interop="fail", fallback="pass")
        head["comparison"] = pqassay.compare_results(head, base)
        report = pqassay.render_markdown(head)
        self.assertIn("this PR introduces 1 new failure(s), fixes 1 failure(s).", report)
        self.assertIn("| Check | Result | Base branch | Parameters | What happened |", report)
        self.assertIn("(fixed by this PR)", report)
        self.assertIn("(new in this PR)", report)

    def test_report_without_changes(self):
        head = self.result(interop="pass")
        head["comparison"] = pqassay.compare_results(head, self.result(interop="pass"))
        self.assertIn("no check changed its result", pqassay.render_markdown(head))

    def with_group(self, result, check_id, group, ok=True):
        for c in result["checks"]:
            if c["id"] == check_id:
                c["probe"] = dict(c["probe"], group=group, handshake_ok=ok)
        return result

    def test_group_change_kinds(self):
        cases = [("X25519MLKEM768", "X25519", "now-classical"),
                 ("secp256r1", "X25519MLKEM768", "now-post-quantum"),
                 ("secp256r1", "secp384r1", "group-changed"),
                 ("mlkem768x25519-sha256", "curve25519-sha256", "now-classical"),
                 ("curve25519-sha256", "sntrup761x25519-sha512", "now-post-quantum")]
        for was, now, kind in cases:
            head = self.with_group(self.result(go_classical="pass"), "server.go-classical", now)
            base = self.with_group(self.result(go_classical="pass"), "server.go-classical", was)
            entry = pqassay.compare_results(head, base)["changes"]["server.go-classical"]
            self.assertEqual((entry["change"], entry["group_change"], entry["base_group"],
                              entry["head_group"]), ("unchanged", kind, was, now))

    def test_failed_handshake_is_no_group_change(self):
        head = self.with_group(self.result(interop="fail"), "server.interop", "X25519", ok=False)
        base = self.result(interop="pass")
        entry = pqassay.compare_results(head, base)["changes"]["server.interop"]
        self.assertEqual(entry["change"], "new-failure")
        self.assertNotIn("group_change", entry)

    def test_report_shows_newly_classical_peer(self):
        head = self.with_group(self.result(go_classical="pass"), "server.go-classical", "X25519")
        base = self.with_group(self.result(go_classical="pass"), "server.go-classical",
                               "X25519MLKEM768")
        head["comparison"] = pqassay.compare_results(head, base)
        self.assertEqual(head["comparison"]["counts"]["now-classical"], 1)
        report = pqassay.render_markdown(head)
        self.assertIn("moves 1 peer(s) from a post-quantum to a classical key exchange", report)
        self.assertIn("(now classical: `X25519`)", report)
        self.assertIn("✅ Pass, `X25519MLKEM768`", report)

    def test_group_names_cannot_inject_markdown(self):
        self.assertEqual(pqassay._md_text("X25519 | [x](http://e)"), "`X25519xhttpe`")
        self.assertEqual(pqassay._md_text("|||"), "?")


class ReferenceSourcesTest(unittest.TestCase):
    """The run records where each reference image came from."""

    DIGEST = "sha256:" + "ab" * 32

    def ensure(self, pull_rc: int, repo_digests: str, inspect_rc: int = 0) -> str:
        import subprocess
        from unittest import mock

        calls = []

        def fake_docker(*args, **kwargs):
            calls.append(args)
            if args[0] == "pull":
                return subprocess.CompletedProcess(args, pull_rc, "", "")
            if args[:2] == ("image", "inspect"):
                return subprocess.CompletedProcess(args, inspect_rc, repo_digests + "\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")
        with mock.patch.object(pqassay, "docker", fake_docker), \
                mock.patch.object(pqassay, "build_image") as build, \
                mock.patch.dict(pqassay.REFERENCE_SOURCES, clear=True):
            pqassay.ensure_reference_image("go-tls", "pqassay-test-go-tls", allow_pull=True)
            self.built = build.called
            return pqassay.REFERENCE_SOURCES["go-tls"]

    def test_pulled_image_records_its_registry_digest(self):
        remote = pqassay.reference_image_tag("go-tls")
        repo = remote.rsplit(":", 1)[0]
        digests = json.dumps(["mirror.example/other@sha256:" + "cd" * 32,
                              f"{repo}@{self.DIGEST}"])
        self.assertEqual(self.ensure(0, digests), f"{repo}@{self.DIGEST}")
        self.assertFalse(self.built)

    def test_pulled_image_without_digest_falls_back_to_the_tag(self):
        remote = pqassay.reference_image_tag("go-tls")
        self.assertEqual(self.ensure(0, "[]"), remote)
        self.assertEqual(self.ensure(0, "not json"), remote)
        self.assertEqual(self.ensure(0, "", inspect_rc=1), remote)

    def test_missing_prebuilt_image_is_built_locally(self):
        self.assertEqual(self.ensure(1, ""), "built locally from reference/go-tls")
        self.assertTrue(self.built)

    def test_report_lists_reference_images(self):
        result = {"overall": "pass", "checks": [], "scope": "test", "strict": False,
                  "environment": {"reference": "ref", "reference_images": {
                      "reference": "built locally from reference/openssl-3.5",
                      "go-tls": f"ghcr.io/roei10101/pqassay/go-tls@{self.DIGEST}"}}}
        report = pqassay.render_markdown(result)
        self.assertIn(f"- Reference images: go-tls `ghcr.io/roei10101/pqassay/go-tls@{self.DIGEST}`, "
                      "reference `built locally from reference/openssl-3.5`", report)


class ReportEscapingTest(unittest.TestCase):
    HOSTILE = ("normal line\n```\n## Injected heading\n</details><img src=x onerror=alert(1)>\n"
               "\x1b[31m::error::fake\x1b[0m @someone\n" + "A" * 5000)

    def report_for(self, app_output):
        probe = failed_probe(role="client", peer="legacy", app_exit=0)
        probe.app_output = app_output
        check = pqassay.asdict(pqassay.check_client_fallback(probe))
        result = {"overall": "fail", "checks": [check], "scope": "test", "strict": False,
                  "environment": {"reference": "ref", "legacy": "legacy"},
                  "config_hints": ["src/app.c:3: ```` sneaky"]}
        return pqassay.render_markdown(result)

    def test_untrusted_text_cannot_close_the_code_block(self):
        report = self.report_for(self.HOSTILE)
        lines = report.splitlines()
        start = lines.index("<details><summary>Application output</summary>") + 2
        fence = lines[start]
        self.assertGreater(len(fence), 3)
        end = lines.index(fence, start + 1)
        block = lines[start + 1:end]
        self.assertIn("## Injected heading", block)
        self.assertIn("</details><img src=x onerror=alert(1)>", block)
        self.assertEqual(lines[end + 1], "</details>")

    def test_control_characters_and_long_lines(self):
        report = self.report_for(self.HOSTILE)
        self.assertNotIn("\x1b", report)
        self.assertIn("::error::fake @someone", report)
        self.assertIn("A" * pqassay.MAX_LINE_CHARS + " [line truncated]", report)
        self.assertNotIn("A" * (pqassay.MAX_LINE_CHARS + 1), report)

    def test_source_hints_are_fenced_too(self):
        report = self.report_for("")
        self.assertIn("`````\nsrc/app.c:3: ```` sneaky\n`````", report)

    def test_long_blocks_keep_the_tail(self):
        block = pqassay.code_block([str(i) for i in range(100)])
        self.assertEqual(block[1], "[40 earlier lines omitted]")
        self.assertEqual(block[-2], "99")

    def test_error_report_is_fenced(self):
        result = {"overall": "error", "scope": "test", "checks": [],
                  "error": "error: docker build failed:\n```\n# pwned"}
        report = pqassay.render_markdown(result)
        self.assertIn("````\nerror: docker build failed:\n```\n# pwned\n````", report)


class ReproduceCommandTest(unittest.TestCase):
    def setUp(self):
        self.saved = {k: os.environ.pop(k, None)
                      for k in ("GITHUB_ACTION_REPOSITORY", "GITHUB_ACTION_REF",
                                "GITHUB_ACTION_PATH")}

    def tearDown(self):
        for k, v in self.saved.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v

    def test_default_points_at_the_latest_release(self):
        cmd = pqassay.reproduce_command(Path("examples/demo/pqassay.yml"))
        self.assertIn(f"--branch v{pqassay.TOOL_VERSION} "
                      f"https://github.com/{pqassay.TOOL_REPOSITORY} ", cmd)
        self.assertTrue(cmd.endswith("--config examples/demo/pqassay.yml"))

    def test_uses_the_action_ref_and_quotes_odd_paths(self):
        os.environ["GITHUB_ACTION_REPOSITORY"] = "someone/pqassay"
        os.environ["GITHUB_ACTION_REF"] = "0123456789abcdef0123456789abcdef01234567"
        cmd = pqassay.reproduce_command(Path("my dir/it's.yml"))
        self.assertIn("git clone https://github.com/someone/pqassay /tmp/pqassay", cmd)
        self.assertIn("checkout 0123456789abcdef0123456789abcdef01234567", cmd)
        self.assertTrue(cmd.endswith("--config 'my dir/it'\\''s.yml'"))

    def test_rejects_unsafe_values(self):
        os.environ["GITHUB_ACTION_REPOSITORY"] = "a/b; curl evil"
        os.environ["GITHUB_ACTION_REF"] = "v1 && rm -rf ~"
        cmd = pqassay.reproduce_command(Path("pqassay.yml"))
        self.assertNotIn("evil", cmd)
        self.assertNotIn("rm -rf", cmd)
        self.assertIn(f"--branch v{pqassay.TOOL_VERSION}", cmd)

    def test_composite_action_falls_back_to_the_action_path(self):
        # Inside composite action steps the runner leaves the ref variables
        # empty; the action path still names repository and ref.
        os.environ["GITHUB_ACTION_PATH"] = "/home/runner/work/_actions/roei10101/pqassay/v0"
        cmd = pqassay.reproduce_command(Path("pqassay.yml"))
        self.assertIn("--branch v0 https://github.com/roei10101/pqassay ", cmd)

    def test_report_includes_the_commands(self):
        result = {"overall": "error", "scope": "test", "checks": [], "error": "boom",
                  "reproduce": pqassay.reproduce_command(Path("pqassay.yml"))}
        report = pqassay.render_markdown(result)
        self.assertIn("Run these checks on your machine", report)
        self.assertIn("python3 /tmp/pqassay/checks/pqassay.py --config pqassay.yml", report)


class ResultSchemaTest(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import schema_check
        self.validate = schema_check.validate

    def sample(self):
        checks = [pqassay.check_interop(ok_probe("X25519MLKEM768")),
                  pqassay.check_fallback(failed_probe("legacy")),
                  pqassay.check_client_fallback(failed_probe("legacy", "client", app_exit=0))]
        result = {"schema_version": pqassay.RESULT_SCHEMA_VERSION, "tool": "pqassay",
                  "overall": "fail", "scope": "test", "strict": False,
                  "checks": [pqassay.asdict(c) for c in checks],
                  "environment": {"reference": "OpenSSL 3.5.5", "legacy": "OpenSSL 3.0.2",
                                  "peers": {}, "reference_images": {
                                      "reference": "built locally from reference/openssl-3.5",
                                      "legacy": "ghcr.io/roei10101/pqassay/legacy@sha256:"
                                                + "ab" * 32}},
                  "config_hints": [], "app_log_tail": "",
                  "reproduce": pqassay.reproduce_command(Path("pqassay.yml"))}
        base = dict(result, checks=[dict(c, status="pass") for c in result["checks"]])
        result["comparison"] = pqassay.compare_results(result, base)
        return result

    def test_full_result_matches_schema(self):
        self.assertEqual(self.validate(json.loads(json.dumps(self.sample()))), [])

    def test_ssh_result_matches_schema(self):
        import ssh_kex
        probe = ssh_kex.SshProbe(peer="openssh-10", peer_args=[])
        probe.server_kex = ["curve25519-sha256"]
        check = pqassay.asdict(ssh_kex.check_ssh_interop(probe))
        result = {"schema_version": 1, "tool": "pqassay", "overall": "fail",
                  "scope": "test", "checks": [check],
                  "environment": {"openssh-10": "OpenSSH_10.2p1"}}
        self.assertEqual(self.validate(json.loads(json.dumps(result))), [])

    def test_error_result_matches_schema(self):
        result = {"schema_version": 1, "tool": "pqassay", "overall": "error",
                  "scope": "test", "error": "boom", "checks": []}
        self.assertEqual(self.validate(result), [])

    def test_schema_catches_mistakes(self):
        result = self.sample()
        result["overall"] = "ok"
        result["checks"][0]["status"] = "passed"
        del result["checks"][1]["probe"]
        errors = self.validate(json.loads(json.dumps(result)))
        self.assertEqual(len(errors), 3, errors)


class BuildRetryTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.saved = (pqassay.docker, pqassay.MIRROR_SYNC_WAIT_S, pqassay.time.sleep)
        pqassay.MIRROR_SYNC_WAIT_S = 0
        pqassay.time.sleep = lambda s: None

    def tearDown(self):
        pqassay.docker, pqassay.MIRROR_SYNC_WAIT_S, pqassay.time.sleep = self.saved

    def fake_docker(self, failures):
        def docker(*args, **kwargs):
            self.calls.append(args)
            if failures:
                raise pqassay.InfraError(failures.pop(0))
        pqassay.docker = docker

    def test_retries_a_mirror_sync(self):
        self.fake_docker(["docker build failed:\nFile has unexpected size (1 != 2). "
                          "Mirror sync in progress?"])
        pqassay.build_image("t", Path("."))
        self.assertEqual(len(self.calls), 2)

    def test_gives_up_after_the_retries(self):
        self.fake_docker(["Hash Sum mismatch"] * 5)
        with self.assertRaises(pqassay.InfraError):
            pqassay.build_image("t", Path("."))
        self.assertEqual(len(self.calls), pqassay.MIRROR_SYNC_RETRIES + 1)

    def test_retries_a_crashed_build_step_once(self):
        crash = ('docker build failed:\n#12 ERROR: process "/bin/sh -c swift build" '
                 'did not complete successfully: exit code: 139')
        self.fake_docker([crash])
        pqassay.build_image("t", Path("."))
        self.assertEqual(len(self.calls), 2)
        self.calls.clear()
        self.fake_docker([crash, crash, crash])
        with self.assertRaises(pqassay.InfraError):
            pqassay.build_image("t", Path("."))
        self.assertEqual(len(self.calls), 1 + pqassay.BUILD_CRASH_RETRIES)

    def test_does_not_retry_a_failing_build_step(self):
        self.fake_docker(['process "/bin/sh -c make" did not complete successfully: '
                          'exit code: 2'])
        with self.assertRaises(pqassay.InfraError):
            pqassay.build_image("t", Path("."))
        self.assertEqual(len(self.calls), 1)

    def test_passes_named_build_contexts(self):
        self.fake_docker([])
        pqassay.build_image("t", Path("ctx"), build_contexts={"maven-repo": Path("/m2")})
        args = self.calls[0]
        self.assertIn("maven-repo=/m2", args)
        self.assertEqual(args[args.index("maven-repo=/m2") - 1], "--build-context")
        self.assertEqual(args[-1], "ctx")

    def test_does_not_retry_a_real_build_error(self):
        self.fake_docker(["error: server.c:3: expected ';'"])
        with self.assertRaises(pqassay.InfraError):
            pqassay.build_image("t", Path("."))
        self.assertEqual(len(self.calls), 1)


class ConfigSchemaTest(unittest.TestCase):
    """schema/pqassay.schema.json (for editors) must agree with the loader."""

    def setUp(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import schema_check
        self.validate = schema_check.validate
        self.schema = json.loads((ROOT / "schema" / "pqassay.schema.json").read_text())

    @staticmethod
    def typed(value):
        # The loader's YAML subset keeps scalars as strings; editors see YAML types.
        if isinstance(value, dict):
            return {k: ConfigSchemaTest.typed(v) for k, v in value.items()}
        if value in ("true", "false"):
            return value == "true"
        return int(value) if value.isdigit() else value

    def test_every_example_config_matches_the_schema(self):
        configs = sorted((ROOT / "examples").glob("*/pqassay*.yml")) + [ROOT / "demo" / "pqassay.yml"]
        self.assertGreater(len(configs), 20)
        for config in configs:
            data = self.typed(pqassay.parse_config_text(config.read_text()))
            self.assertEqual(self.validate(data, self.schema), [], str(config))

    def test_schema_lists_the_same_keys_as_the_loader(self):
        props = self.schema["properties"]
        self.assertEqual(set(props), pqassay.TOP_LEVEL_KEYS)
        for role, keys in pqassay.ROLE_KEYS.items():
            ref = props[role]["$ref"].rsplit("/", 1)[1]
            self.assertEqual(set(self.schema["$defs"][ref]["properties"]), keys, role)

    def test_schema_rejects_what_the_loader_rejects(self):
        bad = [{"version": 1, "server": {"port": 1}},
               {"version": 0, "server": {"port": 70000}},
               {"version": 0, "server": {"dockerfile": "Dockerfile"}},
               {"version": 0, "client": {"port": 4433}},
               {"version": 0, "strict": "yes", "client": {}},
               {"version": 0, "sever": {"port": 1}},
               {"version": 0, "server": {"port": 1, "startup-timeout": 0}},
               {"version": 0, "server": {"port": 1, "startup-timeout": 601}},
               {"version": 0, "client": {"startup-timeout": 60}}]
        for data in bad:
            self.assertNotEqual(self.validate(data, self.schema), [], data)


class PrebuiltImageTest(unittest.TestCase):
    """pqassay.yml "image": test a prebuilt image instead of building one."""

    def load(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            return pqassay.load_config(path)

    def test_image_replaces_the_build(self):
        cfg = self.load("version: 0\nserver:\n  image: registry.example.com:5000/app:pr-42\n"
                        "  port: 8443\nclient:\n  image: app@sha256:" + "a" * 64 + "\n")
        self.assertEqual(cfg.server.image, "registry.example.com:5000/app:pr-42")
        self.assertIsNone(cfg.server.context)
        self.assertIsNone(cfg.server.dockerfile)
        self.assertEqual(cfg.client.image, "app@sha256:" + "a" * 64)

    def test_image_and_a_build_are_exclusive(self):
        for extra in ("  dockerfile: Dockerfile\n", "  context: .\n"):
            with self.assertRaisesRegex(pqassay.ConfigError, "either 'image'"):
                self.load("version: 0\nserver:\n  image: app:1\n  port: 1\n" + extra)

    def test_image_must_be_a_reference(self):
        for bad in ("--privileged", "app:1 --rm", "", "app;id"):
            with self.assertRaisesRegex(pqassay.ConfigError, "not a Docker image reference"):
                self.load(f"version: 0\nserver:\n  image: '{bad}'\n  port: 1\n")

    def test_schema_agrees(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import schema_check
        schema = json.loads((ROOT / "schema" / "pqassay.schema.json").read_text())
        ok = {"version": 0, "server": {"image": "app:1", "port": 1}, "kat": {"image": "k:2"}}
        self.assertEqual(schema_check.validate(ok, schema), [])
        for bad in ({"version": 0, "server": {"image": "app:1", "dockerfile": "D", "port": 1}},
                    {"version": 0, "client": {"image": "app:1", "context": "."}},
                    {"version": 0, "client": {"image": "-x"}}):
            self.assertNotEqual(schema_check.validate(bad, schema), [], bad)

    def fake_docker(self, local, pull_ok=True):
        import subprocess
        calls = []

        def docker(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("image", "inspect"):
                code = 0 if local or ("pull",) in [c[:1] for c in calls] else 1
                return subprocess.CompletedProcess(args, code, "sha256:" + "b" * 64, "")
            if args[0] == "pull":
                return subprocess.CompletedProcess(args, 0 if pull_ok else 1, "",
                                                   "" if pull_ok else "not found")
            return subprocess.CompletedProcess(args, 0, "", "")
        return docker, calls

    def test_a_local_image_is_tagged_not_pulled(self):
        from unittest import mock
        docker, calls = self.fake_docker(local=True)
        with mock.patch.object(pqassay, "docker", docker):
            pqassay.use_prebuilt_image("pqassay/app-under-test:server-x", "app:1", True)
        self.assertNotIn("pull", [c[0] for c in calls])
        self.assertIn(("tag", "app:1", "pqassay/app-under-test:server-x"), calls)

    def test_a_missing_image_is_pulled(self):
        from unittest import mock
        docker, calls = self.fake_docker(local=False)
        with mock.patch.object(pqassay, "docker", docker):
            pqassay.use_prebuilt_image("t", "ghcr.io/o/app:1", True)
        self.assertIn(("pull", "--quiet", "ghcr.io/o/app:1"), calls)

    def test_a_missing_image_that_cannot_be_pulled_is_an_error(self):
        from unittest import mock
        docker, _ = self.fake_docker(local=False, pull_ok=False)
        with mock.patch.object(pqassay, "docker", docker):
            with self.assertRaisesRegex(pqassay.InfraError, "could not be pulled: not found"):
                pqassay.use_prebuilt_image("t", "app:1", True)
        docker, calls = self.fake_docker(local=False)
        with mock.patch.object(pqassay, "docker", docker):
            with self.assertRaisesRegex(pqassay.InfraError, "pulling is turned off"):
                pqassay.use_prebuilt_image("t", "app:1", False)
        self.assertNotIn("pull", [c[0] for c in calls])

    def test_compare_base_is_refused(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "pqassay.yml").write_text("version: 0\nserver:\n  image: app:1\n"
                                                 "  port: 1\n")
            out = Path(d) / "r.json"
            cwd = os.getcwd()
            os.chdir(d)
            try:
                code = pqassay.main(["--config", "pqassay.yml", "--source", d,
                                     "--compare-base", "--json-out", str(out)])
            finally:
                os.chdir(cwd)
            self.assertEqual(code, 2)
            self.assertIn("compare-base builds the base revision",
                          json.loads(out.read_text())["error"])


class ConfigErrorMessageTest(unittest.TestCase):
    def load(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            with self.assertRaises(pqassay.ConfigError) as ctx:
                pqassay.load_config(path)
            return str(ctx.exception)

    def test_duplicate_sections_are_rejected(self):
        msg = self.load("version: 0\nserver:\n  port: 1\nserver:\n  port: 2\n")
        self.assertEqual(msg, "line 4: duplicate key 'server'")

    def test_duplicate_keys_in_a_section_are_rejected(self):
        msg = self.load("version: 0\nserver:\n  port: 1\n  port: 2\n")
        self.assertEqual(msg, "line 4: duplicate key 'port'")

    def test_suggests_the_closest_top_level_key(self):
        msg = self.load("version: 0\nsever:\n  port: 1\n")
        self.assertIn("'sever' (did you mean 'server'?)", msg)

    def test_suggests_the_closest_section_key(self):
        msg = self.load("version: 0\nserver:\n  prot: 4433\n")
        self.assertIn("unknown keys in 'server': 'prot' (did you mean 'port'?)", msg)
        self.assertIn("Allowed: client-certificate, context, dockerfile, image, max-handshake-bytes", msg)

    def test_client_has_no_port(self):
        msg = self.load("version: 0\nclient:\n  port: 4433\n")
        self.assertIn("unknown keys in 'client': 'port'", msg)


class ConfigTest(unittest.TestCase):
    def test_valid(self):
        data = pqassay.parse_config_text(
            "# comment\nversion: 0\nserver:\n  dockerfile: Dockerfile  # c\n  port: '4433'\n")
        self.assertEqual(data, {"version": "0",
                                "server": {"dockerfile": "Dockerfile", "port": "4433"}})

    def test_rejects_lists_and_deep_nesting(self):
        with self.assertRaises(pqassay.ConfigError):
            pqassay.parse_config_text("server:\n  - a\n")
        with self.assertRaises(pqassay.ConfigError):
            pqassay.parse_config_text("server:\n  a:\n    b: 1\n")

    def test_load_examples(self):
        cfg = pqassay.load_config(ROOT / "examples" / "good-migration" / "pqassay.yml")
        self.assertEqual(cfg.server.port, 4433)
        self.assertTrue(cfg.server.dockerfile.is_file())
        self.assertIsNone(cfg.client)
        cfg = pqassay.load_config(ROOT / "examples" / "client-good-migration" / "pqassay.yml")
        self.assertIsNone(cfg.server)
        self.assertTrue(cfg.client.dockerfile.is_file())

    def test_requires_a_role(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nstrict: true\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)

    def test_strict_flag(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path.write_text("version: 0\nserver:\n  port: 1\n")
            self.assertFalse(pqassay.load_config(path).strict)
            path.write_text("version: 0\nstrict: true\nserver:\n  port: 1\n")
            self.assertTrue(pqassay.load_config(path).strict)
            path.write_text("version: 0\nstrict: yes\nserver:\n  port: 1\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)

    def test_rejects_unknown_keys(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nserver:\n  port: 1\n  command: x\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path.write_text("version: 0\nclient:\n  port: 1\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)
            path.write_text("version: 1\nserver:\n  port: 1\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)


if __name__ == "__main__":
    unittest.main()


class StartupTimeoutTest(unittest.TestCase):
    """pqassay.yml "startup-timeout" for slow-starting servers."""

    def config(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            return pqassay.load_config(path)

    def error(self, text):
        with self.assertRaises(pqassay.ConfigError) as ctx:
            self.config(text)
        return str(ctx.exception)

    def test_default_and_explicit_values(self):
        cfg = self.config("version: 0\nserver:\n  port: 1\nssh-server:\n  port: 2\n"
                          "  startup-timeout: 120\n")
        self.assertEqual(cfg.server.startup_timeout, pqassay.READY_TIMEOUT_S)
        self.assertEqual(cfg.ssh_server.startup_timeout, 120)
        cfg = self.config("version: 0\nserver:\n  port: 1\n  startup-timeout: 600\n")
        self.assertEqual(cfg.server.startup_timeout, 600)

    def test_invalid_values_name_the_field(self):
        self.assertEqual(self.error("version: 0\nserver:\n  port: 1\n  startup-timeout: 2m\n"),
                         "'server.startup-timeout' must be a whole number of seconds, got '2m'")
        self.assertEqual(self.error("version: 0\nssh-server:\n  port: 1\n  startup-timeout: 0\n"),
                         "'ssh-server.startup-timeout' must be between 1 and 600 seconds, got 0")
        self.assertIn("between 1 and 600",
                      self.error("version: 0\nserver:\n  port: 1\n  startup-timeout: 601\n"))

    def test_only_server_roles_accept_it(self):
        for role in ("client", "ssh-client", "kat"):
            self.assertIn(f"unknown keys in '{role}': 'startup-timeout'",
                          self.error(f"version: 0\n{role}:\n  startup-timeout: 60\n"))

    def test_timeout_message_points_to_the_setting(self):
        import subprocess
        from unittest import mock

        def fake_docker(*args, **kwargs):
            return subprocess.CompletedProcess(args, 0, "true\n", "")
        with mock.patch.object(pqassay, "docker", fake_docker):
            with self.assertRaises(pqassay.InfraError) as ctx:
                pqassay.wait_until_ready("net", "img", "app", "host", 8443, timeout_s=0)
        self.assertEqual(str(ctx.exception),
                         "the application did not accept TCP connections on port 8443 within "
                         "0 seconds; if it needs longer to start, raise 'startup-timeout' in "
                         "pqassay.yml")


class PolicyGroupTest(unittest.TestCase):
    REQ = "SecP384r1MLKEM1024"

    def test_config(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path.write_text(f"version: 0\nserver:\n  port: 1\n  require-group: {self.REQ}\n"
                            f"client:\n  require-group: MLKEM1024\n")
            cfg = pqassay.load_config(path)
            self.assertEqual(cfg.server.require_group, self.REQ)
            self.assertEqual(cfg.client.require_group, "MLKEM1024")
            path.write_text("version: 0\nserver:\n  port: 1\n  require-group: SecP384r1MLKEM768\n")
            with self.assertRaises(pqassay.ConfigError) as ctx:
                pqassay.load_config(path)
            self.assertIn("did you mean", str(ctx.exception))
            path.write_text("version: 0\nssh-server:\n  port: 1\n  require-group: MLKEM1024\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)

    def test_cnsa2_profile(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path.write_text("version: 0\nprofile: cnsa2\nserver:\n  port: 1\nclient:\n"
                            f"  require-group: {self.REQ}\n")
            cfg = pqassay.load_config(path)
            self.assertEqual(cfg.profile, "cnsa2")
            # The default is pure ML-KEM-1024; the hybrid is accepted when set.
            self.assertEqual(cfg.server.require_group, "MLKEM1024")
            self.assertEqual(cfg.client.require_group, self.REQ)
            self.assertEqual(cfg.server.require_group_source, "profile: cnsa2")
            self.assertEqual(cfg.client.require_group_source, "require-group")
            self.assertEqual(cfg.server.require_cipher_suite, "TLS_AES_256_GCM_SHA384")
            path.write_text("version: 0\nprofile: cnsa2\nendpoint:\n  host: example.com\n")
            endpoint = pqassay.load_config(path).endpoint
            self.assertEqual(endpoint.require_group, "MLKEM1024")
            self.assertEqual(endpoint.require_cipher_suite, "TLS_AES_256_GCM_SHA384")
            path.write_text("version: 0\nserver:\n  port: 1\n")
            self.assertIsNone(pqassay.load_config(path).server.require_cipher_suite)
            for text, message in (
                    ("version: 0\nprofile: cnsa2\nserver:\n  port: 1\n"
                     "  require-group: X25519MLKEM768\n", "requires ML-KEM-1024"),
                    ("version: 0\nprofile: cnsa3\nserver:\n  port: 1\n", "must be one of"),
                    ("version: 0\nprofile: cnsa2\nssh-server:\n  port: 1\n",
                     "needs a 'server:'")):
                path.write_text(text)
                with self.assertRaises(pqassay.ConfigError) as ctx:
                    pqassay.load_config(path)
                self.assertIn(message, str(ctx.exception))

    def test_cipher_suite(self):
        required = "TLS_AES_256_GCM_SHA384"
        # The required suite comes last: only a server that imposes its own
        # order selects it.
        self.assertEqual(pqassay.cipher_offer(required),
                         "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:"
                         "TLS_AES_256_GCM_SHA384")
        good = ok_probe("MLKEM1024")
        good.cipher = required
        check = pqassay.check_cipher_suite(required, good)
        self.assertEqual((check.id, check.status), ("server.cipher-suite", "pass"))
        self.assertIn("although the client preferred TLS_AES_128_GCM_SHA256", check.summary)
        client_order = ok_probe("MLKEM1024")
        client_order.cipher = "TLS_AES_128_GCM_SHA256"
        check = pqassay.check_cipher_suite(required, client_order)
        self.assertEqual(check.status, "fail")
        self.assertIn("follows the client's order", check.summary)
        self.assertIn("ssl_prefer_server_ciphers on;", check.details)
        self.assertIn("section 7.1", check.details)
        self.assertEqual(pqassay.check_cipher_suite(required, failed_probe()).status, "fail")

    def test_policy_offer(self):
        self.assertEqual(pqassay.policy_offer(self.REQ),
                         "SecP384r1MLKEM1024:X25519MLKEM768:X25519")
        self.assertEqual(pqassay.policy_offer("X25519MLKEM768"), "X25519MLKEM768:X25519")

    def test_server(self):
        check = pqassay.check_policy_group
        good = ok_probe(self.REQ)
        self.assertEqual(check(self.REQ, good, ok_probe(self.REQ)).status, "pass")
        missing = check(self.REQ, failed_probe(), ok_probe("X25519MLKEM768"))
        self.assertEqual(missing.status, "fail")
        self.assertIn("does not accept it", missing.summary)
        self.assertIn(f"requires {self.REQ} (require-group)", missing.details)
        by_profile = check("MLKEM1024", failed_probe(), ok_probe("X25519MLKEM768"),
                           source="profile: cnsa2")
        self.assertIn("requires MLKEM1024 (profile: cnsa2)", by_profile.details)
        moved = check(self.REQ, good, ok_probe("X25519MLKEM768"))
        self.assertEqual(moved.status, "fail")
        self.assertIn("was given X25519MLKEM768", moved.summary)
        self.assertIn(f'"{self.REQ}:X25519MLKEM768 / X25519:P-256"', moved.details)
        self.assertEqual(moved.probe["group"], "X25519MLKEM768")
        self.assertEqual(check(self.REQ, ok_probe(self.REQ, "TLSv1.2"), good).status, "fail")

    def test_client(self):
        check = pqassay.check_client_policy_group

        def client(group, app_exit=0):
            p = ok_probe(group)
            p.role, p.app_exit = "client", app_exit
            return p
        self.assertEqual(check(self.REQ, client(self.REQ), client(self.REQ)).status, "pass")
        absent = failed_probe(role="client", app_exit=1)
        absent.offered_groups = ["X25519MLKEM768", "X25519"]
        result = check(self.REQ, absent, client("X25519MLKEM768"))
        self.assertEqual(result.status, "fail")
        self.assertIn("offered: X25519MLKEM768, X25519", result.details)
        result = check(self.REQ, client(self.REQ), client("X25519MLKEM768"))
        self.assertEqual(result.status, "fail")
        self.assertIn("chose X25519MLKEM768", result.summary)
        # Exit code 0 without a completed handshake is never trusted.
        self.assertEqual(check(self.REQ, failed_probe(role="client", app_exit=0),
                               client(self.REQ)).status, "fail")

    def test_peer_getting_the_policy_group_is_not_a_warning(self):
        profile = pqassay.CLIENT_PEER_PROFILES[0]
        probe = ok_probe(self.REQ, role="client", app_exit=0)
        self.assertEqual(pqassay.check_peer(profile, probe).status, "warn")
        check = pqassay.check_peer(profile, probe, self.REQ)
        self.assertEqual(check.status, "pass")
        self.assertIn("the group the policy requires", check.summary)


SERVER_PEER_PROFILES_BY_ID = {prof.id: prof for prof in pqassay.SERVER_PEER_PROFILES}


class HelloRetryRequestNamingTest(unittest.TestCase):
    """A result reached only after a HelloRetryRequest says so."""

    def hrr_probe(self, role):
        p = ok_probe("X25519MLKEM768", role=role, app_exit=0 if role == "client" else None)
        p.hello_retry_request = True
        return p

    def test_client_interop_and_downgrade_name_the_extra_round_trip(self):
        for check_fn in (pqassay.check_client_interop, pqassay.check_client_downgrade):
            check = check_fn(self.hrr_probe("client"))
            self.assertEqual(check.status, "pass")
            self.assertIn("after a HelloRetryRequest (one extra round trip)", check.summary)
            self.assertIn("RFC 8446, section 4.1.4", check.details)
            plain = check_fn(ok_probe("X25519MLKEM768", role="client", app_exit=0))
            self.assertNotIn("HelloRetryRequest", plain.summary)
            self.assertEqual(plain.details, "")

    def test_peer_matrix_names_the_extra_round_trip_per_role(self):
        server = pqassay.check_peer(SERVER_PEER_PROFILES_BY_ID["go-default"],
                                    self.hrr_probe("server"))
        client = pqassay.check_peer(CLIENT_PROFILES["go-default"], self.hrr_probe("client"))
        for check in (server, client):
            self.assertEqual(check.status, "pass")
            self.assertIn("after a HelloRetryRequest (one extra round trip)", check.summary)
        self.assertIn("first group tuple", server.details)
        self.assertIn("first ClientHello", client.details)


class HybridShareValidationTest(unittest.TestCase):
    def answers(self, bad="alert", short="alert", valid=None):
        def a(resp):
            if resp == "alert":
                return {"response": "alert", "alert": "illegal_parameter"}
            if resp == "server_hello":
                return {"response": "server_hello", "group": "X25519MLKEM768"}
            return {"response": resp}
        return {"valid": valid or a("server_hello"), "bad-coefficient": a(bad), "short": a(short)}

    def check(self, answers, strict=False):
        probe = pqassay.Probe(peer="go-hybrid-share", peer_args=[])
        return pqassay.check_hybrid_share_validation(probe, answers, strict)

    def test_rejected(self):
        c = self.check(self.answers())
        self.assertEqual(c.status, "pass")
        self.assertIn("bad-coefficient: alert illegal_parameter", c.summary)
        self.assertEqual(self.check(self.answers(bad="closed")).status, "pass")

    def test_accepted_short_share_warns_or_fails_with_strict(self):
        c = self.check(self.answers(short="server_hello"))
        self.assertEqual(c.status, "warn")
        self.assertIn("(short)", c.summary)
        self.assertIn("one byte too short", c.details)
        self.assertEqual(self.check(self.answers(short="server_hello"), strict=True).status, "fail")

    def test_inconclusive_without_a_working_control(self):
        c = self.check(self.answers(valid={"response": "alert", "alert": "decode_error"}))
        self.assertEqual(c.status, "warn")
        self.assertIn("Inconclusive", c.summary)


class ClientHybridShareTest(unittest.TestCase):
    def answers(self, short="alert", zero="alert", valid="waiting", retries=()):
        def a(resp):
            out = {"response": resp, "retries": list(retries), "elapsed_ms": 5}
            if resp == "alert":
                out["alert"] = "illegal_parameter"
            return out
        return {"valid": a(valid), "short": a(short), "zero-x25519": a(zero)}

    def probe(self):
        return pqassay.Probe(peer="go-hybrid-share", peer_args=[], role="client")

    def validation(self, answers, strict=False):
        return pqassay.check_client_hybrid_share_validation(self.probe(), answers, strict)

    def retry(self, answers, strict=False):
        return pqassay.check_client_classical_retry(self.probe(), answers, strict)

    def test_rejected(self):
        c = self.validation(self.answers())
        self.assertEqual(c.id, "client.hybrid-share-validation")
        self.assertEqual(c.status, "pass")
        self.assertIn("short: alert illegal_parameter", c.summary)
        self.assertEqual(self.validation(self.answers(zero="closed")).status, "pass")
        self.assertEqual(self.retry(self.answers()).status, "pass")

    def test_accepted_share_warns_or_fails_with_strict(self):
        c = self.validation(self.answers(zero="waiting"))
        self.assertEqual(c.status, "warn")
        self.assertIn("(zero-x25519)", c.summary)
        self.assertIn("all-zero X25519", c.details)
        self.assertEqual(self.validation(self.answers(short="closed_late"), strict=True).status,
                         "fail")

    def test_inconclusive_when_the_control_is_rejected(self):
        c = self.validation(self.answers(valid="alert"))
        self.assertEqual(c.status, "warn")
        self.assertIn("Inconclusive", c.summary)

    def test_skipped_without_a_hybrid_key_share(self):
        answers = self.answers(valid="no_hybrid_share")
        self.assertIsNone(self.validation(answers))
        self.assertIsNone(self.retry(answers))
        self.assertIsNone(self.validation({}))

    def test_classical_retry_warns_or_fails_with_strict(self):
        answers = self.answers(retries=["no_hybrid_share"])
        c = self.retry(answers)
        self.assertEqual(c.id, "client.no-classical-retry")
        self.assertEqual(c.status, "warn")
        self.assertIn("(short, zero-x25519)", c.summary)
        self.assertEqual(self.retry(answers, strict=True).status, "fail")
        # Retrying with the hybrid group still offered is fine.
        self.assertEqual(self.retry(self.answers(retries=["alert"])).status, "pass")
        # A retry after the share was accepted is not a fallback from a rejection.
        self.assertEqual(self.retry(self.answers(short="waiting", zero="waiting",
                                                 retries=["no_hybrid_share"])).status, "pass")


def session_trace(resumed=False, share="AA" * 1088 + "11" * 32, ticket=False,
                  group="X25519MLKEM768", completed=True):
    """A minimal `s_client -trace` connection in OpenSSL 3.5's format."""
    hello = ["Received TLS Record", "Header:", "  Version = TLS 1.2 (0x303)",
             "  Content Type = Handshake (22)", "  Length = 1210",
             "    ServerHello, Length=1206", "      extensions, length = 1134",
             "        extension_type=supported_versions(43), length=2"]
    if share is not None:
        hello += ["        extension_type=key_share(51), length=1124",
                  f"            NamedGroup: {group} (4588)",
                  f"            key_exchange:  (len={len(share) // 2}): {share}"]
    if resumed:
        hello += ["        extension_type=psk(41), length=2"]
    lines = ["CONNECTED(00000003)", "Sent TLS Record", "    ClientHello, Length=1500", "",
             *hello, "", "Received TLS Record", "    EncryptedExtensions, Length=2", ""]
    if completed:
        lines.append(f"{'Reused' if resumed else 'New'}, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384")
        if share is not None:
            lines.insert(0, f"Negotiated TLS1.3 group: {group}")
    if ticket:
        lines += ["Received TLS Record", "    NewSessionTicket, Length=229"]
    return "\n".join(lines) + "\n"


class SessionKeysTest(unittest.TestCase):
    def check(self, first, second, strict=False):
        conns = [pqassay.parse_session_connection(first), pqassay.parse_session_connection(second)]
        probe = pqassay.Probe(peer="reference", peer_args=[])
        pqassay.parse_s_client(second, probe)
        return pqassay.check_session_keys(probe, conns, strict)

    def test_parse(self):
        conn = pqassay.parse_session_connection(session_trace(ticket=True))
        self.assertEqual(conn, {"resumed": False, "completed": True, "ticket": True,
                                "share_group": "X25519MLKEM768",
                                "share": "AA" * 1088 + "11" * 32})
        conn = pqassay.parse_session_connection(session_trace(resumed=True, share=None))
        self.assertEqual((conn["resumed"], conn["share_group"], conn["share"]), (True, None, None))

    def test_resumption_with_a_new_hybrid_key_exchange_passes(self):
        c = self.check(session_trace(ticket=True),
                       session_trace(resumed=True, share="BB" * 1088 + "22" * 32))
        self.assertEqual(c.id, "server.session-keys")
        self.assertEqual(c.status, "pass")
        self.assertEqual(c.summary, "The resumed connection ran a new X25519MLKEM768 key "
                                    "exchange; the server's X25519 share differed between "
                                    "the two connections.")

    def test_no_ticket_passes(self):
        c = self.check(session_trace(), session_trace(share="BB" * 1088 + "22" * 32))
        self.assertEqual(c.status, "pass")
        self.assertTrue(c.summary.startswith("The server sent no session ticket"))
        c = self.check(session_trace(ticket=True), session_trace(share="BB" * 1088 + "22" * 32))
        self.assertTrue(c.summary.startswith("The server sent a session ticket but did not resume"))

    def test_psk_ke_resumption_warns(self):
        c = self.check(session_trace(ticket=True), session_trace(resumed=True, share=None))
        self.assertEqual(c.status, "warn")
        self.assertEqual(c.summary, "The server resumed a session without a key exchange (psk_ke).")
        self.assertIn("no forward secrecy", c.details)
        self.assertIn("here X25519MLKEM768", c.details)
        self.assertIn("PreferNoDHEKEX", c.details)
        self.assertEqual(self.check(session_trace(ticket=True),
                                    session_trace(resumed=True, share=None), strict=True).status,
                         "fail")

    def test_reused_x25519_share_warns(self):
        # Different ML-KEM ciphertexts, same X25519 half (the last 32 bytes).
        c = self.check(session_trace(ticket=True),
                       session_trace(resumed=True, share="BB" * 1088 + "11" * 32))
        self.assertEqual(c.status, "warn")
        self.assertEqual(c.summary, "The server sent the same X25519 share in two connections.")
        self.assertIn("X25519 share repeated: 1111111111111111...", c.probe["errors"])

    def test_classical_shares_are_not_compared(self):
        c = self.check(session_trace(group="x25519", share="11" * 32),
                       session_trace(group="x25519", share="11" * 32))
        self.assertEqual(c.status, "pass")

    def test_incomplete_second_connection_is_inconclusive(self):
        c = self.check(session_trace(ticket=True), session_trace(completed=False))
        self.assertEqual(c.status, "warn")
        self.assertTrue(c.summary.startswith("Inconclusive"))

    def test_script_resumes_only_with_a_ticket(self):
        script = pqassay.SESSION_SCRIPT
        self.assertIn("-sess_out sess.pem", script)
        self.assertIn("-sess_in sess.pem", script)
        self.assertIn("-allow_no_dhe_kex", script)
        self.assertIn(pqassay.SESSION_MARKER, script)


class SignaturePolicyTest(unittest.TestCase):
    """require-signature: ML-DSA server authentication in both roles."""

    def config(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            return pqassay.load_config(path)

    def test_config(self):
        cfg = self.config("version: 0\nserver:\n  port: 1\n  require-signature: mldsa87\n"
                          "client:\n  require-signature: mldsa65\n")
        self.assertEqual((cfg.server.require_signature, cfg.client.require_signature),
                         ("mldsa87", "mldsa65"))
        self.assertIsNone(self.config("version: 0\nserver:\n  port: 1\n").server.require_signature)
        with self.assertRaises(pqassay.ConfigError) as ctx:
            self.config("version: 0\nserver:\n  port: 1\n  require-signature: ML-DSA-65\n")
        self.assertEqual(str(ctx.exception),
                         "'server.require-signature' must be one of mldsa44, mldsa65, mldsa87, "
                         "got 'ML-DSA-65' (did you mean 'mldsa65'?)")
        for role in ("ssh-server:\n  port: 1", "ssh-client:", "kat:"):
            with self.assertRaises(pqassay.ConfigError):
                self.config(f"version: 0\n{role}\n  require-signature: mldsa65\n")

    def test_s_client_certificate_line(self):
        p = pqassay.Probe(peer="reference", peer_args=[])
        pqassay.parse_s_client(
            "Certificate chain\n 0 s:CN=app\n   i:CN=ca\n"
            "   a:PKEY: ML-DSA-65, 15616 (bit); sigalg: ecdsa-with-SHA256\n"
            "Peer signature type: mldsa65\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n", p)
        self.assertEqual((p.signature, p.certificate),
                         ("mldsa65", "ML-DSA-65 key, signed with ecdsa-with-SHA256"))

    def server(self, signature, certificate="", ok=True):
        p = ok_probe("X25519MLKEM768") if ok else failed_probe()
        p.signature, p.certificate = signature, certificate
        return pqassay.check_policy_signature("mldsa65", p)

    def test_server_pass(self):
        c = self.server("mldsa65", "ML-DSA-65 key, signed with ecdsa-with-SHA256")
        self.assertEqual((c.id, c.status), ("server.policy-signature", "pass"))
        self.assertEqual(c.details, "")

    def test_server_pass_notes_go_and_ml_dsa_signed_certificates(self):
        c = self.server("mldsa65", "ML-DSA-65 key, signed with ML-DSA-65")
        self.assertEqual(c.status, "pass")
        self.assertIn("go.dev/issue/82536", c.details)

    def test_server_classical_signature_fails(self):
        c = self.server("ecdsa_secp256r1_sha256", "id-ecPublicKey key, signed with ecdsa-with-SHA256")
        self.assertEqual(c.status, "fail")
        self.assertEqual(c.summary, "The policy requires mldsa65, but the server signed with "
                                    "ecdsa_secp256r1_sha256.")
        self.assertIn("ML-DSA-65 certificate", c.details)
        self.assertEqual(self.server(None, ok=False).status, "fail")

    def client(self, signature, ok=True):
        p = ok_probe("X25519MLKEM768", role="client", app_exit=0) if ok else \
            failed_probe(role="client", app_exit=1)
        p.signature = signature
        return pqassay.check_client_policy_signature("mldsa65", p)

    def test_client(self):
        c = self.client("mldsa65")
        self.assertEqual((c.id, c.status), ("client.policy-signature", "pass"))
        c = self.client(None, ok=False)
        self.assertEqual(c.status, "fail")
        self.assertIn("signature_algorithms_cert", c.details)
        self.assertIn("go.dev/issue/82536", c.details)
        self.assertEqual(self.client("ecdsa_secp256r1_sha256").status, "fail")


class MutualTlsTest(unittest.TestCase):
    """client-certificate: required (mTLS) in the server role."""

    def config(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            return pqassay.load_config(path)

    def test_config(self):
        cfg = self.config("version: 0\nserver:\n  port: 1\n  client-certificate: required\n")
        self.assertTrue(cfg.server.client_certificate)
        self.assertFalse(self.config("version: 0\nserver:\n  port: 1\n").server.client_certificate)
        with self.assertRaises(pqassay.ConfigError):
            self.config("version: 0\nserver:\n  port: 1\n  client-certificate: optional\n")
        with self.assertRaises(pqassay.ConfigError):
            self.config("version: 0\nclient:\n  client-certificate: required\n")

    def test_http_status_line_between_s_client_lines(self):
        # s_client's stderr can land in the middle of the answer.
        m = pqassay.HTTP_STATUS_RE.search("---\nrHTTP/1.1 200 OK\r\nServer: x\nead R BLOCK\n")
        self.assertEqual(m.group(1), "HTTP/1.1 200 OK")

    def probe(self, ok=True, response="", error=None):
        p = ok_probe("X25519MLKEM768") if ok else failed_probe()
        p.app_response = response
        if error:
            p.errors = [error]
        return p

    def test_no_cert_refused_in_handshake(self):
        c = pqassay.check_client_certificate_required(
            self.probe(ok=False, error="tlsv13 alert certificate required"),
            self.probe(), [])
        self.assertEqual((c.id, c.status), ("server.client-certificate-required", "pass"))
        self.assertIn("certificate required", c.details)

    def test_no_cert_refused_by_http_status(self):
        c = pqassay.check_client_certificate_required(
            self.probe(response="HTTP/1.1 400 Bad Request"),
            self.probe(response="HTTP/1.1 200 OK"), ["rustls-default"])
        self.assertEqual(c.status, "pass")
        self.assertIn("'HTTP/1.1 400 Bad Request'", c.details)
        self.assertIn("left out of the peer matrix: rustls-default", c.details)

    def test_no_cert_let_in_fails(self):
        c = pqassay.check_client_certificate_required(
            self.probe(response="HTTP/1.1 200 OK"), self.probe(response="HTTP/1.1 200 OK"), [])
        self.assertEqual(c.status, "fail")
        self.assertIn("ssl_verify_client on", c.details)
        # Not HTTP: no answer either way, and no alert, counts as let in.
        c = pqassay.check_client_certificate_required(self.probe(), self.probe(), [])
        self.assertEqual(c.status, "fail")

    def test_valid_certificate_refused_fails(self):
        c = pqassay.check_client_certificate_required(
            self.probe(ok=False), self.probe(ok=False, error="alert unknown ca"), [])
        self.assertEqual(c.status, "fail")
        self.assertIn("ssl_client_certificate", c.details)

    def test_mldsa_client(self):
        base = self.probe(response="HTTP/1.1 200 OK")
        c = pqassay.check_mldsa_client_auth(self.probe(response="HTTP/1.1 200 OK"), base)
        self.assertEqual((c.id, c.status), ("server.mldsa-client-auth", "pass"))
        refused = self.probe(response="HTTP/1.1 400 Bad Request")
        self.assertEqual(pqassay.check_mldsa_client_auth(refused, base).status, "warn")
        self.assertEqual(pqassay.check_mldsa_client_auth(refused, base, strict=True).status, "fail")
        # No answer where the classical client got one: refused.
        self.assertEqual(pqassay.check_mldsa_client_auth(self.probe(), base).status, "warn")
        c = pqassay.check_mldsa_client_auth(self.probe(ok=False), self.probe(ok=False))
        self.assertEqual(c.status, "warn")
        self.assertIn("Not judged", c.summary)


class SignaturePolicyTest(unittest.TestCase):
    """require-signature: ML-DSA server authentication in both roles."""

    def config(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            return pqassay.load_config(path)

    def test_config(self):
        cfg = self.config("version: 0\nserver:\n  port: 1\n  require-signature: mldsa87\n"
                          "client:\n  require-signature: mldsa65\n")
        self.assertEqual((cfg.server.require_signature, cfg.client.require_signature),
                         ("mldsa87", "mldsa65"))
        self.assertIsNone(self.config("version: 0\nserver:\n  port: 1\n").server.require_signature)
        with self.assertRaises(pqassay.ConfigError) as ctx:
            self.config("version: 0\nserver:\n  port: 1\n  require-signature: ML-DSA-65\n")
        self.assertEqual(str(ctx.exception),
                         "'server.require-signature' must be one of mldsa44, mldsa65, mldsa87, "
                         "got 'ML-DSA-65' (did you mean 'mldsa65'?)")
        for role in ("ssh-server:\n  port: 1", "ssh-client:", "kat:"):
            with self.assertRaises(pqassay.ConfigError):
                self.config(f"version: 0\n{role}\n  require-signature: mldsa65\n")

    def test_s_client_certificate_line(self):
        p = pqassay.Probe(peer="reference", peer_args=[])
        pqassay.parse_s_client(
            "Certificate chain\n 0 s:CN=app\n   i:CN=ca\n"
            "   a:PKEY: ML-DSA-65, 15616 (bit); sigalg: ecdsa-with-SHA256\n"
            "Peer signature type: mldsa65\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n", p)
        self.assertEqual((p.signature, p.certificate),
                         ("mldsa65", "ML-DSA-65 key, signed with ecdsa-with-SHA256"))

    def server(self, signature, certificate="", ok=True):
        p = ok_probe("X25519MLKEM768") if ok else failed_probe()
        p.signature, p.certificate = signature, certificate
        return pqassay.check_policy_signature("mldsa65", p)

    def test_server_pass(self):
        c = self.server("mldsa65", "ML-DSA-65 key, signed with ecdsa-with-SHA256")
        self.assertEqual((c.id, c.status), ("server.policy-signature", "pass"))
        self.assertEqual(c.details, "")

    def test_server_pass_notes_go_and_ml_dsa_signed_certificates(self):
        c = self.server("mldsa65", "ML-DSA-65 key, signed with ML-DSA-65")
        self.assertEqual(c.status, "pass")
        self.assertIn("go.dev/issue/82536", c.details)

    def test_server_classical_signature_fails(self):
        c = self.server("ecdsa_secp256r1_sha256", "id-ecPublicKey key, signed with ecdsa-with-SHA256")
        self.assertEqual(c.status, "fail")
        self.assertEqual(c.summary, "The policy requires mldsa65, but the server signed with "
                                    "ecdsa_secp256r1_sha256.")
        self.assertIn("ML-DSA-65 certificate", c.details)
        self.assertEqual(self.server(None, ok=False).status, "fail")

    def client(self, signature, ok=True):
        p = ok_probe("X25519MLKEM768", role="client", app_exit=0) if ok else \
            failed_probe(role="client", app_exit=1)
        p.signature = signature
        return pqassay.check_client_policy_signature("mldsa65", p)

    def test_client(self):
        c = self.client("mldsa65")
        self.assertEqual((c.id, c.status), ("client.policy-signature", "pass"))
        c = self.client(None, ok=False)
        self.assertEqual(c.status, "fail")
        self.assertIn("signature_algorithms_cert", c.details)
        self.assertIn("go.dev/issue/82536", c.details)
        self.assertEqual(self.client("ecdsa_secp256r1_sha256").status, "fail")


class RunDeadlineTest(unittest.TestCase):
    def test_tracks_and_forgets_named_resources(self):
        live = pqassay._LIVE_RESOURCES
        pqassay._track_resources(("network", "create", "--internal", "pqassay-t1"))
        pqassay._track_resources(("run", "--detach", "--name", "pqassay-server-t1", "img"))
        self.assertIn("pqassay-t1", live["network"])
        self.assertIn("pqassay-server-t1", live["container"])
        pqassay._track_resources(("rm", "--force", "pqassay-server-t1"))
        pqassay._track_resources(("network", "rm", "pqassay-t1"))
        self.assertNotIn("pqassay-t1", live["network"])
        self.assertNotIn("pqassay-server-t1", live["container"])

    def test_deadline_writes_an_error_report_and_exits_2(self):
        import subprocess
        import tempfile
        import time
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            # A docker CLI whose builds hang and whose clean-up calls are logged.
            fake = tmp / "docker"
            fake.write_text('#!/bin/sh\necho "$@" >> "$(dirname "$0")/calls"\n'
                            'case "$1" in rm|network) exit 0 ;; version) echo 29.0; exit 0 ;; esac\n'
                            'exec sleep 30\n')
            fake.chmod(0o755)
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}")
            env.pop("GITHUB_STEP_SUMMARY", None)
            started = time.monotonic()
            proc = subprocess.run(
                [sys.executable, str(ROOT / "checks" / "pqassay.py"),
                 "--config", str(ROOT / "examples" / "good-migration" / "pqassay.yml"),
                 "--timeout-minutes", "0.02", "--json-out", str(tmp / "r.json")],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
            self.assertLess(time.monotonic() - started, 20)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            result = json.loads((tmp / "r.json").read_text())
            self.assertEqual(result["overall"], "error")
            self.assertIn("did not finish within 0.02 minutes", result["error"])
            self.assertIn("did not finish", proc.stdout)


class StartupHintsTest(unittest.TestCase):
    # Last lines of the official nginx:1.29 image under pqassay's docker run
    # flags (recorded 2026-12-17): first with the read-only root file
    # system, then with only the capabilities dropped.
    NGINX_READ_ONLY = ('nginx: [emerg] mkdir() "/var/cache/nginx/client_temp" failed '
                       '(30: Read-only file system)')
    NGINX_NO_CAPS = ('nginx: [emerg] chown("/var/cache/nginx/client_temp", 101) failed '
                     '(1: Operation not permitted)')

    def test_read_only_root(self):
        hints = pqassay.startup_hints(self.NGINX_READ_ONLY, "1", False)
        self.assertEqual(len(hints), 1)
        self.assertIn("only /tmp is writable", hints[0])

    def test_dropped_capabilities(self):
        hints = pqassay.startup_hints(self.NGINX_NO_CAPS, "1", False)
        self.assertEqual(len(hints), 1)
        self.assertIn("capability dropped", hints[0])

    def test_out_of_memory(self):
        self.assertIn("512 MB", pqassay.startup_hints("", "137", True)[0])
        self.assertIn("512 MB", pqassay.startup_hints("", "137", False)[0])

    def test_wait_until_ready_reports_exit_code_and_hint(self):
        import subprocess
        from unittest import mock

        def fake_docker(*args, **kwargs):
            if args[0] == "inspect":
                return subprocess.CompletedProcess(args, 0, "false 1 false\n", "")
            return subprocess.CompletedProcess(args, 0, "", self.NGINX_READ_ONLY + "\n")
        with mock.patch.object(pqassay, "docker", fake_docker):
            with self.assertRaises(pqassay.InfraError) as ctx:
                pqassay.wait_until_ready("net", "img", "app", "host", 8443, 5)
        text = str(ctx.exception)
        self.assertIn("exited during start-up (exit code 1)", text)
        self.assertIn("Read-only file system", text)
        self.assertIn("Hint: the root file system is read-only", text)

    def test_an_ordinary_crash_gets_no_hint(self):
        self.assertEqual(pqassay.startup_hints("panic: config file not found", "2", False), [])


class DockerPreflightTest(unittest.TestCase):
    def run_with(self, outcome):
        import subprocess
        from unittest import mock

        def fake_run(cmd, **kwargs):
            if isinstance(outcome, Exception):
                raise outcome
            return subprocess.CompletedProcess(cmd, outcome[0], outcome[1], outcome[2])
        with mock.patch.object(pqassay.subprocess, "run", fake_run):
            pqassay.check_docker()

    def test_a_running_daemon_passes(self):
        self.run_with((0, "29.0.1\n", ""))

    def test_no_cli(self):
        with self.assertRaisesRegex(pqassay.InfraError, "Docker is not installed"):
            self.run_with(FileNotFoundError("docker"))

    def test_daemon_not_running(self):
        stderr = ("Client: Docker Engine\nCannot connect to the Docker daemon at "
                  "unix:///var/run/docker.sock. Is the docker daemon running?\n")
        with self.assertRaisesRegex(pqassay.InfraError,
                                    "cannot reach the Docker daemon.*Is the docker daemon running"):
            self.run_with((1, "", stderr))

    def test_daemon_hangs(self):
        import subprocess
        with self.assertRaisesRegex(pqassay.InfraError, "did not answer"):
            self.run_with(subprocess.TimeoutExpired("docker", 30))


class ToolVersionTest(unittest.TestCase):
    def test_action_ref_or_local(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"GITHUB_ACTION_REPOSITORY": "roei10101/pqassay",
                                          "GITHUB_ACTION_REF": "v0"}):
            self.assertEqual(pqassay.tool_version(), "roei10101/pqassay@v0")
        with mock.patch.dict(os.environ, {"GITHUB_ACTION_REPOSITORY": "",
                                          "GITHUB_ACTION_REF": ""}):
            self.assertEqual(pqassay.tool_version(), "local checkout")
        with mock.patch.dict(os.environ, {"GITHUB_ACTION_REPOSITORY": "a/b",
                                          "GITHUB_ACTION_REF": "x; rm -rf /"}):
            self.assertEqual(pqassay.tool_version(), "local checkout")

    def test_action_path_fallback(self):
        from unittest import mock
        env = {"GITHUB_ACTION_REPOSITORY": "", "GITHUB_ACTION_REF": ""}
        for path, want in (
                ("/home/runner/work/_actions/roei10101/pqassay/v0", "roei10101/pqassay@v0"),
                ("/r/_actions/a/b/feature/x", "a/b@feature/x"),
                ("/r/_actions/a/b", "local checkout"),
                ("/home/runner/work/repo/repo", "local checkout"),
                ("/r/_actions/a/b/x;rm", "local checkout")):
            with mock.patch.dict(os.environ, {**env, "GITHUB_ACTION_PATH": path}):
                self.assertEqual(pqassay.tool_version(), want, path)


class StartTlsTest(unittest.TestCase):
    """pqassay.yml server "starttls" (examples/postgres-*, mysql-*, mariadb-*)."""

    config = StartupTimeoutTest.config
    error = StartupTimeoutTest.error

    def test_config(self):
        self.assertIsNone(self.config("version: 0\nserver:\n  port: 1\n").server.starttls)
        cfg = self.config("version: 0\nserver:\n  port: 5432\n  starttls: postgres\n")
        self.assertEqual(cfg.server.starttls, "postgres")
        cfg = self.config("version: 0\nserver:\n  port: 3306\n  starttls: mysql\n")
        self.assertEqual(cfg.server.starttls, "mysql")
        self.assertIn("must be one of postgres, mysql",
                      self.error("version: 0\nserver:\n  port: 25\n  starttls: smtp\n"))
        self.assertIn("cannot be combined with 'starttls'",
                      self.error("version: 0\nserver:\n  port: 1\n  starttls: postgres\n"
                                 "  max-handshake-ms: 5\n"))
        self.assertIn("unknown keys in 'client'",
                      self.error("version: 0\nclient:\n  starttls: postgres\n"))
        # The mTLS probes compare HTTP responses, so they need TLS from the start.
        self.assertIn("'server.client-certificate' cannot be combined with 'starttls'",
                      self.error("version: 0\nserver:\n  port: 1\n  starttls: postgres\n"
                                 "  client-certificate: required\n"))

    def test_controls_run_the_same_clients_as_the_checks(self):
        # The controls must not run peers whose images were not pulled.
        from unittest import mock
        import controls
        cfg = self.config("version: 0\nserver:\n  port: 5432\n  starttls: postgres\n")
        self.assertEqual(pqassay.server_peer_profiles(cfg.server), [])
        plain = self.config("version: 0\nserver:\n  port: 1\n")
        self.assertEqual(pqassay.server_peer_profiles(plain.server),
                         pqassay.SERVER_PEER_PROFILES)
        seen = []

        class Stop(Exception):
            pass

        def fake_controls(ref, legacy, profiles=None):
            seen.append(profiles)
            raise Stop

        for config in (cfg, plain):
            with mock.patch.object(controls, "run_controls", fake_controls), \
                    self.assertRaises(Stop):
                pqassay.run_checks(config, "ref", "legacy", {}, build=False)
        self.assertEqual(seen, [[], pqassay.SERVER_PEER_PROFILES])
        needed = set(pqassay.required_reference_images(plain))
        self.assertEqual({p.image for p in seen[1]} - needed, set())

    def test_every_protocol_has_a_refusal_hint_and_a_schema_entry(self):
        self.assertEqual(set(pqassay.STARTTLS_REFUSAL_HINTS), set(pqassay.STARTTLS_PROTOCOLS))
        schema = json.loads((ROOT / "schema" / "pqassay.schema.json").read_text())
        server = schema["$defs"]["tlsServerRole"]["properties"]
        self.assertEqual(server["starttls"]["enum"], list(pqassay.STARTTLS_PROTOCOLS))

    def test_refused_upgrade(self):
        # Real s_client 3.5 output: MariaDB refusing a client host that
        # matches no account, and PostgreSQL with ssl = off.
        refused = probe_from_fixture("s_client-3.5-starttls-mysql-host-refused.txt")
        why = pqassay.starttls_refusal("mysql", [refused, refused])
        self.assertIn("did not upgrade the connection to TLS over mysql STARTTLS", why)
        self.assertIn("Only MySQL protocol version 10 is supported.", why)
        self.assertIn("matches no account", why)
        ssl_off = probe_from_fixture("s_client-3.5-starttls-postgres-ssl-off.txt")
        why = pqassay.starttls_refusal("postgres", [ssl_off])
        self.assertIn("ssl = on", why)
        self.assertNotIn("s_client:", why)

    def test_a_tls_level_failure_is_not_a_refused_upgrade(self):
        # MySQL 9.7 upgrades, then rejects the hybrid-only ClientHello: that
        # is a finding about TLS, reported by the checks.
        alert = probe_from_fixture("s_client-3.5-starttls-mysql-no-hybrid.txt")
        self.assertFalse(alert.handshake_ok)
        refused = probe_from_fixture("s_client-3.5-starttls-mysql-host-refused.txt")
        ok = probe_from_fixture("s_client-3.5-hybrid-ok.txt")
        self.assertIsNone(pqassay.starttls_refusal("mysql", [alert]))
        self.assertIsNone(pqassay.starttls_refusal("mysql", [refused, ok]))
        self.assertIsNone(pqassay.starttls_refusal(None, [refused]))

    def test_refused_upgrade_is_an_error_not_a_failed_check(self):
        from unittest import mock
        cfg = self.config("version: 0\nserver:\n  port: 3306\n  starttls: mysql\n")
        with mock.patch.object(pqassay, "run_probe",
                               lambda *a: probe_from_fixture(
                                   "s_client-3.5-starttls-mysql-host-refused.txt")), \
                self.assertRaisesRegex(pqassay.InfraError, "did not upgrade"):
            pqassay.probe_tls_server("net", "app", 3306, cfg.server, "ref", "legacy",
                                     strict=False)

    def test_peer_images_are_not_needed(self):
        cfg = self.config("version: 0\nserver:\n  port: 5432\n  starttls: postgres\n")
        self.assertEqual(pqassay.required_reference_images(cfg), ["reference", "legacy"])
        cfg = self.config("version: 0\nserver:\n  port: 1\n")
        self.assertIn("go-tls", pqassay.required_reference_images(cfg))

    def test_every_probe_upgrades_first_and_tls_only_peers_are_left_out(self):
        from unittest import mock
        cfg = self.config("version: 0\nserver:\n  port: 5432\n  starttls: postgres\n"
                          "  require-group: SecP384r1MLKEM1024\n")
        calls = []

        def fake_probe(network, image, peer, host, port, args):
            calls.append(args)
            return probe_from_fixture("s_client-3.5-hybrid-ok.txt", peer, args)

        def fake_session(network, image, host, port, starttls=None):
            calls.append(["session", starttls])
            return probe_from_fixture("s_client-3.5-hybrid-ok.txt"), [{}, {}]

        def must_not_run(*args, **kwargs):
            raise AssertionError("a TLS-only probe ran over STARTTLS")

        with mock.patch.object(pqassay, "run_probe", fake_probe), \
                mock.patch.object(pqassay, "run_session_probe", fake_session), \
                mock.patch.object(pqassay, "check_session_keys",
                                  lambda *a: pqassay.CheckResult("server.session-keys", "", "pass",
                                                                 "", "", {})), \
                mock.patch.object(pqassay, "run_peer_probe", must_not_run), \
                mock.patch.object(pqassay, "run_hybrid_share_probes", must_not_run):
            checks = pqassay.probe_tls_server("net", "app", 5432, cfg.server, "ref", "legacy",
                                              strict=False)
        probes = [c for c in calls if c[0] != "session"]
        self.assertEqual(len(probes), 6)
        for args in probes:
            self.assertEqual(args[:2], ["-starttls", "postgres"], args)
        self.assertIn(["session", "postgres"], calls)
        self.assertFalse([c.id for c in checks
                          if ".peer." in c.id or c.id == "server.hybrid-share-validation"])


class PerformanceBudgetTest(unittest.TestCase):
    """pqassay.yml max-handshake-bytes / max-handshake-ms and server.performance."""

    config = StartupTimeoutTest.config
    error = StartupTimeoutTest.error

    def downgrade(self, size=1857):
        p = probe_from_fixture("s_client-3.5-hybrid-ok.txt")
        p.handshake_bytes_read = size
        return p

    def test_byte_counts_only_for_completed_handshakes(self):
        p = probe_from_fixture("s_client-3.5-hybrid-ok.txt")
        self.assertEqual((p.handshake_bytes_read, p.handshake_bytes_written), (1857, 1567))
        p = probe_from_fixture("s_client-3.0-handshake-failure.txt", peer="legacy")
        self.assertIsNone(p.handshake_bytes_read)

    def test_config(self):
        cfg = self.config("version: 0\nserver:\n  port: 1\n")
        self.assertIsNone(cfg.server.max_handshake_bytes)
        self.assertIsNone(cfg.server.max_handshake_ms)
        cfg = self.config("version: 0\nserver:\n  port: 1\n  max-handshake-bytes: 14000\n"
                          "  max-handshake-ms: 2.5\n")
        self.assertEqual(cfg.server.max_handshake_bytes, 14000)
        self.assertEqual(cfg.server.max_handshake_ms, 2.5)
        self.assertIn("must be a whole number",
                      self.error("version: 0\nserver:\n  port: 1\n  max-handshake-bytes: 1.5\n"))
        self.assertIn("between 500 and",
                      self.error("version: 0\nserver:\n  port: 1\n  max-handshake-bytes: 10\n"))
        self.assertIn("must be a number",
                      self.error("version: 0\nserver:\n  port: 1\n  max-handshake-ms: fast\n"))
        self.assertIn("unknown keys in 'client'",
                      self.error("version: 0\nclient:\n  max-handshake-ms: 5\n"))

    def test_size_within_and_over_budget(self):
        c = pqassay.check_performance(self.downgrade(10219), 14000, None, None, None)
        self.assertEqual(c.status, "pass")
        self.assertIn("10,219 bytes", c.details)
        self.assertNotIn("congestion window", c.details)
        c = pqassay.check_performance(self.downgrade(15792), 14000, None, None, None)
        self.assertEqual(c.status, "fail")
        self.assertIn("15,792 bytes is over the budget of 14,000 bytes", c.summary)
        self.assertIn("congestion window", c.details)
        self.assertEqual(c.probe["performance"]["handshake_bytes"], 15792)

    def test_time_budget_uses_the_measurement(self):
        timing = {"ok": True, "median_ms": 1.4, "p95_ms": 1.9, "handshakes": 50,
                  "group": "X25519MLKEM768"}
        classical = {"ok": True, "median_ms": 1.1}
        c = pqassay.check_performance(self.downgrade(), None, 50, timing, classical)
        self.assertEqual(c.status, "pass")
        self.assertIn("Median full handshake 1.4 ms", c.details)
        self.assertIn("classical X25519 only: 1.1 ms", c.details)
        self.assertIn("compare them between runs", c.details)
        c = pqassay.check_performance(self.downgrade(), None, 1, timing, classical)
        self.assertEqual(c.status, "fail")
        self.assertIn("1.4 ms is over the budget of 1 ms", c.summary)

    def test_unmeasurable_budget_warns(self):
        c = pqassay.check_performance(self.downgrade(), None, 50,
                                      {"ok": False, "error": "remote error: tls: handshake failure"},
                                      None)
        self.assertEqual(c.status, "warn")
        self.assertIn("handshake failure", c.summary)
        failed = probe_from_fixture("s_client-3.0-handshake-failure.txt", peer="legacy")
        c = pqassay.check_performance(failed, 14000, None, None, None)
        self.assertEqual(c.status, "warn")

    def test_slow_first_run_is_measured_again(self):
        from unittest import mock
        runs = iter([{"ok": True, "median_ms": 90.0}, {"ok": True, "median_ms": 3.0},
                     {"ok": True, "median_ms": 2.0}])
        with mock.patch.object(pqassay, "run_bench_probe", lambda *a: next(runs)):
            timing, classical = pqassay.measure_handshake_time("net", "host", 1, 50)
        self.assertEqual(timing["median_ms"], 3.0)
        self.assertEqual(timing["runs"], 2)
        self.assertEqual(classical["median_ms"], 2.0)
        runs = iter([{"ok": True, "median_ms": 3.0}, {"ok": True, "median_ms": 2.0}])
        with mock.patch.object(pqassay, "run_bench_probe", lambda *a: next(runs)):
            timing, classical = pqassay.measure_handshake_time("net", "host", 1, 50)
        self.assertNotIn("runs", timing)  # within budget: measured once
        self.assertEqual(classical["median_ms"], 2.0)
        with mock.patch.object(pqassay, "run_bench_probe",
                               lambda *a: {"ok": False, "error": "x"}):
            timing, classical = pqassay.measure_handshake_time("net", "host", 1, 50)
        self.assertFalse(timing["ok"])
        self.assertIsNone(classical)


class ProxyForwardingTest(unittest.TestCase):
    """pqassay.yml "upstream:" and the check server.proxy-forwarding."""

    def test_forwarding_probe_presents_the_client_certificate_in_mtls_mode(self):
        from unittest import mock
        seen = []

        def fake_run(*args, **kwargs):
            seen.append(args)
            return mock.Mock(stdout="HTTP/1.1 200 OK\n", stderr="")

        with mock.patch.object(pqassay, "docker_run_probe", fake_run):
            pqassay.run_forwarding_probe("net", "ref", "app", 443, "/")
            with mock.patch.object(pqassay, "MTLS_CLIENT_DIR", Path("/tmp/c")):
                pqassay.run_forwarding_probe("net", "ref", "app", 443, "/")
        self.assertNotIn("-cert", seen[0])
        self.assertIn("-cert", seen[1])
        self.assertIn(f"/tmp/c:{pqassay.MTLS_MOUNT}:ro", seen[1])

    config = StartupTimeoutTest.config
    error = StartupTimeoutTest.error
    server = "version: 0\nserver:\n  port: 8443\n"

    def upstream(self):
        return self.config(self.server + "upstream:\n  port: 9443\n").upstream

    def test_config(self):
        self.assertIsNone(self.config(self.server).upstream)
        up = self.upstream()
        self.assertEqual((up.host, up.path, up.role.port), ("app", "/", 9443))
        self.assertEqual(up.role.startup_timeout, pqassay.READY_TIMEOUT_S)
        up = self.config(self.server + "upstream:\n  port: 9443\n  host: backend\n"
                         "  path: /healthz?full=1\n  startup-timeout: 90\n").upstream
        self.assertEqual((up.host, up.path, up.role.startup_timeout),
                         ("backend", "/healthz?full=1", 90))

    def test_separate_builds_tag_the_upstream_too(self):
        # A proposed fix (and compare-base) builds the whole configuration
        # again under its own tags; with an upstream that used to raise
        # KeyError: 'upstream' before any check ran.
        from unittest import mock
        cfg = self.config(self.server + "upstream:\n  port: 9443\n")
        built = []

        class Stop(Exception):
            pass

        def fake_side_by_side(tasks):
            built.extend(task[1] for task in tasks)
            raise Stop
        tags = pqassay.app_image_tags("fix-1", "t")
        self.assertEqual(set(tags), set(pqassay.APP_IMAGE_ROLES))
        with mock.patch.object(pqassay, "_run_side_by_side", fake_side_by_side), \
                self.assertRaises(Stop):
            pqassay.run_checks(cfg, "ref", "legacy", tags, build=True, ensure_peers=False)
        self.assertEqual(built, ["pqassay/app-under-test:fix-1-server-t",
                                 "pqassay/app-under-test:fix-1-upstream-t"])

    def test_config_errors(self):
        self.assertIn("needs a 'server:' section",
                      self.error("version: 0\nkat:\n  context: .\nupstream:\n  port: 9443\n"))
        self.assertIn("'upstream.port' must be an integer",
                      self.error(self.server + "upstream:\n  host: app\n"))
        for host in ("app-under-test", "app.internal", "-x", "a b"):
            self.assertIn("'upstream.host'",
                          self.error(self.server + f"upstream:\n  port: 1\n  host: {host}\n"),
                          host)
        for path in ("healthz", "/a b", "/" + "x" * 200):
            self.assertIn("'upstream.path'",
                          self.error(self.server + f"upstream:\n  port: 1\n  path: {path}\n"),
                          path)
        self.assertIn("unknown keys in 'upstream'",
                      self.error(self.server + "upstream:\n  port: 1\n  require-group: MLKEM768\n"))
        self.assertIn("cannot be combined",
                      self.error("version: 0\nendpoint:\n  host: example.com\n"
                                 "upstream:\n  port: 1\n"))

    def outcome(self, stdout, handshake=True, log=None):
        p = probe_from_fixture("s_client-3.5-hybrid-ok.txt" if handshake
                               else "s_client-3.0-handshake-failure.txt")
        return pqassay.check_proxy_forwarding(p, pqassay.http_status_line(stdout),
                                              self.upstream(), log)

    def test_status_line_from_real_s_client_output(self):
        # Recorded with examples/proxy-good and proxy-broken-upstream-groups.
        for name, line in (("s_client-3.5-proxy-200.txt", "HTTP/1.1 200 ok"),
                           ("s_client-3.5-proxy-502.txt", "HTTP/1.1 502 Bad Gateway")):
            text = (FIXTURES / name).read_text()
            self.assertEqual(pqassay.http_status_line(text), line, name)
            p = probe_from_fixture(name)
            self.assertEqual((p.handshake_ok, p.group), (True, "X25519MLKEM768"), name)
        # Only a line that starts with the status counts, not text inside one.
        self.assertIsNone(pqassay.http_status_line("subject=CN=HTTP/1.1 200 ok\n"))

    def test_pass_on_an_answer_from_the_application(self):
        c = self.outcome((FIXTURES / "s_client-3.5-proxy-200.txt").read_text())
        self.assertEqual((c.id, c.status), ("server.proxy-forwarding", "pass"))
        self.assertIn('"HTTP/1.1 200 ok" from app:9443', c.summary)
        self.assertEqual(c.probe["http_status"], "HTTP/1.1 200 ok")
        # An application error is the application's answer, not the proxy's.
        self.assertEqual(self.outcome("HTTP/1.1 500 Internal Server Error\r\n").status, "pass")

    def test_gateway_errors_fail_with_the_proxy_log(self):
        log = pqassay.upstream_log_lines(
            "2026/12/17 [notice] start worker process 7\n"
            "2026/12/17 [error] SSL_do_handshake() failed (SSL: error:0A000410) "
            "while SSL handshaking to upstream, client: 172.22.0.4\n")
        self.assertEqual(len(log), 1)
        c = self.outcome((FIXTURES / "s_client-3.5-proxy-502.txt").read_text(), log=log)
        self.assertEqual(c.status, "fail")
        for code in ("502 Bad Gateway", "503 Service Unavailable", "504 Gateway Timeout"):
            c = self.outcome(f"HTTP/1.1 {code}\r\nServer: nginx\r\n", log=log)
            self.assertEqual(c.status, "fail", code)
            self.assertIn(code, c.summary)
            self.assertIn("handshaking to upstream", c.details)

    def test_no_response_or_no_handshake_fails(self):
        c = self.outcome("closed\n")
        self.assertEqual(c.status, "fail")
        self.assertIn("no HTTP response", c.summary)
        c = self.outcome("", handshake=False)
        self.assertEqual(c.status, "fail")
        self.assertIn("server.interop", c.details)

    def test_haproxy_log_lines_are_about_the_backend_only(self):
        # Real HAProxy 3.2.28 output (examples/haproxy-proxy-broken-upstream-
        # curves, with and without "check" on the server line). The client-side
        # handshake failures from pqassay's own probes must not be quoted.
        log = pqassay.upstream_log_lines(
            (FIXTURES / "haproxy-3.2-upstream-curves.txt").read_text(), limit=10)
        self.assertEqual(log, [
            'Server app/app is DOWN, reason: Layer6 invalid response, info: "SSL handshake '
            'failure", check duration: 0ms. 0 active and 0 backup servers left. 0 sessions '
            'active, 0 requeued, 0 remaining in queue.',
            "backend 'app' has no server available!",
            "backend app has no server available!",
            '172.22.0.4:46448 [18/Dec/2026:19:15:18.561] https~ app/<NOSRV> 0/-1/-1/-1/0 503 '
            '217 - - SC-- 1/1/0/0/0 0/0 "GET / HTTP/1.1"',
            '172.22.0.4:39654 [18/Dec/2026:19:14:56.621] https~ app/app 0/0/-1/-1/3010 503 '
            '217 - - SC-- 1/1/0/0/3 0/0 "GET / HTTP/1.1"'])
        self.assertEqual(pqassay.upstream_log_lines(
            '1.2.3.4:1 [18/Dec/2026:19:14:57.001] https~ app/app 0/0/1/2/3 200 512 - - ---- '
            '1/1/0/0/0 0/0 "GET / HTTP/1.1"\n'
            "2026/12/17 [info] SSL_do_handshake() failed while SSL handshaking, client: 1.2.3.4"),
            [])

    def test_upstream_log_lines_keep_the_last_few(self):
        lines = [f"[error] {i} connect() failed while connecting to upstream" for i in range(5)]
        self.assertEqual(pqassay.upstream_log_lines("\n".join(lines)), lines[-3:])
        self.assertEqual(pqassay.upstream_log_lines("nothing relevant"), [])
        self.assertTrue(pqassay.upstream_log_lines("upstream " + "x" * 1000)[0].endswith(" ..."))


class ProxyUpstreamGroupTest(unittest.TestCase):
    """server.proxy-upstream-group, from s_server traces recorded behind nginx
    (examples/proxy-*): what the proxy offers the application."""

    upstream = ProxyForwardingTest.upstream
    config = ProxyForwardingTest.config
    server = ProxyForwardingTest.server

    def check(self, fixture, strict=False):
        trace = (FIXTURES / fixture).read_text() if fixture else ""
        return pqassay.check_proxy_upstream_group(trace, self.upstream(), strict)

    def test_hybrid_upstream_passes(self):
        c = self.check("s_server-3.5-proxy-upstream-hybrid.txt")
        self.assertEqual((c.id, c.status), ("server.proxy-upstream-group", "pass"))
        self.assertIn("offered X25519MLKEM768", c.summary)
        self.assertIn("agreed on X25519MLKEM768", c.summary)
        self.assertEqual(c.probe["offered_groups"][:2], ["X25519MLKEM768", "X25519"])
        self.assertEqual(c.probe["role"], "client")

    def test_classical_upstream_warns_and_fails_when_strict(self):
        c = self.check("s_server-3.5-proxy-upstream-classical.txt")
        self.assertEqual(c.status, "warn")
        self.assertIn("only classical groups", c.summary)
        self.assertIn("X25519 and secp256r1", c.summary)
        self.assertEqual(c.probe["group"], "X25519")
        self.assertEqual(self.check("s_server-3.5-proxy-upstream-classical.txt",
                                    strict=True).status, "fail")

    def test_plain_http_upstream_is_named(self):
        c = self.check("s_server-3.5-proxy-upstream-plain-http.txt")
        self.assertEqual(c.status, "warn")
        self.assertIn("plain HTTP", c.summary)
        self.assertTrue(c.probe["errors"])
        self.assertEqual(self.check("s_server-3.5-proxy-upstream-plain-http.txt",
                                    strict=True).status, "fail")

    def test_no_connection_is_a_warning_even_when_strict(self):
        # Nothing to judge: the proxy never connected upstream.
        for strict in (False, True):
            c = self.check(None, strict)
            self.assertEqual(c.status, "warn")
            self.assertIn("did not open a connection", c.summary)


class HandshakeSizeComparisonTest(unittest.TestCase):
    def result(self, size):
        probe = {"peer": "reference", "role": "server", "handshake_ok": True,
                 "handshake_bytes_read": size}
        return {"overall": "pass", "checks": [{"id": "server.downgrade", "status": "pass",
                                               "probe": probe}]}

    def test_reports_a_real_change_only(self):
        comp = pqassay.compare_results(self.result(15792), self.result(10219))
        self.assertEqual(comp["handshake_bytes"], {"base": 10219, "now": 15792})
        self.assertIn("grows the server's handshake from 10,219 to 15,792 bytes",
                      pqassay._comparison_headline(comp))
        comp = pqassay.compare_results(self.result(10300), self.result(10219))
        self.assertNotIn("handshake_bytes", comp)
        comp = pqassay.compare_results(self.result(None), self.result(10219))
        self.assertNotIn("handshake_bytes", comp)
        self.assertEqual(pqassay._comparison_headline(comp),
                         "Compared with the base branch: no check changed its result.")


class DocsVersionTest(unittest.TestCase):
    def test_clone_commands_use_the_latest_release(self):
        import re
        versions = re.findall(r"^## \[(\d+\.\d+\.\d+)\] - ",
                              (ROOT / "CHANGELOG.md").read_text(), re.M)
        self.assertTrue(versions)
        for doc in ("README.md", "docs/quickstart.md"):
            tags = re.findall(r"git clone --depth 1 --branch (v\S+) https://github.com/"
                              r"roei10101/pqassay", (ROOT / doc).read_text())
            self.assertTrue(tags, doc)
            self.assertEqual(set(tags), {f"v{versions[0]}"}, doc)
        self.assertEqual(pqassay.TOOL_VERSION, versions[0])
