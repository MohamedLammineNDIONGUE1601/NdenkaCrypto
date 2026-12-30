import base64
import json
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase, override_settings

from .engine.certs import analyze_pem
from .engine.scanner import scan_source
from .engine.tvla import analyze_traces
from .pqc import agility, hybrid

VULNERABLE_CODE = '''
from Crypto.PublicKey import RSA
import hashlib, random
key = RSA.generate(1024)
h = hashlib.md5(b"x").hexdigest()
cipher = AES.new(k, AES.MODE_ECB)
password = "supersecret123"
if mac == expected:
    pass
nonce = random.random()
# ML-KEM-768 à venir
'''


def make_cert(bits=2048, days=365):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.example")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(Encoding.PEM)


class ScannerTests(SimpleTestCase):
    def test_detects_risky_patterns(self):
        report = scan_source(VULNERABLE_CODE)
        ids = {f["rule_id"] for f in report["findings"]}
        for expected in ("NDK-PQ-001", "NDK-BR-001", "NDK-BP-001", "NDK-BP-002", "NDK-BP-003",
                         "NDK-BP-005", "NDK-BP-006", "NDK-OK-001"):
            self.assertIn(expected, ids)
        self.assertLess(report["score"], 50)
        self.assertIn("transition", report["readiness"])

    def test_clean_code_scores_100(self):
        self.assertEqual(scan_source("def add(a, b):\n    return a + b\n")["score"], 100)


class CertTests(SimpleTestCase):
    def test_rsa_cert_flagged_quantum_vulnerable(self):
        report = analyze_pem(make_cert(2048, days=365 * 10), target_year=2030)
        entry = report["certs"][0]
        self.assertTrue(entry["quantum_vulnerable"])
        self.assertTrue(entry["is_ca"])
        self.assertIn("NDK-CERT-001", {f["rule_id"] for f in entry["findings"]})

    def test_short_rsa_key_is_critical(self):
        report = analyze_pem(make_cert(1024), target_year=2030)
        self.assertIn("NDK-CERT-003", {f["rule_id"] for f in report["certs"][0]["findings"]})

    def test_invalid_pem_rejected(self):
        with self.assertRaises(ValueError):
            analyze_pem(b"pas un certificat", 2030)


class TvlaTests(SimpleTestCase):
    @staticmethod
    def _csv(leak):
        rng = np.random.default_rng(1)
        rows = []
        for label, offset in (("fixed", 1.0 if leak else 0.0), ("random", 0.0)):
            for _ in range(200):
                trace = rng.normal(0, 0.5, 50)
                trace[10] += offset
                rows.append(label + "," + ",".join(f"{v:.5f}" for v in trace))
        return "\n".join(rows)

    def test_detects_leak_at_known_point(self):
        result = analyze_traces(self._csv(True))
        self.assertTrue(result["leak"])
        self.assertEqual(result["top_points"][0]["index"], 10)

    def test_no_leak(self):
        self.assertFalse(analyze_traces(self._csv(False))["leak"])

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            analyze_traces("a,1,2\nb,1,2\nc,1,2")


class HybridTests(SimpleTestCase):
    def test_kem_roundtrip_and_seal(self):
        public, secret = hybrid.kem_keygen()
        ct, key = hybrid.encapsulate(public)
        self.assertEqual(key, hybrid.decapsulate(secret, ct))
        envelope = hybrid.seal(public, b"code sensible", aad=b"ctx")
        self.assertEqual(hybrid.open_sealed(secret, envelope, aad=b"ctx"), b"code sensible")

    def test_tampering_and_wrong_context_rejected(self):
        public, secret = hybrid.kem_keygen()
        envelope = bytearray(hybrid.seal(public, b"secret", aad=b"ctx"))
        with self.assertRaises(hybrid.PQCError):
            hybrid.open_sealed(secret, bytes(envelope), aad=b"autre")
        envelope[-1] ^= 1
        with self.assertRaises(hybrid.PQCError):
            hybrid.open_sealed(secret, bytes(envelope), aad=b"ctx")

    def test_signature_requires_both_components(self):
        public, secret = hybrid.sig_keygen()
        sig = hybrid.sign(secret, b"message")
        self.assertTrue(hybrid.verify(public, b"message", sig))
        self.assertFalse(hybrid.verify(public, b"autre message", sig))
        ed_sig, pq_sig = hybrid.unpack(sig, 2)
        self.assertFalse(hybrid.verify(public, b"message", hybrid.pack(b"\x00" * len(ed_sig), pq_sig)))
        self.assertFalse(hybrid.verify(public, b"message", hybrid.pack(ed_sig, b"\x00" * len(pq_sig))))
        self.assertFalse(hybrid.verify(public, b"message", b"garbage"))


class AgilityTests(SimpleTestCase):
    def test_negotiation_prefers_strongest(self):
        self.assertEqual(agility.negotiate(["classical", "hybrid"], "hybrid"), "hybrid")
        self.assertEqual(agility.negotiate(["hybrid", "pqc"], "classical"), "pqc")

    def test_downgrade_refused(self):
        with self.assertRaises(agility.NegotiationError):
            agility.negotiate(["classical"], "hybrid")

    def test_mosca(self):
        self.assertTrue(agility.mosca(10, 3, 4))
        self.assertFalse(agility.mosca(1, 1, 10))


@override_settings(NDEENKA_API_TOKEN="token-de-test", NDEENKA_MIN_MODE="hybrid")
class ApiAndWebTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls._override = override_settings(NDEENKA_KEY_DIR=cls._tmp.name)
        cls._override.enable()
        super().setUpClass()

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        cls._override.disable()
        cls._tmp.cleanup()

    auth = {"HTTP_AUTHORIZATION": "Bearer token-de-test"}

    def _status(self):
        response = self.client.get("/api/v1/pqc/status")
        self.assertEqual(response.status_code, 200)
        return response, json.loads(response.content)

    def test_status_is_signed_and_verifiable(self):
        response, data = self._status()
        public = base64.b64decode(data["signature_public_key"])
        signature = base64.b64decode(response["X-Ndeenka-Signature"])
        self.assertTrue(hybrid.verify(public, response.content, signature))
        self.assertFalse(hybrid.verify(public, response.content + b" ", signature))

    def test_auth_required(self):
        self.assertEqual(self.client.post("/api/v1/scan/code", "{}", content_type="application/json").status_code, 401)
        with override_settings(NDEENKA_API_TOKEN=""):
            self.assertEqual(self.client.post("/api/v1/scan/code", "{}", content_type="application/json",
                                              **self.auth).status_code, 503)

    def test_scan_code_plain_and_sealed(self):
        plain = self.client.post("/api/v1/scan/code", json.dumps({"code": VULNERABLE_CODE}),
                                 content_type="application/json", **self.auth)
        self.assertEqual(plain.status_code, 200)
        report = json.loads(plain.content)["report"]
        self.assertTrue(report["findings_total"] > 0 and report["sig"]["signature"])

        _, status = self._status()
        envelope = hybrid.seal(base64.b64decode(status["kem_public_key"]), VULNERABLE_CODE.encode(), aad=b"scan/code")
        sealed = self.client.post("/api/v1/scan/code", json.dumps({"sealed": base64.b64encode(envelope).decode()}),
                                  content_type="application/json", **self.auth)
        self.assertEqual(sealed.status_code, 200)
        self.assertEqual(json.loads(sealed.content)["report"]["findings_total"], report["findings_total"])

        broken = bytearray(envelope)
        broken[-1] ^= 1
        bad = self.client.post("/api/v1/scan/code", json.dumps({"sealed": base64.b64encode(bytes(broken)).decode()}),
                               content_type="application/json", **self.auth)
        self.assertEqual(bad.status_code, 400)

    def test_negotiate_blocks_downgrade(self):
        ok = self.client.post("/api/v1/negotiate", json.dumps({"modes": ["classical", "hybrid"]}),
                              content_type="application/json")
        self.assertEqual(json.loads(ok.content)["mode"], "hybrid")
        refused = self.client.post("/api/v1/negotiate", json.dumps({"modes": ["classical"]}),
                                   content_type="application/json")
        self.assertEqual(refused.status_code, 426)

    def _login(self):
        self.client.force_login(User.objects.create_user("auditeur"))

    def test_web_pages_require_login(self):
        for url in ("/", "/historique/", "/rapport/1/", "/rapport/1/export.json"):
            self.assertRedirects(self.client.get(url), f"/accueil/?next={url}")
        for url in ("/code/", "/certificat/", "/tvla/"):
            self.assertRedirects(self.client.post(url), f"/accueil/?next={url}")

    def test_signup_logout_login(self):
        password = "Teranga-Audit-2026!"
        response = self.client.post("/accueil/", {
            "action": "signup", "next": "/historique/", "signup-username": "awa",
            "signup-password1": password, "signup-password2": password})
        self.assertRedirects(response, "/historique/")
        self.assertRedirects(self.client.post("/deconnexion/"), "/accueil/")
        response = self.client.post("/accueil/", {
            "action": "login", "next": "https://evil.example/",
            "login-username": "awa", "login-password": password})
        self.assertRedirects(response, "/")

    def test_google_button_disabled_without_credentials(self):
        with override_settings(GOOGLE_LOGIN_ENABLED=False):
            response = self.client.get("/accueil/")
        self.assertContains(response, "n'est pas encore configurée")
        self.assertNotContains(response, "/comptes/google/login/")

    def test_google_button_starts_oauth_flow(self):
        providers = {"google": {"APPS": [{"client_id": "id-de-test", "secret": "secret-de-test"}]}}
        with override_settings(GOOGLE_LOGIN_ENABLED=True, SOCIALACCOUNT_PROVIDERS=providers):
            self.assertContains(self.client.get("/accueil/?next=/historique/"), "/comptes/google/login/")
            response = self.client.post("/comptes/google/login/?process=login")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith("https://accounts.google.com/"))
        self.assertIn("client_id=id-de-test", response["Location"])

    def test_bad_login_stays_on_welcome(self):
        response = self.client.post("/accueil/", {
            "action": "login", "login-username": "awa", "login-password": "faux"})
        self.assertTrue(response.context["login_form"].errors)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_welcome_audio_supports_ranges(self):
        audio = Path(self._tmp.name) / "a.mp4"
        audio.write_bytes(b"0123456789")
        with override_settings(NDEENKA_WELCOME_AUDIO=audio):
            self.assertContains(self.client.get("/accueil/"), "welcome-audio")
            self.assertEqual(self.client.get("/accueil/audio/").content, b"0123456789")
            part = self.client.get("/accueil/audio/", HTTP_RANGE="bytes=2-4")
            self.assertEqual((part.status_code, part.content, part["Content-Range"]),
                             (206, b"234", "bytes 2-4/10"))
            self.assertEqual(self.client.get("/accueil/audio/", HTTP_RANGE="bytes=-3").content, b"789")
            self.assertEqual(self.client.get("/accueil/audio/", HTTP_RANGE="bytes=20-").status_code, 416)
        with override_settings(NDEENKA_WELCOME_AUDIO=audio.with_name("absent.mp4")):
            self.assertNotContains(self.client.get("/accueil/"), "welcome-audio")
            self.assertEqual(self.client.get("/accueil/audio/").status_code, 404)

    def test_web_flow_and_signed_export(self):
        self._login()
        self.assertEqual(self.client.get("/").status_code, 200)
        response = self.client.post("/code/", {"code-code": VULNERABLE_CODE}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Rapport signé")
        report_id = response.redirect_chain[-1][0].rstrip("/").split("/")[-1]
        export = json.loads(self.client.get(f"/rapport/{report_id}/export.json").content)
        from .signing import canonical_json
        self.assertTrue(hybrid.verify(base64.b64decode(export["public_key"]), canonical_json(export["report"]),
                                      base64.b64decode(export["signature"])))
        self.assertEqual(self.client.get("/historique/").status_code, 200)

    def test_cert_and_tvla_web(self):
        self._login()
        r = self.client.post("/certificat/", {"cert-pem": make_cert(2048, 3650).decode()}, follow=True)
        self.assertContains(r, "vulnérable au quantique")
        bad = self.client.post("/certificat/", {"cert-pem": "nope"})
        self.assertContains(bad, "Aucun certificat PEM valide")
