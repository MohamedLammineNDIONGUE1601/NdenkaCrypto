"""API JSON d'intégration : chaque réponse est signée (Ed25519 + ML-DSA-65) et la réception de code
sensible peut se faire chiffrée en hybride (X25519 + ML-KEM-768), même si TLS reste classique."""
import base64
import binascii
import hmac
import json

from django.conf import settings
from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from .engine.certs import analyze_pem
from .engine.scanner import scan_source
from .models import Report
from .pqc import agility, hybrid, keystore
from .pqc.backend import PQCUnavailable, get_backend
from .signing import sign_data


def _b64(raw):
    return base64.b64encode(raw).decode()


def _json(data, status=200):
    body = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    response = HttpResponse(body, content_type="application/json", status=status)
    try:
        _, secret = keystore.signing_keys()
        response["X-Ndeenka-Suite"] = hybrid.SIG_SUITE.decode()
        response["X-Ndeenka-Signature"] = _b64(hybrid.sign(secret, body))
    except PQCUnavailable:
        response["X-Ndeenka-Signature"] = "unavailable"
    return response


def _error(message, status):
    return _json({"error": message}, status)


def _authorized(request):
    token = settings.NDEENKA_API_TOKEN
    if not token:
        return _error("API d'analyse désactivée : définir NDEENKA_API_TOKEN.", 503)
    supplied = request.headers.get("Authorization", "")
    if not hmac.compare_digest(supplied.encode(), f"Bearer {token}".encode()):
        return _error("Jeton invalide ou absent.", 401)
    return None


def _body(request):
    try:
        data = json.loads(request.body or b"{}")
    except (ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


@require_GET
def status(request):
    try:
        backend = get_backend()
        sig_pub, _ = keystore.signing_keys()
        kem_pub, _ = keystore.kem_keys()
    except PQCUnavailable as exc:
        return _error(str(exc), 503)
    return _json({
        "backend": backend.name,
        "production_grade_backend": backend.production_grade,
        "kem_suite": hybrid.KEM_SUITE.decode(),
        "signature_suite": hybrid.SIG_SUITE.decode(),
        "minimum_mode": settings.NDEENKA_MIN_MODE,
        "pqc_target_year": settings.NDEENKA_PQC_TARGET_YEAR,
        "signature_public_key": _b64(sig_pub),
        "kem_public_key": _b64(kem_pub),
    })


@csrf_exempt
@require_POST
def negotiate(request):
    data = _body(request)
    if data is None or not isinstance(data.get("modes"), list):
        return _error("Corps JSON attendu : {\"modes\": [\"classical\", \"hybrid\", \"pqc\"]}.", 400)
    try:
        mode = agility.negotiate([m for m in data["modes"] if isinstance(m, str)], settings.NDEENKA_MIN_MODE)
    except agility.NegotiationError as exc:
        return _error(str(exc), 426)
    return _json({"mode": mode, "minimum_mode": settings.NDEENKA_MIN_MODE})


@require_GET
def recommend(request):
    try:
        shelf = float(request.GET.get("shelf_life", ""))
        migration = float(request.GET.get("migration", "3"))
    except ValueError:
        return _error("Paramètres numériques attendus : shelf_life (années), migration (années).", 400)
    return _json(agility.recommend(shelf, migration, settings.NDEENKA_PQC_TARGET_YEAR))


def _store(kind, title, data):
    data = dict(data)
    data["sig"] = sign_data(data)
    report = Report.objects.create(kind=kind, title=title, score=data.get("score"), data=data)
    return _json({"report_id": report.pk, "report": data})


@csrf_exempt
@require_POST
def scan_code(request):
    denied = _authorized(request)
    if denied:
        return denied
    data = _body(request)
    if data is None:
        return _error("Corps JSON invalide.", 400)
    if "sealed" in data:  # code chiffré en hybride pour le serveur
        try:
            _, secret = keystore.kem_keys()
            text = hybrid.open_sealed(secret, base64.b64decode(data["sealed"], validate=True),
                                      aad=b"scan/code").decode("utf-8", errors="replace")
        except (binascii.Error, TypeError, ValueError, hybrid.PQCError):
            return _error("Enveloppe chiffrée invalide ou altérée.", 400)
    elif isinstance(data.get("code"), str):
        text = data["code"]
    else:
        return _error("Fournir \"code\" (texte) ou \"sealed\" (enveloppe hybride en base64).", 400)
    return _store(Report.KIND_CODE, str(data.get("name") or "Audit de code (API)")[:160], scan_source(text))


@csrf_exempt
@require_POST
def scan_cert(request):
    denied = _authorized(request)
    if denied:
        return denied
    data = _body(request)
    if data is None or not isinstance(data.get("pem"), str):
        return _error("Fournir \"pem\" (texte PEM).", 400)
    try:
        report = analyze_pem(data["pem"].encode("utf-8"), settings.NDEENKA_PQC_TARGET_YEAR)
    except ValueError as exc:
        return _error(str(exc), 400)
    return _store(Report.KIND_CERT, str(data.get("name") or "Analyse de certificats (API)")[:160], report)


@csrf_exempt
@require_POST
def verify(request):
    data = _body(request)
    try:
        public = base64.b64decode(data["public_key"], validate=True)
        message = base64.b64decode(data["message_b64"], validate=True)
        signature = base64.b64decode(data["signature"], validate=True)
    except (TypeError, KeyError, binascii.Error):
        return _error("Champs base64 attendus : public_key, message_b64, signature.", 400)
    return _json({"valid": hybrid.verify(public, message, signature)})
