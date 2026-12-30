"""Signature hybride des rapports : intégrité vérifiable hors ligne, y compris face à un adversaire quantique."""
import base64
import json

from .pqc import hybrid, keystore


def canonical_json(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_data(data):
    public, secret = keystore.signing_keys()
    signature = hybrid.sign(secret, canonical_json(data))
    return {
        "suite": hybrid.SIG_SUITE.decode(),
        "signature": base64.b64encode(signature).decode(),
        "key_fingerprint": hybrid.fingerprint(public),
    }


def unsigned(data):
    return {k: v for k, v in data.items() if k != "sig"}


def export_signed(data):
    public, _ = keystore.signing_keys()
    body = unsigned(data)
    sig = data.get("sig") or {}
    return {
        "report": body,
        "suite": sig.get("suite", hybrid.SIG_SUITE.decode()),
        "signature": sig.get("signature"),
        "public_key": base64.b64encode(public).decode(),
    }
