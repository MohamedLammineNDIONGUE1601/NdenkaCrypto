"""Analyse de chaînes de certificats X.509 (PEM) : préparation de la migration des PKI."""
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from .rules import SEVERITY_LABEL
from .scoring import compute_score, count_by_severity, score_label

_PQC_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}
_PQC_OIDS.update({f"2.16.840.1.101.3.4.3.{n}": "SLH-DSA (FIPS 205)" for n in range(20, 32)})


def _dt(cert, attr):
    value = getattr(cert, attr + "_utc", None)
    return value if value is not None else getattr(cert, attr).replace(tzinfo=timezone.utc)


def _describe_key(cert):
    """Retourne (libellé, vulnérable au quantique, post-quantique, taille RSA)."""
    oid = cert.public_key_algorithm_oid.dotted_string
    if oid in _PQC_OIDS:
        return _PQC_OIDS[oid], False, True, None
    try:
        pub = cert.public_key()
    except Exception:
        return f"Algorithme non reconnu ({oid})", False, False, None
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA-{pub.key_size}", True, False, pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECC ({pub.curve.name})", True, False, None
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", True, False, None
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", True, False, None
    if isinstance(pub, dsa.DSAPublicKey):
        return f"DSA-{pub.key_size}", True, False, None
    return f"Algorithme non reconnu ({oid})", False, False, None


def _finding(rule_id, severity, title, detail):
    return {"rule_id": rule_id, "severity": severity, "severity_label": SEVERITY_LABEL[severity],
            "title": title, "detail": detail}


def analyze_pem(data, target_year, now=None):
    try:
        certs = x509.load_pem_x509_certificates(data)
    except ValueError:
        raise ValueError("Aucun certificat PEM valide trouvé (attendu : -----BEGIN CERTIFICATE-----).")
    if not certs:
        raise ValueError("Aucun certificat PEM valide trouvé.")
    now = now or datetime.now(timezone.utc)

    entries, all_findings = [], []
    for cert in certs[:20]:
        label, quantum_vulnerable, is_pqc, rsa_bits = _describe_key(cert)
        not_after = _dt(cert, "not_valid_after")
        not_before = _dt(cert, "not_valid_before")
        days_left = (not_after - now).days
        try:
            sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
        except Exception:
            sig_hash = None
        try:
            is_ca = bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        except x509.ExtensionNotFound:
            is_ca = False
        self_signed = cert.subject == cert.issuer

        findings = []
        if quantum_vulnerable:
            outlives = not_after.year > target_year
            role = "autorité (CA)" if is_ca else "certificat final"
            if outlives:
                findings.append(_finding(
                    "NDK-CERT-001", "high" if is_ca else "medium",
                    f"Clé {label} vulnérable au quantique, valide au-delà de {target_year}",
                    f"Cette clé ({role}) reste valide jusqu'en {not_after.year}. Un adversaire disposant d'un "
                    f"ordinateur quantique pourrait alors falsifier des signatures : prévoir la migration vers "
                    f"ML-DSA / SLH-DSA et une chaîne hybride ou à double certification."))
            else:
                findings.append(_finding(
                    "NDK-CERT-002", "low", f"Clé {label} vulnérable au quantique, expire avant {target_year}",
                    "Risque limité par la durée de vie, mais le renouvellement devra se faire en post-quantique."))
        if rsa_bits and rsa_bits < 2048:
            findings.append(_finding("NDK-CERT-003", "critical", f"Clé RSA trop courte ({rsa_bits} bits)",
                                     "Remplacer immédiatement par une clé d'au moins 3072 bits (puis migrer)."))
        if sig_hash in ("md5", "sha1"):
            findings.append(_finding("NDK-CERT-004", "high", f"Signature basée sur {sig_hash.upper()}",
                                     "Réémettre le certificat avec SHA-256 ou plus."))
        if days_left < 0:
            findings.append(_finding("NDK-CERT-005", "high", "Certificat expiré",
                                     f"Expiré depuis {-days_left} jours."))
        elif days_left < 30:
            findings.append(_finding("NDK-CERT-006", "medium", "Certificat bientôt expiré",
                                     f"Expire dans {days_left} jours."))
        if is_pqc:
            findings.append(_finding("NDK-CERT-007", "info", f"Clé post-quantique détectée ({label})",
                                     "Vérifier la prise en charge côté clients et HSM."))

        all_findings.extend(findings)
        entries.append({
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "key": label,
            "signature_hash": sig_hash or "n/a",
            "not_before": not_before.strftime("%Y-%m-%d"),
            "not_after": not_after.strftime("%Y-%m-%d"),
            "days_left": days_left,
            "is_ca": is_ca,
            "self_signed": self_signed,
            "quantum_vulnerable": quantum_vulnerable,
            "pqc": is_pqc,
            "findings": findings,
        })

    score = compute_score(all_findings)
    return {
        "certs": entries,
        "target_year": target_year,
        "score": score,
        "score_label": score_label(score),
        "counts": count_by_severity(all_findings),
        "quantum_vulnerable": sum(1 for e in entries if e["quantum_vulnerable"]),
        "pqc": sum(1 for e in entries if e["pqc"]),
    }
