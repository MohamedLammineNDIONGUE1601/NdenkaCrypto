"""Règles de détection de NdenkaCrypto (analyse statique par motifs).

Chaque règle porte un motif, une sévérité et une recommandation. Les résultats sont des
indices à vérifier manuellement : un motif ne prouve pas une vulnérabilité (faux positifs possibles).
"""
import re
from dataclasses import dataclass

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_LABEL = {
    "critical": "Critique", "high": "Élevée", "medium": "Moyenne", "low": "Faible", "info": "Info",
}
PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}

CATEGORY_LABEL = {
    "quantum_vulnerable": "Vulnérable au quantique",
    "broken": "Algorithme cassé ou obsolète",
    "bad_practice": "Mauvaise pratique",
    "protocol": "Protocole",
    "pqc": "Post-quantique",
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    algorithm: str
    pattern: re.Pattern
    advice: str


def _r(pattern, flags=0):
    return re.compile(pattern, flags)


RULES = [
    Rule("NDK-PQ-001", "RSA détecté (vulnérable à l'algorithme de Shor)", "high", "quantum_vulnerable", "RSA",
         _r(r"\bRSA\b|rsa\.generate_private_key|RSA_(?:generate|new|sign|verify)\w*|\"RSA", re.I),
         "Planifier la migration : ML-KEM (FIPS 203) pour l'échange de clés, ML-DSA (FIPS 204) ou "
         "SLH-DSA (FIPS 205) pour les signatures, en mode hybride pendant la transition."),
    Rule("NDK-PQ-002", "Courbes elliptiques détectées (ECDSA/ECDH/EdDSA)", "high", "quantum_vulnerable", "ECC",
         _r(r"\b(?:ECDSA|ECDH|ECIES|EdDSA|Ed25519|Ed448|X25519|X448|secp\d+[rk]1|prime256v1|"
            r"P-(?:256|384|521)|curve25519|brainpool\w*)\b", re.I),
         "Hybrider puis remplacer : X25519MLKEM768 pour le TLS, ML-DSA pour les signatures."),
    Rule("NDK-PQ-003", "Diffie-Hellman / DSA détecté", "high", "quantum_vulnerable", "DH/DSA",
         _r(r"\bDiffie[-_ ]?Hellman\b|\bDH_(?:generate|new)\w*|dh\.generate_parameters|"
            r"\bDSA_generate\w*|dsa\.generate_private_key", re.I),
         "Remplacer par ML-KEM (échange de clés) ou ML-DSA (signature)."),
    Rule("NDK-BR-001", "MD5 utilisé", "high", "broken", "MD5",
         _r(r"\bMD5\b|hashlib\.md5|MessageDigest\.getInstance\(\s*\"MD5\"", re.I),
         "Utiliser SHA-256, SHA-3 ou BLAKE2 ; MD5 est cassé pour la résistance aux collisions."),
    Rule("NDK-BR-002", "SHA-1 utilisé", "medium", "broken", "SHA-1",
         _r(r"(?<![A-Za-z0-9])SHA-?1(?![0-9])", re.I),
         "Remplacer par SHA-256 ou SHA-3 ; SHA-1 est vulnérable aux collisions."),
    Rule("NDK-BR-003", "DES / 3DES utilisé", "high", "broken", "DES/3DES",
         _r(r"(?<![A-Za-z0-9])(?:3DES|DES|DESede|TripleDES)(?![A-Za-z0-9])"),
         "Utiliser AES-256-GCM ou ChaCha20-Poly1305."),
    Rule("NDK-BR-004", "RC4 utilisé", "high", "broken", "RC4",
         _r(r"(?<![A-Za-z0-9])(?:RC4|ARC4|ARCFOUR)(?![A-Za-z0-9])", re.I),
         "Utiliser AES-GCM ou ChaCha20-Poly1305."),
    Rule("NDK-BP-001", "Mode ECB détecté", "high", "bad_practice", "AES-ECB",
         _r(r"MODE_ECB|(?<![A-Za-z0-9])ECB(?![A-Za-z0-9])|_ecb\b|AES/ECB", re.I),
         "Ne pas utiliser ECB (il révèle la structure des données) ; préférer un mode AEAD (GCM)."),
    Rule("NDK-BP-002", "Secret ou clé codé en dur (à vérifier)", "high", "bad_practice", "Secret en dur",
         _r(r"\b\w*(?:secret|passw(?:or)?d|api[_-]?key|private[_-]?key|aes[_-]?key|nonce|key)\w*"
            r"\s*[:=]\s*[bBuUrR]{0,2}[\"'][^\"'\s]{8,}[\"']", re.I),
         "Sortir les secrets du code : variables d'environnement, coffre de secrets ou HSM."),
    Rule("NDK-BP-003", "Générateur aléatoire non cryptographique", "high", "bad_practice", "RNG faible",
         _r(r"(?<![A-Za-z0-9_])(?:rand|srand|drand48|lrand48)\s*\(|"
            r"(?<![A-Za-z0-9_])random\.(?:random|randint|choice|randrange|getrandbits)\s*\(|Math\.random\s*\("),
         "Pour des clés, nonces ou sels : getrandom(), os.urandom(), secrets ou SecureRandom."),
    Rule("NDK-BP-004", "Comparaison mémoire non constante (C)", "medium", "bad_practice", "Comparaison non constante",
         _r(r"(?<![A-Za-z0-9_])(?:memcmp|strcmp|strncmp|bcmp)\s*\("),
         "Si les données sont secrètes (MAC, tag, hash), utiliser une comparaison en temps constant "
         "(CRYPTO_memcmp, sodium_memcmp)."),
    Rule("NDK-BP-005", "Comparaison '==' sur un MAC ou un jeton", "medium", "bad_practice", "Comparaison non constante",
         _r(r"\b\w*(?:hmac|digest|mac|tag|signature|token)\w*\s*==\s*\w+", re.I),
         "Utiliser hmac.compare_digest (Python), MessageDigest.isEqual (Java) ou équivalent."),
    Rule("NDK-BP-006", "Clé RSA de petite taille (< 2048 bits)", "critical", "bad_practice", "RSA faible",
         _r(r"rsa[^\n]{0,60}\b(?:512|768|1024)\b|\b(?:512|768|1024)\b[^\n]{0,30}rsa", re.I),
         "Au minimum RSA-3072 aujourd'hui, et surtout planifier la sortie de RSA."),
    Rule("NDK-PR-001", "Version obsolète de SSL/TLS", "high", "protocol", "TLS obsolète",
         _r(r"SSLv[23]|PROTOCOL_SSLv[23]|PROTOCOL_TLSv1(?:_[01])?\b|TLSv1\.[01]\b|TLS_?v?1_[01]\b", re.I),
         "Imposer TLS 1.2 au minimum, TLS 1.3 de préférence avec échange hybride ML-KEM."),
    Rule("NDK-PR-002", "Vérification du certificat désactivée", "high", "protocol", "TLS sans vérification",
         _r(r"verify\s*=\s*False|CERT_NONE|InsecureSkipVerify\s*:\s*true|SSL_VERIFY_NONE", re.I),
         "Ne jamais désactiver la validation des certificats, même en test."),
    Rule("NDK-OK-001", "Algorithme post-quantique détecté", "info", "pqc", "Post-quantique",
         _r(r"ML-?KEM|ML-?DSA|SLH-?DSA|Kyber|Dilithium|SPHINCS\+?|HQC|liboqs|OQS_", re.I),
         "Bonne direction : valider l'implémentation (vecteurs NIST/ACVP) et les canaux auxiliaires."),
]

RULES_BY_ID = {r.id: r for r in RULES}
