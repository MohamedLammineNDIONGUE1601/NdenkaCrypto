"""Cryptographie hybride : classique + post-quantique, sûre tant qu'UNE des deux familles tient.

- Échange de clés : X25519 + ML-KEM-768, clés combinées par HKDF-SHA256 avec liaison au transcript.
- Signature : Ed25519 + ML-DSA-65, les DEUX signatures doivent être valides (composition ET).
- Chiffrement des données : AES-256-GCM avec la clé hybride.
"""
import hashlib
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from .backend import get_backend

KEM_SUITE = b"NDK1-X25519+ML-KEM-768-HKDF-SHA256-AES256GCM"
SIG_SUITE = b"NDK1-Ed25519+ML-DSA-65"


class PQCError(ValueError):
    pass


def pack(*parts):
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


def unpack(data, count):
    out, pos = [], 0
    for _ in range(count):
        if pos + 4 > len(data):
            raise PQCError("Données tronquées.")
        (n,) = struct.unpack_from(">I", data, pos)
        pos += 4
        if n > len(data) - pos:
            raise PQCError("Données tronquées.")
        out.append(bytes(data[pos:pos + n]))
        pos += n
    if pos != len(data):
        raise PQCError("Données excédentaires.")
    return out


def _raw_pub(private_key):
    return private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _raw_priv(key):
    return key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def fingerprint(public):
    return hashlib.sha256(public).hexdigest()[:16]


# ---------------------------------------------------------------- échange de clés hybride
def kem_keygen():
    backend = get_backend()
    x = x25519.X25519PrivateKey.generate()
    pq_pk, pq_sk = backend.kem_keygen()
    public = pack(_raw_pub(x), pq_pk)
    secret = pack(_raw_priv(x), pq_sk, public)
    return public, secret


def _derive(x_ss, pq_ss, ciphertext, public):
    info = KEM_SUITE + hashlib.sha256(ciphertext).digest() + hashlib.sha256(public).digest()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(x_ss + pq_ss)


def encapsulate(public):
    try:
        x_pk, pq_pk = unpack(public, 2)
        eph = x25519.X25519PrivateKey.generate()
        x_ss = eph.exchange(x25519.X25519PublicKey.from_public_bytes(x_pk))
        pq_ct, pq_ss = get_backend().kem_encaps(pq_pk)
    except PQCError:
        raise
    except Exception as exc:
        raise PQCError(f"Clé publique invalide : {exc}")
    ciphertext = pack(_raw_pub(eph), pq_ct)
    return ciphertext, _derive(x_ss, pq_ss, ciphertext, public)


def decapsulate(secret, ciphertext):
    try:
        x_sk, pq_sk, public = unpack(secret, 3)
        eph_pk, pq_ct = unpack(ciphertext, 2)
        x_ss = x25519.X25519PrivateKey.from_private_bytes(x_sk).exchange(
            x25519.X25519PublicKey.from_public_bytes(eph_pk))
        pq_ss = get_backend().kem_decaps(pq_sk, pq_ct)
    except PQCError:
        raise
    except Exception as exc:
        raise PQCError(f"Encapsulation invalide : {exc}")
    return _derive(x_ss, pq_ss, ciphertext, public)


def seal(public, plaintext, aad=b""):
    """Chiffre `plaintext` pour le détenteur de la clé publique hybride."""
    ciphertext, key = encapsulate(public)
    nonce = os.urandom(12)
    body = AESGCM(key).encrypt(nonce, plaintext, KEM_SUITE + aad)
    return pack(ciphertext, nonce, body)


def open_sealed(secret, envelope, aad=b""):
    ciphertext, nonce, body = unpack(envelope, 3)
    key = decapsulate(secret, ciphertext)
    try:
        return AESGCM(key).decrypt(nonce, body, KEM_SUITE + aad)
    except InvalidTag:
        raise PQCError("Échec d'authentification : message altéré ou mauvaise clé.")


# ---------------------------------------------------------------- signature hybride
def sig_keygen():
    ed = ed25519.Ed25519PrivateKey.generate()
    pq_pk, pq_sk = get_backend().sig_keygen()
    return pack(_raw_pub(ed), pq_pk), pack(_raw_priv(ed), pq_sk)


def _tbs(message):
    return pack(SIG_SUITE, message)


def sign(secret, message):
    ed_sk, pq_sk = unpack(secret, 2)
    data = _tbs(message)
    ed_sig = ed25519.Ed25519PrivateKey.from_private_bytes(ed_sk).sign(data)
    return pack(ed_sig, get_backend().sig_sign(pq_sk, data))


def verify(public, message, signature):
    """Vrai seulement si la signature classique ET la signature post-quantique sont valides."""
    try:
        ed_pk, pq_pk = unpack(public, 2)
        ed_sig, pq_sig = unpack(signature, 2)
        data = _tbs(message)
        ed25519.Ed25519PublicKey.from_public_bytes(ed_pk).verify(ed_sig, data)
        return bool(get_backend().sig_verify(pq_pk, data, pq_sig))
    except Exception:
        return False
