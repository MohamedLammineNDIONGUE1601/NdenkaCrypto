"""Abstraction du fournisseur ML-KEM / ML-DSA.

- liboqs (paquet `oqs`) : recommandé en production (implémentations C de référence).
- kyber-py / dilithium-py : Python pur, pratique pour le développement et les tests,
  NON résistant aux canaux auxiliaires et lent : à ne pas utiliser en production.
"""
import os

KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"


class PQCUnavailable(RuntimeError):
    pass


class _OQSBackend:
    name = "liboqs"
    production_grade = True

    def __init__(self, oqs):
        self.oqs = oqs
        # Échoue tôt si l'algorithme n'est pas activé dans cette build de liboqs
        with oqs.KeyEncapsulation(KEM_ALG):
            pass
        with oqs.Signature(SIG_ALG):
            pass

    def kem_keygen(self):
        with self.oqs.KeyEncapsulation(KEM_ALG) as kem:
            pk = kem.generate_keypair()
            return pk, kem.export_secret_key()

    def kem_encaps(self, pk):
        with self.oqs.KeyEncapsulation(KEM_ALG) as kem:
            ct, ss = kem.encap_secret(pk)
            return ct, ss

    def kem_decaps(self, sk, ct):
        with self.oqs.KeyEncapsulation(KEM_ALG, sk) as kem:
            return kem.decap_secret(ct)

    def sig_keygen(self):
        with self.oqs.Signature(SIG_ALG) as sig:
            pk = sig.generate_keypair()
            return pk, sig.export_secret_key()

    def sig_sign(self, sk, message):
        with self.oqs.Signature(SIG_ALG, sk) as sig:
            return sig.sign(message)

    def sig_verify(self, pk, message, signature):
        with self.oqs.Signature(SIG_ALG) as sig:
            return bool(sig.verify(message, signature, pk))


class _PurePythonBackend:
    name = "python-pur (kyber-py / dilithium-py)"
    production_grade = False

    def __init__(self):
        from dilithium_py.ml_dsa import ML_DSA_65
        from kyber_py.ml_kem import ML_KEM_768
        self.kem, self.sig = ML_KEM_768, ML_DSA_65

    def kem_keygen(self):
        ek, dk = self.kem.keygen()
        return ek, dk

    def kem_encaps(self, pk):
        shared, ct = self.kem.encaps(pk)
        return ct, shared

    def kem_decaps(self, sk, ct):
        return self.kem.decaps(sk, ct)

    def sig_keygen(self):
        pk, sk = self.sig.keygen()
        return pk, sk

    def sig_sign(self, sk, message):
        return self.sig.sign(sk, message)

    def sig_verify(self, pk, message, signature):
        try:
            return bool(self.sig.verify(pk, message, signature))
        except Exception:
            return False


_backend = None


def get_backend():
    global _backend
    if _backend is not None:
        return _backend
    choice = os.environ.get("NDEENKA_PQC_BACKEND", "auto").lower()
    errors = []
    if choice in ("auto", "liboqs"):
        try:
            import oqs
            _backend = _OQSBackend(oqs)
            return _backend
        except Exception as exc:  # paquet absent, liboqs non compilée, algorithme désactivé…
            errors.append(f"liboqs : {exc}")
            if choice == "liboqs":
                raise PQCUnavailable("; ".join(errors))
    if choice in ("auto", "python"):
        try:
            _backend = _PurePythonBackend()
            return _backend
        except Exception as exc:
            errors.append(f"python pur : {exc}")
    raise PQCUnavailable("Aucun backend post-quantique disponible (" + "; ".join(errors) + ")")


def reset_backend():
    global _backend
    _backend = None
