"""Clés du serveur (signature et réception chiffrée), créées au premier usage avec droits 0600.

En production : placer ces clés dans un HSM ou un KMS plutôt que sur disque.
"""
import os
import threading
from pathlib import Path

from django.conf import settings

from . import hybrid

_lock = threading.Lock()
_cache = {}


def _load_or_create(name, generate):
    directory = Path(settings.NDEENKA_KEY_DIR)
    key = (str(directory), name)
    with _lock:
        if key in _cache:
            return _cache[key]
        directory.mkdir(parents=True, exist_ok=True)
        pub_path, sec_path = directory / f"{name}.pub", directory / f"{name}.sec"
        if pub_path.exists() and sec_path.exists():
            pair = (pub_path.read_bytes(), sec_path.read_bytes())
        elif pub_path.exists() or sec_path.exists():
            raise RuntimeError(f"Paire de clés '{name}' incomplète dans {directory}.")
        else:
            pub, sec = generate()
            fd = os.open(sec_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(sec)
            pub_path.write_bytes(pub)
            pair = (pub, sec)
        _cache[key] = pair
        return pair


def signing_keys():
    return _load_or_create("sign", hybrid.sig_keygen)


def kem_keys():
    return _load_or_create("kem", hybrid.kem_keygen)
