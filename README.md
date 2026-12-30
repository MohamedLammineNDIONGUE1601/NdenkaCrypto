# NdenkaCrypto

# Ndenka en poular qui signifie sécuriser.
# Crypto, c'est l'abrégé du mot Cryptographie

Intelligence artificielle d'audit de sécurité cryptographique et de **migration post-quantique progressive**.

## Aperçu

### Page d'accueil : connexion et création de compte

![Page d'accueil de NdenkaCrypto](docs/screenshots/accueil.png)

### Espace d'audit

![Formulaires d'audit de code, de certificats et TVLA](docs/screenshots/audit.png)

### Rapport d'audit (exemple de démonstration)

![Rapport signé avec score, plan d'action et inventaire cryptographique](docs/screenshots/rapport.png)

## Ce que fait l'application

| Module | Rôle |
|---|---|
| Audit de code | Inventaire cryptographique (type CBOM) par motifs : RSA/ECC/DH (vulnérables au quantique), MD5/SHA-1/DES/RC4, ECB, secrets en dur, RNG faibles, comparaisons non constantes, TLS obsolète. Score, plan d'action. |
| Certificats / PKI | Algorithme, taille de clé, durée de vie. Signale les clés vulnérables qui **survivent à l'année cible** (`NDEENKA_PQC_TARGET_YEAR`, 2030 par défaut, 2028 possible pour les systèmes critiques), en priorisant les autorités. |
| TVLA | Test de Welch par échantillon sur des traces (CSV) : détecte les fuites par canaux auxiliaires. |
| Couche PQC hybride | X25519 + ML-KEM-768 (échange de clés), Ed25519 + ML-DSA-65 (signature, les deux doivent être valides), AES-256-GCM. |
| Crypto-agilité | Négociation `classical` / `hybrid` / `pqc` avec **refus anti-downgrade**, aide à la décision (inégalité de Mosca). |
| API signée | Chaque réponse porte `X-Ndeenka-Signature` (hybride). Le code sensible peut être envoyé **chiffré en hybride** même si TLS reste classique. |
| Rapports signés | Export JSON vérifiable hors ligne. |

L'« IA » : le moteur est à règles (déterministe, auditable). Une option envoie un **résumé de métadonnées** (jamais le code, les certificats ni les traces) à Claude pour rédiger un plan d'action : `NDEENKA_USE_LLM=1` et `ANTHROPIC_API_KEY`.

## Installation

```bash
pip install -r requirements.txt
python manage.py migrate
python manage.py test
python manage.py runserver
```

## Comptes et page d'accueil

Les pages d'audit, l'historique et les rapports exigent une connexion ; la page `/accueil/` permet de se connecter ou de créer un compte. Pour l'illustration sonore, déposer un fichier dont vous avez les droits de diffusion dans `instance/media/accueil.mp4` (non versionné) ou définir `NDEENKA_WELCOME_AUDIO`.

### Connexion avec Google

1. Dans la [console Google Cloud](https://console.cloud.google.com/apis/credentials), configurer l'écran de consentement puis créer un **ID client OAuth** de type « Application Web ».
2. Ajouter l'URI de redirection autorisée `http://127.0.0.1:8000/comptes/google/login/callback/` (et l'équivalent `https://` de votre domaine en production).
3. Télécharger le JSON du client et l'enregistrer sous `instance/google_oauth.json` (dossier ignoré par Git), puis redémarrer le serveur. À défaut, définir des variables d'environnement, sans jamais versionner les identifiants :

```powershell
$env:GOOGLE_CLIENT_ID="..."
$env:GOOGLE_CLIENT_SECRET="..."
python manage.py migrate
python manage.py runserver
```

Sans ces identifiants, le bouton « Continuer avec Google » est désactivé. Tout compte Google autorisé par l'écran de consentement peut alors s'inscrire.

## Version en ligne (GitHub Pages)

`docs/` contient une version statique (HTML, CSS, JS) : accueil et audit de code exécuté dans le navigateur. Les comptes, l'historique, les certificats, le TVLA et la signature des rapports restent réservés à l'application Django. Les règles de `docs/app.js` recopient `crypto_audit/engine/rules.py` : les modifier ensemble.

Le site est servi sur <https://mohamedlamminendiongue1601.github.io/NdenkaCrypto/> depuis la branche `gh-pages`. Après une modification de `docs/`, la republier avec :

```powershell
git subtree push --prefix docs origin gh-pages
```

## Variables d'environnement

| Variable | Défaut | Rôle |
|---|---|---|
| `DJANGO_DEBUG` | `1` | Mettre `0` en production (exige `DJANGO_SECRET_KEY`) |
| `DJANGO_SECRET_KEY` | dev | Clé secrète Django |
| `DJANGO_ALLOWED_HOSTS` | localhost | Hôtes autorisés |
| `NDEENKA_PQC_TARGET_YEAR` | `2030` | Année cible de sortie de RSA/ECC |
| `NDEENKA_MIN_MODE` | `hybrid` | Mode minimum accepté (anti-downgrade) |
| `NDEENKA_API_TOKEN` | vide | Jeton de l'API d'analyse ; **vide = API d'analyse désactivée** |
| `NDEENKA_KEY_DIR` | `instance/keys` | Clés du serveur (droits 0600) |
| `NDEENKA_PQC_BACKEND` | `auto` | `auto`, `liboqs` ou `python` |
| `NDEENKA_USE_LLM` | `0` | Explications par Claude |

## API

```bash
export NDEENKA_API_TOKEN=un-long-jeton-aleatoire
curl localhost:8000/api/v1/pqc/status                     # clés publiques, suites, backend
curl -X POST localhost:8000/api/v1/negotiate -d '{"modes":["classical"]}'   # 426 : downgrade refusé
curl "localhost:8000/api/v1/recommend?shelf_life=10&migration=3"
curl -X POST localhost:8000/api/v1/scan/code -H "Authorization: Bearer $NDEENKA_API_TOKEN" \
     -d '{"code":"key = RSA.generate(1024)"}'
```

Envoi chiffré (le client récupère `kem_public_key` via `/status`) :

```python
import base64, requests
from crypto_audit.pqc import hybrid
status = requests.get(URL + "/api/v1/pqc/status").json()
env = hybrid.seal(base64.b64decode(status["kem_public_key"]), code.encode(), aad=b"scan/code")
requests.post(URL + "/api/v1/scan/code", headers={"Authorization": f"Bearer {TOKEN}"},
              json={"sealed": base64.b64encode(env).decode()})
```

Vérification d'une réponse : `hybrid.verify(public_key, response.content, base64.b64decode(response.headers["X-Ndeenka-Signature"]))`.

## Migration progressive (comment s'en servir)

1. **Inventorier** : auditer le code et les certificats, traiter d'abord les clés d'autorités et de signature de firmware qui dépassent l'année cible.
2. **Hybrider** : `NDEENKA_MIN_MODE=hybrid` ; les intégrations utilisent `hybrid.seal` / `hybrid.sign`.
3. **Imposer** : monter le minimum à `pqc` quand tous les pairs sont prêts ; les pairs classiques sont alors refusés plutôt que repliés.
4. **Contrôler** : TVLA sur chaque implémentation embarquée, avant et après contre-mesures.

## Limites à connaître

- **Backend de développement** : kyber-py/dilithium-py sont en Python pur, lents et non résistants aux canaux auxiliaires. En production, installer liboqs (`oqs`). Ce chemin est implémenté mais n'a pas été testé dans cet environnement.
- **L'hybride protège contre l'écoute différée et la falsification quantique, pas contre les attaques d'implémentation** (canaux auxiliaires, injection de fautes) ni contre une mauvaise gestion des clés.
- **Clés sur disque** : à placer dans un HSM/KMS pour un usage réel.
- **Analyse par motifs** : faux positifs et faux négatifs possibles ; ce n'est pas un audit complet. Un TVLA sans fuite ne prouve pas l'absence de fuite.
- Les suites `NDK1-*` sont une construction maison (KEM hybride par HKDF avec liaison au transcript, signature en composition ET). Elle n'a pas été auditée : faire relire avant un usage critique.
- L'interface web exige un compte, mais l'inscription est ouverte et **les rapports sont partagés entre tous les comptes**. Pas de limitation des tentatives de connexion : restreindre l'accès (proxy) en cas d'exposition publique.
