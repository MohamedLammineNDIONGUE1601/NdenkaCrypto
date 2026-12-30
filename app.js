"use strict";
// Portage navigateur de crypto_audit/engine (rules.py, scanner.py, scoring.py).

const SEVERITY = { critical: "Critique", high: "Élevée", medium: "Moyenne", low: "Faible", info: "Info" };
const SEVERITY_ORDER = Object.keys(SEVERITY);
const PENALTY = { critical: 25, high: 15, medium: 8, low: 3, info: 0 };
const CATEGORY = {
  quantum_vulnerable: "Vulnérable au quantique",
  broken: "Algorithme cassé ou obsolète",
  bad_practice: "Mauvaise pratique",
  protocol: "Protocole",
  pqc: "Post-quantique",
};

const rule = (id, title, severity, category, algorithm, pattern, advice) =>
  ({ id, title, severity, category, algorithm, pattern, advice });

const RULES = [
  rule("NDK-PQ-001", "RSA détecté (vulnérable à l'algorithme de Shor)", "high", "quantum_vulnerable", "RSA",
    /\bRSA\b|rsa\.generate_private_key|RSA_(?:generate|new|sign|verify)\w*|"RSA/i,
    "Planifier la migration : ML-KEM (FIPS 203) pour l'échange de clés, ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205) pour les signatures, en mode hybride pendant la transition."),
  rule("NDK-PQ-002", "Courbes elliptiques détectées (ECDSA/ECDH/EdDSA)", "high", "quantum_vulnerable", "ECC",
    /\b(?:ECDSA|ECDH|ECIES|EdDSA|Ed25519|Ed448|X25519|X448|secp\d+[rk]1|prime256v1|P-(?:256|384|521)|curve25519|brainpool\w*)\b/i,
    "Hybrider puis remplacer : X25519MLKEM768 pour le TLS, ML-DSA pour les signatures."),
  rule("NDK-PQ-003", "Diffie-Hellman / DSA détecté", "high", "quantum_vulnerable", "DH/DSA",
    /\bDiffie[-_ ]?Hellman\b|\bDH_(?:generate|new)\w*|dh\.generate_parameters|\bDSA_generate\w*|dsa\.generate_private_key/i,
    "Remplacer par ML-KEM (échange de clés) ou ML-DSA (signature)."),
  rule("NDK-BR-001", "MD5 utilisé", "high", "broken", "MD5",
    /\bMD5\b|hashlib\.md5|MessageDigest\.getInstance\(\s*"MD5"/i,
    "Utiliser SHA-256, SHA-3 ou BLAKE2 ; MD5 est cassé pour la résistance aux collisions."),
  rule("NDK-BR-002", "SHA-1 utilisé", "medium", "broken", "SHA-1",
    /(?<![A-Za-z0-9])SHA-?1(?![0-9])/i,
    "Remplacer par SHA-256 ou SHA-3 ; SHA-1 est vulnérable aux collisions."),
  rule("NDK-BR-003", "DES / 3DES utilisé", "high", "broken", "DES/3DES",
    /(?<![A-Za-z0-9])(?:3DES|DES|DESede|TripleDES)(?![A-Za-z0-9])/,
    "Utiliser AES-256-GCM ou ChaCha20-Poly1305."),
  rule("NDK-BR-004", "RC4 utilisé", "high", "broken", "RC4",
    /(?<![A-Za-z0-9])(?:RC4|ARC4|ARCFOUR)(?![A-Za-z0-9])/i,
    "Utiliser AES-GCM ou ChaCha20-Poly1305."),
  rule("NDK-BP-001", "Mode ECB détecté", "high", "bad_practice", "AES-ECB",
    /MODE_ECB|(?<![A-Za-z0-9])ECB(?![A-Za-z0-9])|_ecb\b|AES\/ECB/i,
    "Ne pas utiliser ECB (il révèle la structure des données) ; préférer un mode AEAD (GCM)."),
  rule("NDK-BP-002", "Secret ou clé codé en dur (à vérifier)", "high", "bad_practice", "Secret en dur",
    /\b\w*(?:secret|passw(?:or)?d|api[_-]?key|private[_-]?key|aes[_-]?key|nonce|key)\w*\s*[:=]\s*[bBuUrR]{0,2}["'][^"'\s]{8,}["']/i,
    "Sortir les secrets du code : variables d'environnement, coffre de secrets ou HSM."),
  rule("NDK-BP-003", "Générateur aléatoire non cryptographique", "high", "bad_practice", "RNG faible",
    /(?<![A-Za-z0-9_])(?:rand|srand|drand48|lrand48)\s*\(|(?<![A-Za-z0-9_])random\.(?:random|randint|choice|randrange|getrandbits)\s*\(|Math\.random\s*\(/,
    "Pour des clés, nonces ou sels : getrandom(), os.urandom(), secrets ou SecureRandom."),
  rule("NDK-BP-004", "Comparaison mémoire non constante (C)", "medium", "bad_practice", "Comparaison non constante",
    /(?<![A-Za-z0-9_])(?:memcmp|strcmp|strncmp|bcmp)\s*\(/,
    "Si les données sont secrètes (MAC, tag, hash), utiliser une comparaison en temps constant (CRYPTO_memcmp, sodium_memcmp)."),
  rule("NDK-BP-005", "Comparaison '==' sur un MAC ou un jeton", "medium", "bad_practice", "Comparaison non constante",
    /\b\w*(?:hmac|digest|mac|tag|signature|token)\w*\s*==\s*\w+/i,
    "Utiliser hmac.compare_digest (Python), MessageDigest.isEqual (Java) ou équivalent."),
  rule("NDK-BP-006", "Clé RSA de petite taille (< 2048 bits)", "critical", "bad_practice", "RSA faible",
    /rsa[^\n]{0,60}\b(?:512|768|1024)\b|\b(?:512|768|1024)\b[^\n]{0,30}rsa/i,
    "Au minimum RSA-3072 aujourd'hui, et surtout planifier la sortie de RSA."),
  rule("NDK-PR-001", "Version obsolète de SSL/TLS", "high", "protocol", "TLS obsolète",
    /SSLv[23]|PROTOCOL_SSLv[23]|PROTOCOL_TLSv1(?:_[01])?\b|TLSv1\.[01]\b|TLS_?v?1_[01]\b/i,
    "Imposer TLS 1.2 au minimum, TLS 1.3 de préférence avec échange hybride ML-KEM."),
  rule("NDK-PR-002", "Vérification du certificat désactivée", "high", "protocol", "TLS sans vérification",
    /verify\s*=\s*False|CERT_NONE|InsecureSkipVerify\s*:\s*true|SSL_VERIFY_NONE/i,
    "Ne jamais désactiver la validation des certificats, même en test."),
  rule("NDK-OK-001", "Algorithme post-quantique détecté", "info", "pqc", "Post-quantique",
    /ML-?KEM|ML-?DSA|SLH-?DSA|Kyber|Dilithium|SPHINCS\+?|HQC|liboqs|OQS_/i,
    "Bonne direction : valider l'implémentation (vecteurs NIST/ACVP) et les canaux auxiliaires."),
];

function scoreLabel(score) {
  if (score >= 85) return "Bon";
  if (score >= 60) return "À surveiller";
  if (score >= 30) return "Préoccupant";
  return "Critique";
}

function scanSource(text) {
  const all = text.split(/\r\n|\r|\n/);
  if (all[all.length - 1] === "") all.pop();
  const lines = all.slice(0, 50000);
  const findings = [];
  lines.forEach((raw, index) => {
    const line = raw.slice(0, 1000);
    for (const r of RULES) {
      if (r.pattern.test(line)) findings.push({ rule: r, line: index + 1, snippet: line.trim().slice(0, 160) });
    }
  });
  findings.sort((a, b) =>
    SEVERITY_ORDER.indexOf(a.rule.severity) - SEVERITY_ORDER.indexOf(b.rule.severity) || a.line - b.line);

  const perRule = new Map();
  for (const f of findings) perRule.set(f.rule, (perRule.get(f.rule) || 0) + 1);
  // Pénalité plafonnée à 3 occurrences par règle, comme dans scoring.py
  let penalty = 0;
  perRule.forEach((count, r) => { penalty += Math.min(count, 3) * PENALTY[r.severity]; });
  const score = Math.max(0, 100 - penalty);

  const inventory = new Map();
  for (const { rule: r } of findings) {
    const key = r.algorithm + "|" + r.category;
    const row = inventory.get(key) || { algorithm: r.algorithm, category: CATEGORY[r.category], count: 0 };
    row.count += 1;
    inventory.set(key, row);
  }

  const quantum = findings.filter((f) => f.rule.category === "quantum_vulnerable").length;
  const pqc = findings.filter((f) => f.rule.category === "pqc").length;
  let readiness = "Aucun usage asymétrique détecté";
  if (pqc && quantum) readiness = "En transition (cryptographie classique et post-quantique mêlées)";
  else if (pqc) readiness = "Post-quantique détecté, sans cryptographie classique vulnérable";
  else if (quantum) readiness = "À migrer (cryptographie vulnérable au quantique, aucun PQC détecté)";

  return {
    lines: lines.length,
    score,
    scoreLabel: scoreLabel(score),
    readiness,
    quantum,
    pqc,
    findings,
    inventory: [...inventory.values()].sort((a, b) =>
      b.count - a.count || (a.algorithm < b.algorithm ? -1 : a.algorithm > b.algorithm ? 1 : 0)),
    plan: [...perRule].map(([r, count]) => ({ rule: r, count })),
  };
}

// Le contenu audité n'est inséré qu'en texte (jamais en HTML) pour éviter toute injection.
function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

const badge = (severity) => el("span", { className: "badge sev-" + severity }, SEVERITY[severity]);

const table = (headers, rows) => el("table", {},
  el("tr", {}, ...headers.map((h) => el("th", {}, h))),
  ...rows.map((cells) => el("tr", {}, ...cells.map((c) => el("td", {}, c)))));

const kpi = (label, value, detail) => el("div", { className: "kpi" },
  el("span", { className: "muted" }, label), el("b", {}, String(value)), detail);

function renderReport(target, d) {
  target.replaceChildren(
    el("div", { className: "kpis" },
      kpi("Score", d.score + "/100", d.scoreLabel),
      kpi("Constats", d.findings.length, d.lines + " lignes analysées"),
      kpi("Vulnérable au quantique", d.quantum, "occurrences"),
      kpi("Post-quantique", d.pqc, "occurrences")),
    el("div", { className: "note" }, el("b", {}, "État de préparation : "), d.readiness),
  );
  if (d.plan.length) {
    target.append(el("div", { className: "card" }, el("h2", {}, "Plan d'action"),
      el("ol", {}, ...d.plan.map(({ rule: r, count }) => el("li", {},
        badge(r.severity), " ", el("b", {}, r.title), ` (${count})`, el("br"),
        el("span", { className: "muted" }, r.advice))))));
    target.append(el("div", { className: "card table-scroll" }, el("h2", {}, "Inventaire cryptographique"),
      table(["Algorithme", "Catégorie", "Occurrences"],
        d.inventory.map((i) => [i.algorithm, i.category, String(i.count)]))));
  }
  target.append(el("div", { className: "card table-scroll" }, el("h2", {}, "Constats détaillés"),
    d.findings.length
      ? table(["Sévérité", "Ligne", "Constat", "Extrait"], d.findings.slice(0, 500).map((f) =>
        [badge(f.rule.severity), String(f.line), f.rule.title, el("span", { className: "snip" }, f.snippet)]))
      : el("p", { className: "muted" }, "Aucun motif à risque détecté."),
    el("p", { className: "muted" }, "Analyse statique par motifs : vérifier chaque constat manuellement (faux positifs possibles).")));
}

if (typeof document !== "undefined") {
  const byId = (id) => document.getElementById(id);

  byId("start").addEventListener("click", () => {
    byId("welcome").hidden = true;
    byId("audit").hidden = false;
    byId("code").focus();
  });

  byId("form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const file = byId("file").files[0];
    let error = "";
    if (file && file.size > 1_000_000) error = "Fichier trop volumineux (1 Mo maximum).";
    else if (!file && !byId("code").value) error = "Collez du code ou choisissez un fichier.";
    byId("error").textContent = error;
    if (error) byId("report").replaceChildren();
    else renderReport(byId("report"), scanSource(file ? await file.text() : byId("code").value));
  });
} else {
  module.exports = { scanSource };
}
