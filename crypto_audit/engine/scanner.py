"""Audit statique de code source : inventaire cryptographique (type CBOM) et plan de migration."""
from collections import Counter

from .rules import CATEGORY_LABEL, RULES, RULES_BY_ID, SEVERITY_LABEL, SEVERITY_ORDER
from .scoring import compute_score, count_by_severity, score_label

MAX_LINES = 50000
MAX_LINE_LENGTH = 1000


def scan_source(text):
    lines = text.splitlines()[:MAX_LINES]
    findings = []
    for number, raw in enumerate(lines, 1):
        line = raw[:MAX_LINE_LENGTH]
        for rule in RULES:
            if rule.pattern.search(line):
                findings.append({
                    "rule_id": rule.id,
                    "title": rule.title,
                    "severity": rule.severity,
                    "severity_label": SEVERITY_LABEL[rule.severity],
                    "category": rule.category,
                    "algorithm": rule.algorithm,
                    "line": number,
                    "snippet": line.strip()[:160],
                })
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["line"]))
    return _summarize(findings, len(lines))


def _summarize(findings, n_lines):
    score = compute_score(findings)
    inventory = Counter((f["algorithm"], f["category"]) for f in findings)
    inventory_rows = [
        {"algorithm": a, "category": CATEGORY_LABEL[c], "count": n}
        for (a, c), n in sorted(inventory.items(), key=lambda kv: (-kv[1], kv[0][0]))
    ]
    quantum_vulnerable = sum(1 for f in findings if f["category"] == "quantum_vulnerable")
    pqc = sum(1 for f in findings if f["category"] == "pqc")
    if pqc and quantum_vulnerable:
        readiness = "En transition (cryptographie classique et post-quantique mêlées)"
    elif pqc:
        readiness = "Post-quantique détecté, sans cryptographie classique vulnérable"
    elif quantum_vulnerable:
        readiness = "À migrer (cryptographie vulnérable au quantique, aucun PQC détecté)"
    else:
        readiness = "Aucun usage asymétrique détecté"

    plan, seen = [], set()
    for f in findings:  # déjà triés par sévérité
        if f["rule_id"] in seen:
            continue
        seen.add(f["rule_id"])
        rule = RULES_BY_ID[f["rule_id"]]
        plan.append({
            "rule_id": rule.id, "title": rule.title, "severity": rule.severity,
            "severity_label": SEVERITY_LABEL[rule.severity], "advice": rule.advice,
            "count": sum(1 for x in findings if x["rule_id"] == rule.id),
        })
    return {
        "lines": n_lines,
        "score": score,
        "score_label": score_label(score),
        "counts": count_by_severity(findings),
        "readiness": readiness,
        "quantum_vulnerable": quantum_vulnerable,
        "pqc": pqc,
        "findings": findings[:500],
        "findings_total": len(findings),
        "inventory": inventory_rows,
        "plan": plan,
    }
