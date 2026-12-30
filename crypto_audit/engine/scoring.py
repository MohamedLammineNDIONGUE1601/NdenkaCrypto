from collections import Counter

from .rules import PENALTY, SEVERITY_LABEL, SEVERITY_ORDER

MAX_OCCURRENCES_PENALIZED = 3  # évite qu'une règle très répétée fasse tomber le score à 0 à elle seule


def compute_score(findings):
    """Score de 0 à 100 ; pénalité par règle plafonnée à MAX_OCCURRENCES_PENALIZED occurrences."""
    per_rule = Counter()
    severity_of = {}
    for f in findings:
        key = f.get("rule_id", f["title"])
        per_rule[key] += 1
        severity_of[key] = f["severity"]
    penalty = sum(min(n, MAX_OCCURRENCES_PENALIZED) * PENALTY[severity_of[k]] for k, n in per_rule.items())
    return max(0, 100 - penalty)


def count_by_severity(findings):
    c = Counter(f["severity"] for f in findings)
    return [{"severity": s, "label": SEVERITY_LABEL[s], "count": c.get(s, 0)}
            for s in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get)]


def score_label(score):
    if score >= 85:
        return "Bon"
    if score >= 60:
        return "À surveiller"
    if score >= 30:
        return "Préoccupant"
    return "Critique"
