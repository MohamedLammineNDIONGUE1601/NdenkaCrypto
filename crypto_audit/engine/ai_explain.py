"""Explications optionnelles par Claude. Désactivées par défaut ; seules des métadonnées sont envoyées,
jamais le code source, les certificats ni les traces."""
import os

from django.conf import settings


def _summary(kind, data):
    if kind == "code":
        rows = [f"- {p['rule_id']} {p['title']} ({p['severity_label']}), {p['count']} occurrence(s)"
                for p in data.get("plan", [])]
        return f"Audit de code, score {data['score']}/100, état : {data['readiness']}.\n" + "\n".join(rows)
    if kind == "cert":
        rows = [f"- {f['rule_id']} {f['title']} ({f['severity_label']})"
                for e in data["certs"] for f in e["findings"]]
        return (f"Chaîne de {len(data['certs'])} certificat(s), score {data['score']}/100, "
                f"année cible PQC {data['target_year']}.\n" + "\n".join(rows))
    return (f"Test TVLA : {data['n_a']} + {data['n_b']} traces, {data['n_samples']} échantillons, "
            f"max |t| = {data['max_abs_t']:.1f}, {data['n_leaky']} point(s) au-dessus du seuil {data['threshold']}.")


def explain(kind, data):
    if not (settings.NDEENKA_USE_LLM and os.environ.get("ANTHROPIC_API_KEY")):
        return None
    try:
        import anthropic

        prompt = (
            "Tu es un ingénieur en cryptographie post-quantique. À partir de ce résumé d'audit, rédige en "
            "français un plan d'action priorisé (6 puces maximum, 250 mots maximum). Ne suppose rien qui ne "
            "figure pas dans le résumé.\n\n" + _summary(kind, data)
        )
        client = anthropic.Anthropic()
        message = client.messages.create(
            model="claude-sonnet-5-5", max_tokens=700,
            messages=[{"role": "user", "content": prompt}],
        )
        return "".join(b.text for b in message.content if b.type == "text").strip() or None
    except Exception:
        return None
