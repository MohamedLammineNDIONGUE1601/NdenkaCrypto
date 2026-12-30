"""Test de fuite TVLA (Welch) pour traces de consommation/EM : audit défensif des implémentations."""
import csv
import io

import numpy as np

MAX_TRACES = 20000
MAX_SAMPLES = 50000
MIN_PER_GROUP = 10


def parse_traces(text):
    sample = text[:2000]
    delimiter = ";" if sample.count(";") > sample.count(",") else ","
    rows = []
    for i, row in enumerate(csv.reader(io.StringIO(text), delimiter=delimiter), 1):
        row = [c.strip() for c in row if c.strip() != ""]
        if not row:
            continue
        if len(row) < 3:
            raise ValueError(f"Ligne {i} : une étiquette et au moins 2 échantillons sont attendus.")
        try:
            values = [float(x) for x in row[1:]]
        except ValueError:
            if not rows:
                continue  # ligne d'en-tête
            raise ValueError(f"Ligne {i} : valeur non numérique.")
        rows.append((row[0], values))
        if len(rows) > MAX_TRACES:
            raise ValueError(f"Trop de traces (maximum {MAX_TRACES}).")
    if not rows:
        raise ValueError("Aucune trace lisible dans le fichier.")

    labels = list(dict.fromkeys(label for label, _ in rows))
    if len(labels) != 2:
        raise ValueError(f"Deux groupes (ex. fixe/aléatoire ou 0/1) sont attendus, {len(labels)} trouvés.")
    width = len(rows[0][1])
    if width > MAX_SAMPLES:
        raise ValueError(f"Trop d'échantillons par trace (maximum {MAX_SAMPLES}).")
    if any(len(v) != width for _, v in rows):
        raise ValueError("Toutes les traces doivent avoir le même nombre d'échantillons.")
    group_a = np.array([v for label, v in rows if label == labels[0]], dtype=float)
    group_b = np.array([v for label, v in rows if label == labels[1]], dtype=float)
    if min(len(group_a), len(group_b)) < MIN_PER_GROUP:
        raise ValueError(f"Au moins {MIN_PER_GROUP} traces par groupe sont nécessaires.")
    return labels, group_a, group_b


def welch_t(a, b):
    with np.errstate(divide="ignore", invalid="ignore"):
        denom = np.sqrt(a.var(axis=0, ddof=1) / len(a) + b.var(axis=0, ddof=1) / len(b))
        t = (a.mean(axis=0) - b.mean(axis=0)) / denom
    return np.nan_to_num(t, nan=0.0, posinf=0.0, neginf=0.0)


def render_svg(abs_t, threshold, width=800, height=180):
    n = len(abs_t)
    bins = min(n, width)
    edges = np.linspace(0, n, bins + 1).astype(int)
    pooled = [float(abs_t[edges[i]:max(edges[i + 1], edges[i] + 1)].max()) for i in range(bins)]
    ymax = max(max(pooled), threshold) * 1.15 or 1.0

    def y(v):
        return height - 4 - (v / ymax) * (height - 8)

    pts = " ".join(f"{i / max(bins - 1, 1) * width:.1f},{y(v):.1f}" for i, v in enumerate(pooled))
    ty = y(threshold)
    return (f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" aria-label="Courbe |t| par échantillon">'
            f'<line x1="0" x2="{width}" y1="{ty:.1f}" y2="{ty:.1f}" stroke="#c0392b" stroke-dasharray="4 4"/>'
            f'<polyline fill="none" stroke="#4a7bc0" stroke-width="1.2" points="{pts}"/></svg>')


def analyze_traces(text, threshold=4.5):
    labels, a, b = parse_traces(text)
    t = welch_t(a, b)
    abs_t = np.abs(t)
    leaky = np.where(abs_t > threshold)[0]
    top = np.argsort(abs_t)[::-1][:10]
    leak = bool(len(leaky))
    return {
        "labels": labels,
        "n_a": int(len(a)),
        "n_b": int(len(b)),
        "n_samples": int(a.shape[1]),
        "threshold": float(threshold),
        "max_abs_t": float(abs_t.max()),
        "n_leaky": int(len(leaky)),
        "top_points": [{"index": int(i), "t": float(t[i])} for i in top if abs_t[i] > threshold],
        "leak": leak,
        "verdict": ("Fuite détectée : au moins un échantillon dépasse le seuil |t| > "
                    f"{threshold:g}. L'implémentation dépend des données secrètes sur ces points."
                    if leak else
                    f"Aucune fuite détectée au seuil |t| > {threshold:g} avec ces traces. "
                    "Ce n'est pas une preuve de sécurité : augmenter le nombre de traces et varier les entrées."),
        "svg": render_svg(abs_t, threshold),
    }
