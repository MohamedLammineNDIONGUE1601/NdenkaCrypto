"""Crypto-agilité : négociation avec protection contre le downgrade et aide à la décision de migration."""
from datetime import date

MODES = ("classical", "hybrid", "pqc")
_RANK = {m: i for i, m in enumerate(MODES)}


class NegotiationError(ValueError):
    pass


def negotiate(offered, minimum="hybrid"):
    """Choisit le mode le plus protecteur commun, et refuse tout mode inférieur au minimum imposé.

    Refuser plutôt que reculer est ce qui protège contre un attaquant qui retire les options post-quantiques.
    """
    if minimum not in _RANK:
        raise NegotiationError(f"Mode minimum inconnu : {minimum}")
    valid = [m for m in offered if m in _RANK]
    if not valid:
        raise NegotiationError("Aucun mode reconnu dans l'offre du pair.")
    best = max(valid, key=_RANK.get)
    if _RANK[best] < _RANK[minimum]:
        raise NegotiationError(
            f"Le pair ne propose que '{best}' ; le minimum imposé est '{minimum}' (refus anti-downgrade).")
    return best


def mosca(shelf_life_years, migration_years, years_to_threat):
    """Inégalité de Mosca : risque si durée de confidentialité requise + durée de migration > délai avant la menace."""
    return shelf_life_years + migration_years > years_to_threat


def recommend(shelf_life_years, migration_years, target_year, today=None):
    today = today or date.today()
    years_to_threat = target_year - today.year
    at_risk = mosca(shelf_life_years, migration_years, years_to_threat)
    if at_risk and years_to_threat <= 0:
        mode, why = "pqc", "L'échéance cible est atteinte : passer en post-quantique."
    elif at_risk:
        mode, why = "hybrid", ("Les données doivent rester confidentielles plus longtemps que le délai avant la "
                               "menace, migration comprise (récolte maintenant, déchiffrement plus tard) : "
                               "passer en hybride maintenant.")
    else:
        mode, why = "classical", ("Pas de risque selon ce modèle, mais inventorier la cryptographie et préparer "
                                  "l'hybride : l'hypothèse sur l'échéance peut avancer.")
    return {"at_risk": at_risk, "mode": mode, "years_to_threat": years_to_threat,
            "shelf_life_years": shelf_life_years, "migration_years": migration_years, "rationale": why}
