# SPDX-License-Identifier: AGPL-3.0-or-later
"""Santé réelle du service, lue par la route publique /health (surveillance, conteneur) et par le contrôle de l'appliance après
une mise à jour (<appli>-ctl socle-sain) : base lisible et tâches de fond vivantes, sinon 503. Route publique : des mots
courts, jamais un message d'erreur."""
import asyncio
import logging

from fastapi.responses import JSONResponse

log = logging.getLogger("sante")


RELANCE = 60


async def relancee(boucle) -> None:
    """Boucle de ksocle qui lit ce qui vient d'ailleurs (source de mises à jour, base de failles) : un contenu mal fait ne
    l'arrête pas, sinon le service serait dit malade et les mises à jour refusées. Les tâches de l'appli, elles, ne sont pas relancées."""
    while True:
        try:
            await boucle()
            return
        except Exception as e:  # noqa: BLE001
            log.error("boucle %s interrompue (%s), relancée", getattr(boucle, "__qualname__", "?"), type(e).__name__)
            await asyncio.sleep(RELANCE)


def reponse(corps: dict, lectures, taches=(), fils=(), garde=None) -> JSONResponse:
    """`lectures` : fonctions qui lisent chaque base ; `taches` : tâches asyncio du service, sans fin ; `fils` : fils
    d'exécution sans fin ; `garde` : accès scellés (ksocle.sceau), None hors appliance."""
    defauts = []
    try:
        for lire in lectures:
            lire()
    except Exception as e:  # noqa: BLE001 - toute panne de lecture est la même réponse
        log.error("base illisible : %s", e)
        defauts.append("base")
    if any(t.done() for t in taches) or not all(f.is_alive() for f in fils):
        defauts.append("taches")
    r = {**corps, "ok": not defauts}
    if defauts:
        r["defauts"] = defauts
        if "status" in r:
            r["status"] = "degraded"
    if garde is not None:
        r["acces"] = garde.etat           # prete ou inactive : tant qu'ils sont en attente, ksocle répond 503 à sa place
    return JSONResponse(r, status_code=503 if defauts else 200)
