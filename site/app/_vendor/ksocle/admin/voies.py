# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mise en service d'une mise à jour sans vrai redémarrage, sur une appliance immuable : routes communes de la page
« Système immuable » (écrans : web/socle/voies.js). Le moteur root de l'appliance décide et exécute ; ces routes ne font que
contrôler la demande et la lui transmettre.

    from ksocle.admin import voies
    voies.installer(app, socle, moteur.appeler, actif=moteur.actif)

`appeler(action, **args)` : fonction ordinaire ou coroutine, qui rend le résultat du moteur root ou lève HTTPException.
Actions employées : voie_etat, voie_decision, maj_activer, redemarrage_complet, reglages_ecrire.

Contrôlé ici, jamais seulement par l'écran :
- administrateur, et une personne : un jeton d'API est refusé, lecture comprise ;
- confirmation (nom de la machine et mot de passe de l'appliance) exigée pour tout ce qui agit ; le moteur root la vérifie,
  seul à connaître l'empreinte du mot de passe ; essais bornés par compte et par geste (des mises en service refusées ne
  ferment pas le redémarrage complet) ;
- voie toujours nommée à la mise en service : celle qui a été montrée, jamais une autre choisie entre-temps ;
- relance directe du noyau sur un matériel où elle n'a jamais abouti : `premiere` exigé (console à portée) ;
- travail en cours : le redémarrage complet demande `forcer`, refusé sinon par le moteur root ; travail intouchable : refusé, `forcer` ou non ;
- une seule relecture de l'image à la fois (elle dure), un seul relevé d'état à la fois ;
- journal d'audit : qui, quoi, résultat. Jamais le mot de passe."""
from __future__ import annotations

import asyncio
import inspect
import threading
import time

from fastapi import HTTPException, Request

from .messages import Refus
from .routes import langue

VOIES = ("services", "soft-reboot", "kexec", "complet")
REGLAGES = ("services", "soft_reboot", "kexec")
CHEMINS = {"etat": "/api/v1/immuable/voie", "decision": "/api/v1/immuable/voie/decision",
           "activer": "/api/v1/immuable/maj/activer", "redemarrage": "/api/v1/immuable/redemarrage",
           "reglages": "/api/v1/immuable/voie/reglages"}
ESSAIS_MAX, ESSAIS_FENETRE = 5, 300
METHODES = {"etat": "GET", "decision": "POST", "activer": "POST", "redemarrage": "POST", "reglages": "PUT"}


def _voie(c: dict) -> str | None:
    v = c.get("voie")
    if v in (None, ""):
        return None
    if v not in VOIES:
        raise Refus(400, "voie.inconnue")
    return v


def _demarrage() -> dict:
    """Démarrage en cours, vu du service : dit à l'écran que la machine a vraiment redémarré. Inchangé par une relance des
    services et par un redémarrage du système seul."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f, open("/proc/uptime", encoding="ascii") as u:
            return {"boot_id": f.read(64).strip(), "demarre_ts": round(time.time() - float(u.read(64).split()[0]), 1)}
    except (OSError, ValueError, IndexError):
        return {"boot_id": None, "demarre_ts": None}


def installer(app, socle, appeler, *, actif=None, chemins: dict | None = None, utilisateur: str | None = None) -> None:
    """`chemins` : remplace tout ou partie de CHEMINS ; `utilisateur` : compte attendu par le vérificateur root (défaut : celui
    de la session, noté dans le journal du système)."""
    urls = CHEMINS | (chemins or {})
    if set(urls) != set(CHEMINS):
        raise ValueError("chemins : " + ", ".join(CHEMINS))
    for c in urls.values():
        socle.regles.insert(0, (None, c, "admin"))
        socle.humains.append((None, c, False))
    essais: dict[tuple[str, str], list[float]] = {}
    verrou, lecture = threading.Lock(), threading.Lock()
    releve: dict[str, asyncio.Task] = {}

    async def corps(request: Request) -> dict:
        try:
            c = await request.json()
        except (ValueError, RecursionError):
            c = None
        if not isinstance(c, dict):
            raise Refus(400, "voie.corps")
        return c

    def confirmation(request: Request, c: dict, geste: str) -> dict:
        qui, t = request.state.identite.utilisateur, time.monotonic()
        machine, secret = c.get("machine"), c.get("secret")
        if not isinstance(machine, str) or not machine.strip() or len(machine) > 253 \
                or not isinstance(secret, str) or not secret or len(secret) > 256:
            raise Refus(400, "voie.confirmation")
        with verrou:
            recents = [x for x in essais.get((qui, geste), []) if t - x < ESSAIS_FENETRE]
            if len(recents) >= ESSAIS_MAX:
                raise Refus(429, "auth.trop_essais")
            essais[(qui, geste)] = [*recents, t]
        return {"machine": machine.strip(), "utilisateur": utilisateur or qui, "secret": secret}

    async def appel(request: Request, action: str, audit: str | None = None, objet: str = "", **args):
        if actif is not None and not actif():
            raise Refus(404, "voie.appliance")
        i, ip = request.state.identite, request.client.host if request.client else ""
        try:
            r = appeler(action, **args) if inspect.iscoroutinefunction(appeler) else asyncio.to_thread(appeler, action, **args)
            r = await r
        except Exception as e:                  # panne imprévue comprise : une demande partie laisse toujours une trace
            if audit:
                detail = str(e.detail) if isinstance(e, HTTPException) else type(e).__name__
                socle.audit.ecrire(i.utilisateur, i.methode, audit, objet, {"erreur": detail[:300]}, "echec", ip)
            raise
        finally:
            if audit:
                releve.clear()                  # un relevé parti avant l'action montrerait l'état d'avant
        if audit:
            with verrou:
                essais.pop((i.utilisateur, audit), None)
            socle.audit.ecrire(i.utilisateur, i.methode, audit, objet, None, "ok", ip)
        return r

    async def etat(request: Request):
        """Version en attente, progression, coupure mesurée, travaux qui retiennent la mise en service, réglages, historique."""
        # un seul relevé à la fois : l'écran abandonne après 8 s et redemande, un moteur bloqué ne doit pas les empiler
        lg = langue()                           # les textes du moteur suivent la langue de chaque écran
        tache = releve.get(lg)
        if tache is None or tache.done():
            tache = releve[lg] = asyncio.ensure_future(appel(request, "voie_etat"))
            tache.add_done_callback(lambda x: x.cancelled() or x.exception())
        return {**(await asyncio.shield(tache) or {}), **_demarrage()}

    async def decision(request: Request):
        """Voie qui serait prise maintenant, et la raison de chaque voie écartée. Relit toute l'image, ne change rien."""
        v = _voie(await corps(request))
        if not lecture.acquire(blocking=False):
            raise Refus(409, "voie.lecture_en_cours")
        try:
            return await appel(request, "voie_decision", voie=v)
        finally:
            lecture.release()

    async def activer(request: Request):
        c = await corps(request)
        v = _voie(c)
        if v is None:
            raise Refus(400, "voie.inconnue")
        if v == "kexec" and c.get("premiere") is not True \
                and (await appel(request, "voie_etat") or {}).get("kexec_materiel") != "ok":
            raise Refus(409, "voie.kexec_premiere")
        conf = confirmation(request, c, "immuable.maj.activer")
        return await appel(request, "maj_activer", "immuable.maj.activer", v, voie=v, confirmation=conf)

    async def redemarrage(request: Request):
        c = await corps(request)
        forcer = c.get("forcer") is True
        conf = confirmation(request, c, "immuable.redemarrage")
        return await appel(request, "redemarrage_complet", "immuable.redemarrage", "forcer" if forcer else "", forcer=forcer,
                           confirmation=conf)

    async def reglages(request: Request):
        c = await corps(request)
        v = c.get("voies")
        if not isinstance(v, dict) or not v or set(v) - set(REGLAGES) or not all(isinstance(x, bool) for x in v.values()):
            raise Refus(400, "voie.reglages")
        conf = confirmation(request, c, "immuable.voies")
        r = await appel(request, "reglages_ecrire", "immuable.voies", ", ".join(f"{k}={'oui' if x else 'non'}" for k, x in sorted(v.items())),
                        reglages={"voies": v}, confirmation=conf)
        return {"voies": ((r or {}).get("reglages") or {}).get("voies", v)}

    for cle, f in (("etat", etat), ("decision", decision), ("activer", activer), ("redemarrage", redemarrage), ("reglages", reglages)):
        app.add_api_route(urls[cle], f, methods=[METHODES[cle]])
