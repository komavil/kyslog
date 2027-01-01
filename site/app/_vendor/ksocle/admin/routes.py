# SPDX-License-Identifier: AGPL-3.0-or-later
"""Routes communes /api/v1/* (socle § 2.3 et § 3.4) + alias des chemins 1.x (/api/acces/*, /api/moi, /api/a-propos,
/api/maj) servis une version, avec l'en-tête `Deprecation: true`. Middleware : CSRF (X-Requested-With: <appli> sur
toute écriture par cookie), identité, rôle minimum par route, langue de la requête, en-têtes de sécurité."""
from __future__ import annotations

import asyncio
import contextvars
import hashlib
import json
import os
import secrets
import time
import urllib.parse
from pathlib import Path

from fastapi import Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response

from ..assistant import ErreurAssistant
from . import systeme
from .acces import CONNU_DUREE, DUREE_MAX, NIVEAU, ROLES, Identite, code_erreur, liaison_valide, nouvelle_liaison, verifier_mdp
from .alertes import DEFAUT as DEFAUT_ALERTES
from .messages import Refus, langue_requete, texte

LANGUE: contextvars.ContextVar[str] = contextvars.ContextVar("langue", default="en")
REESSAYER = "60"                      # secondes : refus passager (503)
LIBELLES_ROLE = {"reader": ("Lecture", "Read-only"), "operator": ("Opérateur", "Operator"),
                 "admin": ("Administrateur", "Administrator")}

PUBLIQUES_SOCLE = {
    "/api/v1/auth/methods", "/api/v1/auth/login", "/api/v1/auth/totp", "/api/v1/auth/logout", "/api/v1/about",
    "/api/v1/setup/status", "/api/v1/setup/start", "/api/v1/setup/account", "/api/v1/setup/totp",
    "/api/v1/setup/access", "/api/v1/setup/access/test", "/api/v1/setup/finish", "/auth/oidc", "/auth/callback",
    # assistant : « Tester la connexion » OIDC (session d'enrôlement contrôlée par la route)
    "/api/v1/setup/access/trial", "/api/v1/setup/access/trial/result",
    # assistant : sauvegarde planifiée et restauration (session d'enrôlement contrôlée par chaque route)
    "/api/v1/setup/appbackup", "/api/v1/setup/appbackup/test", "/api/v1/setup/restore/upload",
    "/api/v1/setup/restore/list", "/api/v1/setup/restore/fetch", "/api/v1/setup/restore/preview",
    "/api/v1/setup/restore/apply",
    # alias 1.x
    "/api/acces/etat", "/api/acces/connexion", "/api/acces/deconnexion", "/api/acces/installation/debut",
    "/api/acces/installation/fin", "/api/a-propos",
}
PREFIXES_PAGES = (
    ("/api/v1/setup/progress", "setup"), ("/api/v1/setup/restore", "appbackup"), ("/api/v1/setup/appbackup", "appbackup"),
    ("/api/v1/system", "system"), ("/api/v1/updates", "updates"), ("/api/maj", "updates"), ("/api/v1/security", "security"),
    ("/api/v1/config", "config"), ("/api/v1/appbackup", "appbackup"), ("/api/v1/alerts", "alerts"), ("/api/v1/logs", "logs"),
    ("/api/v1/audit", "audit"), ("/api/v1/about", "about"), ("/api/a-propos", "about"), ("/api/v1/ports", "ports"),
)
ALIAS_1X = ("/api/acces/", "/api/moi", "/api/a-propos", "/api/maj")

CHAMPS_ALERTES = frozenset(DEFAUT_ALERTES)


def langue() -> str:
    return LANGUE.get()


def _ip(request: Request) -> str:
    return request.client.host if request.client else "?"


async def _corps(request: Request) -> dict:
    try:
        c = await request.json()
    except Exception:
        c = None
    if not isinstance(c, dict):
        raise Refus(400, "corps.json")
    return c


def installer(app, socle) -> None:
    from .journal import masquer_journal_acces
    masquer_journal_acces()        # code / state du retour OIDC jamais dans le journal d'accès d'uvicorn
    nom = socle.appli.nom
    acc = socle.acces
    socle.demarre = socle.demarre or time.time()

    def https(request: Request) -> bool:
        return (request.headers.get("x-forwarded-proto") or request.url.scheme) == "https"

    def poser_cookie(rep: Response, request: Request, valeur: str) -> None:
        rep.set_cookie(socle.appli.cookie, valeur, httponly=True, secure=https(request), samesite="strict",
                       max_age=DUREE_MAX, path="/")

    cookie_connu = socle.appli.cookie + "_connu"

    def connu_de(request: Request) -> str:
        return request.cookies.get(cookie_connu, "")

    cookie_liaison = socle.appli.cookie + "_oidc"

    def liaison_de(request: Request) -> str:
        v = request.cookies.get(cookie_liaison, "")
        return v if liaison_valide(v) else ""

    def poser_liaison(rep: Response, request: Request, valeur: str) -> None:
        """Cookie qui lie le state OIDC au navigateur (RFC 6749 § 10.12) : SameSite=Lax (le retour du fournisseur
        est une navigation venue d'un autre site), HttpOnly, chemin /auth/, 10 min."""
        rep.set_cookie(cookie_liaison, valeur, httponly=True, secure=https(request), samesite="lax", max_age=600,
                       path="/auth/")

    async def th(f, *a):
        return await asyncio.to_thread(f, *a)

    def ident_de(request: Request) -> Identite:
        return request.state.identite

    def session(request: Request, ident: Identite) -> JSONResponse:
        rep = JSONResponse({"ok": True, **acc.moi(ident), "role_libelle": LIBELLES_ROLE[ident.role][langue() == "en"]})
        poser_cookie(rep, request, acc.cookie_session(ident))
        if ident.methode in ("local", "ad"):          # navigateur déjà connecté à ce compte : ses essais sont comptés à part
            rep.set_cookie(cookie_connu, acc.connu_cookie(ident.utilisateur), httponly=True, secure=https(request),
                           samesite="strict", max_age=CONNU_DUREE, path="/api/v1/auth")
        return rep

    def audit(request: Request, action: str, objet: str = "", detail=None, resultat: str = "ok"):
        i = getattr(request.state, "identite", None)
        socle.audit.ecrire(i.utilisateur if i else "?", i.methode if i else "", action, objet, detail, resultat, _ip(request))

    async def reauth(request: Request, valeur, admin: bool = False) -> dict | None:
        """Geste sensible : preuve d'identité redemandée (Acces.reauth : local, AD, OIDC, passerelle, jeton). `admin` : le geste
        change un administrateur, le moteur root veut un mot de passe."""
        return await th(acc.reauth, ident_de(request), valeur, request.cookies, _ip(request), admin and acc.preuve_root_exigee())

    async def confirmer_acces(request: Request, c: dict, si: bool = True, admin: bool = False) -> dict | None:
        """Geste qui ouvre un accès (Appli.confirmer_acces) : preuve dans `reauth_password` (« confirmation » est déjà la
        répétition du mot de passe d'un nouveau compte) ; retirée du corps, jamais au journal d'audit."""
        preuve = c.pop("reauth_password", None)
        if si and socle.appli.confirmer_acces:
            return await reauth(request, preuve, admin)
        return None

    # ------------------------------------------------------------------ middleware et erreurs
    @app.exception_handler(Refus)
    async def refus(request: Request, e: Refus):
        return JSONResponse(e.corps(langue()), status_code=e.code, headers={"Retry-After": REESSAYER} if e.code == 503 else None)

    publiques = PUBLIQUES_SOCLE | socle.publiques

    @app.middleware("http")
    async def garde(request: Request, suite):
        LANGUE.set(langue_requete(request.headers, socle.appli.langue_defaut))
        chemin = request.url.path
        request.state.identite = None
        porteur = (request.headers.get("authorization") or "")[:7].lower() == "bearer "
        if request.method not in ("GET", "HEAD", "OPTIONS") and not porteur \
                and request.headers.get("x-requested-with") != nom:
            return JSONResponse(Refus(403, "auth.csrf", nom=nom).corps(langue()), status_code=403)
        renouveler = None
        if chemin.startswith("/api/") and chemin not in publiques:
            ident, renouveler = await th(acc.identifier, request.headers, request.cookies)
            if ident is None:
                return JSONResponse(Refus(401, "auth.requis").corps(langue()), status_code=401)
            requis = socle.role_requis(request.method, chemin)
            if not ident.au_moins(requis):
                lib = LIBELLES_ROLE[requis][langue() == "en"].lower()
                return JSONResponse(Refus(403, "auth.droit", role=lib).corps(langue()), status_code=403)
            if ident.methode == "jeton" and socle.humain_requis(request.method, chemin):
                return JSONResponse(Refus(403, "auth.humain_requis").corps(langue()), status_code=403)
            request.state.identite = ident
        rep = await suite(request)
        marque = f"{socle.appli.cookie}=".encode()
        if renouveler and not any(k == b"set-cookie" and v.startswith(marque) for k, v in rep.raw_headers):
            poser_cookie(rep, request, renouveler)      # jamais par-dessus la session que la route vient d'ouvrir ou de fermer
        if chemin.startswith(ALIAS_1X) or chemin in socle.alias_1x:
            rep.headers["Deprecation"] = "true"
        rep.headers.setdefault("X-Content-Type-Options", "nosniff")
        rep.headers.setdefault("X-Frame-Options", "DENY")
        rep.headers.setdefault("Referrer-Policy", "same-origin")
        rep.headers.setdefault("Content-Security-Policy",
                               "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                               "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                               "form-action 'self'; object-src 'none'")
        if socle.appli.hsts and https(request):
            rep.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return rep

    from ..corps import LimiteCorps
    from ..coupure import MiddlewareCoupure
    from .scelles import Barriere
    # coupure automatique : avant toute identification, ENVELOPPE LA PLUS EXTERNE de la pile construite par Starlette
    # (au premier appel) ; un middleware ajouté par l'appli après installer() passe dedans, jamais devant.
    construire = app.build_middleware_stack

    def pile_avec_coupure():
        pile = construire() if socle.garde is None else Barriere(construire(), socle.garde)
        pile = LimiteCorps(pile, socle.appli.corps_max, lambda: socle.envois)
        return MiddlewareCoupure(pile, coupure=socle.coupure.moteur, garder=socle.coupure.garder)
    app.build_middleware_stack = pile_avec_coupure

    def offerte(chemin: str) -> bool:
        """Page que l'appli ne prend pas au socle : aucune de ses routes (l'appli garde les siennes)."""
        for prefixe, page in PREFIXES_PAGES:
            if chemin == prefixe or chemin.startswith(prefixe + "/"):
                return socle.appli.page(page)
        return True

    def route(methode: str, *chemins: str):
        def deco(f):
            for c in filter(offerte, chemins):
                if c.startswith(ALIAS_1X) and not socle.appli.sert_alias_1x():
                    continue
                app.add_api_route(c, f, methods=[methode])
            return f
        return deco

    # ------------------------------------------------------------------ connexion
    @route("GET", "/api/v1/auth/methods")
    async def methodes(request: Request, erreur: str = ""):
        ident, _ = await th(acc.identifier, request.headers, request.cookies)
        plus = await th(socle.methodes_supplement) if socle.methodes_supplement else {}
        motif = acc.lire_retour(erreur) if erreur else None
        if motif:
            plus = {**plus, "erreur_retour": texte(motif[0], langue(), **motif[1])}
        return {**plus, **await th(acc.methodes), "nom": nom, "hote": socle.appli.hote or request.url.hostname,
                "version": socle.appli.version, "connecte": acc.moi(ident) if ident else None, "aide": socle.aide,
                "appliance": socle.appli.appliance, "pages": list(socle.appli.pages_offertes)}

    @route("POST", "/api/v1/auth/login")
    async def login(request: Request):
        c = await _corps(request)
        r = await th(acc.connexion, str(c.get("username") or c.get("utilisateur") or ""),
                     str(c.get("password") or c.get("mot_de_passe") or ""), str(c.get("totp") or ""), _ip(request),
                     connu_de(request))
        if isinstance(r, dict):
            return r
        return session(request, r)

    @route("POST", "/api/v1/auth/totp")
    async def login_totp(request: Request):
        c = await _corps(request)
        i = await th(acc.connexion_totp, str(c.get("ticket", "")), str(c.get("code", "")), _ip(request), c.get("sans") is True,
                     connu_de(request))
        if i.repris:                                   # assistant quitté à cette étape : fini ici
            await th(socle.premier_demarrage_fini, False)
        return session(request, i)

    @route("POST", "/api/v1/auth/logout", "/api/acces/deconnexion")
    async def logout(request: Request):
        ident, _ = await th(acc.identifier, request.headers, request.cookies)
        cfg = acc.oidc_cfg()
        base = acc.base_publique(cfg, request.headers, str(request.url))
        idt = acc.prendre_fin(request.cookies)          # id_token de la session oublié côté serveur dans tous les cas
        vers = await th(acc.oidc_deconnexion, base, idt) if ident and ident.methode == "oidc" else base + "/"
        await th(acc.fermer_session, request.cookies)   # un cookie recopié ailleurs ne sert plus
        if ident:
            socle.audit.ecrire(ident.utilisateur, ident.methode, "auth.logout", ident.utilisateur, None, "ok", _ip(request))
        rep = JSONResponse({"ok": True, "redirection": vers})
        rep.delete_cookie(socle.appli.cookie, path="/")
        return rep

    @route("GET", "/auth/oidc")
    async def auth_oidc(request: Request, suivant: str = "/"):
        base = acc.base_publique(acc.oidc_cfg(), request.headers, str(request.url))
        lien = liaison_de(request) or nouvelle_liaison()
        rep = RedirectResponse(await th(acc.oidc_url, base, suivant, None, lien, _ip(request)), status_code=302)
        poser_liaison(rep, request, lien)
        return rep

    def fin_essai() -> Response:
        """Fenêtre du test OIDC : aucune session ouverte, la page d'administration lit le résultat elle-même."""
        fr = langue() == "fr"
        titre = "Test terminé" if fr else "Test finished"
        corps = ("Le résultat s'affiche dans la page d'administration. Vous pouvez fermer cette fenêtre." if fr else
                 "The result is shown in the administration page. You can close this window.")
        html = (f'<!DOCTYPE html><html lang="{langue()}"><head><meta charset="utf-8"><title>{titre}</title>'
                f'<meta name="color-scheme" content="light dark"></head><body style="font:16px system-ui,sans-serif;'
                f'max-width:36em;margin:4em auto;padding:0 1em"><h1 style="font-size:1.4em">{titre}</h1>'
                f'<p>{corps}</p></body></html>')
        return Response(html, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-store"})

    def fin_reauth() -> Response:
        """Fenêtre de ré-authentification OIDC : aucune session ouverte, la page de l'appli lit l'état elle-même."""
        fr = langue() == "fr"
        titre = "Confirmation d'identité" if fr else "Identity confirmation"
        corps = texte("auth.reauth_fini", langue())
        html = (f'<!DOCTYPE html><html lang="{langue()}"><head><meta charset="utf-8"><title>{titre}</title>'
                f'<meta name="color-scheme" content="light dark"></head><body style="font:16px system-ui,sans-serif;'
                f'max-width:36em;margin:4em auto;padding:0 1em"><h1 style="font-size:1.4em">{titre}</h1>'
                f'<p>{corps}</p></body></html>')
        return Response(html, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-store"})

    @route("POST", "/api/v1/auth/reauth/oidc")
    async def auth_reauth_oidc(request: Request):
        """Ré-authentification OIDC d'une session ouverte : URL à ouvrir dans une fenêtre à part (prompt=login,
        max_age=0) ; le retour n'ouvre aucune session, il dépose une preuve à usage unique pour CETTE session."""
        base = acc.base_publique(acc.oidc_cfg(), request.headers, str(request.url))
        lien = liaison_de(request) or nouvelle_liaison()
        rep = JSONResponse(await th(acc.oidc_reauth_debut, base, ident_de(request), request.cookies, lien,
                                    _ip(request)))
        poser_liaison(rep, request, lien)
        return rep

    @route("GET", "/api/v1/auth/reauth/oidc")
    async def auth_reauth_oidc_etat(request: Request):
        r = acc.oidc_reauth_etat(ident_de(request), request.cookies)
        if r.get("echec"):
            r["detail"] = texte(r["echec"], langue(), **(r.get("params") or {}))
        return r

    @route("GET", "/auth/callback")
    async def auth_callback(request: Request, code: str = "", state: str = "", error: str = "", iss: str = ""):
        lien = liaison_de(request)
        if error:
            fin = await th(acc.oidc_essai_erreur, state, error, lien)
            if fin:
                return fin_reauth() if fin == "reauth" else fin_essai()
            return RedirectResponse("/?" + urllib.parse.urlencode(
                {"erreur": acc.noter_retour("auth.oidc_erreur", {"e": code_erreur(error)})}), status_code=302)
        base = acc.base_publique(acc.oidc_cfg(), request.headers, str(request.url))
        try:
            ident, suivant = await th(acc.oidc_retour, base, code, state, _ip(request), iss, lien)
        except Refus as e:      # retour navigateur : la page de connexion affiche le motif
            return RedirectResponse("/?" + urllib.parse.urlencode({"erreur": acc.noter_retour(e.cle, e.params)}),
                                    status_code=302)
        if ident is None:
            return fin_reauth() if suivant == "reauth" else fin_essai()
        rep = RedirectResponse(suivant, status_code=302)
        poser_cookie(rep, request, acc.cookie_session(ident))
        return rep

    # ------------------------------------------------------------------ mon compte
    @route("GET", "/api/v1/me", "/api/moi")
    async def moi(request: Request):
        i = ident_de(request)
        return {**await th(acc.moi, i), "role_libelle": LIBELLES_ROLE[i.role][langue() == "en"]}

    def rouvrir(request: Request, i: Identite, cle: str) -> JSONResponse:
        """Mot de passe ou TOTP changé : les autres sessions du compte sont fermées, celle-ci continue."""
        rep = JSONResponse({"ok": True, "detail": texte(cle, langue()), "key": cle})
        poser_cookie(rep, request, acc.cookie_session(i))
        return rep

    @route("POST", "/api/v1/me/password")
    async def me_mdp(request: Request):
        c = await _corps(request)
        i = ident_de(request)
        await th(acc.changer_mdp, i, c.get("current"), c.get("password"), c.get("confirmation"), _ip(request))
        audit(request, "account.password", i.utilisateur)
        return rouvrir(request, i, "compte.mdp_change")

    @route("POST", "/api/v1/me/totp/start")
    async def me_totp_debut(request: Request):
        c = await _corps(request)
        return await th(acc.totp_debut, ident_de(request), c.get("password"), _ip(request))

    @route("POST", "/api/v1/me/totp/enable")
    async def me_totp_activer(request: Request):
        c = await _corps(request)
        i = ident_de(request)
        await th(acc.totp_activer, i, str(c.get("code", "")), c.get("password"), _ip(request))
        audit(request, "account.totp_enable", i.utilisateur)
        return rouvrir(request, i, "totp.active")

    @route("POST", "/api/v1/me/totp/disable")
    async def me_totp_desactiver(request: Request):
        c = await _corps(request)
        i = ident_de(request)
        await th(acc.totp_desactiver, i, str(c.get("code", "")), c.get("password"), _ip(request))
        audit(request, "account.totp_disable", i.utilisateur)
        return rouvrir(request, i, "totp.desactive")

    # ------------------------------------------------------------------ assistant de premier démarrage
    @route("GET", "/api/v1/setup/status")
    async def setup_status(request: Request):
        return {**await th(acc.setup_status), "hostname": socle.appli.hote or request.url.hostname}

    @route("POST", "/api/v1/setup/start")
    async def setup_start(request: Request):
        c = await _corps(request)
        return await th(acc.setup_start, str(c.get("code", "")), _ip(request))

    @route("POST", "/api/v1/setup/account")
    async def setup_account(request: Request):
        c = await _corps(request)
        return await th(acc.setup_account, str(c.get("session", "")), c.get("username"), c.get("password"),
                        bool(c.get("totp", True)), c.get("confirmation"), _ip(request))

    @route("POST", "/api/v1/setup/totp")
    async def setup_totp(request: Request):
        c = await _corps(request)
        await th(acc.setup_totp, str(c.get("session", "")), str(c.get("code", "")), _ip(request), c.get("sans") is True)
        return {"ok": True}

    @route("PUT", "/api/v1/setup/access")
    async def setup_access(request: Request):
        c = await _corps(request)
        i = await th(acc.setup_identite, str(c.get("session", "")))
        preuve = await th(acc.setup_preuve, str(c.get("session", "")))
        for quoi, f in (("oidc", acc.poser_oidc), ("ad", acc.poser_ad)):
            if isinstance(c.get(quoi), dict):
                await th(f, c[quoi], preuve)
                socle.audit.ecrire(i.utilisateur, "setup", f"access.{quoi}", quoi, _sans_secrets(c[quoi]), "ok", _ip(request))
        return {"ok": True, "access": await th(acc.config_publique)}

    @route("POST", "/api/v1/setup/access/test")
    async def setup_access_test(request: Request):
        c = await _corps(request)
        await th(acc.setup_identite, str(c.get("session", "")))
        if c.get("kind") == "oidc":
            return await th(acc.oidc_tester)
        u = c.get("username") or None
        return await th(acc.ad_tester, str(u) if u else None, str(c.get("password", "")))

    def proprio_setup(s: str) -> str:
        return "setup:" + hashlib.sha256(s.encode()).hexdigest()[:24]

    @route("POST", "/api/v1/setup/access/trial")
    async def setup_access_trial(request: Request):
        c = await _corps(request)
        s = str(c.get("session", ""))
        await th(acc.setup_identite, s)
        return await essai_debut(request, proprio_setup(s))

    @route("POST", "/api/v1/setup/access/trial/result")
    async def setup_access_trial_result(request: Request):
        c = await _corps(request)
        s = str(c.get("session", ""))
        await th(acc.setup_identite, s)
        return resultat_essai(await th(acc.oidc_essai_resultat, proprio_setup(s)))

    @route("POST", "/api/v1/setup/finish")
    async def setup_finish(request: Request):
        c = await _corps(request)
        i = await th(acc.setup_finish, str(c.get("session", "")), _ip(request))
        await th(socle.premier_demarrage_fini)
        return session(request, i)

    # ------------------------------------------------------------------ accès & sécurité
    @route("GET", "/api/v1/access", "/api/acces/config")
    async def access(request: Request):
        return await th(acc.config_publique)

    @route("PUT", "/api/v1/access/oidc", "/api/acces/oidc")
    async def access_oidc(request: Request):
        c = await _corps(request)
        await th(acc.poser_oidc, c, await confirmer_acces(request, c))
        audit(request, "access.oidc", "oidc", _sans_secrets(c))
        return await th(acc.config_publique)

    @route("PUT", "/api/v1/access/ad", "/api/acces/ad")
    async def access_ad(request: Request):
        c = await _corps(request)
        await th(acc.poser_ad, c, await confirmer_acces(request, c, admin=socle.appli.confiance_ad))
        audit(request, "access.ad", "ad", _sans_secrets(c))
        return await th(acc.config_publique)

    @route("POST", "/api/v1/access/oidc/test", "/api/acces/oidc/tester")
    async def access_oidc_test(request: Request):
        return await th(acc.oidc_tester)

    async def essai_debut(request: Request, proprio: str) -> JSONResponse:
        base = acc.base_publique(acc.oidc_cfg(), request.headers, str(request.url))
        lien = liaison_de(request) or nouvelle_liaison()
        rep = JSONResponse(await th(acc.oidc_essai_debut, base, proprio, lien, _ip(request)))
        poser_liaison(rep, request, lien)
        return rep

    def proprio_admin(i: Identite) -> str:
        return f"admin:{i.methode}:{i.utilisateur}"

    def resultat_essai(r: dict) -> dict:
        if r.get("ok") is False and "key" in r:
            return {**r, "detail": texte(r["key"], langue(), **(r.get("params") or {}))}
        return r

    @route("POST", "/api/v1/access/oidc/trial")
    async def access_oidc_trial(request: Request):
        """« Tester la connexion » : URL d'autorisation d'un vrai aller-retour, sans session ouverte au retour."""
        return await essai_debut(request, proprio_admin(ident_de(request)))

    @route("GET", "/api/v1/access/oidc/trial")
    async def access_oidc_trial_result(request: Request):
        return resultat_essai(await th(acc.oidc_essai_resultat, proprio_admin(ident_de(request))))

    @route("POST", "/api/v1/access/ad/test", "/api/acces/ad/tester")
    async def access_ad_test(request: Request):
        c = await _corps(request)
        u = c.get("username") or c.get("utilisateur") or None
        return await th(acc.ad_tester, str(u) if u else None, str(c.get("password") or c.get("mot_de_passe") or ""))

    @route("GET", "/api/v1/access/local")
    async def locaux(request: Request):
        return await th(acc.lister_locaux)

    @route("POST", "/api/v1/access/local")
    async def local_creer(request: Request):
        c = await _corps(request)
        u = c.get("username")
        preuve = await confirmer_acces(request, c, admin=c.get("role") == "admin")
        await th(acc.creer_local, u, c.get("password"), c.get("role", "reader"), bool(c.get("totp", False)),
                 c.get("confirmation"), preuve)
        audit(request, "account.create", u, {"role": c.get("role", "reader"), "totp": bool(c.get("totp", False))})
        await th(acc.sceller_maintenant)
        return await th(acc.lister_locaux)

    @route("PATCH", "/api/v1/access/local/{utilisateur}")
    async def local_modifier(utilisateur: str, request: Request):
        c = await _corps(request)
        preuve = await confirmer_acces(request, c, c.get("role") != "reader", admin=c.get("role") == "admin")
        await th(acc.modifier_local, utilisateur, c.get("role"), preuve)
        audit(request, "account.role", utilisateur, {"role": c.get("role")})
        await th(acc.sceller_maintenant)
        return await th(acc.lister_locaux)

    @route("POST", "/api/v1/access/local/{utilisateur}/approve")
    async def local_approuver(utilisateur: str, request: Request):
        """Administrateur ajouté sans preuve (session OIDC, sauvegarde…) : approuvé pour les actions du système."""
        c = await _corps(request)
        await th(acc.approuver_local, utilisateur, await reauth(request, c.get("reauth_password"), True))
        audit(request, "account.approve", utilisateur)
        return await th(acc.lister_locaux)

    @route("POST", "/api/v1/access/local/{utilisateur}/totp/reset")
    async def local_totp(utilisateur: str, request: Request):
        if socle.appli.confirmer_acces:
            await confirmer_acces(request, await _corps(request))
        await th(acc.reinit_totp, utilisateur)
        audit(request, "account.totp_reset", utilisateur)
        return await th(acc.lister_locaux)

    @route("DELETE", "/api/v1/access/local/{utilisateur}", "/api/acces/locaux/{utilisateur}")
    async def local_supprimer(utilisateur: str, request: Request):
        i = ident_de(request)
        try:
            c = await request.json()
        except Exception:
            c = {}
        if request.url.path.startswith("/api/v1/") or socle.appli.confirmer_acces:
            await reauth(request, (c or {}).get("confirmation") if isinstance(c, dict) else None)
        m = await th(acc.methodes)
        if [x["utilisateur"] for x in await th(acc.lister_locaux)] == [utilisateur] \
                and not (m["oidc"] or m["ad"] or m["passerelle"]):
            raise Refus(409, "acces.dernier_moyen")
        revoquer = isinstance(c, dict) and c.get("revoke_tokens") is True
        siens = await th(acc.supprimer_local, utilisateur, revoquer)
        audit(request, "account.delete", utilisateur,
              {"jetons_revoques" if revoquer else "jetons_gardes": [j["nom"] for j in siens]} if siens else None)
        return await th(acc.config_publique) if request.url.path.startswith("/api/acces/") else await th(acc.lister_locaux)

    @route("GET", "/api/v1/access/tokens")
    async def jetons(request: Request):
        return await th(acc.lister_jetons)

    @route("POST", "/api/v1/access/tokens")
    async def jeton_creer(request: Request):
        c = await _corps(request)
        await confirmer_acces(request, c, c.get("role", "reader") != "reader")      # jeton durable qui agit : une personne, pas un jeton
        j = await th(acc.creer_jeton, ident_de(request), c.get("name"), c.get("role", "reader"), c.get("days"))
        audit(request, "token.create", j["nom"], {"id": j["id"], "role": j["role"], "expire": j["expire"]})
        return j

    @route("DELETE", "/api/v1/access/tokens/{jid}")
    async def jeton_revoquer(jid: str, request: Request):
        await th(acc.revoquer_jeton, jid)
        audit(request, "token.revoke", jid)
        return await th(acc.lister_jetons)

    @route("POST", "/api/v1/access/sessions/close")
    async def sessions_fermer(request: Request):
        """Ferme toutes les sessions ouvertes (cookies) ; celle de l'appelant est rouverte aussitôt."""
        i = ident_de(request)
        c = await _corps(request)
        await reauth(request, c.get("confirmation"))
        gen = await th(acc.fermer_sessions)
        audit(request, "sessions.close_all", "sessions", {"generation": gen})
        rep = JSONResponse({"ok": True, "generation": gen})
        if i.methode in ("local", "oidc", "ad"):
            poser_cookie(rep, request, acc.cookie_session(i))
        return rep

    # ------------------------------------------------------------------ système, mises à jour, à propos, ports
    @route("GET", "/api/v1/system")
    async def system(request: Request):
        adr = socle.appli.hote
        return await th(systeme.info, nom, socle.appli.version, socle.demarre, adr, https(request), socle.appli.appliance)

    @route("GET", "/api/v1/updates", "/api/maj")
    async def updates(request: Request):
        return socle.maj.resume()

    @route("POST", "/api/v1/updates/check", "/api/maj/verifier")
    async def updates_check(request: Request):
        r = await socle.maj.verifier()
        audit(request, "update.check", r.get("derniere") or "", {"erreur": r.get("erreur")} if r.get("erreur") else None)
        return r

    @route("GET", "/api/v1/updates/service")
    async def updates_service(request: Request):
        return await socle.maj.lire_service()

    @route("POST", "/api/v1/updates/apply")
    async def updates_apply(request: Request):
        """Docker + service ksocle-maj : passe les conteneurs de l'appli à la version vérifiée (administrateur,
        mot de passe ou code TOTP redemandé pour un compte local : l'appli redémarre)."""
        c = await _corps(request)
        await reauth(request, c.get("confirmation"))
        v = c.get("version")
        if not isinstance(v, str) or len(v) > 20:
            raise Refus(422, "champ.texte", champ="version", n=20)
        try:
            r = await socle.maj.appliquer(v)
        except Refus as e:
            audit(request, "update.apply", v, {"refus": e.cle}, "refus")
            raise
        audit(request, "update.apply", v, {"empreinte": (socle.maj.etat.get("annonce") or {}).get("digest")})
        return r

    @route("PUT", "/api/v1/updates/source")
    async def updates_source(request: Request):
        c = await _corps(request)
        s = await th(socle.maj.poser_source, c)
        audit(request, "update.source", s["type"], s)
        return socle.maj.resume()

    # ------------------------------------------------------------------ sécurité (CVE des paquets, durcissement)
    se = socle.securite

    def securite_publique(request: Request) -> dict:
        r = se.publique(https(request))
        for e in ((r.get("resultat") or {}).get("erreurs") or []):
            e["detail"] = texte(e.get("cle", ""), langue(), **(e.get("params") or {}))
        return r

    @route("GET", "/api/v1/security")
    async def security(request: Request):
        return await th(securite_publique, request)

    @route("PUT", "/api/v1/security/settings")
    async def security_settings(request: Request):
        c = await _corps(request)
        avant = se.cfg()
        r = await th(se.poser, c, ident_de(request))
        if r["actif"] != avant["actif"]:
            audit(request, "security.consent", "on" if r["actif"] else "off")
        audit(request, "security.settings", "", {k: r[k] for k in ("debian_url", "osv_url", "syslog")})
        return await th(securite_publique, request)

    @route("POST", "/api/v1/security/check")
    async def security_check(request: Request):
        lance = await se.lancer("manuel", ident_de(request))
        audit(request, "security.check", "", None if lance else {"deja_en_cours": True})
        return JSONResponse({"en_cours": True, "lance": lance}, status_code=202)

    @route("POST", "/api/v1/security/import")
    async def security_import(request: Request):
        from .securite import MAX_IMPORT
        lg = request.headers.get("content-length")
        if lg and lg.isdigit() and int(lg) > MAX_IMPORT:
            raise Refus(413, "securite.trop_gros", n=MAX_IMPORT >> 20)
        chemin = await th(se.recevoir_debut)
        n = 0
        try:
            with open(os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                async for morceau in request.stream():
                    n += len(morceau)
                    if n > MAX_IMPORT:
                        raise Refus(413, "securite.trop_gros", n=MAX_IMPORT >> 20)
                    await th(f.write, morceau)
        except BaseException:
            chemin.unlink(missing_ok=True)
            raise
        if n == 0:
            chemin.unlink(missing_ok=True)
            raise Refus(422, "securite.base_format", base="?")
        nom_f = urllib.parse.unquote(request.headers.get("x-nom-fichier", ""))[:200]
        r = await th(se.importer, chemin, nom_f, ident_de(request))
        await se.lancer("import", ident_de(request))
        return r

    @route("DELETE", "/api/v1/security/import/{quoi}")
    async def security_forget(quoi: str, request: Request):
        await th(se.oublier, quoi, ident_de(request))
        return await th(securite_publique, request)

    # ------------------------------------------------------------------ coupure automatique (CVE des modules de connexion)
    cp = socle.coupure

    @route("GET", "/api/v1/security/cutoff")
    async def cutoff(request: Request):
        return await th(cp.publique, ident_de(request).role == "admin")

    @route("PUT", "/api/v1/security/cutoff")
    async def cutoff_settings(request: Request):
        from .coupure import masquer
        c = await _corps(request)
        i = ident_de(request)
        await reauth(request, c.get("confirmation"))
        avant = cp.cfg()
        r = await th(cp.poser, {k: v for k, v in c.items() if k != "confirmation"}, i)
        if r["actif"] != avant["actif"]:
            audit(request, "security.cutoff_enable" if r["actif"] else "security.cutoff_disable", "")
        anciennes = {x.lower() for x in avant["emails"]}
        if {x.lower() for x in r["emails"]} != anciennes or r["seuil"] != avant["seuil"]:
            audit(request, "security.cutoff_settings", "", {"seuil": r["seuil"], "avant": avant["seuil"],
                                                            "emails": [masquer(x) for x in r["emails"]],
                                                            "emails_avant": [masquer(x) for x in avant["emails"]]})
        retirees = [x for x in avant["emails"] if x.lower() not in {y.lower() for y in r["emails"]}]
        if avant["actif"] and not r["actif"]:
            e = await th(cp.prevenir, avant["emails"], "desactivee", i)
            audit(request, "security.cutoff_notice", "", {"quoi": "desactivee", "envoye": e.get("envoye")})
        elif avant["actif"] and retirees:
            e = await th(cp.prevenir, avant["emails"], "adresses", i)
            audit(request, "security.cutoff_notice", "", {"quoi": "adresses", "envoye": e.get("envoye")})
        if r["actif"] and not avant["actif"]:
            await cp.lancer("activation", i)
        return await th(cp.publique, i.role == "admin")

    @route("POST", "/api/v1/security/cutoff/check")
    async def cutoff_check(request: Request):
        lance = await cp.lancer("manuel", ident_de(request))
        audit(request, "security.cutoff_check", "", None if lance else {"deja_en_cours": True})
        return await th(cp.publique)

    @route("POST", "/api/v1/security/cutoff/test-email")
    async def cutoff_test_email(request: Request):
        r = await th(cp.essai, ident_de(request))
        audit(request, "security.cutoff_test_email", "", {"destinataires": len(r["destinataires"])})
        return r

    @route("GET", "/api/v1/about", "/api/a-propos")
    async def about(request: Request):
        return {**socle.maj.a_propos(), "maj": socle.maj.resume(), "aide": socle.aide}

    @route("GET", "/api/v1/ports")
    async def ports(request: Request):
        return await th(socle.ports) if socle.ports else {}

    # ------------------------------------------------------------------ audit
    @route("GET", "/api/v1/audit")
    async def audit_liste(request: Request, filtre: str = "", q: str = "", avant_id: int | None = None, limite: int = 200):
        return await th(socle.audit.lister, filtre, max(1, min(limite, 1000)), avant_id, q[:100])

    @route("GET", "/api/v1/audit/verify")
    async def audit_verif(request: Request):
        return await th(socle.audit.verifier)

    # ------------------------------------------------------------------ configuration
    @route("GET", "/api/v1/config/schema")
    async def config_schema(request: Request):
        return socle.config.schema()

    def fichier_yaml(contenu: str) -> Response:
        n = f"{nom}-config-{time.strftime('%Y%m%d-%H%M%S')}.yaml"
        return Response(contenu, media_type="application/yaml; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{n}"'})

    @route("GET", "/api/v1/config/export")
    async def config_export(request: Request):
        audit(request, "config.export", "", {"secrets": False})
        return fichier_yaml(await th(socle.config.exporter, None))

    @route("POST", "/api/v1/config/export")
    async def config_export_secrets(request: Request):
        c = await _corps(request)
        await confirmer_acces(request, c)        # secrets lisibles avec la phrase de l'appelant
        y = await th(socle.config.exporter, str(c.get("passphrase") or ""))
        audit(request, "config.export", "", {"secrets": True})
        return fichier_yaml(y)

    @route("POST", "/api/v1/config/preview")
    async def config_preview(request: Request):
        c = await _corps(request)
        return await th(socle.config.apercu, c.get("yaml"), c.get("passphrase") or None)

    @route("POST", "/api/v1/config/apply")
    async def config_apply(request: Request):
        c = await _corps(request)
        i = ident_de(request)
        await reauth(request, c.get("confirmation"))
        return await th(socle.config.appliquer, str(c.get("id", "")), i, _ip(request))

    @route("GET", "/api/v1/config/revisions")
    async def config_revisions(request: Request):
        return await th(socle.config.revisions)

    @route("POST", "/api/v1/config/revisions/{rid}/revert")
    async def config_revert(rid: int, request: Request):
        c = await _corps(request)
        i = ident_de(request)
        await reauth(request, c.get("confirmation"))
        return await th(socle.config.defaire, rid, i, _ip(request))

    # ------------------------------------------------------------------ alertes
    al = socle.alertes

    @route("GET", "/api/v1/alerts")
    async def alerts(request: Request):
        return await th(al.publique)

    @route("PUT", "/api/v1/alerts")
    async def alerts_poser(request: Request):
        c = await _corps(request)
        await th(al.poser, c)
        audit(request, "config.alerts", "alerts", {k: v for k, v in c.items() if k in CHAMPS_ALERTES})   # jamais un secret
        return await th(al.publique)

    @route("PUT", "/api/v1/alerts/secret")
    async def alerts_secret(request: Request):
        c = await _corps(request)
        await th(al.poser_secret, c.get("password", ""))
        audit(request, "config.alerts_secret", "smtp-password", {"efface": not c.get("password")})
        return await th(al.publique)

    @route("POST", "/api/v1/alerts/test")
    async def alerts_test(request: Request):
        try:
            r = await th(al.essai, ident_de(request))
        except Refus as e:
            audit(request, "alerts.test", "", {"erreur": e.message}, "echec")
            raise
        audit(request, "alerts.test", ", ".join(r["destinataires"]))
        return r

    @route("POST", "/api/v1/alerts/oauth/start")
    async def alerts_oauth_debut(request: Request):
        return await th(al.oauth_debut)

    @route("POST", "/api/v1/alerts/oauth/finish")
    async def alerts_oauth_fin(request: Request):
        r = await th(al.oauth_fin)
        audit(request, "config.alerts_oauth", "microsoft")
        return r

    @route("DELETE", "/api/v1/alerts/oauth")
    async def alerts_oauth_oublier(request: Request):
        await th(al.oauth_oublier)
        audit(request, "config.alerts_oauth", "microsoft", {"efface": True})
        return await th(al.publique)

    @route("POST", "/api/v1/alerts/problems/{cle}/ack")
    async def alerts_ack(cle: str, request: Request):
        await th(al.acquitter, cle, ident_de(request))
        audit(request, "alerts.ack", cle)
        return await th(al.problemes)

    # ------------------------------------------------------------------ journaux (syslog distant, paquet de support)
    jo = socle.journaux

    @route("GET", "/api/v1/logs/syslog")
    async def logs_syslog(request: Request):
        return await th(jo.publique)

    @route("PUT", "/api/v1/logs/syslog")
    async def logs_syslog_poser(request: Request):
        c = await th(jo.poser, await _corps(request))
        audit(request, "logs.syslog", c["host"], {"actif": c["enabled"], "protocole": c["protocol"], "port": c["port"]})
        return await th(jo.publique)

    @route("POST", "/api/v1/logs/syslog/test")
    async def logs_syslog_essai(request: Request):
        await th(jo.syslog.configurer, await th(jo.cfg))
        await th(jo.syslog.essai)
        audit(request, "logs.syslog_test", jo.syslog.cfg["host"])
        return {"ok": True}

    @route("GET", "/api/v1/logs/bundle")
    async def logs_paquet(request: Request):
        n = f"{nom}-support-{time.strftime('%Y%m%d-%H%M%S')}"
        donnees = await th(jo.paquet, n)
        audit(request, "logs.bundle", n)
        return Response(donnees, media_type="application/gzip",
                        headers={"Content-Disposition": f'attachment; filename="{n}.tar.gz"', "Cache-Control": "no-store"})

    # ------------------------------------------------------------------ sauvegarde de l'application (.kbak)
    sv = socle.sauvegarde

    async def recevoir(request: Request) -> dict:
        """Corps brut (application/octet-stream) écrit sur disque par morceaux, taille bornée."""
        from .sauvegarde import MAX_RECU
        lg = request.headers.get("content-length")
        if lg and lg.isdigit() and int(lg) > MAX_RECU:
            raise Refus(413, "appbackup.trop_gros")
        rid, chemin = await th(sv.recevoir_debut)
        n = 0
        try:
            with open(chemin, "wb") as f:
                async for morceau in request.stream():
                    n += len(morceau)
                    if n > MAX_RECU:
                        raise Refus(413, "appbackup.trop_gros")
                    await th(f.write, morceau)
        except BaseException:
            chemin.unlink(missing_ok=True)
            raise
        if n == 0:
            chemin.unlink(missing_ok=True)
            raise Refus(422, "appbackup.pas_kbak")
        nom = urllib.parse.unquote(request.headers.get("x-nom-fichier", ""))[:200]
        return await th(sv.recevoir_fin, rid, chemin, nom)

    def brouillon(c: dict):
        d = c.get("destination")
        return (d if isinstance(d, dict) else None), (c.get("mot_de_passe") if isinstance(c.get("mot_de_passe"), str) else None)

    @route("GET", "/api/v1/appbackup")
    async def appbackup(request: Request):
        return await th(sv.publique)

    @route("GET", "/api/v1/appbackup/status")
    async def appbackup_statut(request: Request):
        return await th(sv.statut)

    @route("PUT", "/api/v1/appbackup")
    async def appbackup_poser(request: Request):
        c = await _corps(request)
        # où part la sauvegarde et ce qui l'ouvre : une session volée ne doit pas pouvoir l'emporter
        en_place = await th(sv.publique)
        d = en_place["destination"]
        ailleurs = isinstance(c.get("destination"), dict) and {**d, **c["destination"]} != d
        p, r = c.get("planif"), c.get("retention")             # sauvegardes coupées, ou anciennes copies effacées
        moins = isinstance(p, dict) and p.get("actif") is False and en_place["planif"]["actif"] or \
            isinstance(r, int) and r < en_place["retention"]
        await confirmer_acces(request, c, c.get("phrase") is not None or bool(c.get("mot_de_passe")) or ailleurs or moins)
        return await th(sv.poser, c, ident_de(request), _ip(request))

    @route("POST", "/api/v1/appbackup/destination/test")
    async def appbackup_tester(request: Request):
        c = await _corps(request)
        r = await th(sv.tester, *brouillon(c))
        audit(request, "appbackup.test", r.get("destination", ""))
        return r

    @route("POST", "/api/v1/appbackup/destination/files")
    async def appbackup_distants(request: Request):
        c = await _corps(request)
        return await th(sv.lister_destination, *brouillon(c))

    @route("POST", "/api/v1/appbackup/run")
    async def appbackup_lancer(request: Request):
        return await th(sv.executer, "manuel", ident_de(request), _ip(request))

    @route("POST", "/api/v1/appbackup/create")
    async def appbackup_creer(request: Request):
        c = await _corps(request)
        ph = c.get("passphrase")
        await confirmer_acces(request, c, bool(ph))
        chemin, h = await th(sv.creer, ph if isinstance(ph, str) and ph else None)
        audit(request, "appbackup.create", chemin.name, {"phrase_propre": bool(ph)})
        return {"nom": chemin.name, "taille": chemin.stat().st_size, "entete": h}

    @route("GET", "/api/v1/appbackup/files/{nom}")
    async def appbackup_telecharger(nom: str, request: Request):
        chemin = await th(sv.chemin_local, nom)
        audit(request, "appbackup.download", nom)
        return FileResponse(chemin, media_type="application/octet-stream", filename=nom)

    @route("DELETE", "/api/v1/appbackup/files/{nom}")
    async def appbackup_supprimer(nom: str, request: Request):
        await th(sv.supprimer_local, nom, ident_de(request), _ip(request))
        return {"ok": True}

    @route("POST", "/api/v1/appbackup/restore/upload")
    async def appbackup_recevoir(request: Request):
        return await recevoir(request)

    @route("POST", "/api/v1/appbackup/restore/fetch")
    async def appbackup_chercher(request: Request):
        c = await _corps(request)
        if c.get("source") == "local":
            return await th(sv.depuis_local, str(c.get("nom", "")))
        return await th(sv.depuis_destination, str(c.get("nom", "")), *brouillon(c))

    @route("POST", "/api/v1/appbackup/restore/preview")
    async def appbackup_apercu(request: Request):
        c = await _corps(request)
        return await th(sv.apercu, str(c.get("id", "")), str(c.get("passphrase") or ""))

    @route("POST", "/api/v1/appbackup/restore/apply")
    async def appbackup_restaurer(request: Request):
        c = await _corps(request)
        i = ident_de(request)
        preuve = await reauth(request, c.get("confirmation"), True)
        return await th(sv.appliquer, str(c.get("id", "")), i, _ip(request), preuve)

    # ------------------------------------------------------------------ assistant de configuration (bouton « Setup »)
    def _assistant(f, *a):
        try:
            return f(*a)
        except ErreurAssistant as e:
            raise Refus(404 if e.cle == "assistant.etape_inconnue" else 400, e.cle, **e.params) from None

    @route("GET", "/api/v1/setup/progress")
    async def setup_progress(request: Request):
        return await th(_assistant, socle.assistant.etat, langue())

    @route("PUT", "/api/v1/setup/progress")
    async def setup_progress_poser(request: Request):
        c = await _corps(request)
        r = await th(_assistant, socle.assistant.appliquer, c, langue())
        if "etape" in c:
            audit(request, "setup.progress", str(c["etape"])[:40], {"statut": c.get("statut")})
        return r

    # assistant de premier démarrage : restaurer au lieu de créer, puis proposer la sauvegarde planifiée
    def session_setup(s) -> dict:
        return acc._session_setup(str(s or ""))

    @route("POST", "/api/v1/setup/restore/upload")
    async def setup_recevoir(request: Request):
        await th(session_setup, request.headers.get("x-setup-session"))
        return await recevoir(request)

    @route("POST", "/api/v1/setup/restore/list")
    async def setup_distants(request: Request):
        c = await _corps(request)
        await th(session_setup, c.get("session"))
        return await th(sv.lister_destination, *brouillon(c))

    @route("POST", "/api/v1/setup/restore/fetch")
    async def setup_chercher(request: Request):
        c = await _corps(request)
        await th(session_setup, c.get("session"))
        return await th(sv.depuis_destination, str(c.get("nom", "")), *brouillon(c))

    @route("POST", "/api/v1/setup/restore/preview")
    async def setup_apercu(request: Request):
        c = await _corps(request)
        await th(session_setup, c.get("session"))
        return await th(sv.apercu, str(c.get("id", "")), str(c.get("passphrase") or ""))

    @route("POST", "/api/v1/setup/restore/apply")
    async def setup_restaurer(request: Request):
        c = await _corps(request)
        d = await th(session_setup, c.get("session"))
        return await th(sv.appliquer, str(c.get("id", "")), Identite(d.get("u") or "setup", "admin", "setup"),
                        _ip(request))

    @route("PUT", "/api/v1/setup/appbackup")
    async def setup_appbackup(request: Request):
        c = await _corps(request)
        i = await th(acc.setup_identite, str(c.get("session", "")))
        return await th(sv.poser, {k: v for k, v in c.items() if k != "session"}, i, _ip(request))

    @route("POST", "/api/v1/setup/appbackup/test")
    async def setup_appbackup_test(request: Request):
        c = await _corps(request)
        await th(acc.setup_identite, str(c.get("session", "")))
        return await th(sv.tester, *brouillon(c))

    # ------------------------------------------------------------------ alias 1.x de l'assistant et de la connexion
    anciens: dict[str, dict] = {}

    @route("GET", "/api/acces/etat")
    async def ancien_etat(request: Request):
        ident, _ = await th(acc.identifier, request.headers, request.cookies)
        m = await th(acc.methodes)
        return {"installe": not m["needs_enrollment"], "local": m["local"], "oidc": m["oidc"], "ad": m["ad"],
                "passerelle": m["passerelle"], "connecte": acc.moi(ident) if ident else None, "langue": langue()}

    @route("POST", "/api/acces/connexion")
    async def ancienne_connexion(request: Request):
        c = await _corps(request)
        r = await th(acc.connexion, str(c.get("utilisateur", "")), str(c.get("mot_de_passe", "")),
                     str(c.get("totp", "")), _ip(request))
        if isinstance(r, dict):
            raise Refus(401, "auth.totp_requis")
        return session(request, r)

    @route("POST", "/api/acces/installation/debut")
    async def ancienne_install_debut(request: Request):
        """1.x : code d'installation (ou admin connecté) -> clé TOTP ; le compte est créé par /fin."""
        from .acces import totp_nouveau
        c = await _corps(request)
        ident, _ = await th(acc.identifier, request.headers, request.cookies)
        jeton = preuve = None
        if ident and ident.role == "admin":              # chemin public : mêmes règles que POST /api/v1/access/local
            if ident.methode == "jeton":
                raise Refus(403, "auth.humain_requis")
            request.state.identite = ident
            preuve = await confirmer_acces(request, c, admin=True)
        else:
            jeton = (await th(acc.setup_start, str(c.get("code", "")), _ip(request)))["session"]
        sec = totp_nouveau()
        cle = jeton or secrets.token_urlsafe(24)
        anciens[cle] = {"totp": sec, "exp": time.time() + 900, "setup": bool(jeton), "preuve": preuve,
                        "par": (ident.utilisateur, ident.methode) if ident else ("?", "")}
        b = acc._bloc_totp(sec, "admin")
        return {"jeton": cle, "totp_secret": sec, "otpauth_uri": b["otpauth"], "qr_svg": b["qr_svg"]}

    @route("POST", "/api/acces/installation/fin")
    async def ancienne_install_fin(request: Request):
        c = await _corps(request)
        s = anciens.get(str(c.get("jeton", "")))
        if not s or s["exp"] < time.time():
            raise Refus(400, "enrol.expire")
        u, mdp = c.get("utilisateur"), c.get("mot_de_passe")
        acc._valider(u, mdp)
        if not acc._totp_ok(s["totp"], str(c.get("totp", "")), f"{u}:installation"):
            raise Refus(400, "auth.totp_faux")
        if s["setup"]:
            await th(acc.setup_account, str(c.get("jeton")), u, mdp, False, None, _ip(request))
        else:
            await th(acc.creer_local, u, mdp, "admin", False, None, s["preuve"])
            socle.audit.ecrire(s["par"][0], s["par"][1], "account.create", u, {"role": "admin", "totp": True}, "ok", _ip(request))
        socle.stock.ecrire("UPDATE socle_comptes SET totp_secret=?, totp_etat='on' WHERE utilisateur=?", (s["totp"], u))
        anciens.pop(str(c.get("jeton")), None)
        ident = Identite(u, "admin", "local")
        if s["setup"]:
            return session(request, ident)
        return {"ok": True, **ident.dict()}


_SECRET = __import__("re").compile(r"secret|pass|mot_de_passe|token|jeton|cle|key|bearer|phrase", 2)


def _sans_secrets(c):
    """Corps écrit dans le journal d'audit : toute clé qui ressemble à un secret est masquée, à tout niveau."""
    if isinstance(c, dict):
        return {k: ("***" if _SECRET.search(str(k)) else _sans_secrets(v)) for k, v in c.items()}
    if isinstance(c, list):
        return [_sans_secrets(v) for v in c]
    return c


def lire_ports_js(chemin: Path) -> dict:
    """ports-data.js (window.PORTS_DATA = {...};) -> dict, pour GET /api/v1/ports."""
    brut = chemin.read_text(encoding="utf-8")
    debut = brut.index("{")
    return json.loads(brut[debut:brut.rstrip().rstrip(";").rindex("}") + 1])


__all__ = ["installer", "langue", "LANGUE", "LIBELLES_ROLE", "NIVEAU", "ROLES", "lire_ports_js"]
