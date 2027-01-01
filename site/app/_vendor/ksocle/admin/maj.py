# SPDX-License-Identifier: AGPL-3.0-or-later
"""À propos + vérification des mises à jour (page Mises à jour, socle § 3.3 point 4).

Sources : `github` (dernière release de <propriétaire>/<dépôt>, défaut <APPLI>_DEPOT_MAJ), `gitlab` (URL de l'instance +
chemin du projet, release « permalink/latest »), `http` (URL d'un JSON {"version", "notes", "url"}), `aucune`.
Contrôle au démarrage puis toutes les 6 h, résultat gardé en mémoire ; un opérateur peut forcer un contrôle.
Mode d'installation (`ksocle.conteneur.mode`) : en Docker, la page donne `docker compose pull && docker compose up -d`,
et le bouton « Mettre à jour » apparaît seulement si le service ksocle-maj du compose est actif (jeton lisible, service
qui répond) et si la release annonce l'empreinte de son image (`<appli>-<version>-image.json`) ; l'appli demande alors
au service de passer ses conteneurs à cette version, sans jamais toucher au socket Docker. En Kubernetes : commande
`helm upgrade` (ou Argo CD / Flux). La source choisie est un réglage (`maj_source`), modifiable par un administrateur.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
import urllib.parse

from .. import conteneur, paresse
from ..version import PROJET, PROPRIETAIRE, cle, depot_a_jour
from . import lecture as _lecture
from .messages import Refus

log = logging.getLogger("socle.maj")
httpx = paresse.module("httpx")

AUTEURS = ["Gregory Roche", "Claude Code"]
LICENCE = "AGPL-3.0-or-later"
PERIODE = 6 * 3600
SOURCES = ("github", "gitlab", "http", "aucune")
_DEPOT = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}\Z")
_PROJET = re.compile(r"^[A-Za-z0-9_.-]{1,100}(/[A-Za-z0-9_.-]{1,100}){1,4}\Z")


def version_tuple(v: str) -> tuple[int, ...]:
    return cle(v)



def _version_ksocle() -> str:
    """Version de la bibliothèque commune (affichée dans « À propos »)."""
    from .. import __version__
    return __version__

class Maj:
    def __init__(self, version: str, depot: str, nom: str, stock=None, image: str = ""):
        self.nom = nom
        self.version = version
        self.depot = depot if _DEPOT.match(depot or "") else ""
        self.stock = stock
        self.image = image or (f"ghcr.io/{self.depot.split('/')[0].lower()}/{nom}" if self.depot else "")
        self.etat: dict = {"derniere": None, "maj_disponible": False, "url": None, "notes": None, "publiee": None,
                           "verifie": None, "erreur": None, "annonce": None}
        self._verrou = asyncio.Lock()
        self.mode = conteneur.mode()
        try:
            self.service = conteneur.ServiceMaj.depuis_env(nom) if self.mode == "docker" else None
        except ValueError as e:
            log.warning("service de mise à jour ignoré : %s", e)
            self.service = None
        self.service_etat: dict = {"actif": False, "maj": None, "erreur": None}
        self._service_lu = -1e9
        self.transport = None       # httpx.AsyncBaseTransport ; tests : source simulée (httpx.MockTransport)

    # ------------------------------------------------------------------ source
    def source(self) -> dict:
        defaut = {"type": "github" if self.depot else "aucune", "depot": self.depot, "url": "", "projet": ""}
        s = dict(defaut)
        if self.stock is not None:
            s.update(self.stock.reglage("maj_source", {}) or {})
            s["depot"] = depot_a_jour(s["depot"], self.depot)
        return s

    def poser_source(self, corps: dict) -> dict:
        s = self.source()
        typ = corps.get("type", s["type"])
        if typ not in SOURCES:
            raise Refus(422, "champ.choix", champ="type", choix=", ".join(SOURCES))
        s["type"] = typ
        for k in ("depot", "url", "projet"):
            if k in corps:
                v = corps[k]
                if not isinstance(v, str) or len(v) > 300:
                    raise Refus(422, "champ.texte", champ=k, n=300)
                s[k] = v.strip()
        if typ == "github" and not _DEPOT.match(s["depot"]):
            raise Refus(422, "champ.choix", champ="depot", choix="<propriétaire>/<dépôt>")
        if typ in ("gitlab", "http") and not re.match(r"^https?://[^\s/]+", s["url"]):
            raise Refus(422, "champ.url", champ="url")
        if typ == "gitlab" and not _PROJET.match(s["projet"]):
            raise Refus(422, "champ.choix", champ="projet", choix="<groupe>/<projet>")
        if s != self.source():
            # nouvelle source : l'état de la vérification précédente ne vaut plus
            self.stock.poser("maj_source", s)
            self.etat.update(derniere=None, maj_disponible=False, url=None, notes=None, publiee=None, erreur=None,
                             verifie=None, annonce=None)
        return s

    # ------------------------------------------------------------------ à propos
    def a_propos(self) -> dict:
        d = f"https://github.com/{self.depot}" if self.depot else None
        return {"nom": self.nom, "version": self.version, "auteurs": AUTEURS, "licence": LICENCE,
                "depot": self.depot or None, "url_depot": d, "url_releases": d + "/releases" if d else None,
                "url_licence": d + "/blob/main/LICENSE" if d else "https://www.gnu.org/licenses/agpl-3.0.html",
                "commande_maj": conteneur.commande(self.mode, self.nom), "image": self.image or None,
                "mode": self.mode, "ksocle": _version_ksocle(), "url_ksocle": f"https://github.com/{PROPRIETAIRE}/{PROJET}"}

    def resume(self) -> dict:
        s = self.source()
        return {"actuelle": self.version, "active": s["type"] != "aucune", "source": s, "mode": self.mode,
                "commande_maj": conteneur.commande(self.mode, self.nom), "image": self.image or None,
                "service": dict(self.service_etat), "bouton": self.bouton_possible(), **self.etat}

    def bouton_possible(self) -> bool:
        """Bouton « Mettre à jour » : Docker + service actif + mise à jour disponible + empreinte annoncée."""
        return bool(self.mode == "docker" and self.service_etat.get("actif") and self.etat["maj_disponible"]
                    and self.etat.get("annonce"))

    # ------------------------------------------------------------------ contrôle
    RELEASE_MAX = 4 << 20          # description d'une release (notes et liste des fichiers joints)

    async def _json(self, c: httpx.AsyncClient, url: str, entetes: dict | None = None) -> dict:
        """GET JSON de la source : aucune compression, octets reçus bornés à 4 Mio, durée totale bornée
        (KF-SYS-03 : `r.json()` lisait et décompressait toute la réponse avant le moindre contrôle)."""
        fin = time.monotonic() + 30
        async with c.stream("GET", url, headers=entetes or {}, follow_redirects=False) as r:
            if r.status_code == 404:
                raise ValueError("aucune release publiée")
            r.raise_for_status()
            j = _lecture.json_de(await _lecture.alire(r, self.RELEASE_MAX, fin))
        if not isinstance(j, dict):
            raise ValueError("objet JSON attendu")
        return j

    async def _github(self, c: httpx.AsyncClient, s: dict) -> dict:
        j = await self._json(c, f"https://api.github.com/repos/{s['depot']}/releases/latest",
                             {"Accept": "application/vnd.github+json"})
        liens = {a.get("name"): a.get("browser_download_url") for a in j.get("assets") or [] if isinstance(a, dict)}
        return {"tag": j.get("tag_name"), "url": j.get("html_url"), "notes": j.get("body"), "publiee": j.get("published_at"),
                "liens": liens}

    async def _gitlab(self, c: httpx.AsyncClient, s: dict) -> dict:
        p = urllib.parse.quote(s["projet"], safe="")
        j = await self._json(c, f"{s['url'].rstrip('/')}/api/v4/projects/{p}/releases/permalink/latest")
        liens = {a.get("name"): a.get("direct_asset_url") or a.get("url")
                 for a in (j.get("assets") or {}).get("links") or [] if isinstance(a, dict)}
        return {"tag": j.get("tag_name"), "url": (j.get("_links") or {}).get("self"), "notes": j.get("description"),
                "publiee": j.get("released_at"), "liens": liens}

    async def _http(self, c: httpx.AsyncClient, s: dict) -> dict:
        j = await self._json(c, s["url"])
        if not j.get("version"):
            raise ValueError("JSON {version, notes, url} attendu")
        return {"tag": str(j["version"]), "url": j.get("url"), "notes": j.get("notes"), "publiee": j.get("publiee")}

    async def verifier(self) -> dict:
        s = self.source()
        if s["type"] == "aucune":
            return self.resume()
        async with self._verrou:
            try:
                async with httpx.AsyncClient(timeout=8, headers={"User-Agent": f"{self.nom}/{self.version}",
                                                                 **_lecture.ENTETES}, transport=self.transport) as c:
                    j = await {"github": self._github, "gitlab": self._gitlab, "http": self._http}[s["type"]](c, s)
                    tag = str(j.get("tag") or "")
                    annonce = None
                    if self.mode == "docker" and version_tuple(tag) > version_tuple(self.version):
                        annonce = await self._annonce(c, j.get("liens") or {}, tag.lstrip("v"), self._hotes_annonce(s))
                self.etat.update(derniere=tag.lstrip("v") or None,
                                 maj_disponible=version_tuple(tag) > version_tuple(self.version),
                                 url=j.get("url"), notes=(j.get("notes") or "")[:4000], publiee=j.get("publiee"),
                                 erreur=None, annonce=annonce)
            except Exception as e:      # noqa: BLE001 - la réponse vient d'ailleurs : quelle que soit sa forme, une erreur affichée
                self.etat["erreur"] = str(e)[:300] or e.__class__.__name__
                log.info("vérification des mises à jour impossible : %s", self.etat["erreur"])
            self.etat["verifie"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            if self.etat["maj_disponible"]:
                log.info("mise à jour disponible : %s -> %s", self.version, self.etat["derniere"])
        await self.lire_service(force=True)
        return self.resume()

    ANNONCE_MAX = 65536
    REDIRECTIONS_MAX = 3

    # hôtes d'où l'annonce peut venir : la forge de la source et son stockage des fichiers joints (jamais un autre
    # hôte, même en https : pas de requête vers une adresse interne choisie par le contenu d'une release)
    HOTES_GITHUB = ("github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")

    @classmethod
    def _hotes_annonce(cls, s: dict) -> tuple:
        if s.get("type") == "github":
            return cls.HOTES_GITHUB
        if s.get("type") == "gitlab":
            h = urllib.parse.urlsplit(s.get("url") or "").hostname
            return (h,) if h else ()
        return ()

    async def _annonce(self, c: httpx.AsyncClient, liens: dict, version: str,
                       hotes: tuple = HOTES_GITHUB) -> dict | None:
        """Empreinte de l'image annoncée par la release (fichier joint `<appli>-<version>-image.json`). https
        seulement, redirections suivies à la main (3 au plus, chacune en https : le téléchargement d'un fichier joint
        passe par le stockage de la forge), lecture bornée à 64 Kio sans tout charger en mémoire."""
        url = liens.get(conteneur.nom_annonce(self.nom, version))
        if not url or not self.image:
            return None
        try:
            for _ in range(self.REDIRECTIONS_MAX + 1):
                if not str(url).startswith("https://"):
                    raise ValueError(f"adresse d'annonce refusée (https seulement) : {str(url)[:200]}")
                if (urllib.parse.urlsplit(str(url)).hostname or "") not in hotes:
                    raise ValueError(f"hôte d'annonce refusé (forge de la source seulement) : {str(url)[:200]}")
                async with c.stream("GET", str(url), follow_redirects=False) as r:
                    if r.is_redirect:
                        url = str(r.url.join(r.headers.get("location", "")))
                        continue
                    r.raise_for_status()
                    try:        # octets reçus comptés, jamais décompressés (KF-SYS-03)
                        lu = await _lecture.alire(r, self.ANNONCE_MAX, time.monotonic() + 30)
                    except _lecture.ReponseRefusee as e:
                        raise ValueError(f"annonce refusée : {e}") from None
                    return conteneur.lire_annonce(lu, self.image, version)
            raise ValueError("trop de redirections pour l'annonce")
        except (httpx.HTTPError, ValueError, conteneur.ErreurService) as e:
            log.info("annonce de l'image %s illisible : %s", version, e)
            return None

    # ------------------------------------------------------------------ service ksocle-maj (Docker)
    async def lire_service(self, force: bool = False) -> dict:
        """État du service ksocle-maj : actif (jeton + réponse), dernière mise à jour et son journal."""
        if self.service is None:
            self.service_etat = {"actif": False, "maj": None, "erreur": None}
            return dict(self.service_etat)
        if not force and time.monotonic() - self._service_lu < 2.0:
            return dict(self.service_etat)        # une lecture par 2 s au plus : la page interroge en boucle
        self._service_lu = time.monotonic()
        try:
            e = await asyncio.to_thread(self.service.etat)
            self.service_etat = {"actif": True, "maj": e.get("maj"), "erreur": None,
                                 "conteneurs": e.get("conteneurs") or []}
        except conteneur.ErreurService as e:
            self.service_etat = {"actif": False, "maj": None, "erreur": str(e)[:300] if self.service.jeton() else None}
        return dict(self.service_etat)

    async def appliquer(self, version: str) -> dict:
        """Demande au service ksocle-maj de passer les conteneurs de l'appli à `version` (celle de la dernière
        vérification, avec l'empreinte annoncée par sa release). Refus lisibles sinon."""
        if self.mode != "docker":
            raise Refus(409, "maj.mode", mode=self.mode)
        if self.service is None or not (await self.lire_service(force=True))["actif"]:
            raise Refus(409, "maj.service_absent")
        if not (self.etat["maj_disponible"] and self.etat["derniere"] == version):
            raise Refus(409, "maj.pas_de_maj", v=str(version)[:20])
        a = self.etat.get("annonce")
        if not a or a.get("version") != version:
            raise Refus(409, "maj.annonce_absente", v=version)
        try:
            r = await asyncio.to_thread(self.service.demander, version, a["digest"])
        except conteneur.ErreurService as e:
            raise Refus(e.code if e.code in (409, 422, 429) else 502, "maj.service_erreur", e=str(e)[:300]) from None
        self.service_etat["maj"] = r
        return r

    async def boucle(self) -> None:
        while True:
            try:
                if self.source()["type"] != "aucune":
                    await self.verifier()
            except Exception:
                log.exception("vérification des mises à jour en échec")
            await asyncio.sleep(PERIODE)
