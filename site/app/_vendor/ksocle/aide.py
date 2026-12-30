# SPDX-License-Identifier: AGPL-3.0-or-later
"""Menu d'aide de la barre du haut : adresses des entrées Site web, Prérequis, Documentation, Base de connaissances.

Deux profils (aucune dépendance) : l'appli construit les adresses une fois au démarrage et les expose à sa page
(`ksocle.admin` les ajoute sous la clé `aide` de `GET /api/v1/auth/methods` et de `GET /api/v1/about`) ; l'interface
(`web/socle/aide.js`) a les mêmes adresses par défaut si le serveur n'en donne pas.

    from ksocle.aide import liens_aide, liens_aide_langues
    liens_aide("monappli", "fr")
    # {'site': 'https://github.com/komavil/monappli', 'prerequis': '…/monappli/blob/main/README.fr.md#installation',
    #  'documentation': '…/monappli/blob/main/README.fr.md', 'kb': '…/monappli/issues'}
    liens_aide_langues("monappli", base="https://docs.exemple.org",
                       surcharges={"kb": None,                                   # entrée masquée
                                   "site": "https://www.exemple.org/{langue}/{appli}/",   # gabarit
                                   "documentation": {"fr": "https://…/fr/", "en": "https://…/en/"}})

Règles : adresses https seulement (ni identifiants, ni espace, ni caractère de contrôle, 2 048 caractères au plus),
gabarits `{langue}` et `{appli}` seulement ; toute autre valeur est refusée par `ErreurAide` (message clair, levé au
démarrage plutôt qu'un lien cassé dans l'interface).
"""
from __future__ import annotations

import re
import urllib.parse

ENTREES = ("site", "prerequis", "documentation", "kb")
LANGUES = ("fr", "en")
BASE_DEFAUT = "https://github.com/komavil"
# sans base réglée : dépôt public de l'appli
CHEMINS_DEPOT = {
    "site": {"fr": "/{appli}", "en": "/{appli}"},
    "prerequis": {"fr": "/{appli}/blob/main/README.fr.md#installation", "en": "/{appli}/blob/main/README.md#installation"},
    "documentation": {"fr": "/{appli}/blob/main/README.fr.md", "en": "/{appli}/blob/main/README.md"},
    "kb": {"fr": "/{appli}/issues", "en": "/{appli}/issues"},
}
# avec une base (site produit, documentation interne) : une page par langue et par appli
CHEMINS = {
    "site": {"fr": "/fr/{appli}/", "en": "/en/{appli}/"},
    "prerequis": {"fr": "/fr/{appli}/prerequis/", "en": "/en/{appli}/requirements/"},
    "documentation": {"fr": "/fr/manuels/{appli}/", "en": "/en/manuals/{appli}/"},
    "kb": {"fr": "/fr/{appli}/kb/", "en": "/en/{appli}/kb/"},
}
LONGUEUR_MAX = 2048
_NOM = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_GABARIT = re.compile(r"\{([^{}]*)\}")
_INTERDITS = re.compile(r"[\s\x00-\x1f\x7f\\<>\"'`]")


class ErreurAide(ValueError):
    """Réglage du menu d'aide refusé : `cle` stable, message lisible."""

    cause_fatale = "configuration"                       # ksocle/demarrage.py

    def __init__(self, cle: str, message: str):
        super().__init__(message)
        self.cle = cle


def langue_de(langue: str | None) -> str:
    """« fr », « fr-FR » → fr ; tout le reste → en."""
    return "fr" if str(langue or "").strip().lower()[:2] == "fr" else "en"


def valider_appli(appli: str) -> str:
    if not isinstance(appli, str) or not _NOM.match(appli):
        raise ErreurAide("aide.appli", f"nom d'appli refusé pour le menu d'aide : {appli!r} "
                                       "(minuscules, chiffres et tirets, 32 caractères au plus)")
    return appli


def valider_url(url: str, quoi: str = "adresse") -> str:
    """Adresse https absolue avec un nom d'hôte, sans identifiants ; rendue telle quelle."""
    if not isinstance(url, str) or not url:
        raise ErreurAide("aide.url", f"{quoi} du menu d'aide vide ou invalide")
    if len(url) > LONGUEUR_MAX:
        raise ErreurAide("aide.url", f"{quoi} du menu d'aide trop longue ({len(url)} caractères, {LONGUEUR_MAX} au plus)")
    if _INTERDITS.search(url):
        raise ErreurAide("aide.url", f"{quoi} du menu d'aide refusée : espace, guillemet ou caractère de contrôle")
    try:
        p = urllib.parse.urlsplit(url)
        p.port                               # port non numérique ou hors bornes : ValueError
    except ValueError:
        raise ErreurAide("aide.url", f"{quoi} du menu d'aide illisible : {url!r}") from None
    if p.scheme.lower() != "https":
        raise ErreurAide("aide.https", f"{quoi} du menu d'aide refusée : https seulement ({url[:80]!r})")
    if not p.hostname or "@" in p.netloc:
        raise ErreurAide("aide.url", f"{quoi} du menu d'aide refusée : nom d'hôte absent ou identifiants dans l'adresse")
    return url


def _base(base: str | None) -> str:
    b = (base or "").strip() or BASE_DEFAUT
    valider_url(b, "base")
    p = urllib.parse.urlsplit(b)
    if p.query or p.fragment:
        raise ErreurAide("aide.base", "base du menu d'aide refusée : ni « ? » ni « # »")
    return b.rstrip("/")


def _gabarit(modele: str, appli: str, langue: str, quoi: str) -> str:
    if not isinstance(modele, str):
        raise ErreurAide("aide.url", f"{quoi} du menu d'aide : texte attendu")

    def remplacer(m: re.Match) -> str:
        nom = m.group(1)
        if nom == "langue":
            return langue
        if nom == "appli":
            return appli
        raise ErreurAide("aide.gabarit", f"{quoi} du menu d'aide : gabarit {{{nom}}} inconnu "
                                         "(seuls {langue} et {appli} sont permis)")

    return valider_url(_GABARIT.sub(remplacer, modele.strip()), quoi)


def liens_aide(appli: str, langue: str = "en", base: str | None = None, surcharges: dict | None = None) -> dict:
    """Adresses des entrées du menu d'aide pour une langue, dans l'ordre ENTREES ; une entrée masquée est absente.

    `surcharges` : {entrée: None | False | "" (masquée) | "https://…{langue}…{appli}…" | {"fr": …, "en": …}}."""
    valider_appli(appli)
    lg = langue_de(langue)
    b = _base(base)
    chemins = CHEMINS_DEPOT if b == BASE_DEFAUT else CHEMINS
    s = surcharges or {}
    if not isinstance(s, dict):
        raise ErreurAide("aide.surcharges", "surcharges du menu d'aide : dictionnaire attendu")
    inconnues = sorted(set(s) - set(ENTREES))
    if inconnues:
        raise ErreurAide("aide.entree", f"entrée du menu d'aide inconnue : {', '.join(map(str, inconnues))} "
                                        f"(entrées : {', '.join(ENTREES)})")
    liens = {}
    for e in ENTREES:
        v = s.get(e, ...)
        if isinstance(v, dict):
            autres = sorted(set(v) - set(LANGUES))
            if autres:
                raise ErreurAide("aide.langue", f"entrée {e} du menu d'aide : langue inconnue {', '.join(map(str, autres))}")
            v = v.get(lg, ...)
        if v is ...:
            liens[e] = valider_url(b + chemins[e][lg].format(appli=appli), e)
        elif v is None or v is False or v == "":
            continue
        else:
            liens[e] = _gabarit(v, appli, lg, e)
    return liens


def liens_aide_langues(appli: str, base: str | None = None, surcharges: dict | None = None) -> dict:
    """{"fr": {...}, "en": {...}} : forme exposée par l'API (clé « aide »)."""
    return {lg: liens_aide(appli, lg, base, surcharges) for lg in LANGUES}


def masquer(entrees) -> dict:
    """Surcharges qui masquent des entrées : « kb,prerequis » ou ["kb"] → {"kb": None, "prerequis": None}."""
    if isinstance(entrees, str):
        entrees = [x.strip() for x in entrees.split(",")]
    return {x: None for x in (entrees or ()) if x}
