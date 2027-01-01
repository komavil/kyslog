# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès scellés des applis bâties sur `ksocle.admin` (ksocle.sceau, constat T-13) : comptes locaux et double
authentification, jetons d'API, connexions OIDC / AD, enrôlement. Même code pour toutes ces applis : elles ajoutent une
ligne, `assainir_au_demarrage(<nom>, <base>)`, avant d'ouvrir la base, et servent trois actions dans leur moteur root
(`ksocle.sceau.operation_moteur`).

Actif seulement si `<APPLI>_SCEAU_SOCK` donne le socket du moteur root : l'unité du service de l'appliance le pose, ni le
conteneur ni les commandes `<appli>-ctl` ne l'ont. `<APPLI>_CLE_SESSION` : clé des sessions en RAM (`/run/<appli>/…`).

L'enrôlement est un accès : tant qu'aucun administrateur local n'existe, qui écrit son propre code sur le disque de données
crée l'administrateur. Une restauration (.kbak) est appliquée au démarrage suivant : ses accès sont scellés au moment où
l'administrateur la confirme (`accepter_restauration`) ; une restauration posée sur le disque machine éteinte ne change donc
que des données, jamais les accès.
"""
from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import socket
import sqlite3
import tempfile
from pathlib import Path

from .. import sceau
from . import reprise as _reprise
from .messages import Refus
from .stockage import SCHEMA, Stockage

log = logging.getLogger("ksocle.scelles")
CONNEXIONS = ("oidc", "ad")
ENROLEMENT = {"code": "enroll-code", "compte initial": "admin-fichier.fait"}      # accès -> fichier de secrets/
FORMAT = "socle"                    # genre ajouté par une appli qui a une reprise (reprise.py) : copie au format du socle
CHAMPS_JETON = ("nom", "role", "empreinte", "cree", "cree_par", "expire")
_TABLES_ACCES = re.compile(r"\bsocle_(?:comptes|jetons)\b")
_assainies: set[str] = set()


def _creation(table: str) -> str:
    return next(s.strip() for s in SCHEMA.split(";\n") if f" {table} (" in s)


def tables() -> dict[str, sceau.Table]:
    return {"comptes": sceau.Table("socle_comptes", "utilisateur",
                                   ("hash", "role", "totp_secret", "totp_etat", "cree", "origine"),
                                   _creation("socle_comptes")),
            "jetons": sceau.Table("socle_jetons", "id", CHAMPS_JETON, _creation("socle_jetons")),
            "connexions": sceau.Table("socle_reglages", "cle", ("valeur",), _creation("socle_reglages"),
                                      retenir=lambda k: k in CONNEXIONS)}


def socket_moteur(nom: str) -> str:
    return os.environ.get(f"{nom.upper()}_SCEAU_SOCK", "").strip()


def deja_repris(nom: str) -> bool:
    """La copie scellée est au format du socle : cette machine a déjà repris son ancienne administration."""
    chemin = socket_moteur(nom)
    if not chemin:
        return False
    try:
        partition, b = sceau.DepotMoteur(lambda op, **k: appeler(chemin, op, **k)).lire()
        return bool(partition and b is not None and FORMAT in sceau.lire_document(b))
    except Exception as e:      # noqa: BLE001 - copie illisible : rien ne le prouve
        log.error("copie scellée illisible : %s", e)
        return False


def assainir_au_demarrage(nom: str, base: Path) -> None:
    """À appeler AVANT toute ouverture de la base (et après `restauration_au_demarrage`) : la base d'un disque écrit
    machine éteinte peut porter des déclencheurs, des vues ou de fausses tables. L'appli recrée ensuite les siens. Sans
    effet hors de l'appliance."""
    if not socket_moteur(nom):
        return
    base = Path(base)
    sceau.fichiers_ordinaires(str(base))
    base.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(base, isolation_level=None, timeout=10)
    try:
        sceau.assainir(c, tables().values())
    finally:
        c.close()
    _assainies.add(str(base))


def ecrit(sql: str, p, reglages=()) -> bool:
    """Cette écriture touche-t-elle un accès (ou un réglage scellé de l'appli) ?"""
    return bool(_TABLES_ACCES.search(sql)) or (
        "socle_reglages" in sql and any(x in CONNEXIONS or x in reglages for x in p if isinstance(x, str)))


def _transaction(stock: Stockage):
    @contextlib.contextmanager
    def tr():
        with stock.verrou:
            c = stock._ecr
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
            except BaseException:
                c.execute("ROLLBACK")
                raise
            c.execute("COMMIT")
    return tr


def _enrolement(secrets: Path) -> tuple:
    def lire() -> dict:
        out = {}
        for k, f in ENROLEMENT.items():
            p = secrets / f
            if p.is_file() and not p.is_symlink():
                with open(p, encoding="utf-8", errors="replace") as h:
                    out[k] = h.read(200).strip()
        return out

    def remettre(valeurs: dict) -> None:
        secrets.mkdir(parents=True, exist_ok=True)
        for k, f in ENROLEMENT.items():
            p = secrets / f
            sceau.fichiers_ordinaires(str(p))
            if k not in valeurs:
                p.unlink(missing_ok=True)
                continue
            tmp = p.with_name(p.name + ".tmp")
            sceau.fichiers_ordinaires(str(tmp))
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as h:
                h.write(valeurs[k])
            os.replace(tmp, p)
    return lire, remettre


def magasin(stock: Stockage, secrets: Path, genres: dict | None = None, reprise: bool = False,
            reglages: tuple = ()) -> sceau.MagasinSQLite:
    """`genres` : accès propres à l'appli, {nom: (lire, remettre)} (Appli.genres), rangés où elle veut. `reglages` : clés de
    socle_reglages scellées en plus (Appli.reglages_scelles)."""
    propres = {FORMAT: (lambda: {"format": {"version": 1}}, lambda v: None)} if reprise else {}
    t = tables()
    if reglages:
        t["reglages"] = sceau.Table("socle_reglages", "cle", ("valeur",), _creation("socle_reglages"),
                                    retenir=lambda k: k in reglages)
    return sceau.MagasinSQLite(_transaction(stock), t,
                               {"enrolement": _enrolement(Path(secrets)), **(genres or {}), **propres})


class DepotConverti:
    """Copie scellée par la version d'avant `ksocle.admin` : convertie à la lecture, elle fait foi comme avant. Le premier
    contrôle réussi la remplace par une copie au nouveau format."""

    def __init__(self, depot, convertir, actuel):
        self.depot, self.convertir, self.actuel = depot, convertir, actuel

    @property
    def en_attente(self):
        return getattr(self.depot, "en_attente", [])

    def lire(self):
        partition, b = self.depot.lire()
        return partition, b if b is None else convertir_copie(b, self.convertir, self.actuel)

    def sceller(self, b: bytes, preuves: list | None = None):
        return self.depot.sceller(b, preuves) if preuves else self.depot.sceller(b)


# champs qui ne donnent aucun droit : absents de l'ancienne copie, ils viennent de la base au lieu d'être signalés
SANS_DROIT = {"comptes": ("cree", "origine"), "jetons": ("cree", "cree_par", "nom")}


def convertir_copie(b: bytes, convertir, actuel=None) -> bytes:
    """`convertir(acces)` rend le même dictionnaire neutre que `Appli.reprise` (comptes, jetons, reglages › oidc et ad), plus
    « enrolement » et « genres » (accès propres à l'appli) s'il y en a. `actuel` : accès lus dans la base, ou la fonction
    qui les lit."""
    try:
        acces = sceau.lire_document(b)
    except (ValueError, UnicodeError):
        return b
    if convertir is None or FORMAT in acces or not acces:      # copie vide : premier démarrage pas fini, rien n'y est encore
        return b
    d = convertir(acces)
    base = (actuel() if callable(actuel) else actuel) or {}
    t = tables()
    champs = {"comptes": ("cle", *(x for x in _reprise.CHAMPS_COMPTE[1:])), "jetons": ("cle", *_reprise.CHAMPS_JETON[1:])}
    out: dict = {"comptes": {}, "jetons": {}, "enrolement": d.get("enrolement") or {}, **(d.get("genres") or {}),
                 "connexions": {k: {"valeur": json.dumps(v)} for k, v in (d.get("reglages") or {}).items() if k in CONNEXIONS},
                 FORMAT: {"format": {"version": 1}}}
    for genre, ligne, neutre in (("comptes", _reprise._compte, {"cree": "cree", "origine": "origine"}),
                                 ("jetons", _reprise._jeton, {"cree": "cree", "cree_par": "cree_par", "nom": "nom"})):
        for x in d.get(genre) or []:
            v = dict(zip(champs[genre], ligne(x)))
            cle = v.pop("cle")
            en_base = (base.get(genre) or {}).get(cle) or {}
            for f in SANS_DROIT[genre]:
                if x.get(neutre[f]) is None and f in en_base:
                    v[f] = en_base[f]
            out[genre][cle] = {f: v[f] for f in t[genre].champs}
    return sceau.document(out)


def appeler(chemin: str, action: str, delai: float = 60, **args):
    """Une action du moteur root (ligne JSON sur son socket, comme la page Système immuable)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(delai)
        s.connect(chemin)
        s.sendall(json.dumps({"action": action, "args": args}, ensure_ascii=True).encode() + b"\n")
        with s.makefile("rb") as f:
            ligne = f.readline(sceau.LIGNE_MAX + 1)
    r = json.loads(ligne)
    if not isinstance(r, dict) or not r.get("ok"):
        raise RuntimeError(str((r if isinstance(r, dict) else {}).get("error") or "réponse du moteur")[:300])
    return r.get("result")


class GardeAdmin(sceau.Garde):
    """`apres` : ce que l'appli crée quand les accès sont vérifiés, jamais avant (compte du fichier, code de premier accès) ;
    scellé aussitôt. En échec : connexions refusées, essai repris."""

    def __init__(self, *a):
        super().__init__(*a)
        self.apres = None
        self.restauration = False
        self.appli = None

    def demarrer(self) -> dict:
        with self.verrou:
            r = super().demarrer()
            if self.apres is not None:
                self.apres()
                try:
                    self.valider(abandonner=False)
                except sceau.SceauErreur as e:
                    self.etat, self.erreur = "attente", str(e)
                    raise
            return r

    def _dire(self, code, niveau, cle, *detail, **kw):
        if cle == "adopte" and all(x.startswith(("enrolement ", FORMAT + " ")) for x in self.rapport["adoptes"]):
            return                       # machine neuve : seul le code de premier accès affiché à sa console est scellé
        super()._dire(code, niveau, cle, *detail, **kw)

    def valider(self, abandonner: bool = True):
        if self.restauration:            # accès de la sauvegarde déjà scellés, le processus s'arrête
            self._marque = False
            return
        super().valider(abandonner)

    def accepter_restauration(self, dossier: Path, base: str, secrets: str = "secrets", reprise=None,
                               genres: dict | None = None, preuve: dict | None = None) -> bool:
        """Restauration confirmée par un administrateur, appliquée au prochain démarrage : les accès qu'elle porte sont
        scellés maintenant. Faux : elle n'en porte aucun qui permette d'administrer, ceux de la machine sont gardés.
        SceauErreur : rien n'a été écrit, la restauration doit être abandonnée. `reprise` : comme `Appli.reprise`, pour une
        sauvegarde d'avant `ksocle.admin` (base du socle absente du dossier). `genres` : accès propres de l'appli que cette
        sauvegarde porte, {genre: valeurs}. `preuve` : celle de l'administrateur qui confirme, pour que root approuve les
        administrateurs de la sauvegarde (ksocle.confiance)."""
        with self.verrou:
            if self.etat == "inactive":
                return False
            source = Path(dossier) / base
            if not source.is_file() and reprise is None:
                return False
            with tempfile.TemporaryDirectory(prefix="acces-") as d:
                copie = Path(d) / "base.sqlite"
                if source.is_file():
                    _copier_tables(source, copie)
                stock = Stockage(copie)
                try:
                    stock.migrer_v1()
                    if reprise is not None:
                        _reprise.executer(stock, Path(dossier) / secrets, reprise, getattr(self.appli, "version", ""))
                    acces = magasin(stock, Path(dossier) / secrets, None,
                                    getattr(self.appli, "reprise_copie", None) is not None,
                                    tuple(getattr(self.appli, "reglages_scelles", ()))).lire()
                    acces.update(genres or {})
                finally:
                    stock.fermer()
            if not any(v["role"] == "admin" for v in acces["comptes"].values()) and not _connexion_active(acces):
                return False
            try:
                b = sceau.document(acces)
                with self.prouver("*", preuve):
                    self._envoyer(b, acces)
            except Exception as e:
                raise sceau.SceauErreur("abandon", f"{type(e).__name__}: {e}") from e
            self._scelles, self.restauration = sceau.lire_document(b), True
            return True


def _copier_tables(source: Path, cible: Path) -> None:
    """Tables des accès seulement (celles de la version 1.x comprises) : une base de messages peut peser des gigaoctets."""
    c = sqlite3.connect(cible, isolation_level=None, uri=True)
    try:
        c.execute("ATTACH ? AS src", (source.resolve().as_uri() + "?mode=ro&immutable=1",))
        for t in ("socle_comptes", "socle_jetons", "socle_reglages", "comptes_locaux", "reglages"):
            r = c.execute("SELECT sql FROM src.sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
            if r and str(r[0]).upper().startswith("CREATE TABLE"):
                c.execute(r[0])
                c.execute(f"INSERT INTO main.{t} SELECT * FROM src.{t}")
    finally:
        c.close()


def _connexion_active(acces: dict) -> bool:
    for v in acces["connexions"].values():
        with contextlib.suppress(ValueError, TypeError, AttributeError):
            if json.loads(v["valeur"]).get("actif"):
                return True
    return False


def creer(appli, stock: Stockage, audit) -> GardeAdmin | None:
    """Garde du service sur l'appliance ; None ailleurs : rien ne change."""
    chemin = socket_moteur(appli.nom)
    if getattr(appli, "confiance", False) and not getattr(appli, "confirmer_acces", False):
        raise ValueError("Appli.confiance demande confirmer_acces : sans identité redemandée, aucun changement n'est prouvé à root")
    if not chemin:
        return None
    if str(stock.chemin) not in _assainies:
        raise RuntimeError(f"{appli.nom} : assainir_au_demarrage() doit précéder l'ouverture de {stock.chemin}")

    def alerter(code: str, niveau: str, fr: str, en: str) -> None:
        log.warning("%s", fr)
        with contextlib.suppress(Exception):
            audit.ecrire("systeme", "systeme", "access.sealed", code, {"message": fr[:1000]},
                         "echec" if niveau == "danger" else "ok")
        appeler(chemin, "acces_alerter", 30, code=code, niveau=niveau, fr=fr, en=en)
    convertir = getattr(appli, "reprise_copie", None)
    depot = sceau.DepotMoteur(lambda op, **k: appeler(chemin, op, **k))
    m = magasin(stock, Path(appli.donnees) / "secrets", getattr(appli, "genres", None), convertir is not None,
                tuple(getattr(appli, "reglages_scelles", ())))
    g = GardeAdmin(m, DepotConverti(depot, convertir, m.lire) if convertir is not None else depot, alerter)
    g.appli = appli
    stock.reglages_scelles = tuple(getattr(appli, "reglages_scelles", ()))
    stock.marquer = g.marquer
    return g


def exiger(garde: GardeAdmin | None, genre: str, cle: str, valeur=...) -> None:
    """À chaque connexion : l'accès de la base est celui que la machine garde, sinon refus."""
    if garde is not None and not garde.conforme(genre, cle, valeur):
        raise Refus(403, "auth.acces_modifie")


def imprimer(acces) -> None:
    """`<appli>-ctl acces-lire` : accès en place, lus sous le compte du service ; le moteur root les scelle après un geste
    de la console (reset-admin, nouveau code), sans ouvrir lui-même un fichier du disque de données."""
    import sys
    a = acces.appli
    m = magasin(acces.stock, acces.dossier, getattr(a, "genres", None), getattr(a, "reprise_copie", None) is not None,
                tuple(getattr(a, "reglages_scelles", ())))
    sys.stdout.write(sceau.document(m.lire()).decode("utf-8", "surrogatepass"))


class Barriere(sceau.Intercepteur):
    """Pages et fichiers de l'interface toujours servis ; `/api/` et `/auth/` attendent la vérification des accès."""

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and not scope["path"].startswith(("/api/", "/auth/")):
            return await self.app(scope, receive, send)
        return await super().__call__(scope, receive, send)
