# SPDX-License-Identifier: AGPL-3.0-or-later
"""Destinations des sauvegardes de l'application (.kbak) : dossier local (monté par l'hôte), SMB 2/3, NFS v3, SFTP.

Tout tourne dans le processus de l'appli, sans montage ni droit root (conteneur non-root, racine en lecture seule).
Les transferts sont ceux de ``ksocle.destinations`` (moteur « python ») ; ce module garde la forme des réglages du
socle (clé « serveur », dossier local par défaut) et ses erreurs ``Refus`` :
- SMB 2/3 : `smbprotocol` (NTLM ; chiffrement SMB 3 si le serveur l'exige) ;
- NFS v3 : `libnfs` chargé par ctypes (paquet libnfs13 / libnfs14) ; un client non-root utilise un port > 1024 :
  l'export doit l'accepter (option « insecure » sous Linux / TrueNAS, « Allow non-root mount » sous QNAP) ;
- SFTP : `paramiko`, mot de passe ; clé d'hôte épinglée par son empreinte SHA256 (montrée au premier essai, à
  confirmer) ;
- dossier local : chemin absolu dans le conteneur (volume monté par l'hôte, par exemple un partage du NAS monté sur
  l'hôte).
Chaque envoi écrit `<nom>.partiel` puis le renomme : un fichier .kbak présent sur la destination est toujours complet.
"""
from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from .. import destinations as _d
from ..erreurs import ErreurSauvegarde
from .kbak import refus
from .messages import Refus

TYPES = ("local", "smb", "nfs", "sftp")
PORTS = {"smb": 445, "nfs": 2049, "sftp": 22}
DELAI = 20
CONFIGURATION = _d.CONFIGURATION
_HOTE = re.compile(r"^[A-Za-z0-9.-]{1,253}$|^\[?[0-9a-fA-F:.]{2,45}\]?$")
_PARTAGE = re.compile(r"^[^\\/:*?\"<>|\x00-\x1f]{1,80}$")
_UTIL = re.compile(r"^[^\x00-\x1f:/\\@\s]{1,104}$")
_EMPREINTE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")


def _segments(chemin: str) -> list[str]:
    parts = [p for p in re.split(r"[\\/]+", chemin or "") if p]
    if any(p in (".", "..") or any(ord(c) < 32 for c in p) for p in parts) or len(parts) > 20:
        raise Refus(422, "appbackup.dest_chemin")
    return parts


def normaliser(d: dict, defaut_local: Path) -> dict:
    """Contrôle les champs d'une destination (valeurs venues de l'interface ou de l'import)."""
    if not isinstance(d, dict):
        raise Refus(422, "corps.json")
    t = d.get("type", "local")
    if t not in TYPES:
        raise Refus(422, "champ.choix", champ="type", choix=", ".join(TYPES))
    sortie = {"type": t, "chemin": "", "serveur": "", "port": 0, "partage": "", "export": "", "utilisateur": "",
              "domaine": "", "empreinte": ""}
    for k in ("chemin", "serveur", "partage", "export", "utilisateur", "domaine", "empreinte"):
        v = d.get(k, "")
        if v is None:
            v = ""
        if not isinstance(v, str) or len(v) > 500 or any(ord(c) < 32 for c in v):
            raise Refus(422, "champ.texte", champ=k, n=500)
        sortie[k] = v.strip()
    p = d.get("port") or 0
    if not isinstance(p, int) or isinstance(p, bool) or not 0 <= p <= 65535:
        raise Refus(422, "champ.entier", champ="port", min=0, max=65535)
    sortie["port"] = p
    if t == "local":
        c = sortie["chemin"]
        if c and not (c.startswith("/") and ".." not in PurePosixPath(c).parts):
            raise Refus(422, "appbackup.dest_local")
        return sortie
    if not _HOTE.match(sortie["serveur"]):
        raise Refus(422, "appbackup.dest_serveur")
    _segments(sortie["chemin"])
    if t == "smb":
        if not _PARTAGE.match(sortie["partage"]):
            raise Refus(422, "appbackup.dest_partage")
        if not _UTIL.match(sortie["utilisateur"]):
            raise Refus(422, "appbackup.dest_utilisateur")
        if sortie["domaine"] and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", sortie["domaine"]):
            raise Refus(422, "appbackup.dest_domaine")
    elif t == "nfs":
        e = sortie["export"]
        if not (e.startswith("/") and ".." not in PurePosixPath(e).parts):
            raise Refus(422, "appbackup.dest_export")
    elif t == "sftp":
        if not _UTIL.match(sortie["utilisateur"]):
            raise Refus(422, "appbackup.dest_utilisateur")
        if sortie["empreinte"] and not _EMPREINTE.match(sortie["empreinte"]):
            raise Refus(422, "appbackup.dest_empreinte")
    return sortie


def libelle(d: dict, defaut_local: Path) -> str:
    """Adresse lisible de la destination (sans secret)."""
    t = d.get("type")
    c = "/".join(_segments(d.get("chemin", ""))) if t != "local" else ""
    if t == "local":
        return d.get("chemin") or str(defaut_local)
    if t == "smb":
        return "\\\\" + "\\".join(x for x in (d["serveur"], d["partage"], c.replace("/", "\\")) if x)
    if t == "nfs":
        return f"nfs://{d['serveur']}{d['export'].rstrip('/')}" + (f"/{c}" if c else "")
    return f"sftp://{d['utilisateur']}@{d['serveur']}" + (f":{d['port']}" if d.get("port") else "") + "/" + c


class _Ouverte:
    """Destination du socle ouverte : délègue à ksocle.destinations.Destination (moteur python)."""

    def __init__(self, d: dict, mdp: str, defaut_local: Path, suffixe: str = _d.EXTENSION):
        self.d = d
        r = {"type": d["type"], "hote": d.get("serveur", ""), "partage": d.get("partage", ""),
             "export": d.get("export", ""), "chemin": d.get("chemin", ""), "port": d.get("port") or None,
             "utilisateur": d.get("utilisateur", ""), "domaine": d.get("domaine", ""),
             "empreinte": d.get("empreinte", "")}
        if d["type"] == "local":
            r = {"type": "local", "chemin": d.get("chemin") or str(defaut_local)}
        try:
            self._x = _d.Destination(r, mdp or "", delai=DELAI, moteur="python", suffixe=suffixe)
        except ErreurSauvegarde as e:
            raise refus(e) from None

    def _faire(self, nom, *a):
        try:
            return getattr(self._x, nom)(*[str(x) if isinstance(x, Path) else x for x in a])
        except ErreurSauvegarde as e:
            raise refus(e) from None

    def tester(self) -> dict:
        r = self._faire("tester")
        return {"ok": True, "fichiers": r.get("fichiers", 0)}

    def envoyer(self, local: Path, nom: str) -> None:
        self._faire("envoyer", local, nom)

    def lister(self) -> list[dict]:
        return self._faire("lister")

    def recuperer(self, nom: str, local: Path, maxi: int = _d.RECU_MAX) -> None:
        self._faire("recuperer", nom, local, maxi)

    def supprimer(self, nom: str) -> None:
        self._faire("supprimer", nom)


def ouvrir(d: dict, mot_de_passe: str, defaut_local: Path, suffixe: str = _d.EXTENSION):
    return _Ouverte(d, mot_de_passe or "", defaut_local, suffixe)


def empreinte_cle(cle) -> str:
    return _d.empreinte_cle(cle)
