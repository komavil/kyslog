# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichier `.kbak` v1 pour le socle d'administration : le format est celui de ``ksocle.kbak`` (implémentation
unique) ; ce module garde l'interface du socle (chemins ``Path``, erreurs ``Refus`` à clé ``appbackup.*``) et ses
règles de nommage (nom d'hôte avec « _ » permis, noms de fichiers stables entre les versions des applis).
"""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from .. import kbak as _k
from ..erreurs import ErreurSauvegarde
from .messages import Refus

MAGIC = _k.MAGIC
FORMAT = _k.FORMAT
EXTENSION = _k.EXTENSION
LOG_N, SCRYPT_R, SCRYPT_P = _k.SCRYPT['log_n'], _k.SCRYPT['r'], _k.SCRYPT['p']
BLOC = _k.BLOC
MAX_ENTETE = 4096
ETIQUETTE = _k.ETIQUETTE
_NOM = re.compile(r"^[a-z0-9][a-z0-9-]*-[A-Za-z0-9._-]+-\d{8}-\d{6}-v[0-9][0-9A-Za-z.+-]*\.kbak$")


def refus(e: ErreurSauvegarde) -> Refus:
    """Erreur du cœur ksocle → refus de l'API du socle (clés et paramètres de messages.py)."""
    c, p = e.code, e.params
    if c == 'magic':
        return Refus(422, "appbackup.pas_kbak")
    if c == 'entete':
        return Refus(422, "appbackup.entete", e="champs")
    if c in ('phrase', 'tronque'):
        return Refus(422, "appbackup.dechiffrement")
    if c == 'appli':
        return Refus(422, "appbackup.appli", trouve=str(p.get('appli')), attendu=str(p.get('attendu')))
    if c == 'version':
        return Refus(422, "appbackup.trop_recent", v=str(p.get('version')), installee=str(p.get('installee')))
    if c == 'phrase_courte':
        return Refus(422, "appbackup.phrase")
    if c == 'integrite':
        d = str(p.get('detail', ''))
        if d == "sha256 de l'archive":
            return Refus(422, "appbackup.empreinte")
        if d.startswith('data/'):
            return Refus(422, "appbackup.element", p=d[:200])
        return Refus(422, "appbackup.archive", e=d[:200])
    if c == 'trop_gros':
        return Refus(413, "appbackup.trop_gros", limite=str(p.get('limite')))
    if c == 'outil':
        return Refus(501, "appbackup.dest_outil", outil=str(p.get('outil')))
    if c == 'auth':
        return Refus(502, "appbackup.dest_auth")
    if c in ('empreinte_inconnue', 'empreinte_differente'):
        r = (Refus(409, "appbackup.empreinte_inconnue", fp=p['empreinte']) if c == 'empreinte_inconnue' else
             Refus(409, "appbackup.empreinte_differente", fp=p['empreinte'], attendue=p['attendue']))
        r.extra = {"empreinte": p['empreinte']}
        return r
    if c == 'delai':
        return Refus(504, "appbackup.dest_erreur", e=e.message('en'))
    if c == 'champ':
        return Refus(422, "champ.texte", champ=str(p.get('champ')), n=500)
    return Refus(502, "appbackup.dest_erreur", e=str(p.get('detail', e.code))[:300])


def cle(phrase: str, sel: bytes) -> bytes:
    return _k.deriver_cle(phrase, sel)


def horodatage(t: float | None = None) -> str:
    return _k.horodatage(t)


def hote_propre(h: str) -> str:
    h = re.sub(r"[^A-Za-z0-9._-]+", "-", h or "").strip("-.")[:63]
    return h or "hote"


def nom_fichier(app: str, hote: str, version: str, t: float) -> str:
    """<appli>-<nom d'hôte>-<AAAAMMJJ-HHMMSS>-v<version>.kbak"""
    return f"{app}-{hote_propre(hote)}-{datetime.fromtimestamp(t).strftime('%Y%m%d-%H%M%S')}-v{version}{EXTENSION}"


def nom_valide(nom: str) -> bool:
    return bool(isinstance(nom, str) and len(nom) <= 200 and _NOM.match(nom))


def version_tuple(v: str) -> tuple[int, ...]:
    return _k.version_tuple(v)


def sha256_fichier(chemin: Path) -> str:
    return _k.sha256_fichier(str(chemin))


def ecrire_archive(sortie: Path, manifeste: dict, elements: list[tuple[str, Path]], mtime: float) -> None:
    """tar (manifest.json en premier, puis chaque (chemin data/…, fichier local)) compressé zstd."""
    try:
        _k.ecrire_archive(str(sortie), manifeste, [(n, str(p)) for n, p in elements], mtime)
    except ErreurSauvegarde as e:
        raise refus(e) from None


def extraire_archive(archive: Path, dest: Path, app: str) -> dict:
    """Décompresse et extrait dans `dest` (data/…) en vérifiant le manifeste ; renvoie le manifeste."""
    try:
        m = _k.extraire_archive(str(archive), str(Path(dest) / "data"))
    except ErreurSauvegarde as e:
        raise refus(e) from None
    if m.get("app") != app:
        raise Refus(422, "appbackup.appli", trouve=str(m.get("app")), attendu=app)
    return m


def chiffrer(archive: Path, sortie, meta: dict, phrase: str) -> dict:
    """Écrit le fichier .kbak dans le fichier binaire ouvert `sortie` ; meta = app, version, created, host."""
    if not phrase:
        raise Refus(422, "appbackup.phrase")
    try:
        return _k.chiffrer(str(archive), sortie, meta, phrase)
    except ErreurSauvegarde as e:
        raise refus(e) from None


def lire_entete(f) -> tuple[dict, bytes]:
    """En-tête lisible sans la phrase de passe (f : fichier binaire positionné au début)."""
    try:
        return _k.lire_entete_flux(f)
    except ErreurSauvegarde as e:
        raise refus(e) from None


def controler_entete(h: dict, app: str, version_installee: str) -> None:
    try:
        _k.verifier_compatibilite(h, app, version_installee)
    except ErreurSauvegarde as e:
        raise refus(e) from None


def dechiffrer(chemin: Path, phrase: str, sortie_archive: Path) -> dict:
    """Déchiffre `chemin` vers `sortie_archive` (tar.zst) ; vérifie l'étiquette puis le sha256 de l'en-tête."""
    if not phrase:
        raise Refus(422, "appbackup.phrase")
    try:
        return _k.dechiffrer(str(chemin), phrase, str(sortie_archive))
    except ErreurSauvegarde as e:
        raise refus(e) from None
