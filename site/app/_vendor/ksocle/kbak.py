# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichier de sauvegarde de l'application ``.kbak`` v1 — format commun à toutes les applis (norme
docs/norme-sauvegarde-applis.md, fixée le 2026-12-26), lecture et écriture en flux (mémoire bornée).

Le fichier de sauvegarde n'est pas le fichier de configuration : la configuration décrit une installation (réglages
choisis), la sauvegarde remet l'application exactement dans son état (bases complètes, comptes, jetons, certificats,
clés, secrets, historique).

Octets, dans l'ordre :
  1. ``KBAK1\\n`` (6 octets) ;
  2. en-tête JSON sur une ligne UTF-8 terminée par ``\\n``, clés dans cet ordre :
     ``{"format":1,"generation":1,"app":…,"version":…,"created":…,"host":…,"sha256":"<hex de l'archive tar.zst en clair>",
     "kdf":{"name":"scrypt","log_n":18,"r":8,"p":1,"salt":"<base64 16 octets>"},
     "cipher":{"name":"AES-256-GCM","nonce":"<base64 12 octets>"}}`` ;
  3. le reste : archive tar + zstd chiffrée AES-256-GCM en un seul message (étiquette de 16 octets en fin), clé =
     scrypt(phrase UTF-8, sel, N=2^18, r=8, p=1, 32 octets), données authentifiées = octets exacts de la ligne
     d'en-tête sans le ``\\n`` ; paramètres lus dans l'en-tête : les fichiers écrits avant ksocle 0.5.0
     (N=2^15, r=8, p=1) restent lisibles, tout autre jeu est refusé avant la dérivation ;
  4. dans le tar : ``manifest.json`` en premier (``{"app","version","created","host","files":[{"path","size",
     "sha256"}]}``) puis les éléments sous ``data/…``.

``generation`` (ksocle 0.5.7) : génération des numéros de version (ksocle.version). Absente = 0, avant la remise à zéro
des numéros du 2026-12-29 ; les numéros ne se comparent qu'à génération égale, une génération inconnue est refusée.

Lecture : magique, app, génération et version ≤ installées, déchiffrement (échec = phrase fausse ou fichier altéré), sha256 de
l'archive = en-tête, manifeste en tête et identique à l'en-tête, sha256 et taille de chaque élément = manifeste,
aucun élément hors manifeste, aucun chemin hors de ``data/``. Rien n'est extrait avant la vérification de l'étiquette
GCM et de l'empreinte de l'archive. Les en-têtes tar étendus PAX (``x``, ``g``) sont lus (``tarfile`` les écrit par
défaut) : tout lecteur écrit à la main dans une autre langue doit les gérer aussi.

Trois façons de s'en servir :
  - dossier → fichier : ``creer`` / ``ouvrir`` / ``apercu`` / ``sauvegarder`` / ``restaurer`` ;
  - étapes séparées (archive en clair puis chiffrement) : ``ecrire_archive`` / ``chiffrer`` / ``dechiffrer`` /
    ``extraire_archive`` ;
  - en mémoire : ``creer_octets`` / ``ouvrir_octets`` (petits états, plugin vCenter).

Dépendances : bibliothèque standard, ``cryptography`` ; ``zstandard`` si présent, sinon la commande ``zstd``
(variable KBAK_ZSTD_CLI=1 pour forcer la commande).
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import threading
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .erreurs import ErreurSauvegarde
from .version import GENERATION, cle as cle_version

try:                                    # paquet Debian python3-zstandard / pip zstandard
    import zstandard as _zstd
except ImportError:                     # pragma: no cover - dépend de l'environnement
    _zstd = None

MAGIC = b'KBAK1\n'
FORMAT = 1
EXTENSION = '.kbak'
BLOC = 1 << 20                          # taille des lectures / écritures en flux
ETIQUETTE = 16                          # étiquette AES-256-GCM en fin de fichier
# coût de la dérivation (ksocle 0.5.0, revue de sécurité de kertivo) : N=2^18 (256 Mio, ≈ 1 s), r=8, p=1 — deux
# fois le minimum de l'OWASP pour scrypt (N=2^17, r=8, p=1 : Password Storage Cheat Sheet) ; RFC 7914 § 2 cite
# N=2^20 pour le chiffrement de fichiers, écarté ici (1 Gio de mémoire : trop pour les petites appliances, /tmp en
# RAM). Argon2id (RFC 9106) n'est pas dans python3-cryptography 43 de Debian 13 (seulement à partir de 44.0) :
# scrypt reste, à coût relevé.
SCRYPT = {'log_n': 18, 'r': 8, 'p': 1}
# jeux de paramètres acceptés à la lecture (l'en-tête n'est authentifié qu'après la dérivation : jamais de jeu
# choisi par l'auteur du fichier) : celui d'aujourd'hui et celui des fichiers d'avant ksocle 0.5.0
SCRYPT_ANCIEN = {'log_n': 15, 'r': 8, 'p': 1}
SCRYPT_ADMIS = frozenset((d['log_n'], d['r'], d['p']) for d in (SCRYPT, SCRYPT_ANCIEN))
MAX_ENTETE = 65536
# plafond de la taille décompressée d'une archive (bombe zstd) : 8 Gio par défaut, réglable par l'appli (paramètre
# ``limite``) ou par KBAK_MAX_DECOMPRESSE (octets) ; borné en plus par la moitié de la place libre du dossier de
# travail (archive tar + éléments extraits), pour ne jamais remplir un /tmp en RAM (tmpfs des appliances immuables)
MAX_DECOMPRESSE = 8 << 30
MARGE_LIBRE = 64 << 20
DONNEES = 'data/'                       # préfixe des éléments dans l'archive
EXTRA = 'data/kbak-extra.json'          # informations propres à l'appli (options de la sauvegarde), facultatif
PHRASE_MIN = 12

__all__ = ['ErreurSauvegarde', 'MAGIC', 'FORMAT', 'EXTENSION', 'DONNEES', 'EXTRA', 'PHRASE_MIN', 'nom_fichier',
           'hote_propre', 'nom_valide', 'version_tuple', 'horodatage', 'deriver_cle', 'verifier_phrase',
           'ligne_entete', 'creer', 'lire_entete', 'lire_entete_flux', 'verifier_compatibilite', 'ouvrir',
           'apercu', 'sauvegarder', 'restaurer', 'ecrire_archive', 'chiffrer', 'dechiffrer', 'extraire_archive',
           'creer_octets', 'ouvrir_octets', 'copier_sqlite', 'remplacer_sqlite', 'sha256_fichier',
           'MAX_DECOMPRESSE', 'limite_decompression', 'SCRYPT', 'SCRYPT_ANCIEN', 'SCRYPT_ADMIS']


# ---------------------------------------------------------------------------------------------------------------
# Noms, dates, versions

def _maintenant() -> _dt.datetime:
    return _dt.datetime.now().astimezone()


def horodatage(t: float | None = None) -> str:
    """Date ISO 8601 locale avec décalage (2026-12-26T10:00:00+01:00)."""
    q = _dt.datetime.fromtimestamp(t).astimezone() if t is not None else _maintenant()
    return q.isoformat(timespec='seconds')


def hote_propre(hote: str) -> str:
    """Nom d'hôte tel qu'il entre dans le nom du fichier (lettres, chiffres, « . » et « - »)."""
    return re.sub(r'[^A-Za-z0-9.-]+', '-', hote or 'appliance').strip('-.')[:63] or 'appliance'


def nom_fichier(appli: str, hote: str, version: str, quand: _dt.datetime | float | None = None) -> str:
    """<appli>-<nom d'hôte>-<AAAAMMJJ-HHMMSS>-v<version>.kbak (heure locale)."""
    if isinstance(quand, (int, float)):
        quand = _dt.datetime.fromtimestamp(quand).astimezone()
    quand = quand or _maintenant()
    return f'{appli}-{hote_propre(hote)}-{quand.strftime("%Y%m%d-%H%M%S")}-v{version}{EXTENSION}'


NOM_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.kbak$')


def nom_valide(nom: str) -> str:
    """Rend le nom s'il est sûr (pas de séparateur, pas de « .. »), sinon ErreurSauvegarde('nom')."""
    if not isinstance(nom, str) or not NOM_RE.match(nom) or '..' in nom:
        raise ErreurSauvegarde('nom')
    return nom


def version_tuple(v: str) -> tuple:
    """Clé de comparaison d'un numéro (ksocle.version) : « 0.0.1-alpha » avant « 0.0.1 »."""
    return cle_version(v)


# ---------------------------------------------------------------------------------------------------------------
# Clé, chiffrement

def deriver_cle(phrase: str, sel: bytes, log_n: int | None = None, r: int | None = None,
                p: int | None = None) -> bytes:
    """Clé AES-256 ; sans paramètres : jeu d'écriture actuel (SCRYPT)."""
    log_n = SCRYPT['log_n'] if log_n is None else log_n
    r = SCRYPT['r'] if r is None else r
    p = SCRYPT['p'] if p is None else p
    return hashlib.scrypt(phrase.encode('utf-8'), salt=sel, n=1 << log_n, r=r, p=p,
                          maxmem=256 * r * (1 << log_n) + (32 << 20), dklen=32)


def verifier_phrase(phrase: str, minimum: int = PHRASE_MIN) -> str:
    if not isinstance(phrase, str) or len(phrase) < minimum:
        raise ErreurSauvegarde('phrase_courte', min=minimum)
    return phrase


def ligne_entete(*, app: str, version: str, created: str, host: str, sha256: str, sel: bytes, nonce: bytes) -> bytes:
    """Ligne d'en-tête (sans le \\n) : clés dans l'ordre de la norme, JSON compact, UTF-8."""
    entete = {'format': FORMAT, 'generation': GENERATION, 'app': app, 'version': version, 'created': created, 'host': host, 'sha256': sha256,
              'kdf': {'name': 'scrypt', 'log_n': SCRYPT['log_n'], 'r': SCRYPT['r'], 'p': SCRYPT['p'],
                      'salt': base64.b64encode(sel).decode()},
              'cipher': {'name': 'AES-256-GCM', 'nonce': base64.b64encode(nonce).decode()}}
    return json.dumps(entete, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def _chiffrer_flux(entree, sortie, cle: bytes, nonce: bytes, aad: bytes):
    """AES-256-GCM en un seul message (flux), étiquette de 16 octets écrite à la fin."""
    enc = Cipher(algorithms.AES(cle), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(aad)
    for morceau in iter(lambda: entree.read(BLOC), b''):
        sortie.write(enc.update(morceau))
    sortie.write(enc.finalize())
    sortie.write(enc.tag)


def _dechiffrer_flux(entree, longueur: int, etiquette: bytes, sortie, cle: bytes, nonce: bytes, aad: bytes) -> str:
    """Déchiffre `longueur` octets vers `sortie` ; rend le sha256 du clair. L'appelant n'utilise le clair qu'après
    le retour (étiquette vérifiée par finalize)."""
    dec = Cipher(algorithms.AES(cle), modes.GCM(nonce, etiquette)).decryptor()
    dec.authenticate_additional_data(aad)
    h = hashlib.sha256()
    reste = longueur
    while reste > 0:
        morceau = entree.read(min(BLOC, reste))
        if not morceau:
            raise ErreurSauvegarde('tronque')
        reste -= len(morceau)
        clair = dec.update(morceau)
        h.update(clair)
        sortie.write(clair)
    try:
        fin = dec.finalize()
    except InvalidTag:
        raise ErreurSauvegarde('phrase') from None
    h.update(fin)
    sortie.write(fin)
    return h.hexdigest()


# ---------------------------------------------------------------------------------------------------------------
# Compression zstd (module zstandard, sinon commande zstd)

def _utiliser_module() -> bool:
    return _zstd is not None and not os.environ.get('KBAK_ZSTD_CLI')


class _ZstdEcriture(io.RawIOBase):
    def __init__(self, sortie, niveau: int = 6):
        self._sortie = sortie
        if _utiliser_module():
            self._w = _zstd.ZstdCompressor(level=niveau).stream_writer(sortie, closefd=False)
            self._p = None
        else:
            if not shutil.which('zstd'):
                raise ErreurSauvegarde('outil', outil='zstd')
            self._p = subprocess.Popen(['zstd', '-q', f'-{niveau}', '-c'], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE)
            self._t = threading.Thread(target=self._pomper, daemon=True)
            self._t.start()

    def _pomper(self):
        for morceau in iter(lambda: self._p.stdout.read(BLOC), b''):
            self._sortie.write(morceau)

    def writable(self):
        return True

    def write(self, b):
        if self._p is None:
            return self._w.write(b)
        self._p.stdin.write(b)
        return len(b)

    def close(self):
        if not self.closed:
            if self._p is None:
                self._w.flush(_zstd.FLUSH_FRAME)
                self._w.close()
            else:
                self._p.stdin.close()
                self._t.join()
                if self._p.wait() != 0:
                    raise ErreurSauvegarde('integrite', detail='zstd')
        super().close()


def limite_decompression(dossier: str, limite: int | None = None) -> int:
    """Taille décompressée maximale admise pour une archive traitée dans `dossier` : `limite` (ou
    KBAK_MAX_DECOMPRESSE, ou MAX_DECOMPRESSE), bornée par la moitié de la place libre moins une marge."""
    if limite is None:
        try:
            limite = int(os.environ.get('KBAK_MAX_DECOMPRESSE', MAX_DECOMPRESSE))
        except ValueError:
            limite = MAX_DECOMPRESSE
    try:
        st = os.statvfs(dossier)
        libre = st.f_bavail * st.f_frsize
    except OSError:
        libre = None
    if libre is not None:
        limite = min(limite, max(0, (libre - MARGE_LIBRE) // 2))
    return max(0, int(limite))


def _decompresser(source: str, cible: str, limite: int | None = None):
    """Décompresse le fichier tar.zst `source` (déjà authentifié) vers le fichier tar `cible`, en flux ; arrête dès
    que la sortie dépasse la limite (limite_decompression du dossier de `cible`) : fichier partiel supprimé."""
    maximum = limite_decompression(os.path.dirname(os.path.abspath(cible)), limite)
    n = 0
    try:
        if _utiliser_module():
            with open(source, 'rb') as e, open(cible, 'wb') as s:
                os.fchmod(s.fileno(), 0o600)
                try:
                    with _zstd.ZstdDecompressor().stream_reader(e, read_size=BLOC, read_across_frames=True) as r:
                        for morceau in iter(lambda: r.read(BLOC), b''):
                            n += len(morceau)
                            if n > maximum:
                                raise ErreurSauvegarde('trop_gros', limite=maximum >> 20)
                            s.write(morceau)
                except _zstd.ZstdError as x:
                    raise ErreurSauvegarde('integrite', detail=f'zstd : {x}') from None
            return
        if not shutil.which('zstd'):
            raise ErreurSauvegarde('outil', outil='zstd')
        with open(cible, 'wb') as s:
            os.fchmod(s.fileno(), 0o600)
            p = subprocess.Popen(['zstd', '-q', '-d', '-c', '--', source], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL)
            try:
                for morceau in iter(lambda: p.stdout.read(BLOC), b''):
                    n += len(morceau)
                    if n > maximum:
                        raise ErreurSauvegarde('trop_gros', limite=maximum >> 20)
                    s.write(morceau)
            except BaseException:
                p.kill()                  # sortie trop grosse ou interruption : zstd arrêté tout de suite
                raise
            finally:
                p.stdout.close()
                code = p.wait()
        if code != 0:
            raise ErreurSauvegarde('integrite', detail='zstd')
    except BaseException:
        if os.path.exists(cible):
            os.unlink(cible)
        raise


# ---------------------------------------------------------------------------------------------------------------
# Éléments : copies cohérentes et empreintes

def copier_sqlite(source: str, cible: str):
    """Copie cohérente à chaud d'une base SQLite (API de sauvegarde SQLite)."""
    os.makedirs(os.path.dirname(os.path.abspath(cible)), exist_ok=True)
    src = sqlite3.connect(f'file:{source}?mode=ro', uri=True)
    dst = sqlite3.connect(cible)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def remplacer_sqlite(sauvegarde: str, cible: str):
    """Remet le contenu d'une base (copie restaurée) dans la base cible, connexions ouvertes comprises."""
    copier_sqlite(sauvegarde, cible)


def est_sqlite(chemin: str) -> bool:
    try:
        with open(chemin, 'rb') as f:
            return f.read(16) == b'SQLite format 3\x00'
    except OSError:
        return False


def sha256_fichier(chemin: str) -> str:
    h = hashlib.sha256()
    with open(chemin, 'rb') as f:
        for morceau in iter(lambda: f.read(BLOC), b''):
            h.update(morceau)
    return h.hexdigest()


def _elements(dossier: str) -> list[dict]:
    """Fichiers ordinaires de `dossier` (liens symboliques ignorés) : chemin relatif, taille, sha256."""
    res = []
    for racine, dossiers, fichiers in os.walk(dossier):
        dossiers.sort()
        for nom in sorted(fichiers):
            chemin = os.path.join(racine, nom)
            if os.path.islink(chemin) or not os.path.isfile(chemin):
                continue
            rel = os.path.relpath(chemin, dossier).replace(os.sep, '/')
            res.append({'chemin': rel, 'taille': os.path.getsize(chemin), 'sha256': sha256_fichier(chemin)})
    return res


def chemin_archive_valide(p: str) -> bool:
    if p == 'manifest.json':
        return True
    if not p.startswith(DONNEES) or p.endswith('/') or '\\' in p or '\0' in p:
        return False
    return all(s not in ('', '.', '..') for s in p[len(DONNEES):].split('/'))


def _tarinfo(nom: str, taille: int, mtime: float, mode: int = 0o600) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(nom)
    ti.size, ti.mtime, ti.mode, ti.type = taille, int(mtime), mode, tarfile.REGTYPE
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ''
    return ti


# ---------------------------------------------------------------------------------------------------------------
# Étapes séparées : archive en clair, chiffrement, déchiffrement, extraction

def ecrire_archive(sortie: str, manifeste: dict, elements: list[tuple[str, str]], mtime: float | None = None):
    """Archive tar + zstd : manifest.json en premier puis chaque (chemin data/…, fichier local). Le manifeste est
    celui de la norme (l'appelant le remplit avec les tailles et empreintes des fichiers)."""
    mtime = _maintenant().timestamp() if mtime is None else mtime
    m = json.dumps(manifeste, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    with open(sortie, 'wb') as a:
        os.fchmod(a.fileno(), 0o600)
        z = _ZstdEcriture(a)
        with tarfile.open(fileobj=z, mode='w|', format=tarfile.PAX_FORMAT) as tar:
            tar.addfile(_tarinfo('manifest.json', len(m), mtime), io.BytesIO(m))
            for nom, local in elements:
                if not chemin_archive_valide(nom) or nom == 'manifest.json':
                    raise ErreurSauvegarde('integrite', detail=f'élément refusé {nom}')
                with open(local, 'rb') as f:
                    tar.addfile(_tarinfo(nom, os.fstat(f.fileno()).st_size, mtime), f)
        z.close()


def chiffrer(archive: str, sortie, meta: dict, phrase: str) -> dict:
    """Écrit le fichier .kbak dans le fichier binaire ouvert `sortie` à partir de l'archive tar.zst en clair ;
    meta = app, version, created, host. Rend l'en-tête."""
    verifier_phrase(phrase, 1)
    sel, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    ligne = ligne_entete(app=meta['app'], version=meta['version'], created=meta['created'], host=meta['host'],
                         sha256=sha256_fichier(archive), sel=sel, nonce=nonce)
    sortie.write(MAGIC + ligne + b'\n')
    with open(archive, 'rb') as a:
        _chiffrer_flux(a, sortie, deriver_cle(phrase, sel), nonce, ligne)
    return json.loads(ligne)


def lire_entete_flux(f) -> tuple[dict, bytes]:
    """(en-tête, ligne brute sans \\n) depuis un fichier binaire positionné au début ; lisible sans phrase."""
    if f.read(len(MAGIC)) != MAGIC:
        raise ErreurSauvegarde('magic')
    ligne = f.readline(MAX_ENTETE)
    if not ligne.endswith(b'\n'):
        raise ErreurSauvegarde('entete')
    l_octets = ligne[:-1]
    try:
        entete = json.loads(l_octets.decode('utf-8'))
        k, c = entete['kdf'], entete['cipher']
        assert entete.get('format') == FORMAT
        assert type(entete.get('generation', 0)) is int and entete.get('generation', 0) >= 0
        assert all(isinstance(entete.get(x), str) for x in ('app', 'version', 'created', 'host', 'sha256'))
        assert re.fullmatch(r'[0-9a-fA-F]{64}', entete['sha256'])
        assert k.get('name') == 'scrypt' and c.get('name') == 'AES-256-GCM'
        # la norme fixe 18 / 8 / 1 (15 / 8 / 1 avant ksocle 0.5.0) : tout autre jeu est refusé AVANT la dérivation
        # (l'en-tête n'est authentifié qu'après : des paramètres choisis par l'attaquant coûteraient jusqu'à 1 Gio et
        # 17 s par aperçu)
        assert (k.get('log_n'), k.get('r'), k.get('p')) in SCRYPT_ADMIS
        assert all(type(k[x]) is int for x in ('log_n', 'r', 'p'))
        assert len(base64.b64decode(k['salt'], validate=True)) == 16
        assert len(base64.b64decode(c['nonce'], validate=True)) == 12
    except (ValueError, AssertionError, KeyError, TypeError, AttributeError):
        raise ErreurSauvegarde('entete') from None
    return entete, l_octets


def lire_entete(chemin: str) -> dict:
    """En-tête lisible sans la phrase de passe, plus « fichier » et « taille »."""
    with open(chemin, 'rb') as f:
        entete, _ = lire_entete_flux(f)
    return dict(entete, fichier=os.path.basename(chemin), taille=os.path.getsize(chemin))


def verifier_compatibilite(entete: dict, appli: str, version_installee: str):
    if entete.get('app') != appli:
        raise ErreurSauvegarde('appli', appli=entete.get('app'), attendu=appli)
    # numéros repartis de 0.0.1-alpha : une sauvegarde d'avant (sans génération) est toujours plus ancienne, même en 1.9.1
    g = entete.get('generation', 0)
    if g > GENERATION or (g == GENERATION and version_tuple(entete.get('version', '0')) > version_tuple(version_installee)):
        raise ErreurSauvegarde('version', version=entete.get('version'), installee=version_installee)


def dechiffrer(chemin: str, phrase: str, sortie_archive: str) -> dict:
    """Déchiffre `chemin` vers le fichier `sortie_archive` (tar.zst) ; vérifie l'étiquette puis le sha256 de
    l'en-tête. Rend l'en-tête. Le fichier de sortie n'est utilisable qu'après le retour sans erreur."""
    with open(chemin, 'rb') as f:
        entete, l_octets = lire_entete_flux(f)
        debut = f.tell()
        total = os.fstat(f.fileno()).st_size
        longueur = total - debut - ETIQUETTE
        if longueur < 0:
            raise ErreurSauvegarde('tronque')
        f.seek(total - ETIQUETTE)
        etiquette = f.read(ETIQUETTE)
        f.seek(debut)
        k, c = entete['kdf'], entete['cipher']
        cle = deriver_cle(phrase or '', base64.b64decode(k['salt']), int(k['log_n']), int(k['r']), int(k['p']))
        with open(sortie_archive, 'wb') as s:
            os.fchmod(s.fileno(), 0o600)
            empreinte = _dechiffrer_flux(f, longueur, etiquette, s, cle, base64.b64decode(c['nonce']), l_octets)
    if empreinte != entete['sha256'].lower():
        raise ErreurSauvegarde('integrite', detail="sha256 de l'archive")
    return entete


def extraire_archive(archive_zst: str, dossier: str, entete: dict | None = None, limite: int | None = None) -> dict:
    """Décompresse puis extrait les éléments data/… dans `dossier` (chemin relatif conservé SANS le préfixe data/),
    en vérifiant le manifeste (premier, unique, identique à l'en-tête si donné ; sha256 et taille de chaque élément ;
    aucun élément hors manifeste ni manquant). Taille décompressée plafonnée (limite_decompression). Rend le
    manifeste."""
    os.makedirs(dossier, exist_ok=True)
    tar_c = archive_zst + '.tar'
    _decompresser(archive_zst, tar_c, limite)
    manifest, vus = None, {}
    try:
        with tarfile.open(tar_c, mode='r:') as tar:
            for i, membre in enumerate(tar):
                nom = membre.name
                if not chemin_archive_valide(nom) or not (membre.isfile() or membre.isdir()):
                    raise ErreurSauvegarde('integrite', detail=f'élément non autorisé {nom}')
                if i == 0:
                    if nom != 'manifest.json' or not membre.isfile() or membre.size > 64 << 20:
                        raise ErreurSauvegarde('integrite', detail="manifest.json n'est pas le premier élément")
                    manifest = json.loads(tar.extractfile(membre).read().decode('utf-8'))
                    continue
                if nom == 'manifest.json':
                    raise ErreurSauvegarde('integrite', detail='manifest.json en double')
                if membre.isdir():
                    continue
                if nom in vus:
                    raise ErreurSauvegarde('integrite', detail=f'élément en double {nom}')
                cible = os.path.join(dossier, *nom[len(DONNEES):].split('/'))
                os.makedirs(os.path.dirname(cible), exist_ok=True)
                h, n = hashlib.sha256(), 0
                with tar.extractfile(membre) as e, open(cible, 'wb') as s:
                    os.fchmod(s.fileno(), membre.mode & 0o777 or 0o600)
                    for morceau in iter(lambda: e.read(BLOC), b''):
                        h.update(morceau)
                        n += len(morceau)
                        s.write(morceau)
                os.utime(cible, (membre.mtime, membre.mtime))
                vus[nom] = (n, h.hexdigest())
    except (tarfile.TarError, ValueError, UnicodeDecodeError, EOFError, OSError) as x:
        # OSError : nom trop long, élément en double sur un dossier… → refus lisible, jamais d'exception brute
        raise ErreurSauvegarde('integrite', detail=(getattr(x, 'strerror', None) or str(x))[:200]) from None
    finally:
        if os.path.exists(tar_c):
            os.unlink(tar_c)
    if not isinstance(manifest, dict) or not isinstance(manifest.get('files'), list):
        raise ErreurSauvegarde('integrite', detail='manifest.json absent ou illisible')
    if entete is not None and any(manifest.get(x) != entete.get(x) for x in ('app', 'version', 'created', 'host')):
        raise ErreurSauvegarde('integrite', detail='manifeste et en-tête ne correspondent pas')
    attendus = {}
    for e in manifest['files']:
        try:
            if not chemin_archive_valide(str(e['path'])) or e['path'] == 'manifest.json':
                raise ValueError
            attendus[e['path']] = (int(e['size']), str(e['sha256']).lower())
        except (KeyError, TypeError, ValueError):
            raise ErreurSauvegarde('integrite', detail='manifest.json') from None
    if attendus != vus:
        manquants = sorted(set(attendus) ^ set(vus)) or sorted(p for p in attendus if attendus[p] != vus[p])
        raise ErreurSauvegarde('integrite', detail=manquants[0] if manquants else 'manifest.json')
    return manifest


# ---------------------------------------------------------------------------------------------------------------
# Dossier → fichier

def creer(sortie: str, *, appli: str, version: str, hote: str, phrase: str, dossier: str,
          extra: dict | None = None) -> dict:
    """Archive le contenu de `dossier` (préparé par l'appli) sous data/ dans le fichier chiffré `sortie`.
    `extra` (facultatif) est rangé dans data/kbak-extra.json. Rend l'en-tête complété (fichier, taille, elements)."""
    verifier_phrase(phrase)
    created = _maintenant().isoformat(timespec='seconds')
    if extra:
        with open(os.path.join(dossier, EXTRA[len(DONNEES):]), 'w', encoding='utf-8') as f:
            json.dump(extra, f, ensure_ascii=False, sort_keys=True)
    elements = _elements(dossier)
    manifest = {'app': appli, 'version': version, 'created': created, 'host': hote,
                'files': [{'path': DONNEES + e['chemin'], 'size': e['taille'], 'sha256': e['sha256']}
                          for e in elements]}
    os.makedirs(os.path.dirname(os.path.abspath(sortie)), exist_ok=True)
    tmp = sortie + '.partiel'
    archive = sortie + '.tar.zst.partiel'
    try:
        ecrire_archive(archive, manifest, [(DONNEES + e['chemin'], os.path.join(dossier, e['chemin']))
                                           for e in elements])
        with open(tmp, 'wb') as f:
            os.fchmod(f.fileno(), 0o600)
            entete = chiffrer(archive, f, manifest, phrase)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, sortie)
    finally:
        for p in (tmp, archive):
            if os.path.exists(p):
                os.unlink(p)
    return dict(entete, fichier=os.path.basename(sortie), taille=os.path.getsize(sortie), elements=len(elements),
                taille_donnees=sum(e['taille'] for e in elements))


def ouvrir(chemin: str, phrase: str, dossier: str, limite: int | None = None) -> tuple[dict, dict]:
    """Déchiffre, vérifie et extrait le contenu de data/ dans `dossier` (vide ou absent). Rend (en-tête, manifest) ;
    le manifest porte en plus 'extra' (data/kbak-extra.json, retiré du dossier) et 'elements' (chemins sans data/)."""
    os.makedirs(dossier, exist_ok=True)
    travail = tempfile.mkdtemp(prefix='kbak-ouvrir-', dir=os.path.dirname(os.path.abspath(dossier)))
    os.chmod(travail, 0o700)
    try:
        zst = os.path.join(travail, 'a.tar.zst')
        entete = dechiffrer(chemin, phrase, zst)
        manifest = extraire_archive(zst, dossier, entete, limite)
    finally:
        shutil.rmtree(travail, ignore_errors=True)
    extra = {}
    if any(e['path'] == EXTRA for e in manifest['files']):
        chemin_extra = os.path.join(dossier, EXTRA[len(DONNEES):])
        with open(chemin_extra, encoding='utf-8') as f:
            extra = json.load(f)
        os.unlink(chemin_extra)
    manifest = dict(manifest, extra=extra,
                    elements=[{'chemin': e['path'][len(DONNEES):], 'taille': int(e['size']), 'sha256': e['sha256']}
                              for e in manifest['files'] if e['path'] != EXTRA])
    return entete, manifest


def apercu(chemin: str, phrase: str, appli: str, version_installee: str, limite: int | None = None) -> dict:
    """Vérifie tout (phrase, intégrité, compatibilité) sans rien appliquer ; rend en-tête + éléments."""
    entete = lire_entete(chemin)
    verifier_compatibilite(entete, appli, version_installee)
    with tempfile.TemporaryDirectory(prefix='kbak-apercu-') as t:
        entete, manifest = ouvrir(chemin, phrase, os.path.join(t, 'd'), limite)
    return {'entete': entete, 'extra': manifest['extra'],
            'elements': [{'chemin': e['chemin'], 'taille': e['taille']} for e in manifest['elements']]}


def sauvegarder(*, appli: str, version: str, hote: str, phrase: str, preparer: Callable[[str], dict | None],
                dossier_sortie: str, quand: _dt.datetime | None = None) -> dict:
    """Prépare les éléments dans un dossier temporaire (preparer(dossier) rend l'extra) puis crée le fichier .kbak
    dans dossier_sortie. Rend l'en-tête complété (fichier, chemin, taille)."""
    verifier_phrase(phrase)
    os.makedirs(dossier_sortie, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='kbak-', dir=dossier_sortie) as t:
        os.chmod(t, 0o700)
        source = os.path.join(t, 'source')
        os.makedirs(source)
        extra = preparer(source) or {}
        quand = quand or _maintenant()
        sortie = os.path.join(dossier_sortie, nom_fichier(appli, hote, version, quand))
        while os.path.exists(sortie):     # même seconde qu'un fichier existant : jamais l'écraser
            quand += _dt.timedelta(seconds=1)
            sortie = os.path.join(dossier_sortie, nom_fichier(appli, hote, version, quand))
        info = creer(sortie, appli=appli, version=version, hote=hote, phrase=phrase, dossier=source, extra=extra)
    return dict(info, chemin=sortie)


def restaurer(chemin: str, phrase: str, *, appli: str, version_installee: str,
              appliquer: Callable[[str, dict], None], avant: Callable[[], object] | None = None,
              limite: int | None = None) -> dict:
    """Contrôle (appli, version, phrase, intégrité), sauvegarde l'état courant (avant()), puis appliquer(dossier,
    manifest) remet l'état (dossier = contenu de data/). Rend {'entete', 'avant'}."""
    entete = lire_entete(chemin)
    verifier_compatibilite(entete, appli, version_installee)
    with tempfile.TemporaryDirectory(prefix='kbak-restauration-', dir=os.path.dirname(os.path.abspath(chemin))) as t:
        os.chmod(t, 0o700)
        d = os.path.join(t, 'd')
        entete, manifest = ouvrir(chemin, phrase, d, limite)
        avant_info = avant() if avant else None
        appliquer(d, manifest)
    return {'entete': entete, 'avant': avant_info}


# ---------------------------------------------------------------------------------------------------------------
# En mémoire

def creer_octets(elements: list[tuple[str, bytes]], phrase: str, *, app: str, version: str, hote: str,
                 quand: _dt.datetime | None = None) -> bytes:
    """Fichier .kbak complet en mémoire ; ``elements`` : (chemin sous data/, contenu)."""
    verifier_phrase(phrase)
    quand = quand or _maintenant()
    vus = set()
    for c, _ in elements:
        if not chemin_archive_valide(c) or c == 'manifest.json' or c in vus:
            raise ErreurSauvegarde('integrite', detail=f'élément refusé {c}')
        vus.add(c)
    meta = {'app': app, 'version': version, 'created': quand.isoformat(timespec='seconds'), 'host': hote}
    with tempfile.TemporaryDirectory(prefix='kbak-o-') as t:
        os.chmod(t, 0o700)
        locaux = []
        for i, (c, d) in enumerate(elements):
            p = os.path.join(t, f'e{i}')
            with open(p, 'wb') as f:
                f.write(d)
            locaux.append((c, p))
        manifest = dict(meta, files=[{'path': c, 'size': len(d), 'sha256': hashlib.sha256(d).hexdigest()}
                                     for c, d in elements])
        a = os.path.join(t, 'a.tar.zst')
        ecrire_archive(a, manifest, locaux, quand.timestamp())
        buf = io.BytesIO()
        chiffrer(a, buf, meta, phrase)
    return buf.getvalue()


def ouvrir_octets(data: bytes, phrase: str, *, app: str, version_installee: str,
                  limite: int | None = None) -> dict:
    """Contrôle complet d'un fichier en mémoire. Rend {entete, manifest, elements: {chemin data/…: octets}}."""
    with tempfile.TemporaryDirectory(prefix='kbak-o-') as t:
        os.chmod(t, 0o700)
        f = os.path.join(t, 'f.kbak')
        with open(f, 'wb') as s:
            s.write(data)
        verifier_compatibilite(lire_entete(f), app, version_installee)
        zst = os.path.join(t, 'a.tar.zst')
        entete = dechiffrer(f, phrase, zst)
        d = os.path.join(t, 'd')
        manifest = extraire_archive(zst, d, entete, limite)
        elements = {}
        for e in manifest['files']:
            with open(os.path.join(d, *e['path'][len(DONNEES):].split('/')), 'rb') as x:
                elements[e['path']] = x.read()
    return {'entete': entete, 'manifest': manifest, 'elements': elements}
