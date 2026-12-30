# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mises à jour communes : lecture de la dernière version publiée (releases GitHub, releases GitLab, serveur HTTP),
comparaison de versions, téléchargement contrôlé par SHA256SUMS, contrôle d'un paquet de mise à jour (archive tar.gz
avec SHA256SUMS et fichier de version).

Chaque appli garde son installation (remplacement de /opt/<appli>, image A/B, `docker compose pull`) ; ce module ne
fait que lire, télécharger et vérifier. Bibliothèque standard seulement (urllib), délais bornés.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tarfile
import urllib.error
import urllib.request

from .version import VERSION_RE, cle

SOURCES = ('github', 'gitlab', 'http', 'fichier', 'aucune')
_DEPOT = re.compile(r'^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$')


class ErreurMaj(Exception):
    pass


def cle_version(v: str) -> tuple:
    """Clé de comparaison de « v1.2.3 », « 1.2.3 », « 0.0.1-alpha » (ksocle.version) ; illisible → (0,)."""
    return cle(v)


def plus_recente(publiee: str, installee: str) -> bool:
    return cle_version(publiee) > cle_version(installee)


def _get(url: str, entetes: dict | None = None, limite: int = 512 << 20, delai: int = 30,
         agent: str = 'ksocle') -> bytes:
    if not re.match(r'^https?://', url or ''):
        raise ErreurMaj(f'adresse refusée : {url!r}')
    req = urllib.request.Request(url, headers={'User-Agent': agent, **(entetes or {})})
    try:
        with urllib.request.urlopen(req, timeout=delai) as r:     # noqa: S310 — source choisie par l'admin
            d = r.read(limite + 1)
    except urllib.error.HTTPError as e:
        raise ErreurMaj(f'{url.split("?")[0]} : HTTP {e.code}') from None
    except OSError as e:
        raise ErreurMaj(f'serveur injoignable : {e}') from None
    if len(d) > limite:
        raise ErreurMaj('fichier trop gros')
    return d


def derniere(source: dict, jeton: str | None = None, appli: str = '', delai: int = 30) -> dict:
    """Dernière version publiée par la source → {version, notes, url, publiee, liens: {nom: url}}.

    source = {type: github, depot: <propriétaire>/<dépôt>} | {type: gitlab, url: <API du projet>
    (…/api/v4/projects/<id>)} | {type: http, url: <dossier contenant latest.json>}."""
    t = (source or {}).get('type')
    if t == 'github':
        depot = source.get('depot', '')
        if not _DEPOT.match(depot):
            raise ErreurMaj('dépôt GitHub attendu : <propriétaire>/<dépôt>')
        r = json.loads(_get(f'https://api.github.com/repos/{depot}/releases/latest',
                            {'Accept': 'application/vnd.github+json'}, 1 << 20, delai, appli or 'ksocle'))
        v = str(r.get('tag_name', '')).lstrip('v')
        liens = {a['name']: a['browser_download_url'] for a in r.get('assets', [])}
        res = {'version': v, 'notes': r.get('body') or '', 'url': r.get('html_url'), 'publiee': r.get('published_at'),
               'liens': liens}
    elif t == 'gitlab':
        h = {'PRIVATE-TOKEN': jeton} if jeton else {}
        r = json.loads(_get(source.get('url', '').rstrip('/') + '/releases/permalink/latest', h, 1 << 20, delai))
        v = str(r.get('tag_name', '')).lstrip('v')
        liens = {a['name']: a.get('direct_asset_url') or a['url'] for a in r.get('assets', {}).get('links', [])}
        res = {'version': v, 'notes': r.get('description') or '', 'url': (r.get('_links') or {}).get('self'),
               'publiee': r.get('released_at'), 'liens': liens}
    elif t == 'http':
        base = source.get('url', '').rstrip('/')
        r = json.loads(_get(base + '/latest.json', None, 1 << 20, delai))
        v = str(r.get('version', ''))
        liens = {n: f'{base}/{n}' for n in (r.get('fichiers') or [])}
        liens.setdefault('SHA256SUMS', f'{base}/SHA256SUMS')
        res = {'version': v, 'notes': r.get('notes') or '', 'url': r.get('url') or base, 'publiee': r.get('date'),
               'liens': liens}
    else:
        raise ErreurMaj('aucune source en ligne choisie (fichier déposé ou aucune)')
    if not re.fullmatch(VERSION_RE, res['version']):
        raise ErreurMaj(f'version publiée illisible : {res["version"]!r}')
    res['notes'] = res['notes'][:20000]
    return res


def sha256(chemin: str) -> str:
    h = hashlib.sha256()
    with open(chemin, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def telecharger(liens: dict, nom: str, dossier: str, jeton_entetes: dict | None = None) -> tuple[str, str]:
    """Télécharge `nom` et SHA256SUMS depuis `liens` → (chemin, sha256), empreinte contrôlée par SHA256SUMS."""
    if nom not in liens or 'SHA256SUMS' not in liens:
        raise ErreurMaj(f'release sans {nom} ou SHA256SUMS')
    sommes = _get(liens['SHA256SUMS'], jeton_entetes, 1 << 20).decode('utf-8', 'replace')
    attendu = next((ln.split()[0] for ln in sommes.splitlines() if ln.split()[-1:] in ([nom], ['*' + nom])), None)
    if not attendu:
        raise ErreurMaj(f'{nom} absent de SHA256SUMS')
    os.makedirs(dossier, exist_ok=True)
    chemin = os.path.join(dossier, nom)
    with open(chemin, 'wb') as f:
        f.write(_get(liens[nom], jeton_entetes))
    h = sha256(chemin)
    if h != attendu.lower():
        os.unlink(chemin)
        raise ErreurMaj(f'empreinte SHA-256 de {nom} différente de SHA256SUMS')
    return chemin, h


def controler_paquet(donnees: bytes | str, racine: str, fichier_version: str, nom: str | None = None,
                     nom_re: str | None = None, sommes: bool = True) -> str:
    """Paquet de mise à jour tar.gz : membres sous `racine`/ (ou SHA256SUMS) seulement, ni lien ni « .. » ; si
    `sommes`, SHA256SUMS couvre exactement les fichiers ; `fichier_version` (chemin dans l'archive) donne la
    version, qui doit être celle du nom de fichier quand `nom` et `nom_re` (un groupe = la version) sont donnés.
    → version."""
    if nom is not None and nom_re is not None:
        m = re.fullmatch(nom_re, nom)
        if not m:
            raise ErreurMaj(f'nom de fichier inattendu : {nom}')
        attendue = m.group(1)
    else:
        attendue = None
    try:
        t = (tarfile.open(fileobj=io.BytesIO(donnees), mode='r:gz') if isinstance(donnees, (bytes, bytearray))
             else tarfile.open(donnees, 'r:gz'))
    except (tarfile.TarError, OSError) as e:
        raise ErreurMaj(f'archive illisible : {e}') from None
    with t:
        membres = {x.name.rstrip('/'): x for x in t.getmembers()}
        for n, x in membres.items():
            p = n.split('/')
            if n.startswith('/') or '..' in p or not (n == 'SHA256SUMS' or p[0] == racine):
                raise ErreurMaj(f'chemin interdit dans l\'archive : {n}')
            if not (x.isfile() or x.isdir()):
                raise ErreurMaj(f'type de fichier interdit dans l\'archive : {n}')
        if fichier_version not in membres:
            raise ErreurMaj(f'archive incomplète ({fichier_version} absent)')
        if sommes:
            if 'SHA256SUMS' not in membres:
                raise ErreurMaj('archive incomplète (SHA256SUMS absent)')
            liste = {}
            for ln in t.extractfile('SHA256SUMS').read().decode('utf-8', 'replace').splitlines():
                h, _, f = ln.partition('  ')
                if f:
                    liste[f.lstrip('*')] = h.lower()
            fichiers = [n for n, x in membres.items() if x.isfile() and n != 'SHA256SUMS']
            if set(fichiers) != set(liste):
                raise ErreurMaj('liste des fichiers différente de SHA256SUMS')
            for f in fichiers:
                if hashlib.sha256(t.extractfile(membres[f]).read()).hexdigest() != liste[f]:
                    raise ErreurMaj(f'empreinte de {f} incorrecte')
        contenu = t.extractfile(membres[fichier_version]).read().decode('utf-8', 'replace')
    m = re.search(r'(' + VERSION_RE + r')', contenu)
    if not m:
        raise ErreurMaj(f'version illisible dans {fichier_version}')
    if attendue is not None and m.group(1) != attendue:
        raise ErreurMaj(f'version du contenu ({m.group(1)}) différente du nom du fichier')
    return m.group(1)
