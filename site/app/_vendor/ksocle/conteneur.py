# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mode d'installation de l'appli et client du service de mise à jour Docker « ksocle-maj » (profils local et client).

Modes : `appliance` (système immuable, mise à jour par image signée), `docker` (conteneur Docker / Podman),
`kubernetes` (pod : mise à jour par helm upgrade, Argo CD ou Flux), `classique` (autre installation). Forçable par
`KSOCLE_MODE`. En Docker, le bouton « Mettre à jour » n'existe que si le service ksocle-maj du compose est actif :
jeton lisible dans son volume partagé et service qui répond. Sinon la page donne la commande à lancer sur l'hôte.

L'appli ne parle qu'au service ksocle-maj (HTTP, réseau Compose interne) ; elle n'a jamais accès au socket Docker.
Bibliothèque standard seulement, délais bornés.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

from .version import SEMVER

MODES = ('appliance', 'docker', 'kubernetes', 'classique')
SERVICE_DEFAUT = 'http://ksocle-maj:8090'
JETON_DEFAUT = '/run/ksocle-maj/jeton'
COMMANDE_DOCKER = 'docker compose pull && docker compose up -d'
EMPREINTE = re.compile(r'^sha256:[0-9a-f]{64}\Z')
_SERVICE = re.compile(r'^http://[a-z0-9][a-z0-9.-]{0,252}(:[0-9]{1,5})?\Z')


class ErreurService(Exception):
    def __init__(self, message: str, code: int = 0):
        super().__init__(message)
        self.code = code


def mode(env=None, racine: str = '/') -> str:
    """Mode d'installation, du plus sûr au moins sûr. Le conteneur est testé avant l'appliance : un conteneur lit le
    /proc/cmdline de son hôte, qui pourrait être une appliance."""
    env = os.environ if env is None else env
    force = env.get('KSOCLE_MODE', '')
    if force in MODES:
        return force
    if env.get('KUBERNETES_SERVICE_HOST'):
        return 'kubernetes'
    if os.path.exists(os.path.join(racine, '.dockerenv')) or os.path.exists(os.path.join(racine, 'run/.containerenv')):
        return 'docker'
    try:
        with open(os.path.join(racine, 'proc/cmdline')) as f:
            if 'boot=socle' in f.read().split():
                return 'appliance'
    except OSError:
        pass
    return 'classique'


def commande(mode_: str, appli: str = '') -> str | None:
    """Commande de mise à jour à afficher quand l'appli ne se met pas à jour elle-même."""
    if mode_ == 'docker':
        return COMMANDE_DOCKER
    if mode_ == 'kubernetes':
        return f'helm upgrade {appli or "<appli>"} <chart> --reuse-values --set image.tag=<version>'
    return None


def lire_annonce(donnees: bytes, depot: str, version: str) -> dict:
    """Fichier « <appli>-<version>-image.json » joint à la release par la chaîne de publication :
    {"image": "<dépôt>", "version": "X.Y.Z", "digest": "sha256:…"}. Refusé s'il ne décrit pas ce dépôt et cette
    version."""
    try:
        j = json.loads(donnees[:65536])
    except (ValueError, UnicodeDecodeError):
        raise ErreurService('annonce d\'image illisible') from None
    if not isinstance(j, dict):
        raise ErreurService('annonce d\'image illisible')
    if j.get('image') != depot or j.get('version') != version or not EMPREINTE.match(str(j.get('digest', ''))):
        raise ErreurService('annonce d\'image qui ne correspond pas à cette appli ou à cette version')
    return {'image': depot, 'version': version, 'digest': j['digest']}


def nom_annonce(appli: str, version: str) -> str:
    return f'{appli}-{version}-image.json'


class _SansRedirection(urllib.request.HTTPRedirectHandler):
    """Une redirection n'est jamais suivie : le jeton ne part que vers l'adresse configurée."""

    def redirect_request(self, *args, **kwargs):
        return None


# ni redirection ni proxy HTTP de l'environnement (http_proxy…) : le jeton ne quitte jamais le réseau interne
_OUVREUR = urllib.request.build_opener(_SansRedirection, urllib.request.ProxyHandler({}))


class ServiceMaj:
    """Client du service ksocle-maj (jeton relu à chaque appel : il change à chaque démarrage du service)."""

    def __init__(self, url: str = SERVICE_DEFAUT, fichier_jeton: str = JETON_DEFAUT, delai: float = 5.0):
        if not _SERVICE.match(url or ''):
            raise ValueError(f'adresse du service de mise à jour refusée (http://<hôte>[:port]) : {url!r}')
        self.url = url.rstrip('/')
        self.fichier_jeton = fichier_jeton
        self.delai = delai

    @classmethod
    def depuis_env(cls, appli: str, env=None) -> ServiceMaj:
        env = os.environ if env is None else env
        p = re.sub(r'[^A-Z0-9]', '_', appli.upper())
        return cls(env.get(f'{p}_MAJ_SERVICE') or SERVICE_DEFAUT, env.get(f'{p}_MAJ_JETON') or JETON_DEFAUT)

    def jeton(self) -> str | None:
        try:
            with open(self.fichier_jeton, encoding='ascii') as f:
                j = f.read(200).strip()
        except (OSError, UnicodeDecodeError):
            return None
        return j if re.fullmatch(r'[A-Za-z0-9_-]{32,200}', j) else None

    def _appel(self, methode: str, chemin: str, corps: dict | None = None) -> dict:
        jeton = self.jeton()
        if not jeton:
            raise ErreurService('service de mise à jour non activé (jeton absent)')
        donnees = json.dumps(corps).encode() if corps is not None else None
        h = {'Authorization': f'Bearer {jeton}', 'Accept': 'application/json'}
        if donnees is not None:
            h['Content-Type'] = 'application/json'
        req = urllib.request.Request(self.url + chemin, data=donnees, method=methode, headers=h)
        try:
            with _OUVREUR.open(req, timeout=self.delai) as r:                # adresse fixée par la configuration
                return json.loads(r.read(1 << 20) or b'{}')
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read(65536)).get('erreur') or ''
            except (ValueError, AttributeError):
                msg = ''
            raise ErreurService(msg or f'HTTP {e.code}', e.code) from None
        except (OSError, ValueError) as e:
            raise ErreurService(f'service de mise à jour injoignable : {e}') from None

    def disponible(self) -> bool:
        if not self.jeton():
            return False
        try:
            with _OUVREUR.open(self.url + '/v1/sante', timeout=self.delai) as r:
                return r.status == 200
        except (OSError, ValueError):
            return False

    def etat(self) -> dict:
        return self._appel('GET', '/v1/etat')

    def demander(self, version: str, empreinte: str) -> dict:
        if not SEMVER.match(version or '') or not EMPREINTE.match(empreinte or ''):
            raise ErreurService('version X.Y.Z (ou X.Y.Z-alpha) et empreinte sha256 attendues', 422)
        return self._appel('POST', '/v1/maj', {'version': version, 'empreinte': empreinte})
