# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle-immuable-app (paquet Python `ksocle`) — bibliothèque commune des applis (sauvegarde .kbak, destinations, accès TOTP / QR / enrôlement, accès
scellés sur une appliance, mises à jour, À propos, Ports, écrans communs clair / sombre FR / EN, socle d'administration
des applis web locales).

Profils (docs/socle-administration-applis.md § 1) :
  - « local » : appli utilisée dans notre réseau — socle complet (comptes multiples, Keycloak, Active Directory,
    jetons d'API, journal d'audit, configuration, alertes, sauvegarde de l'application, mises à jour) ;
  - « client » : appli utilisée chez un client — socle léger (un compte administrateur local + TOTP facultatif,
    Ports, À propos, sauvegarde de l'application ; pas de SSO, d'audit, d'alertes ni de configuration).

    import ksocle
    ksocle.modules('client')   # → ('kbak', …, 'cache', 'assistant')
    ksocle.exiger('client', 'admin')   # → ErreurProfil : « admin » n'est pas dans le socle léger
"""
from __future__ import annotations

__version__ = '0.6.0'

COMMUNS = ('kbak', 'destinations', 'appbackup', 'acces', 'apropos', 'maj', 'ports', 'web', 'cache', 'assistant', 'cve', 'cvss4', 'aide',
           'conteneur', 'sceau', 'appliance')
PROFILS = {
    'client': COMMUNS,
    'local': COMMUNS + ('admin',),
}


class ErreurProfil(ValueError):
    pass


def modules(profil: str) -> tuple[str, ...]:
    if profil not in PROFILS:
        raise ErreurProfil(f'profil inconnu : {profil!r} (local ou client)')
    return PROFILS[profil]


def exiger(profil: str, module: str) -> None:
    """Refuse d'activer un module hors du profil de l'appli (ex. le socle d'administration complet dans kigrate)."""
    if module not in modules(profil):
        raise ErreurProfil(f'module « {module} » absent du profil « {profil} »')


def chemin_web() -> str:
    """Dossier des fichiers d'interface communs (à servir sous /ksocle/ par l'appli)."""
    import os
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), 'web')


def copier_web(destination: str, sous_dossier: str = '') -> list[str]:
    """Copie les fichiers d'interface communs (tout web/, ou web/<sous_dossier>) dans le dossier statique de l'appli,
    au moment de la construction (OVA, image) : l'appli les sert comme ses propres fichiers. Rend la liste copiée."""
    import os
    import shutil
    src = os.path.join(chemin_web(), sous_dossier) if sous_dossier else chemin_web()
    copies = []
    for racine, _, fichiers in os.walk(src):
        for n in sorted(fichiers):
            rel = os.path.relpath(os.path.join(racine, n), src)
            os.makedirs(os.path.dirname(os.path.join(destination, rel)) or destination, exist_ok=True)
            shutil.copyfile(os.path.join(racine, n), os.path.join(destination, rel))
            copies.append(rel)
    return copies


def integrite() -> dict:
    """Contrôle de la copie installée ou figée (dossier _vendor d'une appli) : chaque fichier listé dans le RECORD du
    wheel a son sha256 et sa taille, et aucun fichier .py ou web n'a été ajouté au paquet. → {ok, version, fichiers,
    ecarts: [chemin…]}. Sans RECORD (arbre de développement de ksocle) : ok = None."""
    import base64
    import csv
    import hashlib
    import os
    paquet = os.path.dirname(os.path.abspath(__file__))
    racine = os.path.dirname(paquet)
    record = os.path.join(racine, f'ksocle-{__version__}.dist-info', 'RECORD')
    if not os.path.isfile(record):
        return {'ok': None, 'version': __version__, 'fichiers': 0, 'ecarts': []}
    ecarts, vus = [], set()
    with open(record, newline='', encoding='utf-8') as f:
        for ligne in csv.reader(f):
            if len(ligne) != 3 or not ligne[1]:
                continue
            chemin, empreinte, taille = ligne
            vus.add(chemin)
            p = os.path.join(racine, chemin)
            try:
                d = open(p, 'rb').read()
            except OSError:
                ecarts.append(chemin)
                continue
            h = 'sha256=' + base64.urlsafe_b64encode(hashlib.sha256(d).digest()).decode().rstrip('=')
            if h != empreinte or str(len(d)) != taille:
                ecarts.append(chemin)
    for r, ds, fs in os.walk(paquet):
        ds[:] = [d for d in ds if d != '__pycache__']
        for n in fs:
            rel = os.path.relpath(os.path.join(r, n), racine).replace(os.sep, '/')
            if rel not in vus:
                ecarts.append(rel)
    return {'ok': not ecarts, 'version': __version__, 'fichiers': len(vus), 'ecarts': sorted(ecarts)}
