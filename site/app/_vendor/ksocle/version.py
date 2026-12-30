# SPDX-License-Identifier: AGPL-3.0-or-later
"""Numéros de version des applis, communs à tout ksocle : forme, ordre, remise à zéro, adresse des publications.

Forme : ``x.y.z`` ou ``x.y.z-alpha``, ``-beta``, ``-rc`` (SemVer 2.0.0 § 9 et 11). Ordre : 0.0.1-alpha < 0.0.1-beta <
0.0.1-rc < 0.0.1 < 0.0.2-alpha.

Remise à zéro (2026-12-29) : toutes les applis repartent de 0.0.1-alpha. Deux numéros ne se comparent donc qu'à
l'intérieur d'une même génération : 0 = avant la remise à zéro (fichiers sans génération), 1 = depuis. Une sauvegarde de
génération 0 vient toujours d'une version plus ancienne, quel que soit son numéro ; une génération inconnue est plus récente.
"""
from __future__ import annotations

import re

SUFFIXES = ('alpha', 'beta', 'rc')
VERSION_RE = r'[0-9]+\.[0-9]+\.[0-9]+(?:-(?:alpha|beta|rc))?'
# étiquette d'image et version annoncée : numéros sans zéro de tête, bornés
SEMVER = re.compile(r'^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})(?:-(alpha|beta|rc))?\Z')
GENERATION = 1

PROPRIETAIRE = 'komavil'
PROJET = 'ksocle-immuable-app'                 # nom public et dépôt de cette bibliothèque ; le paquet Python reste « ksocle »
_ANCIEN_PROPRIETAIRE = 'gregoryrochevirt'      # publications d'avant 2026-12-29


def cle(v: str) -> tuple[int, ...]:
    """Clé de comparaison : « v0.0.1-alpha » → (0, 0, 1, 0), « 0.0.1 » → (0, 0, 1, 3) ; illisible → (0,)."""
    m = re.match(r'v?([0-9]+(?:\.[0-9]+){0,2})(?:-(alpha|beta|rc)(?![A-Za-z]))?', str(v or '').strip())
    if not m:
        return (0,)
    n = [int(x) for x in m.group(1).split('.')]
    return (*n, *[0] * (3 - len(n)), SUFFIXES.index(m.group(2)) if m.group(2) else len(SUFFIXES))


def depot_a_jour(depot: str, defaut: str) -> str:
    """Dépôt enregistré par une version d'avant (base, configuration, sauvegarde restaurée) : l'ancienne valeur par défaut
    devient celle d'aujourd'hui ; tout autre dépôt a été choisi par l'administrateur et reste tel quel."""
    p, _, nom = (defaut or '').partition('/')
    return defaut if p == PROPRIETAIRE and (depot or '').lower() == f'{_ANCIEN_PROPRIETAIRE}/{nom}'.lower() else depot
