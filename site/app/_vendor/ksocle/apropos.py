# SPDX-License-Identifier: AGPL-3.0-or-later
"""Données de la page À propos commune (docs/socle-administration-applis.md § 3.3, point 10) : version, auteurs,
licence AGPL-3.0-or-later, dépôt et archive du code source (AGPL § 13), slogan en deux lignes, version de ksocle.
Servies sans session par ``GET /api/v1/about`` ; l'écran est ``ksocle/web/ksocle.js`` (``ksocle.ecrans.apropos``).
"""
from __future__ import annotations

from . import __version__ as VERSION_KSOCLE

AUTEURS = ['Gregory Roche', 'Claude Code']
LICENCE = 'AGPL-3.0-or-later'
LICENCE_URL = 'https://www.gnu.org/licenses/agpl-3.0.html'
SLOGAN = {
    'fr': ("L'intelligence artificielle est formidable, ne lui faites pas confiance.",
           "{appli} a été écrit avec l'aide d'une IA : malgré tous ses talents, elle se trompe parfois, exactement "
           "comme les humains. Vérifiez vos sauvegardes 😊"),
    'en': ("Artificial intelligence is amazing — don't trust it.",
           "{appli} was written with the help of an AI: for all its talents, it sometimes gets things wrong, exactly "
           "like humans do. Check your backups 😊"),
}


def slogan(appli: str, langue: str = 'fr') -> tuple[str, str]:
    a, b = SLOGAN['en' if str(langue).lower().startswith('en') else 'fr']
    return a, b.format(appli=appli)


def donnees(appli: str, version: str, depot: str = '', archive_source: str = '', titre: str = '',
            description: dict | None = None, extra: dict | None = None) -> dict:
    """Corps de GET /api/v1/about. `depot` = adresse publique du dépôt ; `archive_source` = lien de l'archive du code
    servie par l'appli elle-même (AGPL § 13) ; `description` = {fr, en} facultatif."""
    d = {'app': appli, 'titre': titre or appli, 'version': version, 'auteurs': AUTEURS, 'licence': LICENCE,
         'licence_url': LICENCE_URL, 'depot': depot, 'source': archive_source,
         'releases': f'{depot.rstrip("/")}/releases' if depot.startswith('https://github.com/') else '',
         'slogan': {k: list(slogan(appli, k)) for k in SLOGAN}, 'ksocle': VERSION_KSOCLE,
         'description': description or {}}
    if extra:
        d.update(extra)
    return d
