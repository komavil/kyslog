# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sauvegarde de l'application : point d'entrée unique pour les applis (fichier .kbak, destinations, sauvegarde
planifiée). Rassemble ``ksocle.kbak`` (format), ``ksocle.destinations`` (SMB / NFS / SFTP / dossier) et les règles de
planification et de rétention de la norme (docs/norme-sauvegarde-applis.md) :

    from ksocle import appbackup
    info = appbackup.sauvegarder(appli='kbmc', version=VERSION, hote=h, phrase=p, preparer=f, dossier_sortie=d)
    appbackup.Destination(reglages['destination'], mdp, dossier_etat=etat).envoyer(info['chemin'], info['fichier'])

Réglages planifiés (sans secret : la phrase de passe et le mot de passe de la destination sont gardés chiffrés par
l'appli) : ``{actif, frequence: quotidienne|hebdomadaire, heure: HH:MM, jour: 0-6 (lundi = 0), retention: 1-365,
destination: {...}, options: {nom: booléen}}``. Défaut : inactif, quotidienne à 02:00, 14 fichiers gardés.
"""
from __future__ import annotations

import datetime as _dt
import re

from . import destinations as _destinations, kbak as _kbak
from .destinations import destination_vide, mot_de_passe_ailleurs, valider_destination
from .erreurs import MESSAGES, ErreurSauvegarde

_DE_DESTINATIONS = ('PORTS_DESTINATION', 'TYPES', 'Destination', 'a_supprimer', 'decrire', 'destination_vide',
                    'empreinte_cle', 'libnfs', 'mot_de_passe_ailleurs', 'valider_destination', 'HOTE_RE', 'SEGMENT_RE', 'UTIL_RE',
                    'DOMAINE_RE')
_DE_KBAK = ('BLOC', 'DONNEES', 'ETIQUETTE', 'EXTENSION', 'EXTRA', 'FORMAT', 'MAGIC', 'PHRASE_MIN', 'SCRYPT',
            'apercu', 'chemin_archive_valide', 'chiffrer', 'copier_sqlite', 'creer', 'creer_octets', 'dechiffrer',
            'deriver_cle', 'ecrire_archive', 'est_sqlite', 'extraire_archive', 'horodatage', 'hote_propre',
            'ligne_entete', 'lire_entete', 'lire_entete_flux', 'nom_fichier', 'nom_valide', 'NOM_RE', 'ouvrir',
            'ouvrir_octets', 'remplacer_sqlite', 'restaurer', 'sauvegarder', 'sha256_fichier', 'verifier_compatibilite',
            'verifier_phrase', 'version_tuple')
globals().update({n: getattr(_destinations, n) for n in _DE_DESTINATIONS})
globals().update({n: getattr(_kbak, n) for n in _DE_KBAK})
chiffrer_flux = _kbak._chiffrer_flux        # nom public de la référence kbmc 0.4.2 (kassette, kigrate)
__all__ = list(_DE_DESTINATIONS + _DE_KBAK) + ['chiffrer_flux', 'MESSAGES', 'ErreurSauvegarde', 'RETENTION_DEFAUT', 'HEURE_DEFAUT',
                                               'FREQUENCES', 'reglages_defaut', 'valider_reglages',
                                               'prochaine_echeance', 'a_lancer']

RETENTION_DEFAUT = 14
HEURE_DEFAUT = '02:00'
FREQUENCES = ('quotidienne', 'hebdomadaire')


def reglages_defaut() -> dict:
    return {'actif': False, 'frequence': 'quotidienne', 'heure': HEURE_DEFAUT, 'jour': 0,
            'retention': RETENTION_DEFAUT, 'destination': destination_vide(), 'options': {}}


def valider_reglages(d: dict, types: tuple = ('smb', 'nfs', 'sftp')) -> dict:
    """Réglages planifiés (sans secrets : mot de passe de destination et phrase de passe sont gérés à part, chiffrés
    par l'appli)."""
    d = d if isinstance(d, dict) else {}
    r = reglages_defaut()
    r['actif'] = bool(d.get('actif'))
    f = d.get('frequence', 'quotidienne')
    if f not in FREQUENCES:
        raise ErreurSauvegarde('champ', champ='frequence')
    r['frequence'] = f
    h = str(d.get('heure', HEURE_DEFAUT))
    if not re.fullmatch(r'([01]\d|2[0-3]):[0-5]\d', h):
        raise ErreurSauvegarde('champ', champ='heure')
    r['heure'] = h
    try:
        r['jour'] = int(d.get('jour', 0))
        r['retention'] = int(d.get('retention', RETENTION_DEFAUT))
    except (TypeError, ValueError):
        raise ErreurSauvegarde('champ', champ='retention') from None
    if not 0 <= r['jour'] <= 6:
        raise ErreurSauvegarde('champ', champ='jour')
    if not 1 <= r['retention'] <= 365:
        raise ErreurSauvegarde('champ', champ='retention')
    dest = d.get('destination') or {}
    renseigne = dest.get('chemin') if dest.get('type') == 'local' else (dest.get('hote') or dest.get('serveur'))
    if r['actif'] or str(renseigne or '').strip():
        r['destination'] = valider_destination(dest, types)
    r['options'] = {k: bool(v) for k, v in (d.get('options') or {}).items() if re.match(r'^[a-z_]{1,40}$', str(k))}
    return r


def prochaine_echeance(reglages: dict, apres: _dt.datetime) -> _dt.datetime | None:
    """Prochaine heure de lancement strictement après `apres` (heure locale)."""
    if not reglages.get('actif'):
        return None
    hh, mm = (int(x) for x in reglages.get('heure', HEURE_DEFAUT).split(':'))
    cand = apres.replace(hour=hh, minute=mm, second=0, microsecond=0)
    for _ in range(9):
        if cand > apres and (reglages.get('frequence') != 'hebdomadaire' or cand.weekday() == reglages.get('jour', 0)):
            return cand
        cand = cand + _dt.timedelta(days=1)
    return None   # pragma: no cover


def a_lancer(reglages: dict, derniere_tentative: float | None, maintenant: _dt.datetime) -> bool:
    """Vrai si une échéance est passée depuis la dernière tentative (sans rattrapage multiple après un arrêt)."""
    if not reglages.get('actif'):
        return False
    depuis = (_dt.datetime.fromtimestamp(derniere_tentative).astimezone(maintenant.tzinfo) if derniere_tentative
              else maintenant - _dt.timedelta(minutes=1))
    e = prochaine_echeance(reglages, depuis)
    return e is not None and e <= maintenant
