# SPDX-License-Identifier: AGPL-3.0-or-later
"""Erreur commune des modules de ksocle : un code court, des paramètres, un message français et anglais.

Les applis affichent ``message(langue)`` ou traduisent par ``cle`` (« appbackup.<code> ») ; ``statut`` est le code
HTTP conseillé pour une API.
"""
from __future__ import annotations

MESSAGES: dict[str, tuple[str, str]] = {
    # fichier .kbak
    'magic': ("Ce fichier n'est pas une sauvegarde .kbak.", 'This file is not a .kbak backup.'),
    'entete': ("En-tête de sauvegarde illisible.", 'Unreadable backup header.'),
    'phrase': ("Phrase de passe incorrecte, ou fichier altéré.", 'Wrong passphrase, or the file was altered.'),
    'tronque': ("Fichier de sauvegarde incomplet (tronqué).", 'Incomplete (truncated) backup file.'),
    'integrite': ("Contrôle d'intégrité en échec : {detail}.", 'Integrity check failed: {detail}.'),
    'appli': ("Cette sauvegarde vient de {appli}, pas de {attendu}.", 'This backup comes from {appli}, not {attendu}.'),
    'version': ("Sauvegarde de la version {version}, plus récente que la version installée {installee} : mettre "
                "l'application à jour d'abord.",
                'Backup made by version {version}, newer than the installed version {installee}: update the '
                'application first.'),
    'destination_mdp': ('Destination changée : saisir le mot de passe.', 'Destination changed: enter the password.'),
    'phrase_courte': ("Phrase de passe trop courte ({min} caractères au moins).",
                      'Passphrase too short (at least {min} characters).'),
    'phrase_absente': ("Phrase de passe des sauvegardes planifiées non définie.",
                       'Passphrase for scheduled backups is not set.'),
    'trop_gros': ("Sauvegarde refusée : son contenu décompressé dépasse {limite} Mio (limite de taille ou place "
                  "libre insuffisante).",
                  'Backup refused: its uncompressed content exceeds {limite} MiB (size limit or not enough free '
                  'space).'),
    'nom': ("Nom de fichier de sauvegarde invalide.", 'Invalid backup file name.'),
    # réglages et destinations
    'champ': ("Valeur invalide : {champ}.", 'Invalid value: {champ}.'),
    'destination': ("Destination injoignable ou refusée : {detail}", 'Destination unreachable or refused: {detail}'),
    'delai': ("Destination injoignable ou refusée : pas de réponse en {delai} s.",
              'Destination unreachable or refused: no answer within {delai} s.'),
    'auth': ("Destination : compte ou mot de passe refusé.", 'Destination: account or password refused.'),
    'outil': ("Outil absent : {outil}.", 'Tool missing: {outil}.'),
    'empreinte_inconnue': ("Clé d'hôte SSH à confirmer : {empreinte}.", 'SSH host key to be confirmed: {empreinte}.'),
    'empreinte_differente': ("Clé d'hôte SSH différente de celle retenue : {empreinte} (attendue {attendue}).",
                             'SSH host key differs from the pinned one: {empreinte} (expected {attendue}).'),
    'occupe': ("Une sauvegarde ou une restauration est déjà en cours.", 'A backup or restore is already running.'),
}

STATUTS = {'destination': 502, 'delai': 504, 'auth': 502, 'outil': 501, 'empreinte_inconnue': 409,
           'empreinte_differente': 409, 'occupe': 409, 'trop_gros': 413}


class ErreurSauvegarde(Exception):
    """Erreur avec un code (clé de MESSAGES) et des paramètres ; message() la rend en français ou en anglais."""

    def __init__(self, code: str, **params):
        self.code = code
        self.params = params
        super().__init__(self.message('fr'))

    @property
    def cle(self) -> str:
        return f'appbackup.{self.code}'

    @property
    def statut(self) -> int:
        return STATUTS.get(self.code, 422)

    def message(self, langue: str = 'fr') -> str:
        fr, en = MESSAGES.get(self.code, ('{detail}', '{detail}'))
        modele = en if str(langue).lower().startswith('en') else fr
        try:
            return modele.format(**self.params)
        except (KeyError, IndexError):
            return modele

    def detail(self, langue: str = 'fr') -> dict:
        """Corps d'erreur commun des API : {"detail", "key", "params"}."""
        return {'detail': self.message(langue), 'key': self.cle, 'params': self.params}
