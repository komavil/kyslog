# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance immuable kyslog : ce qui lui est propre. Le moteur root (configuration signée, premier démarrage, socket de la page
« Système immuable », mises en service, console) est commun : ksocle.appliance, jamais recopié ici.

Ports publics : 443 (interface), 514 UDP et TCP (réception), redirigés vers 8443 et 5514 par le pare-feu. La réception n'est pas
un travail à attendre, elle ne finit jamais : à l'arrêt elle range ce qu'elle a reçu, et systemd garde ses prises d'écoute
ouvertes (app/prises.py). La coupure sur faille ferme l'interface, jamais la réception."""
from ksocle.appliance import Travail, declarer


def env(adresse: str, langue: str, secret) -> dict:
    """Réception sur 5514 ; port annoncé aux équipements = 514."""
    return {'KYSLOG_PORT_UDP': '5514', 'KYSLOG_PORT_TCP': '5514', 'KYSLOG_PORT_PUBLIE': '514'}


def banniere(adresse: str | None) -> dict:
    l = [['Syslog', f'{adresse}:514 UDP, TCP' if adresse else '514 UDP, TCP']]
    return {'fr': l, 'en': l}


declarer(
    nom='kyslog', uid=971, depot='komavil/kyslog',
    tables_reglages=('kyslog.sqlite:reglages', 'kyslog.sqlite:comptes_locaux'),          # réglages et comptes 1.x : sans eux, une réinitialisation les reprendrait
    redirections={('tcp', 443): 8443, ('udp', 514): 5514, ('tcp', 514): 5514},
    env=env, banniere=banniere,
    travaux={'purge': Travail('purge des anciens journaux en cours', 'old logs being purged', 2 * 3600),
             'sauvegarde': Travail('sauvegarde en cours', 'backup in progress', 6 * 3600)})
