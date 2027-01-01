# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance kyslog, partie propre (appliance/kyslog_socle/__init__.py) : ports publics 443 (interface) et 514 UDP et TCP (réception). Le moteur commun est essayé par appliance/tests/commun.

Lancer : python3 -m pytest appliance/tests -q (depuis la racine du dépôt)."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / 'commun'))
from test_appliance import APPLIANCE, D, app_conf, env, unite  # noqa: E402,F401  (fixture env)


def test_declaration():
    assert (D.nom, D.uid, D.var_donnees, app_conf()['SOCLE_LABEL']) == ('kyslog', 971, 'KYSLOG_DONNEES', 'KYSLOG')


def test_cle_de_publication_figee(tmp_path):
    r = subprocess.run(['gpg', '--homedir', str(tmp_path), '--batch', '--show-keys', '--with-colons',
                        str(APPLIANCE / 'socle/kyslog-publication.gpg')], capture_output=True, text=True)
    assert '6AD0DDA4E04C2025B08AC2AFAD9B7F428AE4EE7C' in r.stdout


def test_reception_514_sur_5514(env):  # noqa: F811
    m, _, _ = env
    m.ecrire_json(m.ETAT, {'adresse': '192.0.2.30'})
    e = m.env_service(m.FORMAT.valider({}))
    assert (e['KYSLOG_PORT_UDP'], e['KYSLOG_PORT_TCP'], e['KYSLOG_PORT_PUBLIE']) == ('5514', '5514', '514')
    assert D.redirections == {('tcp', 443): 8443, ('udp', 514): 5514, ('tcp', 514): 5514}
    b = D.banniere('192.0.2.30')
    assert b['fr'] == b['en'] == [['Syslog', '192.0.2.30:514 UDP, TCP']] and D.banniere(None)['fr'] == [['Syslog', '514 UDP, TCP']]


def test_coupure_ferme_l_interface_jamais_la_reception(env):  # noqa: F811
    m, _, _ = env
    assert m.coupure_env()['KYSLOG_COUPURE_PORTS'] == '8443'


def test_reception_gardee_pendant_un_remplacement():
    """Messages reçus pendant l'arrêt : rangés avant de rendre la main, prises d'écoute gardées par systemd (app/prises.py)."""
    s = unite('kyslog.service')['Service']
    assert int(s['TimeoutStopSec']) == 75 and s['NotifyAccess'] == 'main'
    assert s['FileDescriptorStoreMax'] == '4' and s['FileDescriptorStorePreserve'] == 'yes'
