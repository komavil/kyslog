# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unités systemd communes d'une appliance, fabriquées à la construction de l'image (`<appli>-ctl unites DOSSIER`) depuis
les gabarits de ksocle/systeme. L'appli n'ajoute que ce qui lui est propre, dans `<appli>.service.d/*.conf`."""
from __future__ import annotations

import os
import re

from . import declaration

GABARITS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'systeme')
COMMUNES = ('service', 'premier.service', 'socle.service', 'socle-config.service', 'echec.service')
A_ACTIVER = ('service', 'premier.service', 'socle.service', 'socle-config.service', 'coupure.service', 'coupure.path', 'coupure.timer')


def _nom(n: str, gabarit: str) -> str:
    return f'{n}.service' if gabarit == 'service' else f'{n}-{gabarit}'


def textes() -> dict[str, str]:
    """{nom de fichier: texte}."""
    from .. import coupure
    d = declaration()
    n = d.nom
    out = {}
    for g in COMMUNES[d.unite_propre:]:                                  # « service » : celle de l'appli
        with open(os.path.join(GABARITS, f'{g}.in'), encoding='utf-8') as f:
            out[_nom(n, g)] = f.read().replace('@APPLI@', n).replace('@VARIABLE@', n.upper().replace('-', '_')) \
                .replace('@PORT@', str(d.port_https)).replace('@PAQUET@', d.paquet).replace('@ENTREE@', d.entree).replace('@COMPTE@', n if d.uid else 'root')
    service = _nom(n, 'service')
    for k, (v, raison) in d.assouplir.items():
        out[service], fait = re.subn(rf'^{k}=.*$', lambda _, k=k, v=v, r=raison: f'# {r}\n{k}={v}', out[service], flags=re.M)
        if fait != 1:
            raise RuntimeError(f'assouplir : {k} absent de l\'unité commune')
    # réglages de la coupure : ceux de la déclaration (moteur.coupure_env), pas un fichier à tenir en double
    out |= {k: re.sub(r'^EnvironmentFile=.*\n', '', v, flags=re.M) for k, v in coupure.unites_systemd(n, f'/usr/sbin/{n}-ctl', f'/var/lib/{n}/data/securite/coupure.json', f'/var/lib/{n}-coupure',
                                  service=f'{n}.service').items()}
    for nom, t in out.items():
        reste = re.search(r'@[A-Z_]+@', '\n'.join(li for li in t.splitlines() if not li.startswith('#')))
        if reste:
            raise RuntimeError(f'{nom} : {reste[0]} non remplacé')
    return out


def activer() -> list[str]:
    return [_nom(declaration().nom, x) for x in A_ACTIVER]


def ecrire(dossier: str) -> int:
    """Écrit les unités et rend, sur la sortie, celles à activer (systemctl enable)."""
    for nom, t in textes().items():
        with open(os.path.join(dossier, nom), 'w', encoding='utf-8') as f:
            f.write(t)
    print(' '.join(activer()))
    return 0
