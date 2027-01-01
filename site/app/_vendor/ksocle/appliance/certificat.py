# SPDX-License-Identifier: AGPL-3.0-or-later
"""Certificat HTTPS de l'interface, lu et remplacé par root (actions certificat_* du moteur) : importé, refait autosigné, ou remis
par une sauvegarde de l'appli. Le couple est chargé comme le fera le service avant d'être écrit : un certificat qu'il refuserait
(clé d'un autre, clé trop faible, protégée par une phrase de passe) ne remplace jamais celui qui sert."""
from __future__ import annotations

import os
import re
import ssl
import tempfile

from . import moteur as m

PEM_MAX = 100_000
RELANCE_MAX = 20                         # secondes pendant lesquelles aucun travail ne démarre, le temps que le service reparte
C, K = os.path.join(m.TLS, 'cert.pem'), os.path.join(m.TLS, 'key.pem')


def infos(pem: str | None = None) -> dict:
    """Sujet, émetteur, validité, noms et empreinte ; `pem` absent : celui qui sert. {} s'il est illisible."""
    if pem is None:
        pem = (m.lire_sans_lien(C, 1 << 20) or b'').decode('ascii', 'replace')
    if not pem:
        return {}
    p = m._run(['openssl', 'x509', '-noout', '-subject', '-issuer', '-dates', '-fingerprint', '-sha256', '-nameopt', 'RFC2253',
                '-dateopt', 'iso_8601', '-ext', 'subjectAltName'], 20, pem)
    d = dict(x.split('=', 1) for x in (p.stdout or '').splitlines() if re.match(r'[A-Za-z0-9 ]+=', x))
    if p.returncode or 'subject' not in d:
        return {}
    noms = re.findall(r'(?:DNS|IP Address|email|URI):([^,\s]+)', p.stdout)
    return {'sujet': d['subject'], 'emetteur': d.get('issuer', ''), 'debut': d.get('notBefore', ''), 'fin': d.get('notAfter', ''),
            'noms': noms, 'sha256': next((v for k, v in d.items() if k.lower().endswith('fingerprint')), ''),
            'autosigne': d['subject'] == d.get('issuer')}


def _valider(crt, cle) -> tuple[str, str]:
    if not all(isinstance(x, str) and 0 < len(x) <= PEM_MAX for x in (crt, cle)):
        raise ValueError('certificat et clé PEM attendus')
    crt, cle = (x.replace('\r\n', '\n').strip() + '\n' for x in (crt, cle))
    if '-----BEGIN CERTIFICATE-----' not in crt or 'PRIVATE KEY-----' not in cle:
        raise ValueError('certificat et clé PEM attendus')
    if re.search(r'(?m)^(-----BEGIN ENCRYPTED|Proc-Type: 4,ENCRYPTED)', cle):
        raise m.Refus('clé protégée par une phrase de passe : la donner sans')
    with tempfile.TemporaryDirectory(dir=m.RUN, prefix='.tls-') as t:          # en RAM, à root
        for n, x in (('c', crt), ('k', cle)):
            fd = os.open(os.path.join(t, n), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                f.write(x)
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(os.path.join(t, 'c'), os.path.join(t, 'k'), password=lambda: '')
        except (ssl.SSLError, ValueError) as e:
            raison = getattr(e, 'reason', '') or ''
            if 'MISMATCH' in raison or raison == 'NO_CERTIFICATE_ASSIGNED':            # le second : clé d'un autre type
                raise m.Refus('la clé ne correspond pas au certificat') from None
            if 'TOO_SMALL' in raison or 'TOO_WEAK' in raison:
                raise m.Refus('clé ou signature trop faible : le service ne la chargerait pas') from None
            raise m.Refus('certificat ou clé illisible') from None
    return crt, cle


def _libre() -> None:
    """Le service est relancé pour servir le nouveau certificat : un travail en cours serait coupé."""
    from . import voie
    o = voie.travaux()[0] + [x for x in m.operations_en_cours() if x != 'mise en service d\'une mise à jour']
    if o:
        raise m.Refus(f'{", ".join(dict.fromkeys(o))} : le changement de certificat l\'interromprait, réessayer plus tard')


def _avec_relance(ecrire) -> bool:
    """`ecrire` dit s'il a changé quelque chose ; aucun travail ne commence entre le contrôle et la relance."""
    from . import voie
    _libre()
    voie._poser('certificat', RELANCE_MAX)
    change = False
    try:
        _libre()
        change = ecrire()
        if change:
            _servir()
    finally:
        if not change:
            voie._lever()
    return change


def _servir() -> None:
    """Bannière à la nouvelle empreinte, service relancé."""
    m.banniere()
    if os.environ.get('SOCLE_APPLI_ACTIF') != '1':
        m._run(['systemctl', 'try-restart', '--no-block', m.SERVICE], 60)


def _ecrire(crt: str, cle: str) -> bool:
    change = m.ecrire_sur(K, cle, 0o640, m.GID)
    return m.ecrire_sur(C, crt, 0o644, m.GID) or change


def reprendre(a: dict) -> dict:
    """Certificat d'une sauvegarde, remis par l'appli pendant sa restauration : sans confirmation, travail en cours compris.
    `relancer=False` : l'appli se relance elle-même ensuite."""
    change = _ecrire(*_valider(a.get('certificat'), a.get('cle')))
    if change:
        m.journal('certificat HTTPS repris d\'une sauvegarde')
        if a.get('relancer') is not False:
            _servir()
    return {'change': change}


def importer(a: dict, confirmer) -> dict:
    crt, cle = _valider(a.get('certificat'), a.get('cle'))
    if m._run(['openssl', 'x509', '-noout', '-checkend', '0'], 20, crt).returncode:
        raise m.Refus('certificat expiré')
    confirmer(a, 'certificat HTTPS')               # le certificat d'un autre lui laisserait lire les mots de passe
    change = _avec_relance(lambda: _ecrire(crt, cle))
    if change:
        m.journal(f'certificat HTTPS importé par {m._auteur(a.get("auteur"))}')
    return {'change': change, **infos(crt)}


def refaire(a: dict, confirmer) -> dict:
    """Autosigné, au nom et à l'adresse de la machine ; l'ancien est remis si la création échoue."""
    from . import cycle
    confirmer(a, 'certificat autosigné')
    i = m.FORMAT.identite(cycle.courante())
    hn, dom = i['hostname'], i.get('domaine') or ''
    noms = [x for x in ((m.lire_json_sans_lien(m.ETAT) or {}).get('adresse'), hn, f'{hn}.{dom}' if dom else '') if x]
    avant = {f: m.lire_sans_lien(f, 1 << 20) for f in (C, K)}

    def ecrire() -> bool:
        try:
            for f, v in avant.items():
                if v is not None:
                    os.unlink(f)
            return m.certificat(noms)
        except BaseException:
            for f, v in avant.items():
                if v is not None:
                    m.ecrire_sur(f, v.decode('ascii', 'replace'), 0o640 if f == K else 0o644, m.GID)
            raise
    change = _avec_relance(ecrire)
    m.journal(f'certificat HTTPS autosigné refait par {m._auteur(a.get("auteur"))}')
    return {'change': change, **infos()}
