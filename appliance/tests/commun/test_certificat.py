# SPDX-License-Identifier: AGPL-3.0-or-later
"""Certificat HTTPS de l'interface (ksocle.appliance.certificat) : lu, importé, refait, remis par une sauvegarde ; un couple que le
service ne chargerait pas ne remplace jamais celui qui sert."""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from test_appliance import D, NOM, env, module, signer  # noqa: F401  (fixture env)
from test_voies import voie  # noqa: F401  (fixture)

CONF = {'machine': f'{NOM}-01a', 'utilisateur': 'adm', 'secret': 'un-mot-de-passe-long'}


def paire(t: Path, nom: str, *plus: str, cle=('ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1'), jours=('-days', '30')) -> tuple[str, str]:
    c, k = t / f'{nom}.crt', t / f'{nom}.key'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', *cle, '-nodes', *jours, '-subj', f'/CN={nom}', '-addext',
                    f'subjectAltName=DNS:{nom}.exemple.lan,IP:192.0.2.5', '-keyout', str(k), '-out', str(c), *plus], check=True, capture_output=True)
    return c.read_text(), k.read_text()


@pytest.fixture
def tls(voie, tmp_path, monkeypatch):  # noqa: F811
    """(module, moteur, voie, opération confirmée, relances)."""
    v, m, _ = voie
    for f in ('chown', 'lchown'):
        monkeypatch.setattr(os, f, lambda *a, **k: None)
    vrai = subprocess.run
    monkeypatch.setattr(m, '_run', lambda cmd, timeout=60, entree=None, brut=False: vrai(cmd, capture_output=True, text=True, input=entree, timeout=timeout)
                        if cmd[0] == 'openssl' else subprocess.CompletedProcess(cmd, 0, '', ''))
    monkeypatch.setattr(m, 'GID', os.getgid())               # fichiers relus comme les siens
    m.confirmation_definir(CONF['secret'], 'essai')
    m.socle().VERIFICATEUR = m.verificateur
    c = module('certificat')
    m.certificat(['avant.exemple.lan'])
    monkeypatch.setattr(m, 'operations_en_cours', lambda: [])
    relances = []
    monkeypatch.setattr(c, '_servir', lambda: relances.append(v.en_pause()))
    return c, m, v, lambda a, **k: m.op(a, confirmation=CONF, auteur='adm', **k), relances


def test_lu(tls):
    c, m, v, op, _ = tls
    i = m.op('certificat_lire')
    assert i['noms'] == ['avant.exemple.lan'] and i['autosigne'] and i['sha256'] == m.empreinte_certificat() and i['fin'][:2] == '20'
    Path(c.C).unlink()
    assert m.op('certificat_lire') == {}


def test_importe(tls, tmp_path):
    c, m, v, op, relances = tls
    crt, cle = paire(tmp_path, 'neuf')
    r = op('certificat_importer', certificat=crt.replace('\n', '\r\n'), cle=cle)
    assert r['change'] and r['noms'] == ['neuf.exemple.lan', '192.0.2.5'] and m.op('certificat_lire')['sha256'] == r['sha256']
    assert stat.S_IMODE(os.stat(c.K).st_mode) == 0o640 and Path(c.K).read_text() == cle
    # aucun travail ne démarre pendant la relance ; la pause finit seule
    assert len(relances) == 1 and relances[0]['voie'] == 'certificat'
    v.horloge[0] += c.RELANCE_MAX + 1
    assert v.en_pause() is None
    assert op('certificat_importer', certificat=crt, cle=cle)['change'] is False and len(relances) == 1 and v.en_pause() is None


def test_confirmation_exigee(tls, tmp_path):
    c, m, v, op, relances = tls
    avant = Path(c.C).read_bytes()
    crt, cle = paire(tmp_path, 'neuf')
    for a in ({}, {'confirmation': {**CONF, 'secret': 'faux'}}):
        with pytest.raises(Exception):
            m.op('certificat_importer', certificat=crt, cle=cle, **a)
        with pytest.raises(Exception):
            m.op('certificat_refaire', **a)
    assert Path(c.C).read_bytes() == avant and not relances


def test_couples_refuses(tls, tmp_path):
    """Ce que le service ne saurait pas charger, ou un certificat expiré : refus clair, rien d'écrit."""
    c, m, v, op, relances = tls
    avant = Path(c.C).read_bytes(), Path(c.K).read_bytes()
    a, b = paire(tmp_path, 'a'), paire(tmp_path, 'b')
    rsa = paire(tmp_path, 'rsa', cle=('rsa:2048',))
    faible = paire(tmp_path, 'faible', cle=('rsa:1024',))
    vieux = paire(tmp_path, 'vieux', jours=('-not_before', '20200101000000Z', '-not_after', '20200201000000Z'))
    secrete = subprocess.run(['openssl', 'pkcs8', '-topk8', '-passout', 'pass:x', '-in', str(tmp_path / 'a.key')], capture_output=True, text=True).stdout
    for crt, cle, dit in ((a[0], b[1], 'ne correspond pas'), (a[0], rsa[1], 'ne correspond pas'), (*faible, 'trop faible'), (*vieux, 'expiré'),
                          (a[0], secrete, 'phrase de passe'), (a[0][:200] + '\n-----END CERTIFICATE-----', a[1], 'illisible'),
                          ('x', 'y', 'PEM'), (None, None, 'PEM'), (a[0] * 200, a[1], 'PEM')):
        with pytest.raises((m.Refus, ValueError), match=dit) as e:
            op('certificat_importer', certificat=crt, cle=cle)
        assert m._en_anglais(str(e.value)) != str(e.value)
    assert (Path(c.C).read_bytes(), Path(c.K).read_bytes()) == avant and not relances and not list(Path(m.RUN).glob('.tls-*'))


def test_travail_en_cours_jamais_coupe(tls, voie, tmp_path):  # noqa: F811
    c, m, v, op, relances = tls
    nom = next(iter(D.travaux))
    f = Path(m.DONNEES_APP) / 'travaux' / f'{nom}-1'
    f.touch()
    crt, cle = paire(tmp_path, 'neuf')
    for a, k in (('certificat_importer', {'certificat': crt, 'cle': cle}), ('certificat_refaire', {})):
        with pytest.raises(m.Refus, match='interromprait'):
            op(a, **k)
    assert not relances and v.en_pause() is None
    f.unlink()
    assert op('certificat_refaire')['change']


def test_refait_et_ancien_remis_si_la_creation_echoue(tls, monkeypatch):
    c, m, v, op, relances = tls
    avant = Path(c.C).read_bytes(), Path(c.K).read_bytes()
    faire = m.certificat
    monkeypatch.setattr(m, 'certificat', lambda noms: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        op('certificat_refaire')
    assert (Path(c.C).read_bytes(), Path(c.K).read_bytes()) == avant and not relances and v.en_pause() is None
    monkeypatch.setattr(m, 'certificat', faire)
    r = op('certificat_refaire')
    assert r['change'] and r['autosigne'] and Path(c.C).read_bytes() != avant[0] and len(relances) == 1


def test_repris_d_une_sauvegarde(tls, tmp_path):
    """Par l'appli, pendant sa restauration : travail en cours, sans confirmation ; relance au choix. L'action d'une appli qui
    la porte encore elle-même n'est pas jouée ici."""
    c, m, v, op, relances = tls
    (Path(m.DONNEES_APP) / 'travaux' / 'sauvegarde-1').touch()
    crt, cle = paire(tmp_path, 'neuf')
    assert c.reprendre({'certificat': crt, 'cle': cle, 'relancer': False}) == {'change': True} and not relances
    assert c.reprendre({'certificat': crt, 'cle': cle}) == {'change': False} and not relances
    assert c.reprendre(dict(zip(('certificat', 'cle'), paire(tmp_path, 'autre')))) == {'change': True} and len(relances) == 1
    with pytest.raises(m.Refus, match='ne correspond pas'):
        c.reprendre({'certificat': crt, 'cle': paire(tmp_path, 'encore')[1]})


def test_lien_pose_a_la_place_jamais_suivi(tls, tmp_path):
    """Un lien posé dans le dossier du certificat est remplacé : sa cible garde son contenu, aucune clé n'y est écrite."""
    c, m, v, op, _ = tls
    cible = tmp_path / 'cible'
    cible.write_text('intact')
    for f in (c.C, c.K):
        os.unlink(f)
        os.symlink(cible, f)
    crt, cle = paire(tmp_path, 'neuf')
    assert m.op('certificat_reprendre', certificat=crt, cle=cle)['change']
    assert cible.read_text() == 'intact' and Path(c.K).read_text() == cle and not os.path.islink(c.K) and not os.path.islink(c.C)
