# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichier de setup (page <appli>-setup.html) : premier démarrage, installateur sans question, refus sans blocage, page fabriquée
avec les livrables. Format et page testés à fond dans ksocle."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from test_appliance import APPLIANCE, D, NOM, app_conf, env, json_seul, module  # noqa: F401
import ksocle  # noqa: E402  (après test_appliance, qui met _vendor dans le chemin)

MDP = 'motdepasse-exemple'


@pytest.fixture
def poste(env, monkeypatch):  # noqa: F811
    m, s, t = env
    monkeypatch.setattr(s, 'app_conf', app_conf)
    alertes = []
    monkeypatch.setattr(m, 'alerte', lambda *a, **k: alertes.append(a))
    vol = {}
    monkeypatch.setattr(m.setup(), 'support', lambda label, base: vol.get((label, base)))
    p = module('premier')

    def poser(doc, texte=None):
        vol[(app_conf()['SOCLE_LABEL'], f'{NOM}-setup')] = (
            texte if texte is not None else json.dumps({'format': f'{NOM}-setup', 'version': 1, **doc}), 'USB', None)
    return m, p, t, poser, alertes


@json_seul
def test_nom_complet_de_la_propriete_ovf(env):  # noqa: F811
    m, _, _ = env
    i = m.FORMAT.depuis_proprietes({f'{NOM}.hostname': 'Srv1.exemple.fr'})['identite']
    assert (i['hostname'], i['domaine']) == ('srv1', 'exemple.fr')
    i = m.FORMAT.depuis_proprietes({f'{NOM}.hostname': 'srv1.exemple.fr', f'{NOM}.domain': 'autre.fr'})['identite']
    assert (i['hostname'], i['domaine']) == ('srv1', 'autre.fr')


@json_seul
def test_premier_demarrage_par_fichier(poste, monkeypatch):
    m, p, t, poser, alertes = poste
    h = m._hacher(MDP)
    poser({'system': {'hostname': 'srv1.exemple.fr', 'language': 'en', 'timezone': 'UTC', 'ntp': ['ntp.exemple.fr'], 'syslog': '192.0.2.50:514'},
           'network': {'mode': 'static', 'address': '192.0.2.20/24', 'gateway': '192.0.2.254', 'dns': ['192.0.2.53']},
           'admin': {'username': 'chef', 'password_hash': h, 'totp': True}})
    r = m.fichier_setup()
    ovf = {f'{NOM}.hostname': 'autre'}
    etat = {}
    cible = m.FORMAT.depuis_proprietes(r or ovf)                             # le fichier passe avant l'OVF
    i = cible['identite']
    assert (i['hostname'], i['domaine'], i['fuseau'], i['ntp']) == ('srv1', 'exemple.fr', 'UTC', ['ntp.exemple.fr'])
    assert i['interfaces'][0]['adresse'] == '192.0.2.20/24' and i['passerelle'] == '192.0.2.254' and i['dns'] == ['192.0.2.53']
    assert (cible['langue'], cible['syslog']) == ('en', '192.0.2.50')
    p.ovf_modifiees(ovf, etat)
    avant = len(alertes)                                                     # OVF inchangée au démarrage suivant : aucune alerte
    p.ovf_modifiees(ovf, etat)
    assert len(alertes) == avant
    p.ovf_modifiees({f'{NOM}.hostname': 'encore-autre'}, etat)
    assert alertes[-1][0] == 'socle-proprietes-ignorees'
    etat = {}
    monkeypatch.setattr(p.os, 'chown', lambda *a: None)
    ecrits = {}
    vrai = m.ecrire_sur
    monkeypatch.setattr(m, 'ecrire_sur', lambda c, x, *a: ecrits.update({c: x}) if c == m.ADMIN_MDP_FICHIER else vrai(c, x, *a))
    p.compte_admin(r, etat)
    p.mot_de_passe(r, etat)
    assert etat == {'admin_user': 'chef', 'admin_totp': True, 'mdp_fixe': True}
    assert m._mdp_ok(MDP) and not m._mdp_ok('un-autre-mot-de-passe') and ecrits[m.ADMIN_MDP_FICHIER] == h + '\n'
    assert not os.path.exists(m.ADMIN_INITIAL)


@pytest.mark.parametrize('texte', ['pas: [un', '{"format": "autre-setup", "version": 1}', '{"format": "%s-setup", "version": 1, "network": {"mode": "static"}}' % NOM])
def test_fichier_refuse_dit_et_jamais_bloquant(poste, capsys, texte):
    m, p, t, poser, alertes = poste
    poser(None, texte)
    assert m.fichier_setup() is None
    assert alertes[-1][:2] == (f'{NOM}-setup', 'warning') and MDP not in str(alertes)
    m.banniere()
    a = json.loads(Path(m.ACCUEIL).read_text())
    assert a['fr'][-1 - len((D.banniere('x') if D.banniere else {}).get('fr', ()))][0] == 'Fichier de setup refusé' and 'Setup file rejected' in dict(a['en'])
    assert m.installation_auto() == 0 and capsys.readouterr().out == ''       # l'installateur pose ses questions
    assert m.installation_questions('en', str(t), 'auto') == 0
    assert 'Setup file rejected' in capsys.readouterr().out


def test_installateur_sans_question(poste, capsys):
    m, p, t, poser, _ = poste
    poser({'system': {'hostname': 'srv1'}, 'admin': {'username': 'chef', 'password_hash': m._hacher(MDP)}, 'install': {'unattended': True, 'system_disk': 'SERIE1', 'keep': True}})
    assert m.installation_auto() == 0
    assert json.loads(capsys.readouterr().out) == {'langue': 'fr', 'systeme': 'SERIE1', 'garder': True}
    d = t / 'donnees-installees'
    assert m.installation_questions('fr', str(d), 'auto') == 0
    f = d / 'persiste/etc' / NOM / m.INSTALLATION
    assert f.stat().st_mode & 0o777 == 0o600 and MDP not in f.read_text()
    os.makedirs(m.ETC, exist_ok=True)
    os.replace(f, os.path.join(m.ETC, m.INSTALLATION))                       # premier démarrage, support retiré
    r = m.proprietes_installation()
    assert r[f'{NOM}.hostname'] == 'srv1' and r[f'{NOM}.admin_user'] == 'chef' and m.setup().HASH_RE.fullmatch(r[f'{NOM}.admin_hash'])


def test_page_fabriquee_avec_les_livrables(tmp_path):
    f = tmp_path / 'p.html'
    subprocess.run([sys.executable, '-I', str(Path(ksocle.__file__).parent / 'page_setup/generer.py'), str(APPLIANCE / 'setup/setup.json'), '--version', '0.0.1-alpha', '--sortie', str(f)], check=True, capture_output=True)
    t = f.read_text()
    assert f'"appli":"{NOM}"' in t and f'"label":"{app_conf()["SOCLE_LABEL"]}"' in t and "default-src 'none'" in t and '@@' not in t.split('id="wasm"')[0]
    b = (APPLIANCE / 'build-appli.sh').read_text()
    assert '/_vendor/ksocle/page_setup/generer.py" "$ICI/setup/setup.json"' in b                       # page de ksocle, aucune copie
    assert b.index('generer.py') < b.index(f'sha256sum {NOM}-setup.html >> SHA256SUMS') < b.index('signer "$OUT/SHA256SUMS"')
