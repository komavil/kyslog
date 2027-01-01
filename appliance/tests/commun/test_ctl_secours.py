# SPDX-License-Identifier: AGPL-3.0-or-later
"""Commandes de secours (enroll-code, reset-admin, acces-lire) : lancées avec un délai court, parfois avant le service. Elles ne
chargent pas l'appli, ne créent et ne migrent aucune base ; la bannière ne demande le code qu'à un service en marche."""
import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from test_appliance import CODE, D, N, NOM, env, module  # noqa: F401

RACINE = CODE.parent
ESSAI = ("import runpy, sys; sys.argv = ['ctl', *sys.argv[1:]]\n"
         f"try: runpy.run_module('{D.module_ctl}', run_name='__main__')\n"
         f"finally: print('CHARGEE' if '{D.paquet}.{D.entree}' in sys.modules else 'SEULE')")


def nom_base() -> str:
    """Base du socle, nommée par la commande de l'appli ou par son module principal."""
    ctl = RACINE.joinpath(*D.module_ctl.split('.')).with_suffix('.py')
    for f in (ctl, CODE / 'main.py'):
        x = re.search(r'''base=.*?["'](\w+\.sqlite)["']''', f.read_text()) if f.is_file() else None
        if x:
            return x[1]
    if D.tables_reglages:                                 # base de l'appli elle-même, nommée par la déclaration
        return D.tables_reglages[0].split(':')[0]
    raise AssertionError('nom de la base introuvable')


def lancer(donnees, *a):
    e = {k: v for k, v in os.environ.items() if not k.startswith(N + '_')}
    e |= {D.var_donnees: str(donnees), 'PYTHONDONTWRITEBYTECODE': '1'}
    return subprocess.run([sys.executable, '-c', ESSAI, *a], cwd=RACINE, env=e, capture_output=True, text=True, timeout=60)


def test_commandes_de_secours_sans_charger_l_appli(tmp_path):
    p = lancer(tmp_path, 'enroll-code')
    assert p.returncode == 1 and 'SEULE' in p.stdout and 'has not started yet' in p.stderr, p.stderr
    assert list(tmp_path.iterdir()) == []
    base = tmp_path / nom_base()
    c = sqlite3.connect(base)
    c.execute('CREATE TABLE d_une_autre_version (x)')
    c.commit()
    c.close()
    codes = []
    for a in (['enroll-code'], ['reset-admin']):
        p = lancer(tmp_path, *a)
        assert p.returncode == 0 and 'SEULE' in p.stdout, p.stderr
        codes.append(re.search(r'[0-9A-F]{4}(-[0-9A-F]{4}){3}', p.stdout)[0])
    assert codes[0] != codes[1]
    c = sqlite3.connect(base)
    c.execute("INSERT INTO socle_comptes(utilisateur, hash, role, cree) VALUES('chef', 'x', 'admin', 1)")
    c.commit()
    c.close()
    p = lancer(tmp_path, 'enroll-code')
    assert p.returncode == 3, (p.stdout, p.stderr)                # un administrateur existe : ce n'est pas une panne
    p = lancer(tmp_path, 'acces-lire')
    assert p.returncode == 0 and 'SEULE' in p.stdout, p.stderr
    c = sqlite3.connect(base)
    tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'") if not r[0].startswith(('socle_', 'sqlite_'))}
    c.close()
    assert tables <= {'d_une_autre_version', 'audit'}, tables                 # aucune table de l'appli : rien n'a été migré
    assert {f.name.split('-')[0] for f in tmp_path.iterdir()} <= {base.name, 'secrets', 'config', 'securite'}


@pytest.mark.parametrize('etat, vu', [('active', True), ('activating', False), ('inactive', False)])
def test_banniere_ne_demande_le_code_qu_au_service_en_marche(env, monkeypatch, etat, vu):  # noqa: F811
    m, demandes = env[0], []
    monkeypatch.setattr(m, '_etat_service', lambda u: etat)
    monkeypatch.setattr(m, 'code_enrolement', lambda: demandes.append(1) or 'ABCD-EF01-2345-6789')
    m.banniere()
    a = json.loads(Path(m.ACCUEIL).read_text())
    assert (dict(a['fr']).get('Code de premier accès') == dict(a['en']).get('First access code') == 'ABCD-EF01-2345-6789') is vu and bool(demandes) is vu
    assert ('ABCD-EF01-2345-6789' in Path(m.ISSUE).read_text()) is vu


def test_accueil_de_la_console(env, monkeypatch, capfd):  # noqa: F811
    """Deux langues séparées, mêmes lignes, accents gardés, lu par root seul, rien dans le journal, limites du socle tenues."""
    m, notes = env[0], []
    monkeypatch.setattr(m, 'journal', lambda *a, **k: notes.append(a))
    monkeypatch.setattr(m, '_etat_service', lambda u: 'active')
    monkeypatch.setattr(m, 'code_enrolement', lambda: 'ABCD-EF01-2345-6789')
    monkeypatch.setattr(m, 'empreinte_certificat', lambda: ':'.join(['AB'] * 32))
    m.ecrire_json(m.ETAT, {'admin_user': f'{NOM}-admin', 'adresse': '192.0.2.30'})
    m.ecrire_json(m.ADMIN_INITIAL, {'mdp': 'mot-de-passe-genere'})
    m.ecrire_json(m.SETUP_REFUSE, {'fr': 'adresse déjà prise', 'en': 'address already used'})
    m.banniere()
    b = Path(m.ACCUEIL).read_bytes()
    a = json.loads(b)
    assert [x[0] for x in a['fr']][:5] == ['Compte', 'Code de premier accès', 'Mot de passe initial', 'Certificat (SHA-256)', 'Fichier de setup refusé']
    assert [x[0] for x in a['en']][:5] == ['Account', 'First access code', 'Initial password', 'Certificate (SHA-256)', 'Setup file rejected']
    assert a['fr'][4][1] == 'adresse déjà prise' and 'premier accès'.encode() in b
    assert len(a['fr']) == len(a['en']) <= 10
    assert all(len(x) == 2 and 0 < len(x[0]) <= 40 and 0 < len(x[1]) <= 300 for l in a.values() for x in l)
    for f in (m.ACCUEIL, m.ISSUE):
        assert os.stat(f).st_mode & 0o777 == 0o600, f
    assert not any(x in str(notes) + ''.join(capfd.readouterr()) for x in ('ABCD-EF01', 'mot-de-passe-genere'))
    assert os.listdir(os.path.dirname(m.ACCUEIL)).count('accueil.json') == 1 and not [f for f in os.listdir(os.path.dirname(m.ACCUEIL)) if f.startswith('.')]
    if D.banniere:                                          # machine sans adresse : aussi deux langues et autant de lignes
        x = D.banniere(None)
        assert len(x['fr']) == len(x['en'])
    os.unlink(m.ADMIN_INITIAL)
    os.unlink(m.SETUP_REFUSE)
    m.banniere()
    assert len(json.loads(Path(m.ACCUEIL).read_text())['fr']) == len(a['fr']) - 2


def test_nouveau_code_aussitot_a_l_ecran(env, monkeypatch, capsys):  # noqa: F811
    m, code = env[0], ['ABCD-EF01-2345-6789']

    def compte(cmd, *a, **k):
        if '--new' in cmd:
            code[0] = '1111-2222-3333-4444'
        return subprocess.CompletedProcess(cmd, 0, code[0], '')
    monkeypatch.setattr(m, 'en_compte', compte)
    monkeypatch.setattr(m, '_etat_service', lambda u: 'active')
    monkeypatch.setattr(m, 'sceller_acces_console', lambda *a: None)
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    os.makedirs(m.DONNEES_APP, exist_ok=True)
    m.banniere()
    assert 'ABCD-EF01-2345-6789' in Path(m.ACCUEIL).read_text()
    assert module('ctl').main(['enroll-code', '--new']) == 0
    t = Path(m.ACCUEIL).read_text()
    assert '1111-2222-3333-4444' in t and 'ABCD-EF01' not in t


def test_code_d_enrolement_garde_pendant_une_relance(env, monkeypatch):  # noqa: F811
    """Service relancé pendant l'enrôlement (changement de langue ou d'adresse) : le code reste à l'écran ; il part dès que le
    service dit qu'un administrateur existe, et ne revient pas."""
    m = env[0]
    etat, code = ['active'], ['ABCD-EF01-2345-6789']
    monkeypatch.setattr(m, '_etat_service', lambda u: etat[0])
    monkeypatch.setattr(m, 'code_enrolement', lambda: code[0])

    def affiche():
        m.banniere()
        return 'ABCD-EF01-2345-6789' in Path(m.ACCUEIL).read_text()
    assert affiche()
    etat[0] = 'activating'
    assert affiche()
    etat[0], code[0] = 'active', None                       # commande en échec : on ne sait pas
    assert affiche()
    code[0] = ''
    assert not affiche()
    etat[0] = 'inactive'
    assert not affiche()


def test_code_lu_par_le_code_de_retour(env, monkeypatch):  # noqa: F811
    m = env[0]
    os.makedirs(m.DONNEES_APP)
    rep = [0, 'ABCD-EF01-2345-6789']
    monkeypatch.setattr(m, 'en_compte', lambda *a, **k: subprocess.CompletedProcess([], rep[0], rep[1], ''))
    assert m.code_enrolement() == 'ABCD-EF01-2345-6789'
    rep[:] = [3, '']
    assert m.code_enrolement() == ''
    rep[:] = [1, '']
    assert m.code_enrolement() is None


def test_reglages_effaces_donnees_et_audit_gardes(tmp_path):
    """Réinitialisation des réglages : comptes, jetons, réglages du socle et tables de réglages déclarées vidés ; audit, données de
    l'appli et clé du coffre gardés ; une base ou une table absente n'est pas une erreur."""
    assert lancer(tmp_path, 'reglages-effacer', *D.tables_reglages).returncode == 0 and list(tmp_path.iterdir()) == []
    base = tmp_path / nom_base()
    assert lancer(tmp_path, 'enroll-code').returncode in (0, 1)
    c = sqlite3.connect(base)
    c.execute('CREATE TABLE IF NOT EXISTS donnee_de_l_appli (x)')
    c.execute('INSERT INTO donnee_de_l_appli VALUES(1)')
    c.commit()
    c.close()
    assert lancer(tmp_path, 'enroll-code').returncode == 0                                # tables du socle créées
    c = sqlite3.connect(base)
    c.execute("INSERT INTO socle_comptes(utilisateur, hash, role, cree) VALUES('chef', 'x', 'admin', 1)")
    c.execute("INSERT INTO socle_reglages(cle, valeur) VALUES('essai', '1')")
    audit = c.execute('SELECT count(*) FROM socle_audit').fetchone()[0]
    c.commit()
    c.close()
    for x in D.tables_reglages:
        f, t = x.split(':')
        c = sqlite3.connect(tmp_path / f)
        c.execute(f'CREATE TABLE IF NOT EXISTS {t} (cle)')
        colonnes = [r[1] for r in c.execute(f'PRAGMA table_info({t})')]
        c.execute(f"INSERT INTO {t}({', '.join(colonnes)}) VALUES({', '.join('1' * len(colonnes))})")
        c.commit()
        c.close()
    (tmp_path / 'secrets').mkdir(exist_ok=True)
    (tmp_path / 'secrets' / 'coffre-essai').write_bytes(b'cle')
    p = lancer(tmp_path, 'reglages-effacer', *D.tables_reglages)
    assert p.returncode == 0 and 'SEULE' in p.stdout, p.stderr
    c = sqlite3.connect(base)
    n = lambda t: c.execute(f'SELECT count(*) FROM {t}').fetchone()[0]                    # noqa: E731
    assert n('socle_comptes') == n('socle_reglages') == n('socle_jetons') == 0
    assert n('socle_audit') >= audit and n('donnee_de_l_appli') == 1
    c.close()
    for x in D.tables_reglages:
        f, t = x.split(':')
        c = sqlite3.connect(tmp_path / f)
        assert c.execute(f'SELECT count(*) FROM {t}').fetchone()[0] == 0, x
        c.close()
    assert (tmp_path / 'secrets' / 'coffre-essai').read_bytes() == b'cle'
    assert lancer(tmp_path, 'reglages-effacer', '../ailleurs.sqlite:x').returncode == 2


def test_reponse_de_la_commande(monkeypatch):
    """Code attendu lu sur la sortie d'erreur, jamais quand la commande a échoué ou rendu un contenu."""
    m = module('moteur')
    vus = []

    def rend(rc, out, err):
        monkeypatch.setattr(m, 'en_compte', lambda c, t, e, env, **k: vus.append(env) or subprocess.CompletedProcess(c, rc, out, err))
        p = m.reponse(['x'], env={'A': '1'})
        return p.returncode, p.stderr
    assert rend(0, '', 'déjà fait\nksocle-reponse 3\n') == (3, 'déjà fait') and vus == [{'A': '1', 'KSOCLE_REPONSE': '1'}]
    assert rend(0, b'', b'ksocle-reponse 69\n') == (69, b'')
    assert rend(3, '', 'déjà fait') == (3, 'déjà fait')                                   # commande d'une appli sans cette réponse
    assert rend(1, '', 'ksocle-reponse 3\n')[0] == 1 and rend(0, b'contenu', b'ksocle-reponse 69\n')[0] == 0
    assert rend(0, '', 'ksocle-reponse 3\nautre\n')[0] == 0 and rend(0, '', '')[0] == 0
