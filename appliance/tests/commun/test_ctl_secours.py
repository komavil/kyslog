# SPDX-License-Identifier: AGPL-3.0-or-later
"""Commandes de secours (enroll-code, reset-admin, acces-lire) : lancées avec un délai court, parfois avant le service. Elles ne
chargent pas l'appli, ne créent et ne migrent aucune base ; la bannière ne demande le code qu'à un service en marche."""
import os
import re
import sqlite3
import subprocess
import sys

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
    with open(m.ISSUE) as f:
        t = f.read()
    assert ('ABCD-EF01-2345-6789' in t) is vu and bool(demandes) is vu
    assert f'{NOM}-ops' not in t and 'Acces systeme' in t and 'System access' in t and f'{NOM}-ctl reset-admin' in t


def test_code_d_enrolement_garde_pendant_une_relance(env, monkeypatch):  # noqa: F811
    """Service relancé pendant l'enrôlement (changement de langue ou d'adresse) : le code reste à l'écran ; il part dès que le
    service dit qu'un administrateur existe, et ne revient pas."""
    m = env[0]
    etat, code = ['active'], ['ABCD-EF01-2345-6789']
    monkeypatch.setattr(m, '_etat_service', lambda u: etat[0])
    monkeypatch.setattr(m, 'code_enrolement', lambda: code[0])

    def affiche():
        m.banniere()
        return 'ABCD-EF01-2345-6789' in open(m.ISSUE).read()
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
