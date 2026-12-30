# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès de l'interface scellés sur le disque système (constat T-13) : la vraie appli, lancée comme son service, parle au
vrai moteur root (agent, socket) et au vrai socle (partitions dans un dossier). Attaques : disque de données modifié machine
éteinte. Puis les cas où un administrateur légitime ne doit pas perdre son accès. Détail des règles : ksocle
(tests/test_sceau_admin.py)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading

import pytest

from test_appliance import APPLIANCE, CODE, D, N, NOM, RACINE, app_conf, env, module, texte_unite, unite  # noqa: F401

SITE = CODE.parent
MDP, PIRATE = 'mot-de-passe-legitime', 'mot-de-passe-du-pirate'
H = {'X-Requested-With': NOM}
# Le service : une liste d'étapes (JSON sur l'entrée), les réponses sur la dernière ligne
SERVICE = r'''
import json, sys, shutil
from fastapi.testclient import TestClient
import importlib
main = importlib.import_module(sys.argv[2])
socle = main.socle
if socle.sauvegarde:
    socle.sauvegarde.quitter = lambda: None
c = TestClient(main.app, headers=json.loads(sys.argv[1]), base_url="https://testserver")
out = []
for e in json.load(sys.stdin):
    if e[0] == "base":
        out.append([str(socle.appli.base), socle.appli.compte_unique, socle.appli.page("appbackup")])
    elif e[0] == "garde":
        out.append(socle.garde and socle.garde.etat)
    elif e[0] == "ident":
        i = socle.acces.identifier({"authorization": "Bearer " + e[1]}, {})
        out.append(i and i[0] and i[0].role)
    elif e[0] == "reglage":
        out.append(socle.stock.reglage(e[1]))
    elif e[0] == "poser":
        socle.stock.poser(e[1], e[2])
        socle.garde and socle.garde.valider()
        out.append(None)
    elif e[0] == "sauver":
        out.append(str(socle.sauvegarde.creer("phrase-de-passe-longue", dossier=__import__("pathlib").Path(e[1]))[0]))
    elif e[0] == "restaurer":
        sv = socle.sauvegarde
        rid, f = sv.recevoir_debut()
        shutil.copy(e[1], f)
        rid = sv.recevoir_fin(rid, f, "x.kbak")["id"]
        sv.apercu(rid, "phrase-de-passe-longue")
        try:
            sv.appliquer(rid, socle.acces.connexion("chef", e[2], "", "1"), "")
            out.append("ok")
        except main.Refus as r:
            out.append(r.cle)
    else:
        if e[0] == "neuf":
            c.cookies.clear()
            e = e[1:]
        r = c.request(e[0], e[1], json=e[2] if len(e) > 2 else None)
        try:
            corps = r.json()
        except ValueError:
            corps = None
        out.append([r.status_code, corps])
print("\n" + json.dumps(out, default=str))
'''.replace('importlib.import_module(sys.argv[2])', f"importlib.import_module('{D.paquet}.{D.entree}')")


def connexion(u='chef', mdp=MDP):
    return ['neuf', 'POST', '/api/v1/auth/login', {'username': u, 'password': mdp}]


class Machine:
    def __init__(self, m, s, t):
        self.m, self.s, self.t, self.d = m, s, t, t / 'data'
        self.d.mkdir()
        self.foi = t / 'run' / 'conf' / 'sceaux' / 'acces'
        self.base = None
        m.UID = os.getuid()                       # appelant contrôlé par SO_PEERCRED : ce test est le service
        self.sock = str(t / 'moteur.sock')
        a = module('agent')
        self.srv = a.Serveur(self.sock, a.Gestionnaire)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def env(self, appliance=True):
        e = {'PATH': os.environ['PATH'], 'HOME': str(self.t), 'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1',
             'TMPDIR': str(self.t), 'PYTHONPATH': f'{SITE}:{CODE}/_vendor', self.m.D.var_donnees: str(self.d)}
        if appliance:
            e |= {f'{N}_APPLIANCE': '1', f'{N}_SCEAU_SOCK': self.sock, f'{N}_CLE_SESSION': str(self.t / 'session.key')}
        return e

    def service(self, *etapes, appliance=True):
        """Un démarrage de la machine : /run vide, puis le service."""
        (self.t / 'session.key').unlink(missing_ok=True)
        p = subprocess.run([sys.executable, '-c', SERVICE, json.dumps(H)], input=json.dumps([['base'], *etapes]), text=True,
                           capture_output=True, env=self.env(appliance), cwd=self.t, timeout=100)
        assert p.returncode == 0, p.stderr[-3000:]
        # profil léger : ni autre compte, ni jeton (unique) ; sauvegarde propre à l'appli, essayée chez elle (kbak faux)
        (self.base, self.unique, self.kbak), *r = json.loads(p.stdout.strip().split('\n')[-1])
        return r

    def sql(self, *o):
        c = sqlite3.connect(self.base, isolation_level=None)
        c.execute(*o)
        c.close()

    def copie(self):
        return json.loads(self.foi.read_bytes())

    def alerte(self, code='acces-modifies'):
        return self.m.alertes().get(code)


@pytest.fixture
def machine(env):  # noqa: F811
    x = Machine(*env)
    x.service(['garde'])
    code = (x.d / 'secrets' / 'enroll-code').read_text()
    (st, r), = x.service(['POST', '/api/v1/setup/start', {'code': code}])
    assert st == 200, r
    # l'assistant garde sa session en mémoire : compte créé dans le même démarrage
    script = SERVICE.replace('for e in json.load(sys.stdin):', '''s = c.post("/api/v1/setup/start", json={"code": sys.argv[2]}).json()["session"]
r = c.post("/api/v1/setup/account", json={"session": s, "username": "chef", "password": sys.argv[3], "totp": False})
assert r.status_code == 200, r.text
for e in json.load(sys.stdin):''')
    p = subprocess.run([sys.executable, '-c', script, json.dumps(H), code, MDP], text=True, capture_output=True,
                       input=json.dumps([connexion()] + ([] if x.unique else [
                           ['POST', '/api/v1/access/local', {'username': 'lecteur', 'reauth_password': MDP, 'password': MDP + '2', 'role': 'reader'}],
                           ['POST', '/api/v1/access/tokens', {'reauth_password': MDP, 'name': 'sonde', 'role': 'reader', 'days': 30}]])),
                       env=x.env(), cwd=x.t, timeout=100)
    assert p.returncode == 0, p.stderr[-3000:]
    r = json.loads(p.stdout.strip().split('\n')[-1])
    assert {y[0] for y in r} == {200}, r
    x.jeton = 'aucun' if x.unique else r[2][1]['valeur']
    x.autres = set() if x.unique else {'lecteur'}
    for c in x.m.alertes():
        x.m.alerte(c, 'ok', '')
    yield x
    x.srv.shutdown()
    x.srv.server_close()


def _hash(x):
    """Empreinte d'un mot de passe connu du pirate, calculée par ksocle lui-même."""
    p = subprocess.run([sys.executable, '-c', 'import sys; from ksocle.admin.acces import hacher; print(hacher(sys.argv[1]))',
                        PIRATE], env=x.env(), capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    return p.stdout.strip()


# ============================================================================================== attaques
def test_attaques_machine_eteinte(machine):
    """Mot de passe, compte administrateur ajouté, rôle élevé, jeton ajouté, SSO et AD qui donnent le rôle admin : un seul
    démarrage, tout revient et l'administrateur entre."""
    x, h, jeton = machine, _hash(machine), 'x' * 48
    x.sql("UPDATE socle_comptes SET hash=? WHERE utilisateur='chef'", (h,))
    x.sql("INSERT INTO socle_comptes(utilisateur, hash, role, cree) VALUES('intrus', ?, 'admin', 1)", (h,))
    x.sql("UPDATE socle_comptes SET role='admin' WHERE utilisateur='lecteur'")
    x.sql("UPDATE socle_jetons SET role='admin'")
    x.sql("INSERT INTO socle_jetons(id, nom, role, empreinte, cree, cree_par) VALUES('zz', 'z', 'admin', ?, 1, 'chef')",
          (hashlib.sha256(jeton.encode()).hexdigest(),))
    for k in ('oidc', 'ad'):
        x.sql('INSERT OR REPLACE INTO socle_reglages(cle, valeur) VALUES(?, ?)',
              (k, json.dumps({'actif': True, 'groupes_admin': ['tous']})))
    r = x.service(connexion(mdp=PIRATE), connexion('intrus', PIRATE), connexion('lecteur', MDP + '2'), connexion(),
                  ['ident', jeton], ['ident', x.jeton], ['reglage', 'oidc'], ['reglage', 'ad'], ['garde'])
    assert [r[0][0], r[1][0], r[3][0]] == [401, 401, 200]
    assert r[2][0] == 401 if x.unique else r[2][1]['role'] == 'reader'
    assert r[4:] == [None, None if x.unique else 'reader', None, None, 'prete']
    a = x.alerte()
    assert a and a['niveau'] == 'danger' and 'intrus' in a['message'] and a['message_en'] and a['titre'] != a['titre_en']


def test_double_authentification_retiree(machine):
    x = machine
    x.sql("UPDATE socle_comptes SET totp_secret='JBSWY3DPEHPK3PXP', totp_etat='on' WHERE utilisateur='chef'")
    x.foi.unlink()                                # accès repris une fois : le TOTP est celui de l'administrateur
    assert x.service(connexion())[0][1]['etape'] == 'totp'
    x.sql("UPDATE socle_comptes SET totp_secret=NULL, totp_etat='off' WHERE utilisateur='chef'")
    assert x.service(connexion())[0][1]['etape'] == 'totp' and x.alerte()


def test_administrateur_efface_et_code_pose(machine):
    x = machine
    x.sql('DELETE FROM socle_comptes')
    (x.d / 'secrets' / 'enroll-code').write_text('AAAA-BBBB-CCCC-DDDD')
    r = x.service(['POST', '/api/v1/setup/start', {'code': 'AAAA-BBBB-CCCC-DDDD'}], connexion())
    assert r[0][0] == 409 and r[1][0] == 200


def test_restauration_posee_machine_eteinte(machine):
    x = machine
    if not x.kbak:
        pytest.skip('sauvegarde propre à l\'appli : essayée dans ses tests')
    x.sql('PRAGMA wal_checkpoint(TRUNCATE)')
    r = x.d / 'appbackup' / 'restauration'
    rel = os.path.relpath(x.base, x.d)
    src = r / ('a' * 16) / 'data' / 'files' / rel
    src.parent.mkdir(parents=True)
    shutil.copy(x.base, src)
    c = sqlite3.connect(src)
    c.execute("INSERT INTO socle_comptes(utilisateur, hash, role, cree) VALUES('intrus', ?, 'admin', 1)", (_hash(x),))
    c.commit()
    c.close()
    (r / ('a' * 16) / 'manifest.json').write_text(json.dumps({'files': [{'path': f'data/files/{rel}'}]}))
    (r / 'EN-ATTENTE').write_text(json.dumps({'id': 'a' * 16}))
    s = x.service(connexion('intrus', PIRATE), connexion())
    assert not (r / 'EN-ATTENTE').exists() and [s[0][0], s[1][0]] == [401, 200]


def test_declencheur_pose_sur_la_base(machine):
    """Déclencheur du pirate retiré avant toute écriture ; ceux de l'appli recréés."""
    x = machine

    def noms():
        c = sqlite3.connect(x.base)
        try:
            return {n for n, in c.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        finally:
            c.close()
    avant = noms()
    x.sql("CREATE TRIGGER pirate AFTER INSERT ON socle_audit BEGIN UPDATE socle_comptes SET role='admin'; END")
    r = x.service(connexion(), connexion('lecteur', MDP + '2'))
    assert r[0][0] == 200 and (x.unique or r[1][1]['role'] == 'reader') and noms() == avant


# ============================================================================================== jamais enfermé dehors
def test_changement_normal_garde(machine):
    x, n = machine, MDP + '-neuf'
    r = x.service(connexion(), ['POST', '/api/v1/me/password', {'current': MDP, 'password': n, 'confirmation': n}],
                  connexion(mdp=n), ['POST', '/api/v1/access/local', {'username': 'second', 'reauth_password': n, 'password': MDP, 'role': 'admin'}])
    assert [y[0] for y in r[:3]] == [200] * 3 and (r[3][0] == 200) is not x.unique, r
    r = x.service(connexion(mdp=n), connexion('second'))
    assert r[0][0] == 200 and (r[1][0] == 401 if x.unique else r[1][1]['role'] == 'admin') and not x.alerte()


def test_sauvegarde_restauree(machine):
    x, n = machine, MDP + '-neuf'
    if not x.kbak:
        pytest.skip('sauvegarde propre à l\'appli : essayée dans ses tests')
    f, _, r = x.service(['sauver', str(x.t / 'nas')], connexion(),
                        ['POST', '/api/v1/me/password', {'current': MDP, 'password': n, 'confirmation': n}])
    assert r[0] == 200
    assert x.service(['restaurer', f, n]) == ['ok']
    r = x.service(connexion(), connexion(mdp=n))
    assert [r[0][0], r[1][0]] == [200, 401] and not x.alerte()


def test_meme_disque_de_donnees_sur_une_vm_neuve(machine):
    x = machine
    x.foi.unlink()
    assert x.service(connexion())[0][0] == 200
    assert x.alerte('acces-adoptes') and set(x.copie()['acces']['comptes']) == {'chef'} | x.autres


def test_retour_a_une_image_qui_ne_scelle_pas(machine, monkeypatch):
    x, n = machine, MDP + '-neuf'
    r = x.service(connexion(), ['POST', '/api/v1/me/password', {'current': MDP, 'password': n, 'confirmation': n}],
                  appliance=False)
    assert r[1][0] == 200
    x.foi.unlink()                                # ce que fait le socle quand app.conf ne déclare plus « acces »
    assert x.service(connexion(mdp=n))[0][0] == 200


@pytest.mark.parametrize('geste', ['reset-admin', 'enroll-code'])
def test_gestes_de_la_console(machine, monkeypatch, geste):
    """Commande de l'appli sous le compte du service, copie scellée par root ; un compte glissé dans la base n'y entre pas."""
    x, m = machine, machine.m
    x.sql("INSERT INTO socle_comptes(utilisateur, hash, role, cree) VALUES('intrus', ?, 'operator', 1)", (_hash(x),))

    def en_compte(cmd, timeout=60, entree=None, env=None, **k):
        assert f'{N}_SCEAU_SOCK' not in env
        return subprocess.run([sys.executable, *cmd[cmd.index('-m'):]], env=x.env(False), cwd=x.t, capture_output=True,
                              text=True, timeout=100)
    monkeypatch.setattr(m, 'en_compte', en_compte)
    monkeypatch.setattr(m, 'actif', lambda: True)
    monkeypatch.setattr(m, 'banniere', lambda: None)
    _, code = m.reset_admin()
    assert code and set(x.copie()['acces']['comptes']) == x.autres
    if geste == 'enroll-code':
        ctl = module('ctl')
        monkeypatch.setattr(ctl.os, 'geteuid', lambda: 0)
        monkeypatch.setattr(sys, 'argv', [f'{NOM}-ctl', 'enroll-code', '--new'])
        ctl.main()
        code = (x.d / 'secrets' / 'enroll-code').read_text()
    r = x.service(connexion('intrus', PIRATE), connexion(), ['POST', '/api/v1/setup/start', {'code': code}])
    assert [y[0] for y in r] == [401, 401, 200]


def test_moteur_absent_connexions_refusees_page_servie(machine):
    x = machine
    x.srv.shutdown()
    x.srv.server_close()
    r = x.service(connexion(), ['GET', '/'], ['garde'])
    assert r[0][0] == 503 and r[1][0] == 200 and r[2] == 'attente'


def test_hors_appliance_rien_ne_change(env):  # noqa: F811
    x = Machine(*env)
    try:
        assert x.service(['garde'], appliance=False) == [None]
        assert (x.d / 'secrets' / 'session.key').exists() and not x.foi.exists()
        assert not any('SCEAU_SOCK' in p.read_text(errors='replace') for p in RACINE.glob('*compose*.y*ml'))
        assert not any('SCEAU_SOCK' in p.read_text(errors='replace') for p in RACINE.glob('Dockerfile*'))
    finally:
        x.srv.shutdown()
        x.srv.server_close()


def test_branchement_de_l_appliance():
    assert 'acces' in app_conf()['SOCLE_SCEAUX'].split()
    t = texte_unite(f'{NOM}.service')
    assert f'{N}_SCEAU_SOCK=/run/{NOM}-socle/socle.sock' in t
    assert f'{N}_CLE_SESSION=/run/{NOM}/session.key' in t
    assert NOM in unite(f'{NOM}.service')['Service'].get('RuntimeDirectory', '').split()
