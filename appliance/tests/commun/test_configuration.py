# SPDX-License-Identifier: AGPL-3.0-or-later
"""Règles de la configuration signée (ksocle.appliance.cycle) contre le vrai socle : un démarrage n'enregistre rien, sauf la
première mise en service ; chaque changement fait par une personne enregistre lui-même ; ce qui est en service se relit à
l'identique ; destination de sauvegarde, coupure et copie du moteur."""
from __future__ import annotations

import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from test_acces_scelles import SITE
from test_appliance import APPLIANCE, CODE, D, IDENTITE, N, NOM, RACINE, SYSTEMD, VENDOR, env, json_seul, module, signer, texte_unite  # noqa: F401

CONF = {'machine': f'{NOM}-01a', 'utilisateur': 'adm', 'secret': 'un-mot-de-passe-long'}
FIXE = {**IDENTITE, 'interfaces': [{'carte': 'ens192', 'vlan': 0, 'mode': 'statique', 'adresse': '192.0.2.20/24'}],
        'passerelle': '192.0.2.254', 'dns': ['192.0.2.53', '192.0.2.54']}


@pytest.fixture
def machine_neuve(env, monkeypatch):  # noqa: F811
    """(moteur, socle, demarrer(propriétés)) : premier.main sur une machine simulée, disque de données monté."""
    m, s, t = env
    p = module('premier')
    ovf = {}
    monkeypatch.setattr(p, 'proprietes', lambda: dict(ovf))
    monkeypatch.setattr(m, 'fichier_setup', lambda: None)
    monkeypatch.setattr(p, 'dossiers', lambda: None)
    monkeypatch.setattr(m, 'certificat', lambda noms: False)
    monkeypatch.setattr(p.subprocess, 'run', lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 0, '', ''))
    monkeypatch.setattr(p.os, 'chown', lambda *a: None)
    monkeypatch.setattr(p.os, 'lchown', lambda *a: None)
    monkeypatch.setattr(m, 'adresse_courante', lambda d, delai=0: '192.0.2.20')

    def demarrer(**props):
        ovf.clear()
        ovf.update({f'{NOM}.{k}': v for k, v in props.items()})
        module('cycle').demarrage()
        assert p.main() == 0
        return module('cycle').signee()
    return m, s, demarrer


def confirme(m, s):
    m.confirmation_definir('un-mot-de-passe-long', 'test')
    s.VERIFICATEUR = m.verificateur
    return {'confirmation': dict(CONF), 'auteur': 'adm'}


# ============================================================================================== adresse annoncée
IP_ADDR = """2: ens192    inet 192.0.2.60/24 brd 192.0.2.255 scope global ens192\\       valid_lft forever preferred_lft forever
3: ens224    inet 198.51.100.9/24 metric 1024 brd 198.51.100.255 scope global dynamic ens224\\       valid_lft 7000sec preferred_lft 7000sec
2: ens192    inet 192.0.2.20/24 metric 1024 brd 192.0.2.255 scope global dynamic ens192\\       valid_lft 7000sec preferred_lft 7000sec
4: ens192.30@ens192    inet 203.0.113.7/24 metric 1024 brd 203.0.113.255 scope global dynamic ens192.30\\       valid_lft 9sec preferred_lft 9sec
"""


@pytest.mark.parametrize('interfaces, vu, attendu', [
    ([{'carte': 'ens192', 'vlan': 0, 'mode': 'dhcp', 'adresse': ''}], IP_ADDR, '192.0.2.20'),          # pas l'adresse posée par l'appli
    ([{'carte': 'ens192', 'vlan': 30, 'mode': 'dhcp', 'adresse': ''}], IP_ADDR, '203.0.113.7'),
    ([{'carte': 'absente', 'vlan': 0, 'mode': 'dhcp', 'adresse': ''}], IP_ADDR, '198.51.100.9'),
    ([{'carte': 'ens192', 'vlan': 0, 'mode': 'dhcp', 'adresse': ''}], IP_ADDR.splitlines()[0], '192.0.2.60'),    # bail sans fin
    ([{'carte': 'ens192', 'vlan': 0, 'mode': 'dhcp', 'adresse': ''}], '', None),
    (FIXE['interfaces'], IP_ADDR.replace('192.0.2.20', '192.0.2.99'), '192.0.2.20')])
def test_adresse_annoncee(env, monkeypatch, interfaces, vu, attendu):  # noqa: F811
    m, _, _ = env
    monkeypatch.setattr(m.FORMAT, 'identite', lambda d: {'interfaces': interfaces})
    monkeypatch.setattr(m, '_run', lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 0, vu, ''))
    assert m.adresse_courante({}, 0) == attendu


# ============================================================================================== démarrages
@json_seul
def test_premiere_mise_en_service_puis_plus_rien(machine_neuve):
    m, s, demarrer = machine_neuve
    e = demarrer(hostname='srv-01a.exemple.lan', ip='192.0.2.20/24', gateway='192.0.2.254')
    assert (e.etat, e.n, e.config['identite']['hostname']) == ('valable', 1, 'srv-01a')
    assert s.config_liste()[0]['motif'] == 'première mise en service'
    for h in ('srv-01a.exemple.lan', 'renommee-dans-l-hyperviseur'):
        assert demarrer(hostname=h).n == 1
    assert len(s.config_liste()) == 1 and module('cycle').courante()['identite']['hostname'] == 'srv-01a'
    assert 'socle-proprietes-ignorees' in m.alertes()


@json_seul
def test_configuration_illisible_n_est_pas_un_premier_demarrage(machine_neuve):
    """Signatures fausses : ni version neuve, ni réglages de déploiement repris ; la dernière copie appliquée reste."""
    m, s, demarrer = machine_neuve
    demarrer(hostname='srv-01a')
    g = Path(s.CONF) / 'gen' / '1.yaml'
    g.write_text(g.read_text().replace('srv-01a', 'pirate'))
    e = demarrer(hostname='autre-nom')
    assert (e.etat, e.premiere, e.n) == ('illisible', False, None)
    assert [v['n'] for v in s.config_liste()] == [1] and ('socle-config-refusee', 'danger') in s.alertes_vues
    assert module('cycle').courante()['identite']['hostname'] == 'srv-01a'
    with pytest.raises(m.Refus):
        module('cycle').premiere(m.FORMAT.defaut(), 'x')


@json_seul
def test_cle_perdue_n_est_pas_un_disque_neuf(machine_neuve):
    """Clé de signature absente : première mise en service seulement si le disque de données est vraiment neuf."""
    m, s, demarrer = machine_neuve
    demarrer(hostname='srv-01a')
    os.unlink(s.CLE_CONFIG)
    e = demarrer(hostname='autre-nom')
    assert (e.etat, e.premiere) == ('illisible', False) and len(s.config_liste()) == 1
    os.unlink(m.ETAT)                                    # disque de données remplacé par un neuf
    assert module('cycle').signee().premiere is True
    e = demarrer(hostname='autre-nom')
    assert e.etat == 'valable' and e.config['identite']['hostname'] == 'autre-nom'


@json_seul
def test_version_signee_que_le_format_refuse(env):  # noqa: F811
    """Signature bonne, contenu refusé par l'appli (version plus récente) : la version précédente est prise."""
    m, s, t = env
    signer(m, {'identite': IDENTITE})
    f = t / 'autre.json'
    f.write_text(json.dumps({'format': 'autre-config', 'version': 9}))
    assert s.config_enregistrer(str(f), 'x', 'x')['n'] == 2
    e = module('cycle').signee()
    assert (e.etat, e.n, e.refusees) == ('valable', 1, [2]) and 'version 2' in e.raison
    rep = module('cycle').demarrage()
    assert rep['n'] == 1 and ('socle-config-invalide', 'danger') in s.alertes_vues and len(s.config_liste()) == 2


# ============================================================================================== ce qui est en service
IDENTITES = [
    IDENTITE, FIXE,
    {**IDENTITE, 'domaine': '', 'ntp': [], 'fuseau': 'UTC'},
    {**FIXE, 'ntp': ['ntp1.exemple.lan', '192.0.2.123'], 'interfaces': [
        {'carte': 'ens224', 'vlan': 0, 'mode': 'dhcp', 'adresse': ''}, *FIXE['interfaces'],
        {'carte': 'ens192', 'vlan': 30, 'mode': 'statique', 'adresse': '198.51.100.20/24'}]},
    {**FIXE, 'interfaces': [{'carte': 'ens192', 'vlan': 40, 'mode': 'statique', 'adresse': '192.0.2.20/24'}]},
    {**FIXE, 'interfaces': [{'carte': 'ens192', 'vlan': 0, 'mode': 'aucune', 'adresse': ''},
                            {'carte': 'ens192', 'vlan': 40, 'mode': 'statique', 'adresse': '192.0.2.20/24'}]},
    {**FIXE, 'passerelle': '', 'dns': []},
]


@json_seul
@pytest.mark.parametrize('ident', IDENTITES)
@pytest.mark.parametrize('syslog, langue', [('', 'fr'), ('journal.exemple.lan', 'en'), ('192.0.2.50:1514', 'fr')])
def test_reglages_en_service_identiques_a_l_octet(env, ident, syslog, langue):  # noqa: F811
    m, s, t = env
    c = module('cycle')
    d = m.FORMAT.valider({'identite': ident, 'syslog': syslog, 'langue': langue})
    r = c.changer(d, 'essai', 'adm')
    assert r['n'] == 1 and c.reelle().encode() == s.config_lire(1) and c.ecart() == []
    # redémarrage : /etc et /run refaits depuis la version signée
    shutil.rmtree(t / 'etc')
    os.unlink(m.ENV_APP)
    (t / 'etc').mkdir()
    c.demarrage()
    m.ecrire_services(c.courante())
    assert c.reelle().encode() == s.config_lire(1) and len(s.config_liste()) == 1


@json_seul
def test_syslog_une_seule_ecriture(env):  # noqa: F811
    m = env[0]
    assert m.FORMAT.valider({'syslog': 'journal.exemple.lan:514'})['syslog'] == 'journal.exemple.lan'
    assert m.FORMAT.valider({'syslog': '192.0.2.1:0601'})['syslog'] == '192.0.2.1:601'
    for x in ('a:0', 'a:70000', 'a b', 'a"b', 'a:', '-;'):
        with pytest.raises(ValueError):
            m.FORMAT.valider({'syslog': x})


@json_seul
def test_reelle_n_a_pas_besoin_du_service_et_ne_ment_jamais(env, capsys, monkeypatch):  # noqa: F811
    """Appelée à l'arrêt, service planté : aucun processus lancé. Un réglage illisible = un échec, jamais un texte partiel."""
    m, s, t = env
    c, ctl = module('cycle'), module('ctl')
    c.changer(m.FORMAT.valider({'identite': FIXE, 'syslog': 'journal.exemple.lan'}), 'x', 'adm')
    monkeypatch.setattr(m, '_run', lambda *a, **k: pytest.fail('processus lancé'))
    monkeypatch.setattr(m, 'en_compte', lambda *a, **k: pytest.fail('service appelé'))
    assert ctl.reelle() == 0 and capsys.readouterr().out.encode() == s.config_lire(1)
    for f in (m.RSYSLOG_CONF, m.ENV_APP):
        avant = open(f).read()
        Path(f).write_text('abîmé\n')
        assert ctl.reelle() != 0
        r = capsys.readouterr()
        assert r.out == '' and 'illisible' in r.err
        Path(f).write_text(avant)


# ============================================================================================== changements d'une personne
@json_seul
def test_chaque_changement_enregistre_et_applique(env):  # noqa: F811
    m, s, _ = env
    c, ok = module('cycle'), confirme(*env[:2])
    c.changer(m.FORMAT.valider({'identite': IDENTITE}), 'première', 'adm')
    r = m.op('config_ecrire', modif={'syslog': 'journal.exemple.lan', 'identite': {'hostname': f'{NOM}-02b'}}, **ok)
    assert r['n'] == 2 and c.ecart() == []
    ok['confirmation']['machine'] = f'{NOM}-01a'
    r = m.op('config_retour', n=1, **ok)
    assert (r['n'], r['depuis']) == (3, 1) and c.ecart() == [] and c.reelle().encode() == s.config_lire(1)
    assert [v['auteur'] for v in s.config_liste()[:2]] == ['adm', 'adm']


@json_seul
def test_revenir_a_la_version_courante_corrige_un_ecart(env):  # noqa: F811
    """Rien à enregistrer, mais un réglage changé à la main : la version signée est appliquée quand même."""
    m, s, t = env
    c, ok = module('cycle'), confirme(*env[:2])
    c.changer(m.FORMAT.valider({'identite': FIXE}), 'x', 'adm')
    assert m.op('config_retour', n=1, **ok) == {'depuis': 1, 'n': 1, 'inchange': True}
    f = next((t / 'etc/systemd/network').glob('*ens192.network'))
    f.write_text(f.read_text().replace('192.0.2.20/24', '192.0.2.99/24'))
    assert [x['cle'] for x in c.ecart()] == ['identite.interfaces']
    r = m.op('config_retour', n=1, **ok)
    assert r['n'] == 1 and c.ecart() == [] and len(s.config_liste()) == 1


@json_seul
def test_application_en_echec_dite_avec_le_numero(env, monkeypatch):  # noqa: F811
    m, s, _ = env

    def panne(d):
        raise RuntimeError('réseau : carte occupée')
    monkeypatch.setattr(type(m.FORMAT), 'appliquer', lambda self, d: panne(d))
    with pytest.raises(m.Refus, match='version 1.*carte occupée'):
        module('cycle').changer(m.FORMAT.valider({'identite': IDENTITE}), 'x', 'adm')
    assert len(s.config_liste()) == 1


@json_seul
def test_garder_ou_remettre(env, monkeypatch):  # noqa: F811
    """Écart constaté par le socle : la personne garde (nouvelle version) ou remet (version signée réappliquée)."""
    m, s, t = env
    c, ctl, ok = module('cycle'), module('ctl'), confirme(*env[:2])
    if not hasattr(s, 'config_garder'):
        pytest.skip('copie du socle sans comparaison')
    monkeypatch.setattr(s, 'config_reelle', lambda *a, **k: c.reelle().encode())
    monkeypatch.setattr(s, '_appliquer_version', lambda n, *a: c.appliquer_fichier(f'{s.CONF}/gen/{n}.yaml') and {'resultat': 'appliquée'})
    monkeypatch.setattr(ctl.os, 'geteuid', lambda: 0)
    c.changer(m.FORMAT.valider({'identite': FIXE}), 'x', 'adm')

    def derive(nom):
        (t / 'etc' / 'hostname').write_text(nom + '\n')
        (t / 'etc' / 'hosts').write_text(f'127.0.0.1 localhost\n127.0.1.1 {nom} {nom}.exemple.lan\n')
        s.config_ecarts_signaler(1, s.ecarts_config(s.config_lire(1), c.reelle().encode()))
        return m.op('etat')['config']['ecart']
    e = derive('change-a-la-main')
    assert e['nombre'] == 1 and (e['ecarts'][0]['avant'], e['ecarts'][0]['apres']) == (f'{NOM}-01a', 'change-a-la-main')
    for a in ('config_garder', 'config_remettre'):
        with pytest.raises(s.SocleErreur):
            m.op(a)                                      # sans confirmation : refusé
    assert m.op('config_remettre', **ok)['n'] == 1 and c.ecart() == [] and m.op('etat')['config']['ecart'] is None
    derive('change-a-la-main')
    assert m.op('config_garder', **ok)['n'] == 2 and c.ecart() == []
    assert c.courante()['identite']['hostname'] == 'change-a-la-main'


# ============================================================================================== destination de sauvegarde
@pytest.fixture
def destination(env, monkeypatch):  # noqa: F811
    """Crochet SOCLE_CONFIG_DESTINATION joué jusqu'à la vraie commande de l'appli, sans systemd-run."""
    m, _, t = env
    d = t / 'donnees-appli'
    d.mkdir()
    monkeypatch.setattr(m, 'DONNEES_APP', str(d))
    e = {'PATH': os.environ['PATH'], 'HOME': str(t), 'PYTHONPATH': f'{SITE}:{VENDOR}', D.var_donnees: str(d),
         'PYTHONDONTWRITEBYTECODE': '1'}
    appels = []

    def en_compte(cmd, timeout=60, entree=None, env=None, reseau=False, brut=False):
        appels.append([cmd, reseau, brut])
        demande = {k: v for k, v in (env or {}).items() if k == 'KSOCLE_REPONSE'}
        p = subprocess.run([sys.executable, *cmd[cmd.index('-m'):]], env=e | demande, cwd=t, input=entree, capture_output=True, timeout=60)
        appels[-1].append(p.returncode)
        return p
    monkeypatch.setattr(m, 'en_compte', en_compte)
    return module('ctl'), d, e, appels, t


def test_destination_non_reglee(destination, capsys):
    ctl, d, e, appels, t = destination
    assert ctl.destination(['lister']) == 69                                 # base pas encore créée
    assert list(d.iterdir()) == []
    p = subprocess.run([sys.executable, '-c', f'import {D.paquet}.{D.entree}'], env=e, cwd=t, capture_output=True, text=True, timeout=100)
    assert p.returncode == 0, p.stderr[-2000:]
    assert ctl.destination(['lister']) == 69                                 # destination locale : la copie resterait ici
    assert appels[-1][1] and appels[-1][2]
    assert [a[3] for a in appels] == [0] * len(appels)                       # réponses normales : aucune unité en échec au journal


def test_destination_reglages_abimes(destination, capsys):
    """Base abîmée : 65, que le socle distingue d'une destination injoignable (1)."""
    ctl, d, e, _, t = destination
    p = subprocess.run([sys.executable, '-c', f'import {D.paquet}.{D.entree}'], env=e, cwd=t, capture_output=True, text=True, timeout=100)
    assert p.returncode == 0, p.stderr[-2000:]
    bases = [f for f in d.rglob('*') if f.is_file() and f.read_bytes()[:15] == b'SQLite format 3']
    for f in bases:
        for s in ('-wal', '-shm'):
            Path(f'{f}{s}').unlink(missing_ok=True)
        f.write_bytes(b'pas une base' * 900)
    (d / 'appbackup.json').write_text('{"destination": ')                    # appli qui garde ces réglages dans un fichier
    capsys.readouterr()
    # aucune base créée à l'import : l'appli n'a « pas encore démarré »
    assert ctl.destination(['lister']) == (65 if bases else 69), capsys.readouterr().err


def test_destination_noms_et_tailles(destination, monkeypatch, capsys):
    ctl, d, e, appels, t = destination
    m = module('moteur')
    f = t / 'export.kconf'
    f.write_bytes(b'\x00\xffchiffre')
    for a in ([], ['lister', 'x'], ['envoyer', str(f)], ['envoyer', str(f), '../x.kconf'], ['envoyer', str(f), 'x.kbak'],
              ['supprimer', 'a/b.kconf'], ['recuperer', 'x.kconf', str(t / 'r'), 'beaucoup'], ['effacer', 'x.kconf']):
        assert ctl.destination(a) == 2, a
    assert appels == []
    lien = t / 'lien.kconf'
    lien.symlink_to(f)
    assert ctl.destination(['envoyer', str(lien), 'x.kconf']) == 1 and appels == []
    rep = [0, b'a.kconf\n../b.kconf\nc.kbak\n\x1b[2Jd.kconf\n', b'']
    monkeypatch.setattr(m, 'en_compte', lambda *a, **k: subprocess.CompletedProcess(a[0], *rep))
    capsys.readouterr()
    assert ctl.destination(['lister']) == 0 and capsys.readouterr().out == 'a.kconf\n'
    r = t / 'recu'
    rep[1] = b'\x00\xffchiffre'
    assert ctl.destination(['recuperer', 'a.kconf', str(r), '100']) == 0 and r.read_bytes() == rep[1]
    assert ctl.destination(['recuperer', 'a.kconf', str(t / 'r2'), '3']) == 1 and not (t / 'r2').exists()
    rep[:] = [1, b'', 'connexion refusée\x1b[2J'.encode()]
    assert ctl.destination(['lister']) == 1 and '\x1b' not in capsys.readouterr().err
    rep[0] = 65
    assert ctl.destination(['lister']) == 65                                 # réglages illisibles : dit tel quel au socle


# ============================================================================================== coupure, unités, copie du moteur
def test_coupure_meme_reglage_des_deux_cotes(env):  # noqa: F811
    m, _, _ = env
    e = m.coupure_env()
    assert e[f'{N}_COUPURE_RACINE'].endswith(f'{NOM}-coupure')
    garder = e[f'{N}_COUPURE_GARDER'].split(',')
    assert garder[0] == D.sante and garder[1:] == list(D.coupure_garder)
    # port de l'interface fermé, sauf si une machine doit encore y joindre l'appli
    assert e[f'{N}_COUPURE_PORTS'] == ('' if D.coupure_garder else str(D.port_https))


def boucles_lancees() -> set[str]:
    """Boucles de ksocle.admin lancées et relancées par l'appli : relancee(socle.maj.boucle), ou relancee(b.boucle) for b in (…)."""
    src = '\n'.join(p.read_text(encoding='utf-8') for p in CODE.rglob('*.py') if '_vendor' not in p.parts)
    out = set(re.findall(r'\brelancee\((?:\w+\.)*(\w+)\.boucle\)', src))
    for m in re.finditer(r'\brelancee\((\w+)(\.boucle)?\)[^\n]*?\bfor \1 in \(([^)]*)\)', src):
        noms = [x.strip() for x in m[3].split(',') if x.strip()]
        out |= {x.removesuffix('.boucle').rsplit('.', 1)[-1] for x in noms if m[2] or x.endswith('.boucle')}
    return out


def test_coupure_surveillee_par_l_appli():
    """Sans cette boucle, l'option de la page Sécurité s'activerait sans que rien ne surveille."""
    assert {'coupure', 'securite'} <= boucles_lancees()


def test_unites_fabriquees_a_la_construction(tmp_path, capsys):
    from ksocle.appliance import unites
    assert unites.ecrire(str(tmp_path)) == 0
    actives = capsys.readouterr().out.split()
    assert {f'{NOM}.service', f'{NOM}-premier.service', f'{NOM}-coupure.path'} <= set(actives)
    # unité écrite par l'appli : activée avec les autres, jamais remplacée par la commune
    assert {u for u in actives if not (tmp_path / u).is_file()} == ({f'{NOM}.service'} if D.unite_propre else set())
    for p in tmp_path.iterdir():
        assert 'EnvironmentFile=/etc' not in p.read_text(), p.name
    assert texte_unite(f'{NOM}.service').count('ExecStart=') == 1


@pytest.mark.skipif(not shutil.which('systemd-analyze'), reason='systemd-analyze absent')
def test_unites_acceptees_par_systemd():
    r = subprocess.run(['systemd-analyze', 'verify', '--recursive-errors=no', *map(str, sorted(SYSTEMD.glob('*.service')))],
                       capture_output=True, text=True, env={**os.environ, 'SYSTEMD_UNIT_PATH': f'{SYSTEMD}:'})
    fautes = [x for x in r.stderr.splitlines() if any(y in x for y in ('Unknown', 'Failed to parse', 'Invalid', 'ignoring'))]
    assert not fautes, fautes


def test_aucune_copie_du_moteur():
    from ksocle.appliance import controle
    assert controle.ecarts(RACINE) == []


def test_controle_voit_une_copie(tmp_path):
    from ksocle.appliance import controle
    ignore = shutil.ignore_patterns('_vendor', 'node_modules', '.git', 'dist', '__pycache__', 'socle-immuable', 'docs', 'target', '.local')
    d = tmp_path / 'depot'
    shutil.copytree(RACINE, d, ignore=ignore)
    pq = next((d / 'appliance').glob('*_socle'))
    source = VENDOR / 'ksocle' / 'appliance'
    shutil.copy(source / 'moteur.py', pq / 'outils_a_moi.py')
    shutil.copy(source / 'voie.py', pq / 'voie.py')
    (d / 'appliance/tests/commun/test_voies.py').write_text('')
    conf = d / 'appliance/socle/app.conf'
    conf.write_text(conf.read_text().replace('SOCLE_CONFIG_REELLE', '# SOCLE_CONFIG_REELLE'))
    e = '\n'.join(controle.ecarts(d))
    for x in ('outils_a_moi.py', 'voie.py', 'commun/test_voies.py : modifié', 'SOCLE_CONFIG_REELLE'):
        assert x in e, x


def test_noms_definis():
    """Aucun nom utilisé sans être défini nulle part (contrôle du socle)."""
    f = APPLIANCE / 'socle-immuable' / 'outils' / 'noms_definis.py'
    if not f.is_file():
        f = RACINE.parent / '.wt-socle-separe' / 'outils' / 'noms_definis.py'
    if not f.is_file():
        pytest.skip('outil du socle absent')
    for d in (CODE, APPLIANCE):
        r = subprocess.run([sys.executable, str(f), str(d)], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr


# ============================================================================================== erreurs montrées
def test_erreur_montree_sans_trace_python(env, monkeypatch, capsys):
    """L'écran ne dit que la dernière ligne ; la trace entière reste au journal."""
    m, _, _ = env
    trace = 'Traceback (most recent call last):\n  File "/usr/lib/x.py", line 3, in lire\n    ' + 'x' * 400 + '\nsqlite3.OperationalError: database is locked\n\n'
    for p in (subprocess.CompletedProcess([], 1, '', trace), subprocess.CompletedProcess([], 1, b'', trace.encode())):
        m.journaux.clear()
        assert m.raison(p) == 'sqlite3.OperationalError: database is locked'
        assert len(m.journaux) == 4 and 'line 3, in lire' in m.journaux[1] and 'x' * 400 in m.journaux[2]
    m.journaux.clear()
    assert m.raison(subprocess.CompletedProcess([], 1, 'dit ici\n', '')) == 'dit ici' and m.raison(subprocess.CompletedProcess([], 3, '', ' \n')) == 'code 3'
    assert not m.journaux
    monkeypatch.setattr(m, 'en_compte', lambda *a, **k: subprocess.CompletedProcess([], 1, '', trace))
    os.makedirs(m.DONNEES_APP, exist_ok=True)
    assert m.reinitialisation(['appliquer', 'reglages']) == 1
    assert capsys.readouterr().err == 'réglages et comptes non effacés : sqlite3.OperationalError: database is locked\n'


@pytest.mark.parametrize('d', [VENDOR / 'ksocle' / 'appliance', APPLIANCE / f'{NOM.replace("-", "_")}_socle'], ids=['ksocle', 'appli'])
def test_aucune_sortie_coupee_montree(d):
    assert d.is_dir()
    for f in d.rglob('*.py'):
        assert not re.search(r"std(err|out)[^\n]*\[-\d+:\]", f.read_text().replace('j.stdout[-8000:]', '')), f.name


# ============================================================================================== réinitialisation pas finie
def test_reinitialisation_incomplete_le_service_reste_ferme(machine_neuve, monkeypatch):
    """Effacement en échec : les anciens comptes sont encore là. Ni environnement du service, ni compte affiché, ni configuration
    signée ; l'accueil et une alerte le disent ; le démarrage suivant, une fois la marque partie, est normal."""
    m, s, demarrer = machine_neuve
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, premier=lambda c, e: None, services=None))     # dossiers, base et /run de l'appli : pas ici
    demarrer(admin_password='un-mot-de-passe-long')
    assert os.path.exists(m.ENV_APP)
    avant = module('cycle').signee().n
    marque = os.path.join(s.CONF, 'reinit.json')
    with open(marque, 'w') as f:
        f.write('{"choix": "reglages"}')
    demarrer()
    assert not os.path.exists(m.ENV_APP) and module('cycle').signee().n == avant
    assert m.alertes()[f'{NOM}-reinit']['niveau'] == 'danger' and m.alertes()[f'{NOM}-reinit']['message_en']
    with open(m.ACCUEIL) as f:
        a = json.load(f)
    assert a['fr'][0] == ['Réinitialisation', 'INCOMPLÈTE, interface fermée'] and a['en'][0][0] == 'Reset'
    assert 'admin' not in json.dumps(a).lower() and os.path.exists(marque)
    os.unlink(marque)
    os.unlink(m.REINIT_INACHEVEE)                        # /run, vidé par le redémarrage
    demarrer()
    assert os.path.exists(m.ENV_APP) and f'{NOM}-reinit' not in m.alertes()
    with open(m.ACCUEIL) as f:
        assert f'{NOM}-admin' in f.read()
