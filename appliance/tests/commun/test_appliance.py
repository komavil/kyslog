# SPDX-License-Identifier: AGPL-3.0-or-later
"""Moteur commun des appliances (ksocle.appliance), joué dans chaque appli contre sa déclaration, ses fichiers et sa copie du
socle, sans root, ni VM, ni construction. Copié par ksocle (tools/integrer.py --essais) : ne pas modifier ici ; les essais
propres à l'appli sont à côté, dans appliance/tests/.

Lancer : python3 -m pytest appliance/tests -q (depuis la racine du dépôt)."""
from __future__ import annotations

import ast
import atexit
import importlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

APPLIANCE = Path(__file__).resolve().parents[2]
RACINE = APPLIANCE.parent
PAQUET = next(p.name for p in APPLIANCE.iterdir() if p.is_dir() and p.name.endswith('_socle'))
VENDOR = next(d for x in ('site', 'backend', 'server', '.') for d in sorted((RACINE / x).glob('*/_vendor')) if (d / 'ksocle').is_dir())
CODE = VENDOR.parent                                 # code de l'appli
for _d in (str(APPLIANCE), str(VENDOR)):
    if _d not in sys.path:
        sys.path.insert(0, _d)
importlib.import_module(PAQUET)
from ksocle.appliance import declaration  # noqa: E402

D = declaration()
NOM = D.nom
COMPTE = NOM if D.uid else 'root'
N = NOM.upper().replace('-', '_')
JSON = D.format is None                             # format de configuration commun ; un format propre a ses essais dans l'appli
json_seul = pytest.mark.skipif(not JSON, reason='format de configuration propre à l\'appli')
SOCLE_PY = APPLIANCE / 'socle-immuable' / 'bin' / 'socle.py'
IDENTITE = {'hostname': f'{NOM}-01a', 'domaine': 'exemple.lan', 'ntp': ['ntp.exemple.lan'], 'fuseau': 'Europe/Paris',
            'interfaces': [{'carte': 'ens192', 'vlan': 0, 'mode': 'dhcp', 'adresse': ''}], 'passerelle': '', 'dns': []}


def app_conf_brut(cle: str) -> str:
    x = re.search(rf'^{cle}="([^"]*)"', (APPLIANCE / 'socle' / 'app.conf').read_text(), re.M)
    assert x, f'app.conf : {cle} absent'
    return x[1]


def app_conf() -> dict:
    out = {}
    for ligne in (APPLIANCE / 'socle' / 'app.conf').read_text().splitlines():
        if ligne.strip() and not ligne.lstrip().startswith('#'):
            k, _, v = ligne.partition('=')
            out[k] = shlex.split(v)[0] if v.strip() else ''
    return out


A_CHAUD = 'services' in app_conf().get('SOCLE_VOIES', '').split()       # l'appli peut être remplacée sans rien redémarrer d'autre
a_chaud_seul = pytest.mark.skipif(not A_CHAUD, reason='pas de voie « services »')


def _unites() -> Path:
    """Unités de l'image : celles que ksocle fabrique, et les compléments de l'appli (appliance/systemd)."""
    d = Path(tempfile.mkdtemp(prefix='unites-'))
    atexit.register(shutil.rmtree, d, True)
    from ksocle.appliance import unites
    for nom, texte in unites.textes().items():
        (d / nom).write_text(texte)
    if (APPLIANCE / 'systemd').is_dir():
        shutil.copytree(APPLIANCE / 'systemd', d, dirs_exist_ok=True)
    return d


SYSTEMD = _unites()
CUMULES = {'After', 'Before', 'Requires', 'Wants', 'ExecPaths', 'ReadWritePaths', 'SupplementaryGroups', 'Environment',
           'SystemCallFilter'}


def texte_unite(nom: str) -> str:
    return '\n'.join([(SYSTEMD / nom).read_text(), *(p.read_text() for p in sorted((SYSTEMD / f'{nom}.d').glob('*.conf')))])


def unite(nom: str) -> dict[str, dict[str, str]]:
    """Unité et ses compléments, lus comme systemd : les listes s'ajoutent, une valeur vide les efface."""
    out, s = {}, {}
    for li in texte_unite(nom).replace('\\\n', ' ').splitlines():
        li = li.strip()
        if li[:1] in ('#', ';', ''):
            continue
        if li.startswith('['):
            s = out.setdefault(li.strip('[]'), {})
            continue
        k, _, v = li.partition('=')
        s[k] = f'{s[k]} {v}'.strip() if v and k in CUMULES and s.get(k) else v
    return out


# ============================================================================================== socle simulé + moteur
def module(nom: str):
    return importlib.import_module(f'ksocle.appliance.{nom}')


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Moteur chargé avec tous ses chemins dans tmp_path, socle commun réel avec ses partitions simulées."""
    spec = importlib.util.spec_from_file_location('socle_test_appliance', SOCLE_PY)
    s = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(s)
    run, conf, donnees, zi, sysnet = (tmp_path / n for n in ('run', 'run/conf', 'donnees', 'zoneinfo', 'sys/class/net'))
    for d in (conf, donnees / 'socle', zi / 'Europe', sysnet / 'ens192' / 'device'):
        d.mkdir(parents=True)
    (zi / 'Europe' / 'Paris').write_text('TZif')
    (zi / 'UTC').write_text('TZif')
    e = f'{donnees}/socle'
    for k, v in {'RUN': str(run), 'CHOIX': str(run / 'choix'), 'CONFIG_ECART': str(run / 'ecart.json'), 'CONF': str(conf), 'DONNEES': str(donnees), 'ETAT_SOCLE': e,
                 'REGLAGES': f'{e}/reglages.json', 'CLE_CONFIG': f'{e}/config.cle',
                 'CONFIG_DERNIERE': f'{e}/config.derniere', 'ZONEINFO': str(zi)}.items():
        monkeypatch.setattr(s, k, v)
    vrai_ismount = os.path.ismount
    monkeypatch.setattr(s.os.path, 'ismount', lambda p: p in (str(conf), str(donnees)) or vrai_ismount(p))
    monkeypatch.setattr(os, 'fchown', lambda fd, u, g: None)      # le moteur est root ; pas les essais
    monkeypatch.setattr(s, '_remonter', lambda mode: None)
    monkeypatch.setattr(s, 'etat_initramfs', lambda: {'donnees': True})
    monkeypatch.setattr(s.socket, 'gethostname', lambda: f'{NOM}-01a')
    s.alertes_vues = []
    monkeypatch.setattr(s, 'journal', lambda msg, prio='info': None)
    monkeypatch.setattr(s, 'alerte', lambda code, niveau, msg, delai=60: s.alertes_vues.append((code, niveau)))
    for k, v in {'ACTIF': '1', 'SOCLE_PY': str(SOCLE_PY), 'APP_DIR': str(tmp_path / 'lib'), 'ETC': str(tmp_path / 'etc-app'),
                 'VAR': str(tmp_path / 'var'), 'RUN': str(tmp_path / 'run-app'), 'RUN_ENV': str(tmp_path / 'run-env'),
                 'RUN_INIT': str(tmp_path / 'run-init'), 'ETC_SYS': str(tmp_path / 'etc'), 'SYS': str(tmp_path / 'sys'),
                 'ZONEINFO': str(zi)}.items():
        monkeypatch.setenv(f'SOCLE_APPLI_{k}', v)
    # chemins et socle lus à l'import : modules neufs à chaque essai, la déclaration reste
    for paquet in ('ksocle.appliance', PAQUET):              # modules de la déclaration : ils prennent le moteur à leur import
        for mod in [x for x in sys.modules if x.startswith(f'{paquet}.')]:
            del sys.modules[mod]
            if hasattr(sys.modules[paquet], mod.rsplit('.', 1)[1]):
                delattr(sys.modules[paquet], mod.rsplit('.', 1)[1])
    m = module('moteur')
    m._mod = s
    m.journaux = []
    monkeypatch.setattr(m, 'journal', lambda t, prio='user.notice': m.journaux.append(t))
    monkeypatch.setattr(m, '_run', lambda cmd, timeout=60, entree=None, brut=False: subprocess.CompletedProcess(cmd, 0, '', ''))
    (tmp_path / 'lib').mkdir()
    (tmp_path / 'lib' / 'VERSION').write_text('9.9.9\n')
    return m, s, tmp_path


def signer(m, d, motif='essai'):
    return module('cycle')._enregistrer(m.FORMAT.valider(d), motif, 'test')


# ============================================================================================== mot de passe scellé (T-13)
def _demarrage(m, t):
    premier = module('premier')
    premier.sceau()
    return t / 'etc-app' / 'confirmation.json', t / 'run' / 'conf' / 'sceaux' / 'mot-de-passe-appliance'


def test_mot_de_passe_change_sur_le_disque_de_donnees_sans_effet(env):
    m, s, t = env
    m.confirmation_definir('le-mot-de-passe-legitime', 'changé depuis l\'interface')
    place, foi = t / 'etc-app' / 'confirmation.json', t / 'run' / 'conf' / 'sceaux' / 'mot-de-passe-appliance'
    bon = foi.read_bytes()
    assert place.read_bytes() == bon and foi.stat().st_mode & 0o777 == 0o600
    # machine éteinte : l'attaquant écrit l'empreinte de son mot de passe
    place.write_text(json.dumps({'hash': m._hacher('mot-de-passe-attaquant'), 'ts': 1, 'origine': 'x'}))
    assert not m._mdp_ok('mot-de-passe-attaquant') and m._mdp_ok('le-mot-de-passe-legitime')
    _demarrage(m, t)
    assert place.read_bytes() == bon and ('socle-sceau-mot-de-passe-appliance', 'danger') in s.alertes_vues
    place.unlink()                                    # empreinte effacée pour refaire le premier démarrage : remise
    _demarrage(m, t)
    assert place.read_bytes() == bon


def test_mot_de_passe_jamais_enferme_dehors(env):
    m, s, t = env
    etc = t / 'etc-app'
    etc.mkdir(mode=0o700, exist_ok=True)
    (etc / 'confirmation.json').write_text(json.dumps({'hash': m._hacher('mot-de-passe-d-avant'), 'ts': 1, 'origine': 'x'}))
    assert m._mdp_ok('mot-de-passe-d-avant')          # machine d'avant les sceaux : copie du disque de données
    _, foi = _demarrage(m, t)
    assert foi.exists() and m._mdp_ok('mot-de-passe-d-avant')
    foi.write_text('illisible')
    assert m._mdp_ok('mot-de-passe-d-avant')
    m.confirmation_definir('reinitialise-a-la-console', 'reset-admin')
    assert m._mdp_ok('reinitialise-a-la-console') and not m._mdp_ok('mot-de-passe-d-avant')


def test_mot_de_passe_non_scellable_changement_refuse(env, monkeypatch):
    m, s, t = env
    m.confirmation_definir('le-mot-de-passe-legitime', 'x')
    avant = (t / 'etc-app' / 'confirmation.json').read_bytes()

    def refus(*_a):
        raise s.SocleErreur('partition de configuration non inscriptible')

    monkeypatch.setattr(s, 'sceller', refus)
    with pytest.raises(s.SocleErreur):
        m.confirmation_definir('un-nouveau-mot-de-passe', 'x')
    assert (t / 'etc-app' / 'confirmation.json').read_bytes() == avant and m._mdp_ok('le-mot-de-passe-legitime')


# ============================================================================================== configuration
@json_seul
def test_valider_defaut_dhcp_premiere_carte(env):
    m, _, _ = env
    d = m.FORMAT.valider({})
    assert d['format'] == f'{NOM}-config' and d['version'] == 1 and d['langue'] == 'fr' and d['syslog'] == ''
    assert d['identite']['hostname'] == NOM
    assert d['identite']['interfaces'] == [{'carte': 'ens192', 'vlan': 0, 'mode': 'dhcp', 'adresse': ''}]


@json_seul
def test_proprietes_ovf_adresse_fixe(env):
    m, _, _ = env
    d = m.FORMAT.depuis_proprietes({f'{NOM}.hostname': 'Srv-01A', f'{NOM}.ip': '192.0.2.20/24', f'{NOM}.gateway': '192.0.2.254',
                             f'{NOM}.dns': '192.0.2.53, 192.0.2.54', f'{NOM}.domain': 'exemple.lan',
                             f'{NOM}.ntp': 'ntp.exemple.lan', f'{NOM}.syslog': 'journal.exemple.lan:1514',
                             f'{NOM}.language': 'en'})
    i = d['identite']
    assert i['hostname'] == 'srv-01a' and i['passerelle'] == '192.0.2.254' and i['dns'] == ['192.0.2.53', '192.0.2.54']
    assert i['interfaces'][0] == {'carte': 'ens192', 'vlan': 0, 'mode': 'statique', 'adresse': '192.0.2.20/24'}
    assert d['syslog'] == 'journal.exemple.lan:1514' and d['langue'] == 'en'


@json_seul
def test_proprietes_absentes_ou_refusees(env):
    m, _, _ = env
    assert m.FORMAT.depuis_proprietes({'autre.hostname': 'x'}) is None
    d = m.FORMAT.depuis_proprietes({f'{NOM}.hostname': 'Pas_Bon', f'{NOM}.ip': '300.1.1.1/24', f'{NOM}.syslog': 'a b'})
    assert d['identite']['hostname'] == NOM and d['identite']['interfaces'][0]['mode'] == 'dhcp' and d['syslog'] == ''
    with pytest.raises(ValueError):
        m.FORMAT.depuis_proprietes({f'{NOM}.ip': '192.0.2.20'}, strict=True)       # préfixe manquant


@json_seul
def test_format_etranger_refuse(env):
    m, _, _ = env
    with pytest.raises(ValueError):
        m.FORMAT.lire(json.dumps({'format': 'autre-config', 'identite': IDENTITE}))
    with pytest.raises(ValueError):
        m.FORMAT.valider({'syslog': 'hote:99999'})


@json_seul
def test_enregistrer_signe_et_demarrage(env):
    m, s, t = env
    r = signer(m, {'identite': IDENTITE, 'syslog': 'journal.exemple.lan'})
    assert r == {'n': 1, 'inchange': False}
    assert signer(m, {'identite': IDENTITE, 'syslog': 'journal.exemple.lan'})['inchange'] is True
    e = module('cycle').signee()
    assert (e.etat, e.n) == ('valable', 1) and e.config['identite']['hostname'] == f'{NOM}-01a'
    rep = module('cycle').demarrage()
    assert rep['n'] == 1 and rep['hostname'] == f'{NOM}-01a'
    assert (t / 'etc' / 'hostname').read_text() == f'{NOM}-01a\n'
    assert 'target="journal.exemple.lan" port="514"' in (t / 'etc' / 'rsyslog.d' / f'60-{NOM}-distant.conf').read_text()
    assert (t / 'etc' / 'systemd' / 'timesyncd.conf.d' / f'{NOM}.conf').read_text() == '[Time]\nNTP=ntp.exemple.lan\n'


@json_seul
def test_version_modifiee_hors_interface_refusee(env):
    m, s, _ = env
    signer(m, {'identite': IDENTITE})
    signer(m, {'identite': {**IDENTITE, 'hostname': 'autre'}})
    p = Path(s.CONF) / 'gen' / '2.yaml'
    p.write_text(p.read_text().replace('autre', 'pirate'))
    rep = module('cycle').demarrage()
    assert rep['n'] == 1 and rep['refusees'] == [2] and ('socle-config-refusee', 'danger') in s.alertes_vues


@json_seul
def test_cle_de_signature_absente_pas_une_version_modifiee(env):
    """Disque de données neuf ou remplacé : la clé de signature manque, rien n'est vérifiable ; le démarrage le dit
    (alerte socle-config-cle) et n'annonce pas une version « modifiée hors de l'interface »."""
    m, s, _ = env
    signer(m, {'identite': IDENTITE})
    os.unlink(s.CLE_CONFIG)
    rep = module('cycle').demarrage()
    assert rep['n'] is None and rep['refusees'] == [1] and rep['cle_absente'] is True and rep['indisponible'] is False
    assert ('socle-config-cle', 'danger') in s.alertes_vues
    assert not [c for c, _ in s.alertes_vues if c == 'socle-config-refusee']
    c = m.op('etat')['config']
    assert c['cle_absente'] is True and c['indisponible'] is False and c['refusees'] == [1]
    assert [v['raison'] for v in m.op('config_liste')] == ['cle_absente']


@json_seul
def test_disque_de_donnees_absent_configuration_indisponible(env, monkeypatch):
    """Disque de données absent ou refusé : la clé est hors d'atteinte (« indisponible »), ce n'est pas une signature
    fausse ; alerte socle-config-indisponible."""
    m, s, _ = env
    signer(m, {'identite': IDENTITE})
    monkeypatch.setattr(s.os.path, 'ismount', lambda p: p == s.CONF)
    rep = module('cycle').demarrage()
    assert rep['n'] is None and rep['indisponible'] is True and rep['cle_absente'] is False
    assert ('socle-config-indisponible', 'danger') in s.alertes_vues
    assert not [c for c, _ in s.alertes_vues if c in ('socle-config-refusee', 'socle-config-cle')]
    assert m.op('etat')['config']['indisponible'] is True


@json_seul
def test_etat_liaison_du_disque_de_donnees(env, monkeypatch):
    """Page Système immuable : UUID lié, présence du jeton de liaison (booléen), disque refusé au démarrage et nombre
    de disques candidats relevés par l'initramfs ; ni le jeton ni son empreinte ne sortent du moteur."""
    m, s, t = env
    d = m.op('etat')['donnees']
    assert d['lie'] is None and d['jeton'] is False and d['refuse'] is None and d['candidats'] is None
    uuid, empreinte = '0f3c2a1e-6b7d-4c58-9a10-5e2d7b8c9f41', 'ab' * 32
    monkeypatch.setattr(s, 'DONNEES_UUID', str(t / 'run' / 'conf' / 'donnees.uuid'))
    Path(s.DONNEES_UUID).write_text(uuid + '\n')
    assert m.op('etat')['donnees']['lie'] == uuid and m.op('etat')['donnees']['jeton'] is False      # UUID seul
    Path(s._jeton_conf()).write_text(empreinte + '\n')
    Path(s._etat('liaison.jeton')).write_text('cd' * 32 + '\n')
    monkeypatch.setattr(s, 'etat_initramfs', lambda: {'donnees_refuse': '/dev/sdc1', 'donnees_candidats': '2'})
    e = m.op('etat')
    assert e['donnees']['lie'] == uuid and e['donnees']['jeton'] is True
    assert e['donnees']['refuse'] == '/dev/sdc1' and e['donnees']['candidats'] == 2
    rendu = json.dumps(e)
    assert empreinte not in rendu and 'cd' * 32 not in rendu
    # valeur inattendue dans l'état de démarrage : rien n'est recopié vers la page
    monkeypatch.setattr(s, 'etat_initramfs', lambda: {'donnees_refuse': '/dev/sdc1 <b>x</b>', 'donnees_candidats': 'beaucoup'})
    assert m.liaison_donnees() == {'refuse': None, 'candidats': None}
    monkeypatch.setattr(s, 'etat_initramfs', lambda: {'donnees_refuse': '/dev/sdc1\n', 'donnees_candidats': '1'})
    assert m.liaison_donnees() == {'refuse': '/dev/sdc1', 'candidats': 1}


@json_seul
def test_etat_enregistrement_en_echec(env):
    """Dernier enregistrement de la configuration en échec : date, nombre d'échecs et texte d'erreur réduit par le
    socle (une ligne, 300 caractères) rendus par l'état, alerte titrée dans les deux langues."""
    m, s, _ = env
    signer(m, {'identite': IDENTITE})
    assert m.op('etat')['config']['echec_enregistrement'] is None
    s.config_echec('disque plein\n<b>gras</b> ' + 'x' * 400, 'test')
    long = m.op('etat')['config']['echec_enregistrement']['erreur']
    assert len(long) <= 300 and '\n' not in long and long.startswith('disque plein <b>gras</b>')    # texte, pas du HTML
    s.config_echec('disque plein', 'test')
    ech = m.op('etat')['config']['echec_enregistrement']
    assert ech['echecs'] == 2 and ech['erreur'] == 'disque plein' and ech['derniere_version'] == 1
    assert isinstance(ech['ts'], int) and ech['depuis'] <= ech['ts']
    assert set(ech) == {'ts', 'depuis', 'echecs', 'erreur', 'derniere_version'}
    for code in ('socle-config-cle', 'socle-config-indisponible', 'socle-config-enregistrement', 'socle-donnees-ambigu',
                 'socle-donnees-jeton-present'):
        fr, en = m.TITRES[code]
        assert fr and en and fr != en and (fr, en) != ('Système immuable', 'Immutable system')


# ============================================================================================== réseau
@json_seul
def test_reseau_dhcp_une_carte(env):
    m, _, _ = env
    f = module('formats').fichiers_reseau(m.FORMAT.valider({})['identite'])
    assert f == {f'10-{NOM}-ens192.network': '[Match]\nName=ens192\n\n[Network]\nDHCP=ipv4\n'}


@json_seul
def test_reseau_fixe_vlan_passerelle_dns(env):
    m, _, _ = env
    i = m.FORMAT.valider({'identite': {**IDENTITE, 'interfaces': [
        {'carte': 'ens192', 'vlan': 0, 'mode': 'statique', 'adresse': '192.0.2.20/24'},
        {'carte': 'ens192', 'vlan': 30, 'mode': 'statique', 'adresse': '198.51.100.20/24'}],
        'passerelle': '192.0.2.254', 'dns': ['192.0.2.53']}})['identite']
    f = module('formats').fichiers_reseau(i)
    assert set(f) == {f'10-{NOM}-ens192.network', f'10-{NOM}-ens192.30.netdev', f'10-{NOM}-ens192.30.network'}
    base = f[f'10-{NOM}-ens192.network']
    assert 'Address=192.0.2.20/24' in base and 'Gateway=192.0.2.254' in base and 'DNS=192.0.2.53' in base
    assert 'Domains=exemple.lan' in base and 'VLAN=ens192.30' in base
    assert f[f'10-{NOM}-ens192.30.netdev'] == '[NetDev]\nName=ens192.30\nKind=vlan\n\n[VLAN]\nId=30\n'
    v = f[f'10-{NOM}-ens192.30.network']
    assert 'Address=198.51.100.20/24' in v and 'Gateway' not in v and 'DNS' not in v


@json_seul
def test_reseau_fichiers_obsoletes_retires(env):
    m, _, t = env
    d = t / 'etc' / 'systemd' / 'network'
    d.mkdir(parents=True)
    (d / f'10-{NOM}-eth9.network').write_text('ancien')
    (d / '90-autre.network').write_text('garde')
    module('formats').ecrire_reseau(m.FORMAT.valider({})['identite'])
    assert sorted(x.name for x in d.iterdir()) == [f'10-{NOM}-ens192.network', '90-autre.network']


# ============================================================================================== console tty1 (crochets)
@json_seul
def test_console_lire_ecrire_aller_retour(env):
    m, s, t = env
    signer(m, {'identite': IDENTITE, 'syslog': 'journal.exemple.lan', 'langue': 'en'})
    cour = s.config_courante()['chemin']
    assert module('cycle').console_lire(cour) == {**IDENTITE, 'langue': 'en'}
    nv = {**IDENTITE, 'hostname': f'{NOM}-02b', 'interfaces': [
        {'carte': 'ens192', 'vlan': 0, 'mode': 'statique', 'adresse': '192.0.2.30/24'}], 'passerelle': '192.0.2.254'}
    (t / 'ident.json').write_text(json.dumps(nv))
    module('cycle').console_ecrire(cour, str(t / 'ident.json'), str(t / 'sortie'))
    d = m.FORMAT.lire((t / 'sortie').read_bytes())
    assert d['identite']['hostname'] == f'{NOM}-02b' and d['syslog'] == 'journal.exemple.lan' and d['langue'] == 'en'
    assert module('cycle').console_lire(str(t / 'sortie'))['interfaces'][0]['adresse'] == '192.0.2.30/24'
    (t / 'ident.json').write_text(json.dumps({**IDENTITE, 'hostname': 'Pas Bon'}))
    with pytest.raises(ValueError):
        module('cycle').console_ecrire(cour, str(t / 'ident.json'), str(t / 'sortie2'))
    assert not (t / 'sortie2').exists()


@json_seul
def test_console_par_le_socle(env, monkeypatch):
    """Le socle commun lit et écrit l'identité par le crochet SOCLE_CONSOLE (commande réelle : ctl.console)."""
    m, s, t = env
    signer(m, {'identite': IDENTITE})
    ctl = module('ctl')

    def crochet(action, *args, entree=None, delai=60):
        import contextlib
        import io
        out, err = io.StringIO(), io.StringIO()
        monkeypatch.setattr(sys, 'stdin', io.StringIO(entree or ''))
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = ctl.console([action, *args])
        return rc, out.getvalue(), err.getvalue()
    monkeypatch.setattr(s, '_crochet_console', crochet)
    lu = s.identite_lire()
    assert lu['identite']['hostname'] == f'{NOM}-01a' and lu['langue'] == 'fr' and lu['erreur'] is None


@json_seul
def test_appliquer_fichier(env):
    m, s, t = env
    signer(m, {'identite': IDENTITE})
    signer(m, {'identite': {**IDENTITE, 'hostname': f'{NOM}-03c'}})
    rep = module('cycle').appliquer_fichier(f'{s.CONF}/gen/2.yaml')
    assert rep['hostname'] == f'{NOM}-03c' and (t / 'etc' / 'hostname').read_text() == f'{NOM}-03c\n'
    assert json.loads((t / 'etc-app' / 'systeme.json').read_text())['identite']['hostname'] == f'{NOM}-03c'


# ============================================================================================== mot de passe de l'appliance
def test_mot_de_passe_appliance(env):
    m, _, t = env
    with pytest.raises(ValueError):
        m.confirmation_definir('court', 'test')
    m.confirmation_definir('un-mot-de-passe-long', 'premier démarrage')
    assert oct((t / 'etc-app' / 'confirmation.json').stat().st_mode & 0o777) == '0o600'
    assert 'un-mot-de-passe-long' not in (t / 'etc-app' / 'confirmation.json').read_text()
    assert m.verificateur('qui', 'un-mot-de-passe-long', {}) is True
    assert m.verificateur('qui', 'faux', {}) is False
    alertes = json.loads((t / 'etc-app' / 'socle-alertes.json').read_text())
    assert alertes[f'{NOM}-mdp-appliance']['niveau'] == 'warning'
    m.confirmation_definir('un-autre-mot-de-passe', 'changé depuis l\'interface')
    assert f'{NOM}-mdp-appliance' not in json.loads((t / 'etc-app' / 'socle-alertes.json').read_text())


def test_verificateur_limite_les_echecs(env, monkeypatch):
    m, _, _ = env
    monkeypatch.setattr(m.time, 'time', lambda: 1800000000.0)      # tout dans la même seconde (vu sur GitHub)
    m.confirmation_definir('un-mot-de-passe-long', 'test')
    for _ in range(m.ECHECS_MAX):
        assert m.verificateur('x', 'faux', {}) is False
    assert m.verificateur('x', 'un-mot-de-passe-long', {}) is False    # bloqué 5 minutes
    m.confirmation_definir('un-nouveau-mot-de-passe', 'reset-admin')     # mot de passe changé : compteur oublié
    assert m.verificateur('x', 'un-nouveau-mot-de-passe', {}) is True


def test_verifier_console_compte_admin(env):
    m, _, _ = env
    m.ecrire_json(m.ETAT, {'admin_user': 'adm-essai'})
    m.confirmation_definir('un-mot-de-passe-long', 'test')
    assert m.verifier_console('adm-essai', 'un-mot-de-passe-long') is True
    assert m.verifier_console('root', 'un-mot-de-passe-long') is False


def test_socle_confirmer_par_le_moteur(env):
    m, s, _ = env
    m.confirmation_definir('un-mot-de-passe-long', 'test')
    s.VERIFICATEUR = m.verificateur
    assert s.confirmer({'machine': f'{NOM}-01a', 'utilisateur': 'adm', 'secret': 'un-mot-de-passe-long'}, 'x') == m._transmis('adm', True)
    with pytest.raises(s.SocleErreur):
        s.confirmer({'machine': 'autre', 'utilisateur': 'adm', 'secret': 'un-mot-de-passe-long'}, 'x')
    with pytest.raises(s.SocleErreur):
        s.confirmer(None, 'x')


# ============================================================================================== environnement du service
@json_seul
def test_env_service(env):
    m, _, t = env
    m.ecrire_json(m.ETAT, {'admin_user': 'adm-essai', 'admin_totp': True, 'adresse': '192.0.2.20'})
    e = m.env_service(m.FORMAT.valider({}))
    n = N
    assert e[m.D.var_donnees] == m.DONNEES_APP and e[f'{n}_ADRESSE_ANNONCEE'] == 'https://192.0.2.20'
    assert e[f'{n}_ADMIN_USER'] == 'adm-essai' and e[f'{n}_ADMIN_TOTP'] == '1'
    assert e[f'{n}_ADMIN_PASSWORD_FILE'] == m.ADMIN_MDP_FICHIER and e[f'{n}_EDITION'] == 'immuable'
    assert m.ecrire_services(m.FORMAT.valider({})) is True and m.ecrire_services(m.FORMAT.valider({})) is False
    assert oct(Path(m.ENV_APP).stat().st_mode & 0o777) == '0o600'


def test_env_valeurs_echappees(env):
    m, _, t = env
    m.ecrire_env({'A': 'x"$`\\y'}, str(t / 'e.env'))
    assert (t / 'e.env').read_text() == 'A="x\\"\\$\\`\\\\y"\n'
    with pytest.raises(ValueError):
        m.ecrire_env({'A': 'x\ny'}, str(t / 'e2.env'))
    with pytest.raises(ValueError):
        m.ecrire_env({'a-b': 'x'}, str(t / 'e3.env'))


# ============================================================================================== socket local (agent)
@json_seul
def test_agent_appelant_et_actions(env):
    m, _, _ = env
    a = module('agent')
    signer(m, {'identite': IDENTITE})
    assert a.traiter(m.UID, b'{"action": "config_courante"}')['result']['n'] == 1
    assert a.traiter(1234, b'{"action": "config_courante"}') == {'ok': False, 'error': 'action refusée à cet appelant'}
    assert a.traiter(m.UID, b'{"action": "rm -rf"}')['ok'] is False
    assert a.traiter(m.UID, b'[1]')['ok'] is False
    assert a.traiter(m.UID, b'{"action": "etat", "args": [1]}')['ok'] is False
    r = a.traiter(m.UID, b'{"action": "basculer", "args": {"couche": "appli", "version": "1.2.3"}}')
    assert r['ok'] is False and 'confirmation' in r['error']


@json_seul
def test_config_ecrire_exige_confirmation(env):
    m, s, _ = env
    signer(m, {'identite': IDENTITE})
    m.confirmation_definir('un-mot-de-passe-long', 'test')
    s.VERIFICATEUR = m.verificateur
    with pytest.raises(s.SocleErreur):
        m.op('config_ecrire', modif={'syslog': 'journal.exemple.lan'})
    with pytest.raises(ValueError):
        m.op('config_ecrire', modif={'secret': 'x'}, confirmation={'machine': f'{NOM}-01a', 'utilisateur': 'adm',
                                                                    'secret': 'un-mot-de-passe-long'})
    r = m.op('config_ecrire', modif={'syslog': 'journal.exemple.lan'}, auteur='adm',
             confirmation={'machine': f'{NOM}-01a', 'utilisateur': 'adm', 'secret': 'un-mot-de-passe-long'})
    assert r['n'] == 2 and module('cycle').signee().config['syslog'] == 'journal.exemple.lan'
    r = m.op('config_retour', n=1, auteur='adm',
             confirmation={'machine': f'{NOM}-01a', 'utilisateur': 'adm', 'secret': 'un-mot-de-passe-long'})
    assert r['n'] == 3 and r['depuis'] == 1 and module('cycle').signee().config['syslog'] == ''


def test_nettoyage_et_affaiblissement(env):
    m, _, _ = env
    assert m.nettoyage_pret() == 0
    assert m.affaiblit({'integrite': {'actif': True}}, {'integrite': {'actif': False}}) is True
    assert m.affaiblit({'integrite': {'intervalle_min': 60}}, {'integrite': {'intervalle_min': 30}}) is False
    # voies d'une mise en service : toujours confirmé, même sans changement
    voies = {'voies': {'kexec': False}}
    assert m.affaiblit(voies, voies) and m.affaiblit({}, {'voies': {'kexec': True}}) and m.affaiblit(voies, {'voies': None})
    assert not m.affaiblit(voies, {})


def test_premier_proprietes_xml(env):
    m, _, _ = env
    p = module('premier')
    xml = ('<Environment xmlns="http://schemas.dmtf.org/ovf/environment/1" '
           'xmlns:oe="http://schemas.dmtf.org/ovf/environment/1"><PropertySection>'
           f'<Property oe:key="{NOM}.hostname" oe:value="srv-01a"/><Property oe:key="autre.x" oe:value="y"/>'
           f'<Property oe:key="{NOM}.admin_password" oe:value=" secret-de-douze "/></PropertySection></Environment>')
    assert p.proprietes_xml(xml) == {f'{NOM}.hostname': 'srv-01a', f'{NOM}.admin_password': 'secret-de-douze'}
    assert p.proprietes_xml('pas du xml') == {} and p.proprietes_xml('') == {}
    etat = {}
    p.compte_admin({f'{NOM}.admin_user': 'Majuscules'}, etat)
    assert etat == {'admin_user': f'{NOM}-admin', 'admin_totp': False}


# ============================================================================================== contrôles statiques
def test_app_conf():
    c = app_conf()
    # étiquette FAT de l'ESP « <LABEL>-ESP » : 11 caractères au plus
    assert c['SOCLE_APP'] == NOM and re.fullmatch(r'[A-Z][A-Z0-9]{1,6}', c['SOCLE_LABEL'])
    assert c['SOCLE_VERSION'] == '@VERSION@' and c['SOCLE_GITHUB'] == D.depot
    assert {f'/etc/{NOM}', f'/var/lib/{NOM}', f'/var/lib/{NOM}-coupure'} <= set(shlex.split(app_conf_brut('SOCLE_PERSISTE')))
    assert 'SOCLE_COMPTE_MAINTENANCE' not in c and re.fullmatch(r'#[0-9a-f]{6}', c['SOCLE_COULEUR'])
    ctl = Path(module('ctl').__file__).read_text()
    for k in ('SOCLE_SAIN', 'SOCLE_ALERTE', 'SOCLE_NETTOYAGE_PRET', 'SOCLE_INSTALLATION_QUESTIONS', 'SOCLE_INSTALLATION_AUTO',
              'SOCLE_CONSOLE', 'SOCLE_CONFIG_APPLIQUER', 'SOCLE_CONFIG_REELLE', 'SOCLE_CONFIG_REVENIR', 'SOCLE_CONFIG_DESTINATION', 'SOCLE_COUPURE',
              'SOCLE_VOIE_PRETE', 'SOCLE_REINITIALISER'):
        cmd = shlex.split(app_conf_brut(k))
        assert cmd[0] == f'/usr/sbin/{NOM}-ctl' and len(cmd) == 2 and f"cmd == '{cmd[1]}'" in ctl, k


def _unite_propre():
    """Service dont l'appli écrit l'unité (root, montages, périphériques) : tout ce que le moteur et le socle attendent d'elle."""
    u, t = unite(f'{NOM}.service'), texte_unite(f'{NOM}.service')
    s = u['Service']
    assert s.get('User', 'root') == COMPTE and s['NoNewPrivileges'] == s['ProtectHome'] == s['PrivateTmp'] == s['LockPersonality'] == 'yes'
    assert s['ExecStart'].split()[:3] == ['/usr/bin/python3', '-P', '-s'] and re.search(rf'--port {D.port_https}\b', s['ExecStart'])
    assert s['EnvironmentFile'] == f'/run/{NOM}-env/{NOM}.env' and 'EnvironmentFile=/etc' not in t
    for v in (f'{N}_APPLIANCE=1', f'{N}_SCEAU_SOCK=/run/{NOM}-socle/socle.sock', f'{N}_PAUSE=/run/{NOM}-socle/pause.json', f'{N}_CLE_SESSION=/run/{NOM}/session.key'):
        assert re.search(rf'(?m)^Environment={re.escape(v)}$', t), v
    assert {f'{NOM}-premier.service', 'nftables.service'} <= set(u['Unit']['Requires'].split())
    assert {'socle-config-arret.service', *(f'{NOM}-{x}.service' for x in ('premier', 'socle', 'coupure'))} <= set(u['Unit']['After'].split())
    assert u['Unit']['OnFailure'] == f'{NOM}-echec.service'


def test_unites_systemd():
    if D.unite_propre:
        _unite_propre()
        return _unites_du_moteur()
    s = unite(f'{NOM}.service')['Service']
    assert s['User'] == COMPTE and s['Group'] == COMPTE
    for k, v in (('NoNewPrivileges', 'yes'), ('ProtectSystem', 'strict'), ('CapabilityBoundingSet', ''),
                 ('AmbientCapabilities', ''), ('NoExecPaths', '/ -/usr/lib/klibc'), ('PrivateTmp', 'yes'), ('RestrictSUIDSGID', 'yes'),
                 ('ProtectHome', 'yes'), ('PrivateDevices', 'yes')):
        # tout écart est déclaré avec sa raison (assouplir) et écrit tel quel dans l'unité, jamais ajouté dans un complément
        assert s[k] == D.assouplir.get(k, (v,))[0], k
    for k, (v, raison) in D.assouplir.items():
        assert f'# {raison}\n{k}={v}\n' in (SYSTEMD / f'{NOM}.service').read_text(), k
    if 'SystemCallFilter' not in D.assouplir:
        assert s['SystemCallFilter'].split()[0] == '@system-service' and '~' not in s['SystemCallFilter']
    # page Sécurité : dpkg-query lance l'inventaire des paquets du système ; aucun shell, klibc compris
    ex = set(s['ExecPaths'].split())
    assert '/lib64' not in ex          # absent de Debian arm64 : sans « - », systemd refuserait de lancer le service
    if 'ExecPaths' in D.assouplir:
        assert '/' not in ex and not any(x.startswith(('/var', '/run', '/tmp', '/etc')) for x in ex)
        return _autres_unites()
    assert '/usr/bin/dpkg-query' in ex
    assert not ex & {'/', '/usr', '/usr/bin', '/bin', '/bin/sh', '/usr/bin/sh', '/usr/bin/dash', '/usr/bin/bash'}
    _autres_unites()


def _autres_unites():
    s = unite(f'{NOM}.service')['Service']
    assert s['EnvironmentFile'] == f'/run/{NOM}-env/{NOM}.env' and f' -m {D.paquet}._vendor.ksocle.serveur {D.paquet}.{D.entree}:app ' in s['ExecStart']
    assert f'--port {D.port_https}' in s['ExecStart'] and '--ssl-certfile' in s['ExecStart']
    assert '--workers 1' in s['ExecStart']
    assert set(s['ReadWritePaths'].split()) == {f'/var/lib/{NOM}/data', f'/var/lib/{NOM}/maj'}
    _unites_du_moteur()


def _unites_du_moteur():
    c = unite(f'{NOM}-socle-config.service')
    assert c['Unit']['DefaultDependencies'] == 'no' and 'sysinit.target' in c['Unit']['Before']
    assert {'socle-console-reprise.service', 'socle-config-choix.service'} <= set(c['Unit']['After'].split())
    assert 'socle-config-arret.service' in unite(f'{NOM}.service')['Unit']['After'].split()
    assert c['Unit']['ConditionKernelCommandLine'] == 'boot=socle'
    assert unite(f'{NOM}-socle.service')['Service']['ExecStart'] == f'/usr/sbin/{NOM}-ctl socle-agent'
    assert unite(f'{NOM}-premier.service')['Service']['ExecStart'] == f'/usr/sbin/{NOM}-ctl premier'
    for u in SYSTEMD.rglob('*.*'):
        assert u.is_dir() or 'docker' not in u.read_text().lower(), u.name


def test_uid_fixe_identique_partout():
    # « 00- » devant : avant ceux des paquets Debian ; deux fichiers quand d'autres comptes que celui du service ont leur numéro
    fichiers = sorted((APPLIANCE / 'sysusers.d').glob('*.conf'), key=lambda f: len(f.name))
    assert fichiers and {f.name for f in fichiers} <= {f'{NOM}.conf', f'00-{NOM}.conf'}
    fichier = fichiers[0]
    su = fichier.read_text()
    if D.uid == 0:
        # service root : aucun compte à lui ; ceux des paquets Debian, à numéro fixe et sans shell
        assert not re.search(rf'^[ug] {NOM}\b', su, re.M)
        for c in re.findall(r'^u .*$', su, re.M):
            assert D.unite_propre and re.fullmatch(r'u \w+ [1-9]\d{2}:\d+ "[^"]*" \S+ /usr/sbin/nologin', c), c
        return
    assert re.search(rf'^g {NOM} {D.uid}$', su, re.M) and re.search(rf'^u {NOM} {D.uid}:{D.uid} ', su, re.M)
    assert len(re.findall(r'^u ', su, re.M)) == 1                 # le compte du service seulement : accès système = root
    assert re.search(rf'= "?{D.uid}:{D.uid}"? \]', (APPLIANCE / 'build-appli.sh').read_text())
    cs = (APPLIANCE / 'configurer-systeme.sh').read_text()
    assert 'useradd' not in cs and 'groupadd' not in cs and f'systemd-sysusers /usr/lib/sysusers.d/{fichier.name}' in cs


def test_pare_feu_redirections():
    t = (APPLIANCE / 'nftables.conf').read_text()
    if not D.redirections:                                        # ports servis en direct (service root)
        assert D.uid == 0 and 'type nat' not in t and t.count('policy drop;') == 2
        ouverts = re.findall(r'^\s*(?:tcp|udp) dport (.*) accept', t, re.M)
        assert ouverts == [f'{{ {D.port_https} }}'], ouverts
        return
    assert 'policy drop;' in t and 'type nat hook prerouting' in t
    for (proto, public), interne in D.redirections.items():
        assert f'{proto} dport {public} redirect to :{interne}' in t
    internes = sorted({str(i) for i in D.redirections.values()})
    assert re.search(r'ct status dnat tcp dport (\{ [0-9, ]+ \}|[0-9]+) accept', t)
    acceptes = set(re.findall(r'\d+', ' '.join(re.findall(r'ct status dnat (?:tcp|udp) dport [^\n]+', t))))
    assert set(internes) <= acceptes
    assert not re.search(r'^\s*tcp dport (22|8443)\b', t, re.M)          # port interne jamais en direct ; SSH ouvert par le socle seulement


def test_ovf():
    spec = importlib.util.spec_from_file_location('ovf_test', APPLIANCE / 'ovf.py')
    o = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(o)
    cles = [p[0] for p in o.PROPS]
    assert cles == [f'{NOM}.{k}' for k in ('hostname', 'ntp', 'syslog', 'language', 'ip', 'gateway', 'dns', 'domain',
                                          'admin_user', 'admin_password', 'admin_totp', 'root_password',
                                          *(x['cle'] for x in D.setup_plus))]
    assert [p[0] for p in o.PROPS if p[4]] == [f'{NOM}.{k}' for k in (
        'admin_password', 'root_password', *(x['cle'] for x in D.setup_plus if x.get('secret')))]
    import xml.dom.minidom
    x = o.ovf('1.2.3', '/t/d1.vmdk', 10, 20, ('/t/d2.vmdk', 30, 40))
    doc = xml.dom.minidom.parseString(x)
    assert len(doc.getElementsByTagName('Property')) == len(cles)
    assert 'com.vmware.guestInfo' in x and 'vmw:value="efi"' in x and f'ovf:id="{NOM}"' in x
    # les clés lues au démarrage sont celles du descripteur
    src = ''.join(Path(module(x).__file__).read_text() for x in ('moteur', 'premier', 'formats')) if JSON else ''
    src += ''.join(f"'{x['cle']}'" for x in D.setup_plus)
    for k in cles if JSON else ():
        assert f"'{k.split('.', 1)[1]}'" in src or f".{k.split('.', 1)[1]}'" in src, k


def test_script_de_construction():
    b = (APPLIANCE / 'build-appli.sh').read_text()
    assert subprocess.run(['bash', '-n', str(APPLIANCE / 'build-appli.sh')]).returncode == 0
    assert subprocess.run(['sh', '-n', str(APPLIANCE / 'configurer-systeme.sh')]).returncode == 0
    assert re.search(r'gpg --homedir "\$SIGN"', b) and f'{NOM}-publication.gpg' in b and 'socle-publication.gpg' in b
    for l in re.findall(r'^(\S+\.whl) ([0-9a-f]+) (https://\S+)$', b, re.M):
        assert len(l[1]) == 64 and l[2].endswith(l[0])
    # toute roue est figée par son empreinte : aucune installation par pip
    assert 'pip install' not in b and ('.whl' not in b.replace('none-any\\.whl', '') or re.search(r'^\S+\.whl [0-9a-f]{64} https://', b, re.M))
    # l'image de l'appli ne construit pas de système : ni debootstrap, ni noyau, ni firmware ; ses paquets seulement
    assert 'mmdebstrap' not in b and 'linux-image' not in b and 'firmware-' not in b
    paquets = re.search(r'^PAQUETS="([^"]+)"', b, re.M).group(1).split()
    assert not set(paquets) & {'openssh-server', 'docker.io', 'python3-pip', 'systemd', 'nftables', 'python3', 'gpg'}
    # étapes, dans l'ordre : monter le socle, installer, contrôler, fermer l'image, signer le manifeste
    ordre = [b.index(x) for x in ('construire-couche.sh" monter', 'apt-get install', 'configurer-systeme.sh "$V"',
                                  '== contrôles bloquants', 'construire-couche.sh" finir', f'signer "$OUT/{NOM}_$V.manifeste"')]
    assert ordre == sorted(ordre)
    assert '--ksocle "$KSOCLE"' in b and '--donnees-go' in b and '${PREC:+--socle-precedent "$PREC"}' in b


def test_repris_du_socle():
    """Fichiers du socle remplacés par l'appli : déclarés un par un, et jamais ceux de l'identité de la machine."""
    repris = [x for x in (APPLIANCE / 'socle' / 'repris').read_text().splitlines() if x and not x.startswith('#')]
    # « + » : ajout sensible apporté par un paquet (règle PAM), jamais un fichier du socle
    assert [x for x in repris if x[0] != '+'] == ['/etc/issue', '/etc/nftables.conf']
    assert all(x.startswith('+/etc/pam.d/') for x in repris if x[0] == '+')
    cs = (APPLIANCE / 'configurer-systeme.sh').read_text()
    ecrits = {x for x in re.findall(r'> (/[A-Za-z0-9_./-]+)', cs) if NOM not in x}
    assert ecrits == {'/etc/issue'}
    for interdit in ('/etc/hosts', '/etc/localtime', '/etc/resolv.conf', 'machine-id', 'apt-get'):
        assert not re.search(rf'(>|rm|ln|apt).*{re.escape(interdit)}', cs), interdit


@pytest.mark.parametrize('args,attendu', [
    ([], 'usage'), (['image'], 'version attendue'), (['image', '1.8'], 'x.y.z'), (['tout', '1.8.0'], 'usage'),
    (['image', '1.8.0', '--inconnue'], 'option inconnue'), (['image', '1.8.0'], 'root')])
def test_script_refuse_un_appel_incomplet(args, attendu):
    if os.geteuid() == 0:
        pytest.skip('contrôles faits sans root')
    r = subprocess.run(['bash', str(APPLIANCE / 'build-appli.sh'), *args], capture_output=True, text=True)
    assert r.returncode and attendu in r.stderr


def test_couche_de_mise_a_jour_et_bascule(env, monkeypatch):
    """Mise à jour et bascule séparées : l'image visée est transmise au socle, toute autre valeur refusée."""
    m, s, _ = env
    appels, bascules = [], []

    class P:
        returncode, stdout, stderr = 0, '', ''
    monkeypatch.setattr(m, '_run', lambda argv, *a, **k: appels.append(argv) or P)
    for f in ('confirmer_fort', 'mdp_change_exige', 'redemarrage_permis'):
        monkeypatch.setattr(m, f, lambda *a, **k: 'admin')
    monkeypatch.setattr(m, 'maj_en_cours', lambda: False)
    monkeypatch.setattr(s, 'confirmer', lambda c, a: 'essai')
    monkeypatch.setattr(s, 'basculer', lambda v, c, couche: bascules.append((v, couche)) or {})
    m.op('maj_lancer', source='envoi', couche='appli')
    assert appels[-1][-4:] == ['--source', m.MAJ_DIR, '--couche', 'appli']
    m.op('maj_lancer')
    assert appels[-1][-1] == 'maj-appliquer'
    m.op('basculer', version='1.8.0', couche='appli')
    with pytest.raises(m.Refus, match='redémarrage du système en cours'):
        m.op('basculer', version='0.0.1', couche='socle')          # la machine redémarre déjà
    module('voie').rouvrir()
    m.op('basculer', version='0.0.1', couche='socle')
    module('voie').rouvrir()
    assert bascules == [('1.8.0', 'appli'), ('0.0.1', 'socle')]
    for a in ({'version': '1.8.0'}, {'version': '1.8.0', 'couche': 'noyau'}):
        with pytest.raises(ValueError):
            m.op('basculer', **a)
    with pytest.raises(ValueError):
        m.op('maj_lancer', couche='--source')
    u = '0f3c2a1e-6b7d-4c58-9a10-5e2d7b8c9f41'
    for n in ('SHA256SUMS', f'socle_0.0.1_{u}.root.raw', 'socle_0.0.1.efi', f'{NOM}_1.8.0_{u}.appli-verity.raw',
              f'{NOM}_1.8.0.manifeste.sig', f'{NOM}.paires', 'arm64_SHA256SUMS', f'arm64_{NOM}.paires', f'arm64_socle_0.0.1_{u}.root.raw'):
        assert m.NOM_MAJ_RE.fullmatch(n), n
    for n in (f'{NOM}_1.8.0.efi', 'autre.paires', '../SHA256SUMS', 'arm64_autre.paires', 'arm64_arm64_SHA256SUMS', 'armhf_SHA256SUMS'):
        assert not m.NOM_MAJ_RE.fullmatch(n), n


def test_copie_du_socle_conforme():
    """appliance/socle-immuable = un même commit du dépôt du socle, quand il est à côté : jamais retouchée ici, jamais prise
    dans un arbre en cours d'édition."""
    ref = next((r for r in (RACINE.parent / '.wt-socle-separe', RACINE.parent / 'socle-immuable') if (r / 'bin/socle_couches.py').exists()), None)
    if ref is None:
        pytest.skip('socle à deux images absent du workspace (dépôt cloné seul)')

    def git(*a, entree=None):
        return subprocess.run(['git', '-C', str(ref), *a], input=entree, capture_output=True, text=True, check=True).stdout.split()
    copie = APPLIANCE / 'socle-immuable'
    fichiers = sorted(str(p.relative_to(copie)) for x in ('bin', 'construction', 'initramfs', 'systemd', 'outils')
                      for p in (copie / x).rglob('*') if p.is_file() and '__pycache__' not in p.parts)
    assert len(fichiers) > 30
    ici = git('hash-object', '--stdin-paths', entree='\n'.join(str(copie / f) for f in fichiers))
    for c in git('log', '--format=%H', '-60'):
        r = subprocess.run(['git', '-C', str(ref), 'rev-parse', *(f'{c}:{f}' for f in fichiers)], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.split() == ici:
            return
    pytest.fail('copie du socle : ne correspond à aucun commit récent du dépôt du socle (la recopier entière)')

# ============================================================================================== reprise d'une installation Docker
def test_reprise_docker_par_kbak(tmp_path):
    """Une sauvegarde .kbak faite par le conteneur (dossier /data) se restaure telle quelle dans l'appliance
    (/var/lib/<appli>/data) : même nom d'appli dans l'en-tête, chemins relatifs au dossier de données, même format."""
    try:
        kbak = importlib.import_module('ksocle.kbak')
    except ImportError as e:
        pytest.skip(f'ksocle.kbak non importable ici : {e}')
    docker = tmp_path / 'docker-data'
    (docker / 'secrets').mkdir(parents=True)
    (docker / f'{NOM}.sqlite').write_bytes(b'SQLite format 3\x00' + b'\x00' * 100)
    (docker / 'secrets' / 'session.key').write_text('cle')
    os.environ['KBAK_ZSTD_CLI'] = '' if importlib.util.find_spec('zstandard') else '1'
    if not importlib.util.find_spec('zstandard') and subprocess.run(['sh', '-c', 'command -v zstd'],
                                                                     capture_output=True).returncode:
        pytest.skip('ni zstandard ni zstd')
    f = tmp_path / 'sauvegarde.kbak'
    kbak.creer(str(f), appli=NOM, version='1.7.0', hote='conteneur', phrase='une phrase de passe assez longue',
               dossier=str(docker))
    appliance = tmp_path / 'var' / 'lib' / NOM / 'data'
    entete, manifeste = kbak.ouvrir(str(f), 'une phrase de passe assez longue', str(appliance))
    assert entete['app'] == NOM
    kbak.verifier_compatibilite(entete, NOM, '1.8.0')
    assert (appliance / f'{NOM}.sqlite').read_bytes() == (docker / f'{NOM}.sqlite').read_bytes()
    assert (appliance / 'secrets' / 'session.key').read_text() == 'cle'


def test_agent_messages_dans_la_langue_de_linterface(env, monkeypatch):
    """Raisons de refus du socle en anglais quand l'interface est en anglais ; valeurs de configuration jamais touchées."""
    m, _, _ = env
    a = module('agent')
    monkeypatch.setattr(m, 'SOCLE_PY', str(SOCLE_PY))
    req = {'action': 'basculer', 'args': {'couche': 'appli', 'version': 'x'}}
    fr, en = (a.traiter(m.UID, json.dumps({**req, 'langue': x}).encode())['error'] for x in ('fr', 'en'))
    assert (fr, en) == ('version x.y.z attendue', 'version x.y.z expected')
    assert a.traiter(1234, b'{"action": "etat", "langue": "en"}')['error'] == 'action denied to this caller'
    refus = '2026-12-29T01:00:00Z exemple 1.7.2 : manifeste trop grand'
    monkeypatch.setattr(m, 'op', lambda action, **k: {'refus': refus, 'motif': 'version invalide'})
    r = a.traiter(m.UID, b'{"action": "etat", "langue": "en"}')['result']
    assert r == {'refus': '2026-12-29T01:00:00Z exemple 1.7.2: manifest too large', 'motif': 'version invalide'}
    assert a.traiter(m.UID, b'{"action": "etat"}')['result']['refus'] == refus
    assert a.traiter(m.UID, b'{"action": "config_lire", "langue": "en"}')['result']['refus'] == refus


def test_motifs_et_alertes_en_anglais(env, monkeypatch):
    """Page Système immuable en anglais : motif écrit par le moteur ou la console traduit, motif saisi laissé tel quel ;
    chaque alerte propre à l'appliance porte son texte anglais."""
    m, _, _ = env
    monkeypatch.setattr(m, 'SOCLE_PY', str(SOCLE_PY))
    liste = [{'n': n, 'motif': x, 'auteur': 'console'} for n, x in enumerate((
        'première mise en service', 'modifiée depuis l\'interface', 'retour à la version 3', 'console : adresse',
        'choix au démarrage : version 2 (locale) du 2026-12-01', 'travaux du premier démarrage', None))]
    rep = {'ok': True, 'result': liste}
    assert m.traduire(rep, 'config_liste', 'fr') is rep
    en = m.traduire(rep, 'config_liste', 'en')['result']
    assert [x['motif'] for x in en] == ['first start', 'changed from the interface', 'return to version 3', 'console: adresse',
                                        'choice at boot: version 2 (locale) of 2026-12-01', 'travaux du premier démarrage', None]
    assert [x['auteur'] for x in en] == ['console'] * len(liste)
    dossier, vues = Path(m.__file__).parent, 0
    for f in ('premier.py', 'ctl.py', 'voie.py'):
        for n in ast.walk(ast.parse((dossier / f).read_text(encoding='utf-8'))):
            if isinstance(n, ast.Call) and getattr(n.func, 'attr', '') == 'alerte' and len(n.args) > 2 \
                    and getattr(n.args[1], 'value', None) in ('info', 'warning', 'danger'):
                vues += 1
                assert len(n.args) == 4, f'{f}:{n.lineno} : alerte sans texte anglais'
    assert vues >= 5, 'relevé cassé'



def test_moteur_charge_le_vrai_socle(monkeypatch):
    """Essai réel du 2026-12-29 : socle.py chargé par son chemin, puis socle_couches.py, sans KeyError."""
    m = module('moteur')
    monkeypatch.setattr(m, 'SOCLE_PY', str(APPLIANCE / 'socle-immuable/bin/socle.py'))
    monkeypatch.setattr(m, '_mod', None)
    monkeypatch.delitem(sys.modules, 'socle_immuable', raising=False)
    s = m.socle()
    assert s._couches().S is s
    monkeypatch.delitem(sys.modules, 'socle_immuable')


def test_assistant_renvoie_a_la_console():
    assert f'Environment={N}_APPLIANCE=1' in texte_unite(f'{NOM}.service').splitlines()


def test_banniere_ne_relance_jamais_la_console(env, monkeypatch):
    """La console du socle tourne dans getty@tty1 et appelle ce code (essai réseau, reset-admin) : relancer cette unité
    la tuait avant que la minuterie de retour arrière du réseau soit armée."""
    m, appels = env[0], []
    monkeypatch.delenv('SOCLE_APPLI_ACTIF', raising=False)
    monkeypatch.setattr(m, '_run', lambda cmd, *a, **k: appels.append(cmd) or subprocess.CompletedProcess(cmd, 0, '', ''))
    m.banniere()
    assert ['agetty', '--reload'] in appels
    assert not any('getty@tty1' in ' '.join(c) for c in appels)


@pytest.mark.skipif(not shutil.which('gpg'), reason='gpg absent')
def test_cle_de_publication(tmp_path):
    """Clé publique seule, la même dans les deux formats (jamais la clé privée) ; son empreinte est figée par l'appli."""
    vues = set()
    for x in ('asc', 'gpg'):
        r = subprocess.run(['gpg', '--homedir', str(tmp_path), '--batch', '--show-keys', '--with-colons',
                            str(APPLIANCE / 'socle' / f'{NOM}-publication.{x}')], capture_output=True, text=True)
        types = [li.split(':')[0] for li in r.stdout.splitlines()]
        assert types.count('pub') == 1 and 'sec' not in types and 'ssb' not in types
        vues.add([li.split(':')[9] for li in r.stdout.splitlines() if li.startswith('fpr:')][0])
    assert len(vues) == 1


def test_construction_arretee_sans_cle(tmp_path):
    """Sans la clé publique, la construction s'arrête avant tout travail, en disant quel fichier manque."""
    ligne = next(l for l in (APPLIANCE / 'build-appli.sh').read_text().splitlines() if l.startswith('[ -s "$CLE" ]'))
    r = subprocess.run(['bash', '-c', f'CLE="$1"; {ligne}; echo suite', '_', str(tmp_path / 'absente.gpg')],
                       capture_output=True, text=True)
    assert r.returncode == 1 and 'suite' not in r.stdout and f'{NOM}-publication.gpg' in r.stderr


def test_un_seul_nom_pour_le_code_de_premier_acces():
    """Interface, console, commandes et manuels disent « Code de premier accès » / « First access code »."""
    ancien = re.compile(r"codes?[\s'\"]+(?:de l|d)(?:\\?['’]|&#39;)enr[ôo]lement|enroll?ment[\s'\"]+codes?\b", re.I)
    fichiers = [f for d in (CODE, APPLIANCE) for f in d.rglob('*') if f.suffix in ('.py', '.js', '.json', '.html', '.sh', '.xml', '.md', '.service')
                and not {'_vendor', 'commun', 'socle-immuable', 'tests', 'node_modules', '__pycache__'} & set(f.relative_to(RACINE).parts)]
    fichiers += [*RACINE.glob('README*.md'), *(RACINE / 'docs').glob('*.md')]
    assert [str(f.relative_to(RACINE)) for f in fichiers if f.is_file() and ancien.search(f.read_text(encoding='utf-8', errors='replace'))] == []
