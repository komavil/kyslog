# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès système (socle_acces.py) et réinitialisation, vus du moteur root de l'appli : confirmations, arguments bornés, mot de passe
root de la mise en service, crochet SOCLE_REINITIALISER."""
import os
import types

import pytest

from test_appliance import D, NOM, env, module  # noqa: F401

CONF = {'machine': f'{NOM}-01a', 'utilisateur': 'adm', 'secret': 'un-mot-de-passe-long'}
SECRET = 'un-mot-de-passe-root'


@pytest.fixture
def acces(env, monkeypatch):  # noqa: F811
    """Vrai module du socle ; les commandes du système (sshd, nft, usermod, systemctl) sont notées, pas lancées."""
    m, s, t = env
    a, faits = s._acces(), []
    monkeypatch.setattr(s, 'RUN', str(t / 'run-socle'))
    (t / 'cgroup').mkdir()      # aucune session : jamais celles de la machine qui lance l'essai (illisibles dans un conteneur)
    monkeypatch.setattr(s, 'CGROUPES', str(t / 'cgroup'))
    os.makedirs(s.RUN, exist_ok=True)
    garde = {}
    monkeypatch.setattr(s, 'sceller', lambda n, b: garde.__setitem__(n, b) or True)
    monkeypatch.setattr(s, 'sceau_lire', lambda n: garde.get(n))
    monkeypatch.setattr(s, 'run', lambda c, **k: faits.append(c) or types.SimpleNamespace(returncode=0, stdout='{}', stderr=''))
    monkeypatch.setattr(s, 'alerte', lambda *x, **k: faits.append(['alerte', *x]))
    monkeypatch.setattr(s, 'console_audit', lambda *x, **k: faits.append(['audit', *x[:2]]))
    monkeypatch.setattr(a, '_ombre', lambda h: faits.append(['ombre', bool(h)]))
    monkeypatch.setattr(a, '_ecrire_ssh', lambda r, adresse=None: faits.append(['ssh', list(r)]))
    m.confirmation_definir(CONF['secret'], 'essai')
    s.VERIFICATEUR = m.verificateur
    monkeypatch.setattr(s.socket, 'gethostname', lambda: CONF['machine'])
    return types.SimpleNamespace(m=m, s=s, t=t, faits=faits, garde=garde, op=lambda x, **k: m.op(x, auteur='adm', **k))


def test_ouvrir_demande_mot_de_passe_root_et_confirmation(acces):
    e = acces.s.SocleErreur
    with pytest.raises(e, match='mot de passe root'):
        acces.op('acces_systeme_ouvrir', duree='1h', ssh=True, reseaux=[], confirmation=CONF)
    with pytest.raises(e, match='confirmation refusée'):
        acces.op('root_mot_de_passe', nouveau=SECRET, confirmation={**CONF, 'secret': 'faux'})
    with pytest.raises(e, match='12 à 256'):
        acces.op('root_mot_de_passe', nouveau='court', confirmation=CONF)
    assert acces.op('root_mot_de_passe', nouveau=SECRET, confirmation=CONF)['mot_de_passe'] is True
    assert SECRET.encode() not in b''.join(acces.garde.values()), 'le mot de passe est gardé en empreinte'
    r = acces.op('acces_systeme_ouvrir', duree='8h', ssh=True, reseaux=['192.0.2.0/24'], confirmation=CONF)
    assert r['ouvert'] and r['ssh'] and r['par'] == acces.m._transmis('adm', True) and r['reseaux'] == ['192.0.2.0/24'] and r['fin'] and not r['permanent']
    assert acces.op('acces_systeme_lire')['ouvert'] is True
    # fermer durcit : sans confirmation
    assert acces.op('acces_systeme_fermer')['ouvert'] is False and ['ombre', False] in acces.faits


@pytest.mark.parametrize('action, args', [
    ('acces_systeme_ouvrir', {'duree': '2h', 'ssh': False, 'reseaux': []}),
    ('acces_systeme_ouvrir', {'duree': '1h', 'ssh': True, 'reseaux': 'tous'}),
    ('acces_systeme_ouvrir', {'duree': '1h', 'ssh': True, 'reseaux': ['192.0.2.1; reboot']}),
    ('cles_ssh', {'cles': ['command="sh" ssh-ed25519 ' + 'A' * 68]}), ('cles_ssh', {'cles': [1]}), ('cles_ssh', {'cles': ['x'] * 33}),
    ('reinitialiser', {'choix': 'tout'})])
def test_arguments_refuses(acces, action, args):
    acces.op('root_mot_de_passe', nouveau=SECRET, confirmation=CONF)
    acces.faits.clear()
    with pytest.raises((ValueError, acces.s.SocleErreur)):
        acces.op(action, confirmation=CONF, **args)
    assert not acces.faits or ['ombre', True] not in acces.faits


def test_mot_de_passe_root_a_la_premiere_mise_en_service_seulement(acces, monkeypatch):
    p = module('premier')
    p.mot_de_passe_root({})
    assert 'acces-systeme' not in acces.garde
    p.mot_de_passe_root({f'{NOM}.root_password': SECRET})
    assert acces.s._acces().root_verifier(SECRET) and not acces.s._acces().root_verifier('autre-mot-de-passe')
    dits = []
    monkeypatch.setattr(acces.m, 'alerte', lambda *x: dits.append(x))
    p.mot_de_passe_root({f'{NOM}.root_password': 'court'})
    assert dits and dits[0][:2] == (f'{NOM}-root', 'warning') and acces.s._acces().root_verifier(SECRET)


def test_reinitialisation_refusee_pendant_un_travail(acces, monkeypatch, capsys):
    voie = module('voie')
    monkeypatch.setattr(voie, 'occupe', lambda: (['sauvegarde en cours'], []))
    assert acces.m.reinitialisation(['pret', 'donnees']) == 1 and 'sauvegarde en cours' in capsys.readouterr().err
    monkeypatch.setattr(voie, 'occupe', lambda: ([], []))
    assert acces.m.reinitialisation(['pret', 'donnees']) == 0
    assert acces.m.reinitialisation(['pret', 'autre']) == acces.m.reinitialisation([]) == 2


def test_reinitialiser_hors_du_verrou_du_moteur(acces, monkeypatch):
    """Le crochet « pret », autre processus, essaie le verrou du moteur : tenu par la demande elle-même, il refuserait toujours."""
    vus = []
    monkeypatch.setattr(acces.s._acces(), 'reinitialiser', lambda *a: vus.append(module('voie')._moteur_libre()) or {'choix': a[0]})
    assert acces.op('reinitialiser', choix='reglages', confirmation=CONF) == {'choix': 'reglages'} and vus == [True]


def test_reglages_effaces_au_demarrage(acces, monkeypatch, tmp_path):
    m, lances = acces.m, []
    for n in ('ETC', 'TLS', 'COUPURE_DIR', 'DONNEES_APP'):
        d = tmp_path / n
        (d / 'sous').mkdir(parents=True)
        (d / 'fichier').write_text('x')
        monkeypatch.setattr(m, n, str(d))
    dehors = tmp_path / 'dehors'
    dehors.mkdir()
    (dehors / 'garde').write_text('x')
    os.symlink(dehors, tmp_path / 'ETC' / 'lien')
    rc = [1]
    monkeypatch.setattr(m, 'env_ctl', lambda: {})
    monkeypatch.setattr(m, 'en_compte', lambda c, *a, **k: lances.append(c) or types.SimpleNamespace(returncode=rc[0], stdout='', stderr='base illisible'))
    assert m.reinitialisation(['appliquer', 'reglages']) == 1 and (tmp_path / 'ETC' / 'fichier').exists()     # rien d'autre effacé
    rc[0] = 0
    assert m.reinitialisation(['appliquer', 'reglages']) == 0
    assert lances[-1][-1 - len(D.tables_reglages):] == ['reglages-effacer', *D.tables_reglages]
    for n in ('ETC', 'TLS', 'COUPURE_DIR'):
        assert os.listdir(tmp_path / n) == [], n                       # le dossier, point de montage, reste
    assert (dehors / 'garde').exists() and (tmp_path / 'DONNEES_APP' / 'fichier').exists()
    assert m.reinitialisation(['appliquer', 'donnees']) == 0 and len(lances) == 2
