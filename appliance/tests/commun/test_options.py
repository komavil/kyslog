# SPDX-License-Identifier: AGPL-3.0-or-later
"""Options de la déclaration (ksocle.appliance.declarer) jouées contre le moteur de l'appli, avec une déclaration d'essai :
autres comptes du moteur root, services et contrôle de santé en plus, retour de configuration sans ancien accès, secrets
jamais montrés, gestes du démarrage."""
from __future__ import annotations

import dataclasses
import json
import os
import socket
import stat
import threading
from pathlib import Path

import pytest

from test_appliance import D, IDENTITE, NOM, env, json_seul, module  # noqa: F401  (fixture env)
from test_configuration import confirme, machine_neuve  # noqa: F401  (fixture machine_neuve)
import ksocle.appliance as A  # noqa: E402  (après test_appliance, qui met _vendor dans le chemin)

AUTRE = 962 if D.uid != 962 else 961
vus: list = []


def _op(action, a, confirmer):
    vus.append(action)
    return {'fait': a.get('x')}


@pytest.fixture
def options(monkeypatch):
    """Déclaration de l'appli, avec deux actions dont une réservée à un autre compte ; posée avant `env`, qui recharge le moteur."""
    vus.clear()
    d = dataclasses.replace(D, actions=('commune_essai', 'noter_essai'), op=_op, appelants={AUTRE: {'noter_essai', 'apropos'}})
    monkeypatch.setattr(A, '_declaration', d)
    monkeypatch.setattr(os, 'chown', lambda *a: None)
    return d


# ============================================================================================== autres comptes du moteur root
def test_appelant_limite_a_ses_actions(options, env, capsys):  # noqa: F811
    m, a = env[0], module('agent')

    def dit(uid, action, **k):
        return a.traiter(uid, json.dumps({'action': action, 'args': k}).encode())
    assert dit(AUTRE, 'noter_essai', x=3) == {'ok': True, 'result': {'fait': 3}} and dit(AUTRE, 'apropos')['ok']
    connues = m.actions_connues()
    assert {'reinitialiser', 'acces_systeme_ouvrir', 'root_mot_de_passe', 'cles_ssh', 'config_retour', 'distante_reprendre',
            'acces_sceller', 'acces_lire', 'basculer', 'config_courante', 'commune_essai'} <= connues
    for x in (connues - {'noter_essai', 'apropos'}) | {'rm -rf', '', 'op'}:
        assert dit(AUTRE, x) == {'ok': False, 'error': 'action refusée à cet appelant'}, x
    # action réservée : ni le service, ni un compte non déclaré
    assert not dit(m.UID or 4321, 'noter_essai')['ok'] and not dit(AUTRE + 1, 'apropos')['ok'] and dit(0, 'noter_essai')['ok']
    assert vus == ['noter_essai', 'noter_essai']
    err = capsys.readouterr().err
    assert f'refus, compte {AUTRE} : reinitialiser' in err and 'rm -rf' not in err
    for _ in range(50):
        dit(AUTRE, 'reinitialiser')
    assert capsys.readouterr().err == ''                      # déjà dit : le journal n'est pas noyé


def test_socket_propre_a_l_appelant(options, env, monkeypatch):  # noqa: F811
    m, a = env[0], module('agent')
    moi = os.getuid()
    monkeypatch.setitem(options.appelants, moi, {'noter_essai'})
    srv = a.ouvrir(m.sock_appelant(moi), moi, (0, moi), a.CONNEXIONS_APPELANT)
    ferme = a.ouvrir(m.SOCK, m.GID, (0, 4321))
    for s in (srv, ferme):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        def demander(sock):
            with socket.socket(socket.AF_UNIX) as c:
                c.connect(sock)
                c.sendall(b'{"action": "noter_essai", "args": {"x": 1}}\n')
                return json.loads(c.makefile().readline())
        assert demander(srv.server_address) == {'ok': True, 'result': {'fait': 1}}
        if moi:
            assert demander(ferme.server_address)['error'] == 'appelant refuse'      # socket du service : pas ce compte
        d = Path(srv.server_address)
        assert d.parent.name.endswith(f'-{moi}') and stat.S_IMODE(d.stat().st_mode) == 0o660
        assert stat.S_IMODE(d.parent.stat().st_mode) == 0o750 and str(d.parent) != m.RUN
    finally:
        for s in (srv, ferme):
            s.shutdown()
            s.server_close()


def test_pause_vue_par_l_appelant(options, env, monkeypatch):  # noqa: F811
    """Copie de la pause dans son dossier ; aucune action neuve pendant la pause ; celle qui a commencé finit d'abord."""
    m, v = env[0], module('voie')
    copie = Path(m.run_appelant(AUTRE)) / 'pause.json'
    v._poser('services')
    assert json.loads(copie.read_text()) == json.loads(Path(v.PAUSE).read_text()) and stat.S_IMODE(copie.stat().st_mode) == 0o640
    with pytest.raises(m.Refus):
        m.op('noter_essai')
    v._lever()
    assert not copie.exists() and not os.path.exists(v.PAUSE)
    v.fermer_avant_arret()
    assert copie.exists()
    v.rouvrir()
    assert not copie.exists() and m.op('noter_essai', x=1) == {'fait': 1}
    entre, sortir, ordre = threading.Event(), threading.Event(), []

    def lente(action, a, confirmer):
        entre.set()
        sortir.wait(10)
        ordre.append('action finie')
        return {}
    monkeypatch.setattr(m, 'D', dataclasses.replace(options, op=lente))
    f = threading.Thread(target=lambda: m.op('noter_essai'))
    f.start()
    assert entre.wait(10)
    with m.verrou():                                          # le verrou global reste libre pour l'administrateur
        pass
    p = threading.Thread(target=lambda: (v._poser('services'), ordre.append('pause posée')))
    p.start()
    sortir.set()
    f.join(10)
    p.join(10)
    assert ordre == ['action finie', 'pause posée']


# ============================================================================================== santé, services, travaux
def test_sante_des_autres_services(env, monkeypatch):  # noqa: F811
    m, _, t = env
    v = module('voie')
    etats, malade = {'autre-essai.service': 'active'}, []

    def plus():
        if malade:
            raise RuntimeError('file bloquée')
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, unites=('autre-essai.service',), sante_plus=plus))
    monkeypatch.setattr(m, '_etat_service', lambda u: etats.get(u, 'active'))
    monkeypatch.setattr(m, 'maj_en_cours', lambda: False)
    monkeypatch.setattr(v.time, 'sleep', lambda s: None)
    monkeypatch.setattr(v, 'occupe', lambda *a, **k: ([], []))

    class Reponse:
        status = 200

        def read(self, n):
            return b'{"ok": true}'

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    monkeypatch.setattr('urllib.request.urlopen', lambda *a, **k: Reponse())
    assert m.repond() == {'ok': True} and v.crochet(['verifier', 'services']) == 0
    malade.append(1)
    with pytest.raises(RuntimeError, match='file bloquée'):
        m.repond()
    malade.clear()
    etats['autre-essai.service'] = 'failed'
    with pytest.raises(RuntimeError, match='autre-essai.service failed'):
        m.repond()
    assert v.crochet(['verifier', 'services']) == 1 and m.sain(attente=5) == 1


def test_travaux_bloques_de_l_appli(env, monkeypatch):  # noqa: F811
    m, v = env[0], module('voie')
    monkeypatch.setattr(m, 'maj_en_cours', lambda: False)
    monkeypatch.setattr(m, '_etat_service', lambda u: 'active')
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, occupe=lambda complet: (
        [('copie de « x »', 'copy of "x"')], [('copie de « y »', 'copy of "y"')])))
    assert v.occupe() == (['copie de « x »'], ['copie de « y »'])
    assert m._en_anglais('copie de « y »') == 'copy of "y"'


def test_environnement_des_autres_services(env, monkeypatch):  # noqa: F811
    m, _, _ = env
    appels = []
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, services=lambda d, relancer: appels.append(relancer) or len(appels) == 2))
    d = m.FORMAT.defaut()
    assert m.ecrire_services(d, relancer=False) is True       # environnement du service neuf
    assert m.ecrire_services(d) is True and m.ecrire_services(d) is False and appels == [False, True, True]


# ============================================================================================== retour de configuration, secrets
@json_seul
def test_un_retour_ne_rend_jamais_un_acces(env, monkeypatch, tmp_path, capsys):  # noqa: F811
    """Format qui garde des accès et un secret : seuls les réglages nommés reviennent, par la page comme par le menu ; rien de
    secret n'est montré."""
    m, s, _ = env
    c, ctl, f = module('cycle'), module('ctl'), module('formats')

    class Avec(f.FormatJson):
        def valider(self, d):
            return {**super().valider(d), 'groupes': list((d or {}).get('groupes') or []), 'cle': str((d or {}).get('cle') or '')}

        def reels(self, signee):
            return {**super().reels(signee), 'groupes': signee['groupes'], 'cle': signee['cle']}

        def publique(self, d):
            return {**d, 'cle': bool(d['cle'])}
    monkeypatch.setattr(m, 'FORMAT', Avec(NOM))
    ok = confirme(m, s)
    a = {'identite': IDENTITE, 'groupes': ['anciens-admins'], 'cle': 'secret-un'}
    c.changer(m.FORMAT.valider(a), 'un', 'adm')
    c.changer(m.FORMAT.valider({**a, 'groupes': ['admins'], 'cle': 'secret-deux', 'syslog': 'journal.exemple.lan'}), 'deux', 'adm')
    vu = m.op('config_lire', n=1)
    assert [x['cle'] for x in vu['diff']] == ['syslog']       # ce qui changerait vraiment
    assert 'secret-' not in json.dumps([vu, m.op('config_courante')])
    (tmp_path / 'v1').write_bytes(s.config_lire(1))
    (tmp_path / 'v2').write_bytes(s.config_lire(2))
    monkeypatch.setattr(ctl.os, 'geteuid', lambda: 0)
    assert ctl.main(['socle-config-revenir', str(tmp_path / 'v2'), str(tmp_path / 'v1'), str(tmp_path / 'sortie')]) == 0
    m.op('config_retour', n=1, **ok)
    for d in (c.courante(), m.FORMAT.lire((tmp_path / 'sortie').read_bytes())):
        assert (d['groupes'], d['cle'], d['syslog']) == (['admins'], 'secret-deux', '')
    # sortie déjà là, fichier illisible : refus, la version en service reste
    assert ctl.main(['socle-config-revenir', '-', str(tmp_path / 'v1'), str(tmp_path / 'sortie')]) == 1
    (tmp_path / 'v1').write_text('abîmé')
    assert ctl.main(['socle-config-revenir', '-', str(tmp_path / 'v1'), str(tmp_path / 'autre')]) == 1
    assert not (tmp_path / 'autre').exists() and 'non reprise' in capsys.readouterr().err


def test_format_sans_reglage_nomme_refuse(env):  # noqa: F811
    f = module('formats')
    with pytest.raises(ValueError, match='REVENIR'):
        f.Format().revenir({'comptes': []}, {'comptes': ['x']})


# ============================================================================================== gestes du démarrage
@json_seul
def test_gestes_du_demarrage(machine_neuve, monkeypatch):  # noqa: F811
    m, s, demarrer = machine_neuve
    chaque, une = [], []

    def deploiement(p, adresse):
        une.append((p.get(f'{NOM}.hostname'), adresse))
        if len(une) == 1:
            raise RuntimeError('serveur injoignable')
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, premier=lambda c, e: chaque.append(sorted(e)[0]), deploiement=deploiement))
    demarrer(hostname='srv-01a')
    assert une == [('srv-01a', '192.0.2.20')] and len(chaque) == 1
    assert m.alertes()[f'{NOM}-premier']['niveau'] == 'warning' and 'injoignable' in m.alertes()[f'{NOM}-premier']['message']
    demarrer(hostname='srv-01a')
    assert len(une) == 1 and len(chaque) == 2                 # essayé une fois ; l'autre geste, à chaque démarrage
    # machine coupée avant ce geste : fait au démarrage suivant
    m.ecrire_json(m.ETAT, {**m.lire_json_sans_lien(m.ETAT), 'deploiement': True})
    demarrer(hostname='srv-01a')
    assert len(une) == 2 and f'{NOM}-premier' not in m.alertes() and 'deploiement' not in m.lire_json_sans_lien(m.ETAT)


def test_reglages_propres_du_fichier_de_setup(env, monkeypatch):  # noqa: F811
    m, _, _ = env
    plus, recus = ({'cle': 'serveur', 'motif': r'[a-z.]+', 'secret': False},), []
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, setup_plus=plus))
    monkeypatch.setattr(m.setup(), 'charger', lambda app, label, p=(): recus.append(p))
    m.fichier_setup()
    m.installation_auto()
    assert recus == [plus, plus]
