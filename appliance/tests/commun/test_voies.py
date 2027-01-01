# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mise en service d'une mise à jour sans vrai redémarrage (SOCLE_VOIES) : déclaration de l'appli comparée à ses unités, crochet
SOCLE_VOIE_PRETE (ksocle.appliance.voie) libre, occupé ou bloqué, contrôle de santé après bascule, bascule et retour arrière
par le vrai socle_voies.py (systemctl, dm-verity et montages simulés), accès scellés (T-13) après un simple redémarrage des
services, format de la base relisible par la version précédente. Rien n'est redémarré ici, ni kexec ni soft-reboot."""
from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import http.server
import importlib
import importlib.util
import io
import json
import os
import re
import shlex
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest

from test_acces_scelles import H, MDP, SERVICE, SITE, connexion, machine  # noqa: F401  (fixture machine)
from test_configuration import boucles_lancees
from test_appliance import A_CHAUD, a_chaud_seul, APPLIANCE, CODE, D, N, NOM, PAQUET, RACINE, SYSTEMD, app_conf, env, module, texte_unite, unite  # noqa: F401  (fixture env)

CTL = f'/usr/sbin/{NOM}-ctl'
# n'exécute que /bin/sh et journalctl, du socle : affiche la cause d'un arrêt, rien de l'image de l'appli
SANS_CODE = {f'{NOM}-echec.service'}
VOIES = [x for x in ('services', 'soft-reboot', 'kexec') if x not in D.ecarts]


@pytest.fixture
def voie(env, monkeypatch):  # noqa: F811
    """(voie, moteur, dossier des travaux) ; une seconde d'horloge par tour d'attente, sans dormir."""
    m, _, _ = env
    v = module('voie')
    monkeypatch.setattr(v, 'RECENT', -61)                         # essais : un travail compte dès son début
    monkeypatch.setattr(os, 'fchown', lambda fd, u, g: None)      # le moteur est root ; pas les tests
    monkeypatch.setattr(m, 'repond', lambda delai=5: {'version': '9.9.9'})
    d = Path(m.DONNEES_APP) / 'travaux'
    d.mkdir(parents=True)
    t = [1000.0]
    monkeypatch.setattr(v, '_horloge', lambda: t[0])
    v.tour = lambda: None
    # horloge de ces deux modules seulement : subprocess dort aussi, en attendant une commande, et avançait l'horloge de l'essai
    horloge = types.SimpleNamespace(**{**vars(time), 'sleep': lambda s: (t.__setitem__(0, t[0] + s), v.tour())})
    monkeypatch.setattr(v, 'time', horloge)
    monkeypatch.setattr(m, 'time', horloge)
    v.horloge = t
    return v, m, d


# ============================================================================================== déclaration
def test_services_toutes_les_unites_qui_executent_l_appli():
    """Une unité de l'appli oubliée continuerait à exécuter l'ancienne version après un remplacement à chaud."""
    if not A_CHAUD:                                          # rien à remplacer à chaud : rien de déclaré
        assert not {'SOCLE_SERVICES', 'SOCLE_A_CHAUD'} & set(app_conf())
        return
    declares = app_conf()['SOCLE_SERVICES'].split()
    assert len(declares) == len(set(declares))
    livrees = {p.name for p in SYSTEMD.glob('*.service') if p.is_file()}      # .path et .timer n'exécutent rien
    # laissée en marche par l'échange à chaud : déclarée avec sa raison (`ecarts`)
    assert set(declares) <= livrees and livrees - set(declares) == SANS_CODE | {u for u in D.ecarts if u.endswith('.service')}
    for u in SANS_CODE:
        ex = re.findall(r'(?m)^Exec\w+=[-+!@:]*(\S+)', (SYSTEMD / u).read_text())
        assert ex == ['/bin/sh'] and f'/usr/lib/{NOM}' not in (SYSTEMD / u).read_text()
    for u in declares:
        assert unite(u)['Service']['ExecStart'].split()[0] in (CTL, '/usr/bin/python3'), u


def test_aucune_unite_ne_survit_a_un_arret(env, tmp_path):  # noqa: F811
    """systemd-soft-reboot.service(8) : une unité sans dépendances par défaut ni conflit avec shutdown.target reste « active »
    d'une racine à l'autre ; un processus épargné garde l'ancienne image montée."""
    for p in (x for x in SYSTEMD.rglob('*') if x.is_file()):
        t = p.read_text()
        assert not re.search(r'(?mi)^(SurviveFinalKillSignal|IgnoreOnIsolate|RefuseManualStop)\s*=\s*(yes|true|1|on)', t), p.name
        assert not re.search(r'(?mi)^KillMode\s*=\s*(none|process)|^SendSIGKILL\s*=\s*(no|false|0|off)', t), p.name
        if re.search(r'(?m)^DefaultDependencies=no', t):
            assert re.search(r'(?m)^Conflicts=.*\bshutdown\.target\b', t) and re.search(r'(?m)^Before=.*\bshutdown\.target\b', t), p.name
    # même question, posée par le socle qui déciderait
    _, s, _ = env
    v = s._voies()
    image = tmp_path / 'image'
    (image / 'etc/systemd').mkdir(parents=True)
    os.symlink(SYSTEMD, image / 'etc/systemd/system')
    v._dossier_appli = lambda: str(image)
    v.S._couches().SOCLE_BAS = str(tmp_path / 'vide')
    assert v._non_rejouees() == []


def test_declaration_comprise_par_le_socle(env):  # noqa: F811
    _, s, _ = env
    v, c = s._voies(), app_conf()
    assert shlex.split(c['SOCLE_VOIE_PRETE']) == [CTL, 'socle-voie-prete']
    # échange à chaud absent : seulement d'une appli qui écrit l'unité de son service (montages, périphériques tenus par lui)
    # soft-reboot absent : déclaré avec sa raison (`ecarts`)
    assert v._liste(c['SOCLE_VOIES']) == VOIES[0 if A_CHAUD else 1:] and (A_CHAUD or D.unite_propre)
    if not A_CHAUD:
        return
    assert v._unites(c) == c['SOCLE_SERVICES'].split()
    plus = v._plus_a_chaud(c)
    for f in (f'usr/lib/{NOM}/{D.paquet}/main.py', f'usr/lib/{NOM}/site-packages/x/y.py', f'usr/lib/{NOM}-socle/{PAQUET}/__init__.py',
              f'usr/sbin/{NOM}-ctl', f'usr/share/{NOM}/x', 'usr/lib/socle-immuable/app.conf'):
        assert v._a_chaud_permis(f, NOM, plus), f
    for f in (f'etc/systemd/system/{NOM}.service', 'etc/nftables.conf', f'usr/lib/sysusers.d/{NOM}.conf', 'usr/lib/systemd/system/x.service',
              'usr/lib/socle-immuable/socle.py', 'usr/lib/x86_64-linux-gnu/libx.so', f'usr/lib/{NOM}/x.pth', 'usr/bin/x'):
        assert not v._a_chaud_permis(f, NOM, plus), f


def test_rien_dans_etc_ne_porte_la_version():
    """Un fichier de /etc qui change à chaque version écarterait toujours la voie « services » : /etc n'y est pas remplacé (vu au banc :
    /etc/issue). La version affichée à la console vient de l'écran du socle et de la bannière réécrite au démarrage."""
    for f in sorted(APPLIANCE.glob('configurer-*.sh')):
        fautes = [ligne for ligne in f.read_text(encoding='utf-8').splitlines()
                  if re.search(r'\$\{?V\b', ligne.split('#')[0]) and re.search(r'>\s*"?/etc/', ligne)]
        assert not fautes, f'{f.name} : {fautes}'


def test_dossiers_a_chaud_sont_ceux_de_la_construction():
    """Où l'image met vraiment le code (build-appli.sh, <appli>-ctl, PYTHONPATH du service)."""
    b, ctl = (APPLIANCE / 'build-appli.sh').read_text(), (APPLIANCE / f'{NOM}-ctl').read_text()
    chemins = re.search(r'PYTHONPATH=(\S+)', ctl).group(1).split(':')
    # root n'a dans son chemin ni les paquets de l'appli ni son code : la déclaration et ksocle seulement
    assert chemins == [f'/usr/lib/{NOM}-socle', f'/usr/lib/{NOM}/{D.paquet}/_vendor'] and f'-m ksocle.appliance {PAQUET} ' in ctl
    assert f'/usr/lib/{NOM}-socle/{PAQUET}/__init__.py' in b
    assert not A_CHAUD or app_conf()['SOCLE_A_CHAUD'] == f'/usr/lib/{NOM}-socle'


def test_travaux_nommes_bornes_et_traduits():
    assert 'sauvegarde' in D.travaux
    for nom, x in D.travaux.items():
        assert x.fr != x.en and (x.duree is None or 600 <= x.duree <= 26 * 3600), nom


# ============================================================================================== crochet
def test_libre(voie, capsys):
    v, m, d = voie
    for x in v.VOIES:
        assert v.crochet(['verifier', x]) == 0
    (d / 'inconnu-1').touch()                              # nom que l'appli n'annonce pas : ignoré
    assert v.crochet(['verifier', 'services']) == 0
    assert not os.path.exists(v.PAUSE)                      # « verifier » ne change rien
    for a in ([], ['verifier'], ['verifier', 'tout'], ['effacer', 'services'], ['apres', 'services'], ['avant', '../x']):
        assert v.crochet(a) == 2


def test_occupe_fait_attendre_toutes_les_voies(voie, capsys):
    v, m, d = voie
    for nom, (texte, _, _) in D.travaux.items():
        (d / f'{nom}-3').touch()
        for x in v.VOIES:
            assert v.crochet(['verifier', x]) == 75
            assert capsys.readouterr().out.strip() == texte
        (d / f'{nom}-3').unlink()
    assert v.crochet(['verifier', 'complet']) == 0


def test_travail_bloque_ne_retient_plus(voie):
    v, m, d = voie
    for nom, (_, _, duree) in D.travaux.items():
        f = d / f'{nom}-1'
        f.touch()
        if duree is None:                                   # plan de micrologiciels : jamais interrompu d'office
            os.utime(f, (1, 1))
            assert v.crochet(['verifier', 'services']) == 75
        else:
            os.utime(f, (time.time() - duree + 60,) * 2)
            assert v.crochet(['verifier', 'services']) == 75
            os.utime(f, (time.time() - duree - 60,) * 2)
            assert v.crochet(['verifier', 'services']) == 0 and v.crochet(['avant', 'services']) == 0
            v.crochet(['apres', 'services', 'reussie'])
            assert any('tenu pour bloqué' in t for t in m.journaux)
        f.unlink()


def test_service_en_echec_ses_restes_ne_comptent_pas(voie, monkeypatch):
    """La mise à jour qui répare un service tombé ne doit pas attendre les fichiers qu'il a laissés."""
    v, m, d = voie
    (d / f'{next(iter(D.travaux))}-1').touch()
    monkeypatch.setattr(m, '_etat_service', lambda u='': 'failed')
    assert v.crochet(['verifier', 'complet']) == 0
    monkeypatch.setattr(m, 'repond', lambda delai=5: (_ for _ in ()).throw(RuntimeError('connexion refusée')))
    assert v.crochet(['verifier', 'services']) == 1 and v.crochet(['verifier', 'soft-reboot']) == 0


def test_action_du_moteur_ou_image_en_cours(voie, monkeypatch, capsys):
    v, m, d = voie
    with m.verrou():
        assert v.crochet(['verifier', 'services']) == 75
    monkeypatch.setattr(m, 'maj_en_cours', lambda: True)
    assert v.crochet(['verifier', 'services']) == 75 and 'mise à jour par image' in capsys.readouterr().out


def test_ecriture_lancee_pendant_le_controle(voie, monkeypatch):
    """Le moteur lance l'écriture d'une image puis rend son verrou pendant que le crochet regarde : vue quand même."""
    v, m, d = voie
    lancee = []
    monkeypatch.setattr(v, '_moteur_libre', lambda: lancee.append(1) or True)
    monkeypatch.setattr(m, 'maj_en_cours', lambda: bool(lancee))
    assert v.crochet(['verifier', 'kexec']) == 75


def test_dossier_des_travaux_piege(voie, tmp_path):
    """Dossier écrit par le service : lien, dossier absent ou noms sans fin ne font ni échouer ni durer le contrôle."""
    v, m, d = voie
    (d / f'{next(iter(D.travaux))}-1').symlink_to('/nulle/part')
    assert v.crochet(['verifier', 'services']) == 75         # lien : un nom comme un autre, jamais suivi
    for f in d.iterdir():
        f.unlink()
    d.rmdir()
    assert v.crochet(['verifier', 'services']) == 0
    d.symlink_to('/nulle/part')
    assert v.crochet(['verifier', 'services']) == 0


def test_avant_attend_puis_suspend(voie):
    v, m, d = voie
    f = d / f'{next(iter(D.travaux))}-1'
    f.touch()
    v.tour = lambda: f.unlink() if v.horloge[0] > 1030 and f.exists() else None
    assert v.crochet(['avant', 'services']) == 0 and 1030 <= v.horloge[0] <= 1035
    assert v.en_pause()['voie'] == 'services' and os.stat(v.PAUSE).st_mode & 0o777 == 0o640
    assert v.crochet(['apres', 'services', 'reussie']) == 0 and v.en_pause() is None and not os.path.exists(v.PAUSE)
    assert v.crochet(['apres', 'services', 'annulee']) == 0  # déjà levée : sans erreur


def test_avant_attente_bornee_refus_clair_et_reprise(voie, capsys):
    v, m, d = voie
    f = d / f'{next(iter(D.travaux))}-1'
    f.touch()
    assert v.crochet(['avant', 'soft-reboot']) == 75
    assert v.ATTENTE <= v.horloge[0] - 1000 <= v.ATTENTE + 2 and v.ATTENTE < 600        # délai du crochet côté socle : 600 s
    assert 'pas fini après' in capsys.readouterr().out and v.en_pause() is None


def test_pause_expire_seule(voie):
    v, m, d = voie
    v.crochet(['avant', 'services'])
    v.horloge[0] += v.PAUSE_MAX - 1
    assert v.en_pause()
    v.horloge[0] += 2
    assert v.en_pause() is None
    Path(v.PAUSE).write_text('{"fin": "x"}')
    assert v.en_pause() is None


def test_crochet_en_panne_ne_bloque_jamais_le_redemarrage_complet(voie, monkeypatch):
    v, m, d = voie
    monkeypatch.setattr(v, 'occupe', lambda: 1 / 0)
    assert v.crochet(['verifier', 'services']) == 1 and v.crochet(['avant', 'kexec']) == 1 and v.en_pause() is None
    assert v.crochet(['verifier', 'complet']) == 0 and v.crochet(['avant', 'complet']) == 0
    (d / f'{next(iter(D.travaux))}-1').touch()                       # travail annoncé, encore lisible : attendu
    assert v.crochet(['verifier', 'complet']) == 75 and v.crochet(['avant', 'complet']) == 75 and v.en_pause() is None


def test_moteur_ferme_pendant_la_pause(voie):
    v, m, d = voie
    v.crochet(['avant', 'services'])
    with pytest.raises(m.Refus, match='mise en service'):
        m.op('reglages_ecrire', reglages={})
    assert m.nettoyage_pret('planifie') == 75 and m.op('voie_etat')['pause'] is True
    v.crochet(['apres', 'services', 'reussie'])
    assert m.op('voie_etat')['pause'] is False and m.nettoyage_pret('planifie') == 0


def test_redemarrage_accorde_plus_rien_ne_demarre(voie, travaux, monkeypatch):
    """Entre l'accord du redémarrage et l'arrêt, un travail neuf serait coupé au milieu : il est refusé. Redémarrage abandonné
    (le socle le dit) ou jamais venu : les travaux reprennent."""
    v, m, d = voie
    nom = next(iter(D.travaux))
    assert m.nettoyage_pret('planifie') == 0 and v.arret_accorde() and m.nettoyage_pret('planifie') == 0
    with pytest.raises(Exception) as e:
        with travaux.en_cours(nom):
            pytest.fail('travail lancé après l\'accord')
    assert e.value.code == 503 and v.crochet(['avant', 'services']) == 75
    assert v.crochet(['apres', 'nettoyage', 'annulee']) == 0 and not v.en_pause()
    v.crochet(['avant', 'services'])
    assert v.crochet(['apres', 'nettoyage', 'annulee']) == 0 and v.en_pause()['voie'] == 'services'      # pas la sienne
    v.crochet(['apres', 'services', 'reussie'])
    # travail commencé juste avant la pause : vu, l'accord est repris
    poser = v.fermer_avant_arret
    monkeypatch.setattr(v, 'fermer_avant_arret', lambda: (poser(), (d / f'{nom}-9').touch()))
    assert m.nettoyage_pret('planifie') == 75 and not v.en_pause()
    (d / f'{nom}-9').unlink()
    monkeypatch.setattr(v, 'fermer_avant_arret', poser)
    assert m.nettoyage_pret('planifie') == 0
    v.horloge[0] += v.ARRET_MAX + 1
    assert not v.en_pause()


def test_bascule_suspend_puis_reprend_si_elle_echoue(voie, monkeypatch):
    v, m, d = voie
    vu = []
    monkeypatch.setattr(m, 'mdp_change_exige', lambda a: None)
    monkeypatch.setattr(m.socle(), 'confirmer', lambda c, a: vu.append(v.en_pause()))
    monkeypatch.setattr(m.socle(), 'basculer', lambda *a: vu.append(v.arret_accorde()) or 1 / 0)
    with pytest.raises(ZeroDivisionError):
        m.op('basculer', version='1.2.3', couche='appli')
    assert vu == [None, True] and not v.en_pause()


def test_ce_que_l_appli_dit_impossible_a_couper(voie, monkeypatch, capsys):
    """`occupe` de la déclaration : ni nettoyage, ni bascule, ni mise en service, quel que soit le nombre d'essais ; contrôle en
    panne : occupé."""
    v, m, d = voie
    for occupe, dit in ((lambda complet: ([('copie en cours', 'copy in progress')], []), 'copie en cours'), (lambda complet: 1 / 0, 'travaux en cours illisibles')):
        monkeypatch.setattr(m, 'D', dataclasses.replace(D, occupe=occupe))
        assert m.nettoyage_pret('integrite', 99) == 75 and v.crochet(['verifier', 'kexec']) == 75 and not v.en_pause()
        assert dit in capsys.readouterr().out
        with pytest.raises(m.Refus, match=dit):
            m.redemarrage_permis()
    assert m._en_anglais('copie en cours') == 'copy in progress'
    # ce qui ne gêne que le redémarrage de la machine entière n'arrête pas les autres voies
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, occupe=lambda complet: ([('disque rattaché', 'disk attached')] if complet else [], [])))
    assert v.crochet(['verifier', 'soft-reboot']) == 0 and v.crochet(['verifier', 'complet']) == 75 and m.nettoyage_pret() == 75


# ============================================================================================== côté service
@pytest.fixture
def travaux(voie, monkeypatch):
    v, m, d = voie
    t = module('travaux')
    monkeypatch.setenv(f'{N}_PAUSE', v.PAUSE)
    monkeypatch.setattr(t.time, 'clock_gettime', lambda h: v.horloge[0])
    t.demarrer(Path(m.DONNEES_APP), NOM)
    return t


def test_pause_vue_par_le_service(voie, travaux):
    v, m, d = voie
    nom = next(iter(D.travaux))
    assert unite(f'{NOM}.service') and f'Environment={N}_PAUSE=/run/{NOM}-socle/pause.json' in \
        texte_unite(f'{NOM}.service')
    with travaux.en_cours(nom):
        assert v.crochet(['verifier', 'services']) == 75
        v._poser('services')
        with travaux.en_cours(nom):                          # suite du travail commencé : jamais coupée au milieu
            assert len(list(d.iterdir())) == 2
    assert list(d.iterdir()) == [] and travaux.en_pause()
    with pytest.raises(Exception) as e:
        with travaux.en_cours(nom):
            pytest.fail('travail lancé pendant la pause')
    assert e.value.code == 503 and e.value.corps('en')['key'] == 'travaux.pause' and 'try again' in e.value.corps('en')['detail']
    assert list(d.iterdir()) == []
    v.crochet(['apres', 'services', 'retour'])
    with travaux.en_cours(nom):
        pass


def test_avancement_suite_et_annonce_exigee(voie, travaux, monkeypatch):
    """Un travail plus long que prévu mais qui avance est attendu ; sa suite n'est pas refusée ; annonce exigée impossible :
    rien ne commence."""
    v, m, d = voie
    nom = next(n for n, t in D.travaux.items() if t.duree)
    with travaux.en_cours(nom) as t:
        f = next(d.iterdir())
        os.utime(f, (1, 1))
        assert v.travaux() == ([], [D.travaux[nom].fr])
        t.avance()
        assert v.travaux() == ([D.travaux[nom].fr], [])
        v._poser('services')
        travaux.ouvrir(nom, suite=True).fermer()
    v.crochet(['apres', 'services', 'reussie'])
    monkeypatch.setattr(travaux, '_dossier', d / 'absent' / 'absent')
    with pytest.raises(OSError):
        travaux.ouvrir(nom, annonce_exigee=True)
    with travaux.en_cours(nom):
        pass


def test_travaux_suspendus_tant_que_la_version_est_a_l_essai(voie, travaux, monkeypatch):
    """Redémarrage complet : /run est vide, la pause d'avant a disparu. Travaux refusés du démarrage à la confirmation ; les gestes
    d'un administrateur et le moteur restent ouverts."""
    v, m, d = voie
    nom, s = next(iter(D.travaux)), m.socle()
    couches = s._couches
    for en_essai, deux, appli, epuises, attendu in ((True, False, None, False, True), (False, True, NOM, False, True), (False, True, None, False, False),
                                                    (False, False, None, False, False), (True, False, None, True, False)):
        monkeypatch.setattr(s, 'en_essai', lambda x=en_essai: x)
        monkeypatch.setattr(s, 'essais_epuises', lambda x=epuises: x)
        monkeypatch.setattr(s, 'deux_images', lambda x=deux: x)
        monkeypatch.setattr(s, '_couches', lambda x=appli: types.SimpleNamespace(essai_en_cours=lambda: x))
        assert v.suspendre_essai() is attendu and travaux.en_pause() is attendu
    monkeypatch.setattr(s, '_couches', couches)
    monkeypatch.setattr(s, 'essais_epuises', lambda: False)
    monkeypatch.setattr(s, 'en_essai', lambda: True)
    module('premier').essai()
    assert travaux.en_pause() and not v.en_pause() and m.op('voie_etat')['pause'] is False
    with pytest.raises(Exception) as e:
        with travaux.en_cours(nom):
            pytest.fail('travail lancé pendant l\'essai')
    assert e.value.code == 503 and m.nettoyage_pret('demande') == 0
    v.rouvrir()                                              # pause de l'arrêt levée : celle de l'essai reste
    assert travaux.en_pause()
    debut = v.horloge[0]
    v.tour = lambda: monkeypatch.setattr(s, 'en_essai', lambda: v.horloge[0] < debut + 300)
    v.suivre_essai()                                         # le moteur attend la confirmation, puis rouvre
    assert debut + 300 <= v.horloge[0] <= debut + 310 and not travaux.en_pause()
    with travaux.en_cours(nom):
        pass


def test_essai_illisible_ou_jamais_confirme_borne(voie, travaux, monkeypatch):
    v, m, d = voie
    monkeypatch.setattr(m.socle(), 'en_essai', lambda: 1 / 0)
    debut = v.horloge[0]
    v.suivre_essai()
    assert v.ESSAI_MAX <= v.horloge[0] - debut <= v.ESSAI_MAX + 10 and not travaux.en_pause()
    v.suspendre_essai()
    v.horloge[0] += v.ESSAI_MAX + 1                           # moteur tombé : la suspension expire seule
    assert not travaux.en_pause()


def test_essai_vu_par_chaque_compte(voie, monkeypatch):
    """Copie pour chaque compte du moteur, dossier ouvert à son groupe même quand le moteur n'a pas encore démarré."""
    v, m, d = voie
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, appelants={os.getuid(): ('x',)}))
    monkeypatch.setattr(m.socle(), 'en_essai', lambda: True)
    monkeypatch.setattr(m.socle(), 'essais_epuises', lambda: False)
    vus = []
    monkeypatch.setattr(os, 'fchown', lambda fd, u, g: vus.append((os.readlink(f'/proc/self/fd/{fd}'), g)))
    v.suspendre_essai()
    for dossier, gid in ((m.RUN, m.GID), (m.run_appelant(os.getuid()), os.getuid())):
        assert (dossier, gid) in vus and os.stat(dossier).st_mode & 0o777 == 0o750 and os.path.isfile(os.path.join(dossier, v.ESSAI))
    assert v.lever_essai() and not v.lever_essai()


def test_pause_dite_a_l_appli(voie, travaux, monkeypatch):
    """`pause` : prévenue une fois la pause posée, puis levée ; `occupe` sait ce qui est demandé."""
    v, m, d = voie
    faits = []
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, pause=lambda x, duree: faits.append((x, round(duree), bool(v.en_pause()))),
                                                    occupe=lambda complet, voie='': faits.append((voie, complet)) or ([], [])))
    monkeypatch.setattr(m, 'maj_en_cours', lambda: False)
    assert v.crochet(['avant', 'kexec']) == 0 and v.crochet(['apres', 'kexec', 'ok']) == 0
    assert faits == [('kexec', v.PAUSE_MAX, True), ('kexec', False), ('kexec', 0, False)]
    faits.clear()
    assert m.nettoyage_pret('demande') == 0
    v.rouvrir()
    assert faits == [(v.ARRET, True), (v.ARRET, v.ARRET_MAX, True), (v.ARRET, True), (v.ARRET, 0, False)]
    faits.clear()
    assert v.occupe() == ([], []) and v.verifier('complet') == 0 and faits == [('', False), ('complet', True)]


def test_appli_qui_ne_suit_pas_la_pause(voie, travaux, monkeypatch):
    """Échec à la pose : voie écartée, pause levée, rien n'est coupé ; échec à la levée : la pause est levée quand même."""
    v, m, d = voie
    monkeypatch.setattr(m, 'maj_en_cours', lambda: False)
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, occupe=None, pause=lambda x, duree: 1 / 0))
    assert v.crochet(['avant', 'services']) == 1 and not travaux.en_pause()
    assert m.nettoyage_pret('demande') == v.PLUS_TARD and not travaux.en_pause()
    (Path(m.RUN)).mkdir(exist_ok=True)
    Path(v.PAUSE).write_text(json.dumps({'voie': 'kexec', 'fin': v.horloge[0] + 60}))
    assert v.crochet(['apres', 'kexec', 'ok']) == 0 and not travaux.en_pause()


def test_essai_dit_a_l_appli_des_qu_elle_repond(voie, monkeypatch):
    v, m, d = voie
    s, faits, debut = m.socle(), [], v.horloge[0]

    def pause(x, duree):
        if v.horloge[0] < debut + 20:
            raise ConnectionRefusedError('pas encore démarrée')
        faits.append((x, duree > 0))
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, pause=pause))
    monkeypatch.setattr(s, 'essais_epuises', lambda: False)
    monkeypatch.setattr(s, 'en_essai', lambda: v.horloge[0] < debut + 300)
    monkeypatch.setattr(s, 'deux_images', lambda: False)
    v.suivre_essai()
    assert faits == [('essai', True), ('essai', False)]


def test_extinction_confirmee_jamais_par_surprise(voie, env, monkeypatch):  # noqa: F811
    v, m, d = voie
    s, ordres, code = env[1], [], [0]
    monkeypatch.setattr(m, 'maj_en_cours', lambda: False)
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, occupe=lambda complet: ([('bande en cours', 'tape running')], [])))
    monkeypatch.setattr(m, '_run', lambda cmd, *a, **k: ordres.append(cmd) or subprocess.CompletedProcess(cmd, code[0], '', ''))
    m.confirmation_definir('un-mot-de-passe-long', 'test')
    s.VERIFICATEUR = m.verificateur
    bon = {'machine': f'{NOM}-01a', 'utilisateur': 'adm', 'secret': 'un-mot-de-passe-long'}
    eteint = lambda: [c for c in ordres if 'poweroff' in c]  # noqa: E731
    monkeypatch.delenv('SOCLE_APPLI_ACTIF', raising=False)
    for c in (None, {**bon, 'secret': 'faux'}, {**bon, 'machine': 'autre'}):
        with pytest.raises((s.SocleErreur, m.Refus)):
            m.op('eteindre', forcer=True, confirmation=c)
    with pytest.raises(m.Refus, match='bande en cours : l.extinction'):
        m.op('eteindre', confirmation=bon)
    assert not eteint()
    assert m.op('eteindre', forcer=True, confirmation=bon) == {'extinction': True}
    assert eteint() == [['systemctl', 'poweroff', '--no-block']]
    code[0] = 1
    with pytest.raises(m.Refus, match='systemd'):
        m.op('eteindre', forcer=True, confirmation=bon)


@pytest.fixture
def arret(voie, env, monkeypatch):  # noqa: F811
    """(voie, moteur, travaux, demander(action, forcer), ordres d'arrêt donnés)."""
    v, m, d = voie
    s, ordres = env[1], []
    nom = next(iter(D.travaux))
    monkeypatch.setattr(m, 'maj_en_cours', lambda: False)
    monkeypatch.setattr(m, 'D', dataclasses.replace(D, occupe=None, pause=None, intouchables=(nom,), travaux={
        **D.travaux, nom: D.travaux[nom]._replace(duree=3600)}))
    monkeypatch.setattr(m, '_run', lambda cmd, *a, **k: ('poweroff' in cmd and ordres.append('eteindre')) or subprocess.CompletedProcess(cmd, 0, '', ''))
    monkeypatch.setattr(s, 'redemarrer_complet', lambda: ordres.append('redemarrage_complet') or 0)
    monkeypatch.delenv('SOCLE_APPLI_ACTIF', raising=False)
    m.confirmation_definir('un-mot-de-passe-long', 'test')
    s.VERIFICATEUR = m.verificateur
    bon = {'machine': f'{NOM}-01a', 'utilisateur': 'adm', 'secret': 'un-mot-de-passe-long'}
    yield v, m, d, lambda action, forcer=True: m.op(action, forcer=forcer, confirmation=bon), ordres
    with contextlib.suppress(FileNotFoundError):
        os.unlink(v.PAUSE)


ARRETS = ('eteindre', 'redemarrage_complet')
JAMAIS = re.escape('attendre la fin, ni extinction ni redémarrage avant (travail figé : redémarrer depuis la console)')


@pytest.mark.parametrize('action', ARRETS)
def test_restauration_jamais_interrompue_meme_forcee(arret, action):
    """Travail intouchable de l'appli, restauration de ksocle annoncée puis en attente : refus sans proposer de forcer, rien de suspendu."""
    v, m, d, demander, ordres = arret
    nom, attente = m.D.intouchables[0], Path(m.DONNEES_APP) / 'appbackup/restauration/EN-ATTENTE'
    attente.parent.mkdir(parents=True)
    for f in (d / f'{nom}-1', d / 'restauration_ksocle-1', attente):
        f.touch()
        for forcer in (True, False):
            with pytest.raises(m.Refus, match=JAMAIS) as e:
                demander(action, forcer)
            assert 'confirmer' not in str(e.value) and 'wait for it to finish, no shutdown or restart before (stuck task: restart from the console)' in m._en_anglais(str(e.value))
        assert len(m.op('voie_etat')['intouchables']) == 1 and m.operations_en_cours() and not v.en_pause()
        f.unlink()
    assert not ordres
    demander(action)
    assert ordres == [action] and v.arret_accorde()


@pytest.mark.parametrize('action', ARRETS)
def test_marqueur_d_un_processus_mort_n_empeche_pas_l_arret(arret, action, monkeypatch):
    v, m, d, demander, ordres = arret
    f = d / f'{m.D.intouchables[0]}-1'
    f.touch()
    os.utime(f, (time.time() - 3700,) * 2)                    # figé au-delà de sa durée
    demander(action)
    f.touch()
    v.annuler_arret()
    monkeypatch.setattr(m, '_etat_service', lambda u: 'failed')
    demander(action)                                           # service mort : ses fichiers sont des restes
    assert ordres == [action] * 2


@pytest.mark.parametrize('action', ARRETS)
def test_travail_intouchable_sans_duree(arret, action, monkeypatch):
    """Déclaré sans durée : il avance, rien ne l'interrompt ; figé quatre heures, une personne peut arrêter, l'automate attend toujours."""
    v, m, d, demander, ordres = arret
    nom = m.D.intouchables[0]
    monkeypatch.setattr(m, 'D', dataclasses.replace(m.D, travaux={**m.D.travaux, nom: m.D.travaux[nom]._replace(duree=None)}))
    f = d / f'{nom}-1'
    f.touch()
    os.utime(f, (time.time() - v.INTOUCHABLE_MAX + 60,) * 2)
    with pytest.raises(m.Refus, match=JAMAIS):
        demander(action)
    os.utime(f, (time.time() - v.INTOUCHABLE_MAX - 60,) * 2)
    assert v.crochet(['verifier', 'soft-reboot']) == 75
    with pytest.raises(m.Refus, match='à confirmer'):
        demander(action, False)
    demander(action)
    assert ordres == [action]


@pytest.mark.parametrize('action', ARRETS)
def test_image_et_mise_en_service_jamais_interrompues(arret, env, action, monkeypatch):  # noqa: F811
    v, m, d, demander, ordres = arret
    with monkeypatch.context() as x:
        x.setattr(m, 'maj_en_cours', lambda: True)
        with pytest.raises(m.Refus, match=f'mise à jour par image : {JAMAIS}'):
            demander(action)
    v._poser('kexec')
    with pytest.raises(m.Refus, match=f'mise en service d.une mise à jour : {JAMAIS}'):
        demander(action)
    v.horloge[0] += v.PAUSE_MAX + 1                            # mise en service morte sans lever sa pause
    with env[1]._verrou_maj(attendre=False) as libre:          # écriture lancée depuis le shell de root
        assert libre and m.op('voie_etat')['intouchables'] == []
        with pytest.raises(m.Refus, match=f'd.une image : {JAMAIS}'):
            demander(action)
    assert not ordres
    demander(action)
    assert ordres == [action]


@pytest.mark.parametrize('action', ARRETS)
def test_action_de_root_jamais_interrompue(arret, action, monkeypatch):
    """Retour de configuration et actions `actions_intouchables` : vus tant qu'ils tournent, oubliés en fin ou en échec."""
    v, m, d, demander, ordres = arret
    monkeypatch.setattr(m, 'D', dataclasses.replace(m.D, actions=('base_restaurer',), actions_intouchables={
        'base_restaurer': ('restauration de la base', 'database being restored')}))
    vus = []

    def pendant(nom, **a):
        if nom in ARRETS:
            return vrai(nom, **a)
        with pytest.raises(m.Refus, match=JAMAIS) as e:
            demander(action)
        vus.append(m._en_anglais(str(e.value)).split(':')[0])
        raise OSError('panne')
    vrai = m._op
    monkeypatch.setattr(m, '_op', pendant)
    for nom in ('base_restaurer', 'config_retour'):
        with pytest.raises(OSError):
            m.op(nom)
    assert vus == ['database being restored', 'configuration being restored'] and not m.ACTIONS_EN_COURS
    m.ACTIONS_EN_COURS[0] = ('figée', time.monotonic() - m.ACTION_MAX - 1)
    demander(action)
    m.ACTIONS_EN_COURS.clear()
    assert ordres == [action]


@pytest.mark.parametrize('action', ARRETS)
def test_restauration_commencee_entre_l_accord_et_l_arret(arret, action, monkeypatch):
    """Relu une fois la pause posée ; refusé, la pause est levée. Un échec de systemd la lève aussi."""
    v, m, d, demander, ordres = arret
    vrai = v.suspendre_avant_arret
    monkeypatch.setattr(v, 'suspendre_avant_arret', lambda: (d / 'restauration_ksocle-1').touch() or vrai())
    with pytest.raises(m.Refus, match=JAMAIS):
        demander(action)
    assert not ordres and not v.en_pause()
    (d / 'restauration_ksocle-1').unlink()
    monkeypatch.setattr(v, 'suspendre_avant_arret', vrai)
    monkeypatch.setattr(m, '_run', lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, int('poweroff' in cmd), '', ''))
    monkeypatch.setattr(m.socle(), 'redemarrer_complet', lambda: 1)
    with pytest.raises(Exception, match='refusé'):
        demander(action)
    assert not v.en_pause()


def test_annonce_avant_de_lire_la_pause(voie, travaux, monkeypatch):
    """Pause posée au pire moment : le travail refusé avait déjà posé son annonce, le moteur ne peut pas les manquer tous les deux."""
    v, m, d = voie
    vu = []
    monkeypatch.setattr(travaux, 'exiger', lambda: vu.append(len(list(d.iterdir()))))
    with travaux.en_cours(next(iter(D.travaux))):
        pass
    assert vu == [1]


def test_sauvegarde_annoncee_et_planifiee_reportee(voie, travaux):
    v, m, d = voie
    vus, tours = [], []

    class S:
        def creer(self): vus.append(sorted(p.name.split('-')[0] for p in d.iterdir()))
        def executer(self): self.creer()
        def appliquer(self): self.creer()
        def tour(self): tours.append(1), self.executer()
    s = S()
    travaux.suivre_sauvegarde(s)
    s.creer(), s.executer(), s.appliquer(), s.tour()
    assert vus == [['sauvegarde'], ['sauvegarde'] * 2, [travaux.RESTAURATION, 'sauvegarde'], ['sauvegarde'] * 2] and len(tours) == 1
    v._poser('services')
    s.tour()                                                 # pas perdue pour la journée : rejouée une minute après
    assert len(tours) == 1
    v._lever()
    s.tour()
    assert len(tours) == 2


def test_restauration_en_attente_retient(voie):
    """Sauvegarde restaurée au démarrage du service, avant qu'il annonce quoi que ce soit."""
    v, m, d = voie
    f = Path(m.DONNEES_APP) / 'appbackup/restauration/EN-ATTENTE'
    f.parent.mkdir(parents=True)
    f.touch()
    assert v.crochet(['verifier', 'soft-reboot']) == 75 and len(v.annonces_intouchables()) == 1 and m.nettoyage_pret('demande') == 75
    os.utime(f, (1, 1))
    assert v.crochet(['verifier', 'soft-reboot']) == 0 and not v.annonces_intouchables()
    ks = (CODE / '_vendor/ksocle/admin/sauvegarde.py').read_text()
    assert 'DOSSIER = "appbackup"' in ks and 'DOSSIER / "restauration" / "EN-ATTENTE"' in ks


def test_suite_de_travaux_courts_tranchee_par_avant(voie, monkeypatch):
    """Des collectes d'une minute l'une après l'autre : la demande n'est pas refusée d'emblée, la pause arrête la suite."""
    v, m, d = voie
    monkeypatch.setattr(v, 'RECENT', 60)
    f = d / 'sauvegarde-1'
    f.touch()
    assert v.crochet(['verifier', 'services']) == 0 and v.occupe()[0]
    v.tour = lambda: f.unlink() if v.en_pause() and v.horloge[0] > 1020 and f.exists() else None
    assert v.crochet(['avant', 'services']) == 0
    v.crochet(['apres', 'services', 'reussie'])
    f.touch()
    os.utime(f, (time.time() - 90,) * 2)
    assert v.crochet(['verifier', 'services']) == 75


def test_date_dans_le_futur_ou_lien_ne_retiennent_pas(voie, tmp_path):
    """Service compromis : ni un travail daté de demain, ni un dossier remplacé par un lien ne repoussent la mise à jour."""
    v, m, d = voie
    for nom in D.travaux:
        f = d / f'{nom}-1'
        f.touch()
        os.utime(f, (time.time() + 86400,) * 2)
        assert v.crochet(['verifier', 'services']) == 0, nom
        f.unlink()
    ailleurs = tmp_path / 'ailleurs'
    ailleurs.mkdir()
    (ailleurs / f'{next(iter(D.travaux))}-1').touch()
    d.rmdir()
    d.symlink_to(ailleurs)
    assert v.crochet(['verifier', 'services']) == 0


def test_restes_pieges_effaces_au_demarrage_du_service(voie, travaux, tmp_path):
    v, m, d = voie
    nom = next(iter(D.travaux))
    (d / f'{nom}-1').mkdir(parents=True)
    (d / f'{nom}-1').chmod(0)
    d.chmod(0)
    travaux.demarrer(Path(m.DONNEES_APP), NOM)
    assert not d.exists()
    ailleurs = tmp_path / 'ailleurs'
    ailleurs.mkdir()
    (ailleurs / 'garde').touch()
    d.symlink_to(ailleurs)
    travaux.demarrer(Path(m.DONNEES_APP), NOM)
    assert not os.path.lexists(d) and (ailleurs / 'garde').exists()


def test_mise_a_jour_retenue_plus_d_un_jour_signalee(voie, monkeypatch):
    v, m, d = voie
    vues = []
    monkeypatch.setattr(m, 'alerte', lambda code, niveau, msg, en='': vues.append((code, niveau, msg, en)) or 0)
    f = d / f'{next(iter(D.travaux))}-1'
    f.touch()
    assert v.crochet(['verifier', 'services']) == 75 and vues == []
    v.horloge[0] += v.RETENUE_MAX + 5
    assert v.crochet(['verifier', 'services']) == 75
    assert vues[0][:2] == (f'{NOM}-maj-retenue', 'warning') and 'redémarrage complet' in vues[0][2] and 'full restart' in vues[0][3]
    assert vues[0][0] in m.TITRES
    f.unlink()
    n = len(vues)                                            # simple lecture, qu'un service compromis peut demander : rien d'effacé
    assert v.crochet(['verifier', 'services']) == 0 and len(vues) == n and os.path.exists(v.RETENUE)
    assert v.crochet(['avant', 'services']) == 0 and vues[-1][1] == 'ok' and not os.path.exists(v.RETENUE)
    v.crochet(['apres', 'services', 'reussie'])
    # travail annoncé seulement une fois la pause posée : « avant » note aussi son refus
    f.touch()
    assert v.crochet(['avant', 'services']) == 75
    v.horloge[0] += v.RETENUE_MAX + 5
    assert v.crochet(['avant', 'services']) == 75 and vues[-1][1] == 'warning'
    f.unlink()
    assert v.crochet(['avant', 'services']) == 0 and vues[-1][1] == 'ok'
    v.crochet(['apres', 'services', 'reussie'])
    # deux refus isolés, à un mois d'intervalle : pas d'alerte
    f.touch()
    n = len(vues)
    v.crochet(['verifier', 'services'])
    v.horloge[0] += 30 * 86400
    v.crochet(['verifier', 'services'])
    assert len(vues) == n


def test_pause_posee_pendant_l_attente_du_verrou(voie, monkeypatch):
    v, m, d = voie
    vrai = m.verrou

    @contextlib.contextmanager
    def lent():
        with vrai():
            v._poser('services')
            yield
    monkeypatch.setattr(m, 'verrou', lent)
    monkeypatch.setattr(m, 'socle', lambda: pytest.fail('action faite pendant la bascule') if v.en_pause() else m._mod)
    with pytest.raises(m.Refus, match='mise en service'):
        m.op('reglages_ecrire', reglages={})


def test_sante_lente_essayee_trois_fois(voie, monkeypatch):
    v, m, d = voie
    n = [0]

    def repond(delai=5):
        n[0] += 1
        if n[0] < 3:
            raise RuntimeError('pas de réponse complète à temps')
    monkeypatch.setattr(m, 'repond', repond)
    assert v.crochet(['verifier', 'services']) == 0 and n[0] == 3


def test_reponse_au_compte_gouttes_ou_piegee(env):  # noqa: F811
    m, _, _ = env
    t = time.monotonic()
    with pytest.raises(RuntimeError, match='à temps'):
        m._borne(lambda: time.sleep(5), .2)
    assert time.monotonic() - t < 2

    def piege():
        raise ValueError('HTTP/1.1 \x1b[2J\nfausse ligne' + 'x' * 500)
    with pytest.raises(RuntimeError) as e:
        m._borne(piege, 2)
    assert str(e.value).isprintable() and len(str(e.value)) < 160


def test_source_de_mises_a_jour_mal_faite_ne_rend_pas_malade(monkeypatch):
    import asyncio
    s = module('sante')
    n = [0]

    async def boucle():
        n[0] += 1
        if n[0] < 3:
            raise TypeError('notes : entier')
    monkeypatch.setattr(s, 'RELANCE', 0)
    asyncio.run(s.relancee(boucle))
    assert n[0] == 3


# ============================================================================================== santé après bascule
def sante_du_service(monkeypatch, m, reponses):
    """Service actif dont la route de santé rend tour à tour `reponses` (dict ou exception)."""
    t, r = [0.0], list(reponses)
    monkeypatch.setattr(m, '_etat_service', lambda u='': 'active')
    monkeypatch.setattr(m.time, 'time', lambda: t[0])
    avant = m.time.sleep                                     # même module que voie.py : son horloge avance aussi
    monkeypatch.setattr(m.time, 'sleep', lambda s: (t.__setitem__(0, t[0] + s), avant(s)))
    monkeypatch.setattr(m, 'admin_initial_controle', lambda: None)
    monkeypatch.setattr(m, 'banniere', lambda: None)

    def repond(delai=5):
        x = r.pop(0) if len(r) > 1 else r[0]
        if isinstance(x, Exception):
            raise x
        return x
    monkeypatch.setattr(m, 'repond', repond)
    return t


def test_sain_attente_plus_courte_apres_une_bascule(voie, monkeypatch, capsys):
    v, m, d = voie
    ko = RuntimeError('santé : HTTP 503 (base)')
    t = sante_du_service(monkeypatch, m, [ko])
    assert m.sain() == 1 and t[0] >= 600                     # démarrage de la machine
    v._poser('services')
    t = sante_du_service(monkeypatch, m, [ko])
    assert m.sain() == 1 and 235 <= t[0] <= 250              # à chaud : l'ancienne version revient vite
    assert 'HTTP 503 (base)' in capsys.readouterr().out
    t = sante_du_service(monkeypatch, m, [ko, ko, {}])
    assert m.sain() == 0 and t[0] == 2                         # un essai par seconde : la barre de démarrage la suit


def test_repond_lit_la_vraie_route(env, tmp_path, monkeypatch):  # noqa: F811
    m, _, _ = env
    cle, crt = tmp_path / 'k.pem', tmp_path / 'c.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', cle, '-out', crt, '-days',
                    '2', '-subj', '/CN=essai'], check=True, capture_output=True)
    rep = []

    class G(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            code, corps = rep[0]
            self.send_response(code)
            self.end_headers()
            self.wfile.write(corps)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(('127.0.0.1', 0), G)
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(crt, cle)
    srv.socket = c.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(m, 'PORT_HTTPS', srv.server_port)
    try:
        rep[:] = [(200, b'{"ok": true, "version": "9.9.9", "acces": "prete"}')]
        assert m.repond()['acces'] == 'prete'
        for r, attendu in (((503, b'{"defauts": ["base", "<b>", 3]}'), r'HTTP 503 \(base\)$'),
                           ((503, b'{"detail": "x", "key": "sceau.attente"}'), r'HTTP 503 \(sceau.attente\)$'), ((500, b'panne'), 'HTTP 500$'),
                           ((200, b'{"version": "9.9.8"}'), r'version servie différente .*9\.9\.9')):
            rep[:] = [r]
            with pytest.raises(RuntimeError, match=attendu):
                m.repond()
    finally:
        srv.shutdown()


# ============================================================================================== bascule par le vrai socle
class Banc:
    """Voie « services » de socle_voies.py, telle quelle ; les services de la machine et l'image montée sont simulés, le crochet et
    le contrôle de santé sont ceux de l'appli (ctl.py)."""

    def __init__(self, v, m, s, tmp, mp):
        self.v, self.m, self.s, self.V = v, m, s, s._voies()
        V, self.gestes, self.image, self.actifs = self.V, [], '1.0.0', set(app_conf()['SOCLE_SERVICES'].split())
        self.saine = {'1.0.0': True, '1.0.1': True}
        self.ctl = module('ctl')
        mp.setattr(self.ctl.os, 'geteuid', lambda: 0)
        sante_du_service(mp, m, [{}])
        mp.setattr(m, 'repond', self.repond)
        mp.setattr(m, '_etat_service', lambda u='': 'active' if u in self.actifs else 'inactive')
        mp.setattr(s, 'app_conf', lambda chemin=None: app_conf())
        mp.setattr(s, 'run', self.run)
        mp.setattr(s, 'subprocess', types.SimpleNamespace(**{**vars(subprocess), 'Popen': self.Popen}))   # contrôle de santé
        mp.setattr(s, 'os_release', lambda: {})
        mp.setattr(s, 'redemarrer_complet', lambda: self.gestes.append('REDEMARRAGE COMPLET') or 0)
        mp.setattr(V, 'subprocess', self)
        mp.setattr(V, 'cible', lambda: {'couche': 'appli', 'nom': NOM, 'de': '1.0.0', 'version': '1.0.1', 'paire': ('0.0.2', '1.0.1')})
        mp.setattr(V, 'examiner', lambda c: contextlib.nullcontext({'roothash': 'a' * 64, 'racine': str(tmp)}))
        for f in ('raison_commune', 'raison_image', 'raison_services', 'raison_soft', 'raison_kexec', '_fermer_dm'):
            mp.setattr(V, f, lambda *a: None)
        mp.setattr(V, '_partition', lambda u: '/dev/x')
        self.C = s._couches()
        mp.setattr(self.C, 'essai_ecrire', lambda ver, n=2: self.gestes.append(f'essai gardé {ver}'))
        mp.setattr(self.C, 'essai_fermer', lambda r: self.gestes.append(f'essai fermé : {r}'))

    # doublure de subprocess dans socle_voies : seules les commandes de l'appli passent par là
    TimeoutExpired, DEVNULL, SubprocessError = subprocess.TimeoutExpired, subprocess.DEVNULL, subprocess.SubprocessError

    def Popen(self, argv, **k):
        rc = self.run(argv).returncode
        return types.SimpleNamespace(pid=0, wait=lambda delai=None: rc)

    def run(self, argv, check=True, timeout=None, capture_output=False, text=False, stdin=None, **k):
        if argv[0] == CTL:
            s = io.StringIO()
            with contextlib.redirect_stdout(s):
                rc = self.ctl.main(argv[1:])
            self.gestes.append(' '.join(argv[2 if argv[1] == 'socle-voie-prete' else 1:]) + f' -> {rc}')
            return subprocess.CompletedProcess(argv, rc, s.getvalue(), '')
        g = ' '.join(argv)
        out = ''
        if argv[:2] == ['systemctl', 'stop']:
            self.actifs -= set(argv[2:])
            self.gestes.append('arrêt')
        elif argv[:2] == ['systemctl', 'start']:
            self.actifs |= set(argv[2:])
            self.gestes.append(f'départ {self.image}')
        elif argv[:4] == ['systemctl', 'show', '-P', 'ActiveState']:
            out = 'active' if argv[-1] in self.actifs else 'inactive'
        elif argv[0] == 'mount' and 'overlay' in argv:
            self.image = '1.0.1'
        elif argv[0] == 'umount' and argv[-1] == self.V.USR:
            self.image = '1.0.0'
        return subprocess.CompletedProcess(argv, 1 if 'is-active' in g else 0, out, '')

    def repond(self, delai=5):
        if not self.actifs or not self.saine[self.image]:
            raise RuntimeError('santé : HTTP 503 (base)')
        return {}

    def lancer(self):
        r = self.V.activer(None, 'admin')
        self.gestes.clear()
        return self.V.executer(r['id'])


@pytest.fixture
def banc(voie, env, monkeypatch, tmp_path):  # noqa: F811
    v, m, d = voie
    return Banc(v, m, env[1], tmp_path, monkeypatch)


@a_chaud_seul
def test_bascule_reussie(banc):
    r = banc.lancer()
    assert r['resultat'] == 'reussie' and r['voie'] == 'services' and set(r['unites']) == set(app_conf()['SOCLE_SERVICES'].split())
    assert banc.gestes == ['verifier services -> 0', 'avant services -> 0', 'arrêt', 'départ 1.0.1', 'socle-sain -> 0',
                           'essai gardé 1.0.1', 'apres services reussie -> 0']
    assert banc.v.en_pause() is None and banc.image == '1.0.1'


@a_chaud_seul
def test_bascule_ratee_ancienne_version_reprise(banc):
    banc.saine['1.0.1'] = False
    r = banc.lancer()
    assert r['resultat'] == 'retour' and banc.image == '1.0.0' and banc.actifs == set(app_conf()['SOCLE_SERVICES'].split())
    assert banc.gestes == ['verifier services -> 0', 'avant services -> 0', 'arrêt', 'départ 1.0.1', 'socle-sain -> 1', 'arrêt',
                           'essai fermé : la nouvelle version ne répond pas : contrôle de santé de l\'appli en échec', 'départ 1.0.0', 'socle-sain -> 0', 'apres services retour -> 0']
    assert banc.v.en_pause() is None                       # l'ancienne version reprend ses travaux


@a_chaud_seul
def test_bascule_refusee_pendant_un_travail(banc, voie):
    nom, (texte, anglais, _) = next(iter(D.travaux.items()))
    v, m, d = voie

    def commencer():
        (d / f'{nom}-1').touch()
        os.utime(d / f'{nom}-1', (v.time.time(),) * 2)      # l'horloge du banc est simulée
    commencer()
    with pytest.raises(banc.s.SocleErreur, match=re.escape(texte)):
        banc.lancer()
    # travail commencé entre la demande et la bascule : « avant » attend, puis rend la main sans rien avoir arrêté
    (d / f'{nom}-1').unlink()
    r = banc.V.activer(None, 'admin')
    vrai = banc.V.decider
    banc.V.decider = lambda *a: (vrai(*a), commencer())[0]
    r = banc.V.executer(r['id'])
    banc.V.decider = vrai
    assert r['resultat'] == 'annulee' and texte in r['raison'] and 'arrêt' not in banc.gestes and 'REDEMARRAGE COMPLET' not in banc.gestes
    assert banc.v.en_pause() is None and banc.image == '1.0.0'


@a_chaud_seul
def test_appli_deja_malade_pas_de_voie_services(banc):
    """Le contrôle d'après ne doit pas accuser la nouvelle version d'une panne d'avant."""
    banc.saine['1.0.0'] = False
    r = banc.V.decision()
    assert r['voie'] == VOIES[1] and 'ne répond pas normalement' in str(r['ecartees'][0]['raison'])


# ============================================================================================== actions de la page
def test_mise_en_service_et_redemarrage_confirmes(voie, env, monkeypatch):  # noqa: F811
    v, m, d = voie
    s, faits = env[1], []
    monkeypatch.setattr(s, 'maj_activer', lambda x, c: faits.append(('activer', x)) or s.confirmer(c, 'x') and {})
    monkeypatch.setattr(s, 'redemarrer_complet', lambda: faits.append('complet') or 0)
    m.confirmation_definir('un-mot-de-passe-long', 'test')
    s.VERIFICATEUR = m.verificateur
    bon = {'machine': f'{NOM}-01a', 'utilisateur': 'adm', 'secret': 'un-mot-de-passe-long'}
    for action in ('maj_activer', 'redemarrage_complet'):
        for c in (None, {**bon, 'secret': 'faux'}):
            with pytest.raises((s.SocleErreur, m.Refus)):
                m.op(action, confirmation=c)
    assert 'complet' not in faits
    m.op('maj_activer', voie='kexec', confirmation=bon)
    assert faits[-1] == ('activer', 'kexec')
    with pytest.raises(ValueError):
        m.op('maj_activer', voie='--voie', confirmation=bon)
    # travail en cours : jamais par surprise, toujours possible
    nom, (texte, anglais, _) = next(((n, t) for n, t in D.travaux.items() if n not in D.intouchables), (None, (None,) * 3))
    if not nom:
        return                                  # l'appli n'a que des travaux intouchables : essais plus haut
    (d / f'{nom}-1').touch()
    with pytest.raises(m.Refus, match=re.escape(texte)):
        m.op('redemarrage_complet', confirmation=bon)
    with pytest.raises(m.Refus):
        m.op('redemarrage_complet', confirmation=bon, forcer='oui')
    assert 'complet' not in faits
    m.op('redemarrage_complet', confirmation=bon, forcer=True)
    assert faits[-1] == 'complet'
    a = module('agent')
    r = a.traiter(m.UID, json.dumps({'action': 'voie_etat', 'langue': 'en'}).encode())
    assert r['ok'] and r['result']['occupe'] == [anglais]


def test_mot_de_passe_d_origine_ne_met_rien_en_service(voie, env):  # noqa: F811
    v, m, d = voie
    m.confirmation_definir('un-mot-de-passe-long', 'premier démarrage')
    env[1].VERIFICATEUR = m.verificateur
    bon = {'machine': f'{NOM}-01a', 'utilisateur': 'adm', 'secret': 'un-mot-de-passe-long'}
    for action in ('maj_activer', 'redemarrage_complet'):
        with pytest.raises(m.Refus):
            m.op(action, confirmation=bon, forcer=True)


# ============================================================================================== vraie appli, services relancés
SANTE = ['GET', D.sante]


def test_acces_scelles_verifies_apres_un_simple_redemarrage_des_services(machine):  # noqa: F811
    """T-13 : la voie « services » ne repasse pas par le démarrage de la machine. Base changée pendant la coupure (service
    compromis, disque) : l'accès ajouté est retiré, le mot de passe remis, l'alerte levée, comme après un démarrage."""
    x = machine
    x.sql("UPDATE socle_comptes SET role='admin' WHERE utilisateur='lecteur'")
    x.sql("INSERT INTO socle_comptes(utilisateur, hash, role, cree, origine) SELECT 'intrus', hash, 'admin', cree, origine FROM "
          "socle_comptes WHERE utilisateur='chef'")
    sante, garde, intrus, chef = x.service(SANTE, ['garde'], connexion('intrus'), connexion())
    assert sante[0] == 200 and sante[1]['acces'] == garde == 'prete'
    assert intrus[0] in (401, 403) and chef[0] == 200 and x.alerte()['niveau'] == 'danger'
    c = sqlite3.connect(x.base)
    assert c.execute("SELECT role FROM socle_comptes WHERE utilisateur='lecteur'").fetchone() == (None if x.unique else ('reader',))
    assert c.execute("SELECT count(*) FROM socle_comptes WHERE utilisateur='intrus'").fetchone() == (0,)


def test_moteur_absent_apres_bascule_vu_par_la_sante(machine):  # noqa: F811
    machine.srv.shutdown()
    machine.srv.server_close()
    (code, corps), = machine.service(SANTE)
    assert code == 503 and 'ok' not in corps                # donc m.sain() échoue : le socle remet l'ancienne version


def test_sante_base_et_taches(machine):  # noqa: F811
    """Le service en marche (tâches de fond lancées) : 200 ; tâche morte ou base illisible : 503, sans détail public."""
    code = SERVICE.split('for e in json.load(sys.stdin):')[0] + '''
import asyncio, time
def lire():
    r = c.get(sys.argv[2]); return [r.status_code, r.json()]
with c:
    out.append(lire())
    c.portal.call(main.app.state.taches[-1].cancel)
    fin = time.time() + 10
    while not main.app.state.taches[-1].done() and time.time() < fin:
        time.sleep(.05)
    out.append(lire())
main.app.state.taches = main.app.state.fils = []
socle.stock.chemin = "/nulle/part.sqlite"
out.append(lire())
print("\\n" + json.dumps(out))
'''
    p = subprocess.run([sys.executable, '-c', code, json.dumps(H), D.sante], text=True, capture_output=True, env=machine.env(), cwd=machine.t,
                       timeout=100)
    assert p.returncode == 0, p.stderr[-3000:]
    bon, tache, base = json.loads(p.stdout.strip().split('\n')[-1])
    assert bon[0] == 200 and bon[1]['ok'] is True and 'defauts' not in bon[1]
    assert tache[0] == 503 and tache[1]['defauts'] == ['taches']
    assert base[0] == 503 and base[1]['defauts'] == ['base'] and '/nulle' not in json.dumps(base[1])


def test_pause_refuse_les_travaux_dans_la_vraie_appli(machine, monkeypatch):  # noqa: F811
    """La sauvegarde de l'application, travail commun à toutes les applis, demandée par l'API pendant la pause : 503."""
    v = module('voie')
    if not machine.kbak:
        pytest.skip('sauvegarde propre à l\'appli : essayée dans ses tests')
    monkeypatch.setattr(os, 'fchown', lambda fd, u, g: None)
    code = SERVICE.split('for e in json.load(sys.stdin):')[0] + '''
with c:
    try:
        socle.sauvegarde.creer("phrase-de-passe-longue"); out.append("faite")
    except main.Refus if hasattr(main, "Refus") else __import__("ksocle.admin.messages").admin.messages.Refus as e:
        out.append([e.code, e.cle])
print("\\n" + json.dumps(out))
'''
    def essai():
        p = subprocess.run([sys.executable, '-c', code, json.dumps(H)], text=True, capture_output=True, cwd=machine.t, timeout=100,
                           env=machine.env() | {f'{N}_PAUSE': v.PAUSE})
        assert p.returncode == 0, p.stderr[-3000:]
        return json.loads(p.stdout.strip().split('\n')[-1])
    v._poser('services')
    assert essai() == [[503, 'travaux.pause']]
    v._lever()
    assert essai() == ['faite']


# ============================================================================================== base et retour arrière
def _bases(d: Path) -> dict[str, Path]:
    return {str(p.relative_to(d)): p for p in sorted(d.rglob('*.sqlite')) if not p.is_symlink()}


def _format(d: Path) -> str:
    """Tables et index de toutes les bases, sans les tables internes de la recherche plein texte (propres à SQLite)."""
    lignes = []
    for nom, p in _bases(d).items():
        c = sqlite3.connect(p)
        for n, sql in c.execute("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name"):
            if not re.search(r'_(data|idx|content|docsize|config)$', n):
                lignes.append(f'{nom} {re.sub(r"--[^\n]*", "", sql)}')
        c.close()
    return hashlib.sha256(re.sub(r'\s+', ' ', '\n'.join(lignes)).encode()).hexdigest()


def test_format_de_la_base_decide_de_la_voie(machine):  # noqa: F811
    """Le retour arrière remet l'ancienne version devant une base que la nouvelle a ouverte. Format changé : ce test échoue tant
    que la question n'a pas été tranchée. Tables ou colonnes ajoutées (NULL ou valeur par défaut) : l'ancienne version les
    ignore, remettre l'empreinte à jour. Colonne retirée ou renommée, sens changé : retirer aussi « services » de SOCLE_VOIES
    dans l'app.conf de cette version (docs/systeme-immuable.md)."""
    f = APPLIANCE / 'tests' / 'donnees' / 'format-base.json'
    vu = _format(machine.d)
    assert json.loads(f.read_text())['empreinte'] == vu, f'format de la base changé : {vu}'


def test_base_ouverte_par_une_version_suivante_puis_reprise(machine):  # noqa: F811
    for p in _bases(machine.d).values():
        c = sqlite3.connect(p, isolation_level=None)
        for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite%' AND sql NOT LIKE "
                              "'CREATE VIRTUAL%'").fetchall():
            if not re.search(r'_(data|idx|content|docsize|config)$', t):
                c.execute(f"ALTER TABLE \"{t}\" ADD COLUMN ajoutee_apres TEXT DEFAULT 'x'")
        c.execute('CREATE TABLE table_ajoutee_apres (id INTEGER PRIMARY KEY)')
        c.close()
    sante, chef, compte = machine.service(SANTE, connexion(), ['POST', '/api/v1/access/local', {'reauth_password': MDP, 'username': 'apres', 'password': MDP + '3',
                                                                                               'role': 'reader'}])
    assert sante[0] == 200 and chef[0] == 200 and (compte[0] == 200) is not machine.unique, (sante, chef, compte)


def test_insertions_avec_les_noms_des_colonnes():
    """Une insertion sans noms de colonnes échouerait sur une base où la version suivante en a ajouté une."""
    fautes = []
    for p in CODE.rglob('*.py'):
        fautes += [f'{p.name} : {x}' for x in re.findall(r'(?i)INSERT (?:OR \w+ )?INTO (?!main\.)[a-z_]+ (?:VALUES|SELECT)', p.read_text())]
    assert not fautes


def test_disque_plein_pendant_un_travail(voie, monkeypatch):
    """L'alerte ou la pause ne s'écrit pas : le redémarrage complet demandé par le socle attend quand même le travail."""
    v, m, d = voie
    f = d / f'{next(iter(D.travaux))}-1'
    f.touch()
    plein = lambda *a, **k: (_ for _ in ()).throw(OSError(28, 'No space left on device'))  # noqa: E731
    for g in ('_noter', '_poser'):
        monkeypatch.setattr(v, g, plein)
        assert v.crochet(['verifier', 'complet']) == 75 and v.crochet(['avant', 'complet']) == 75 and v.en_pause() is None
    f.unlink()
    assert v.crochet(['avant', 'complet']) == 0


def test_code_python_compile_dans_l_image():
    """Image en lecture seule : sans cela, tout le code est recompilé à chaque démarrage. Validé par empreinte, pas par date."""
    a = APPLIANCE
    c = a / 'socle-immuable' / 'construction' / 'compiler_python.sh'
    assert '--invalidation-mode checked-hash' in c.read_text() and os.access(c, os.X_OK)
    assert 'compiler_python.sh' in (c.parent / 'construire-couche.sh').read_text()
    s = (a / 'build-appli.sh').read_text()
    assert '__pycache__' not in s[s.index('construire-couche.sh" finir'):]


# ============================================================================================== travaux de l'appli
def test_nettoyage_attend_la_fin_de_chaque_travail(env, monkeypatch):  # noqa: F811
    """Travail en cours : le nettoyage planifié attend, D.reports_max essais au plus ; jamais celui que l'administrateur demande.
    Annonce faite par le service, lue par le moteur root : même dossier, mêmes noms."""
    m, _, _ = env
    c, tr = module('ctl'), module('travaux')
    monkeypatch.setattr(c.os, 'geteuid', lambda: 0)
    d = Path(m.DONNEES_APP) / 'travaux'
    d.mkdir(parents=True)
    (d / f'{next(iter(D.travaux))}-7').touch()                          # reste d'un arrêt brutal
    tr.demarrer(d.parent)
    assert m.nettoyage_pret('planifie') == 0
    for nom in D.travaux:
        with tr.en_cours(nom):
            assert m.nettoyage_pret('planifie') == 75 and c.main(['socle-nettoyage-pret', 'planifie', str(D.reports_max - 1)]) == 75
            retenu = 75 if nom in D.intouchables or D.occupe and D.occupe(True)[0] else 0      # jamais coupé : attendu sans limite
            assert c.main(['socle-nettoyage-pret', 'planifie', str(D.reports_max)]) == retenu
            assert m.nettoyage_pret('demande') == retenu and m.nettoyage_pret('integrite') == retenu
        assert m.nettoyage_pret('planifie') == 0


def test_travaux_declares_et_annonces():
    """Chaque travail déclaré est annoncé quelque part dans le code du service, et l'inverse."""
    src = ''.join(p.read_text() for p in CODE.rglob('*.py') if '_vendor' not in p.parts)
    annonces = set(re.findall(r"travaux\.(?:en_cours|ouvrir)\([\"']([a-z_]+)[\"']", src))
    if 'travaux.suivre_sauvegarde(socle.sauvegarde)' in src:
        annonces.add('sauvegarde')
    assert annonces <= set(D.travaux) and 'sauvegarde' in D.travaux
    # nom pris dans une table du code (file d'opérations) : il y est écrit en toutes lettres
    assert not {x for x in set(D.travaux) - annonces if not re.search(rf"""[\"']{x}[\"']""", src)}


def test_dossier_de_donnees_lu_par_l_appli(env):  # noqa: F811
    """Avec un autre nom de variable, le service écrirait ailleurs que sur le disque de données."""
    m, _, _ = env
    m.ecrire_json(m.ETAT, {'adresse': '192.0.2.30'})
    assert m.env_service(m.FORMAT.valider({}))[D.var_donnees] == m.DONNEES_APP
    assert re.search(rf"os\.environ\.get\([\"']{D.var_donnees}[\"']|os\.environ\[[\"']{D.var_donnees}[\"']\]",
                     ''.join(p.read_text() for p in CODE.glob('*.py')))
    assert m.op('etat')['propres'] == list(D.actions_page) and set(D.actions) <= m.actions_connues()


def test_taches_de_fond_du_service():
    """Recherche de failles et coupure : boucles de ksocle que l'appli doit lancer elle-même."""
    src = ''.join(p.read_text() for p in CODE.rglob('*.py') if '_vendor' not in p.parts)
    pages = re.search(r'^PAGES = \(([^)]*)\)', src, re.M)               # page des mises à jour non servie : rien à rechercher
    for b in ('maj', 'securite', 'coupure')[1 if pages and 'updates' not in pages[1] else 0:]:
        assert b in boucles_lancees(), b
