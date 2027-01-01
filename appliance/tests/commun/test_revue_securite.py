# SPDX-License-Identifier: AGPL-3.0-or-later
"""Non-régression de la revue de sécurité de l'appliance 1.7.1 : un test par
constat corrigé côté appliance (moteur root, socle commun, unités systemd, chaîne de construction).

Lancer : python3 -m pytest appliance/tests -q (depuis la racine du dépôt)."""
from __future__ import annotations

import contextlib
import dataclasses
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from test_appliance import APPLIANCE, D, NOM, RACINE, VENDOR, env, json_seul, module, texte_unite, unite  # noqa: F401  (fixture env réutilisée)

CONF = {'machine': f'{NOM}-01a', 'utilisateur': 'adm', 'secret': 'un-mot-de-passe-long'}


# ============================================================================================== S1-01
def test_s1_01_integrite_ne_bloque_pas_sur_une_fifo(env, monkeypatch):
    """Entre lstat (fichier ordinaire) et l'ouverture, le compte du service remplace le fichier par une FIFO : le
    contrôle d'intégrité ne doit ni bloquer ni la lire."""
    _, s, t = env
    d = t / 'donnees' / 'persiste'
    d.mkdir(parents=True)
    (d / 'ordinaire').write_bytes(b'donnee')
    os.mkfifo(d / 'piege')
    vrai_lstat = os.lstat
    faux = vrai_lstat(d / 'ordinaire')
    monkeypatch.setattr(s.os, 'lstat', lambda p, *a, **k: faux if str(p).endswith('piege') else vrai_lstat(p, *a, **k))
    res = []
    th = threading.Thread(target=lambda: res.append(s.scan_executables(str(t / 'donnees'))), daemon=True)
    th.start()
    th.join(5)
    try:
        assert not th.is_alive(), 'scan_executables bloqué sur une FIFO'
        assert res == [[]]
    finally:
        if th.is_alive():                 # débloque le fil pour ne pas laisser le test pendu
            fd = os.open(d / 'piege', os.O_WRONLY | os.O_NONBLOCK)
            os.close(fd)


def test_s1_01_elf_toujours_detecte_et_lien_ignore(env):
    _, s, t = env
    d = t / 'donnees' / 'persiste'
    d.mkdir(parents=True)
    (d / 'binaire').write_bytes(b'\x7fELF' + b'\0' * 12)
    os.symlink('/bin/sh', d / 'lien')
    assert s.scan_executables(str(t / 'donnees')) == ['/persiste/binaire (binaire ELF)']


def test_s1_01_controle_planifie_borne_dans_le_temps():
    u = (APPLIANCE / 'socle-immuable' / 'systemd' / 'socle-integrite.service').read_text()
    assert re.search(r'^TimeoutStartSec=\S+', u, re.M)


# ============================================================================================== S1-02
@pytest.mark.parametrize('nv', [
    {'console': {'actif': False}},
    {'console': {'inactivite_min': 60}},
    {'console': {'delai_confirmation_s': 600}},
    {'configuration': {'sauvegarde_arret': False}},
    {'configuration': {'choix_demarrage': False}},
    {'configuration': {'retention': 1}},
])
def test_s1_02_affaiblissements_console_et_configuration(env, nv):
    m, s, _ = env
    assert m.affaiblit(s.reglages(), nv) is True


def test_s1_02_renforcements_sans_confirmation(env):
    m, s, _ = env
    r = s.reglages()
    for nv in ({'console': {'inactivite_min': 1}}, {'console': {'actif': True}},
               {'configuration': {'retention': 365}}, {'configuration': {'sauvegarde_arret': True}}):
        assert m.affaiblit(r, nv) is False, nv


def test_s1_02_console_coupee_exige_la_confirmation(env):
    m, s, _ = env
    m.confirmation_definir('un-mot-de-passe-long', 'test')
    s.VERIFICATEUR = m.verificateur
    with pytest.raises(s.SocleErreur):
        m.op('reglages_ecrire', reglages={'console': {'actif': False}})


# ============================================================================================== S1-03
@json_seul
def test_s1_03_mot_de_passe_d_origine_ne_confirme_que_son_changement(env):
    m, s, _ = env
    signer_ = module('cycle')._enregistrer(m.FORMAT.valider({}), 'essai', 'test')
    assert signer_['n'] == 1
    m.confirmation_definir('un-mot-de-passe-long', 'premier démarrage')
    s.VERIFICATEUR = m.verificateur
    assert m.mdp_a_changer() is True
    for action, args in (('config_ecrire', {'modif': {'syslog': 'journal.exemple.lan'}}),
                         ('maj_lancer', {}), ('nettoyage', {}), ('config_retour', {'n': 1}),
                         ('basculer', {'version': '1.2.3'}), ('acces_systeme_ouvrir', {'duree': '1h', 'ssh': True}),
                         ('root_mot_de_passe', {'nouveau': 'un-mot-de-passe-root'}), ('cles_ssh', {'cles': []}),
                         ('reinitialiser', {'choix': 'donnees'}),
                         ('reinstaller', {'disk': '/dev/sdb'}),
                         ('reglages_ecrire', {'reglages': {'integrite': {'actif': False}}})):
        with pytest.raises(m.Refus, match='mot de passe'):
            m.op(action, confirmation=dict(CONF), auteur='adm', **args)
    # seul le changement passe, avec l'ancien mot de passe ; ensuite les actions sont permises
    assert m.op('confirmation_changer', nouveau='un-nouveau-mot-de-passe', confirmation=dict(CONF),
                auteur='adm') == {'change': True}
    assert m.mdp_a_changer() is False
    r = m.op('config_ecrire', modif={'syslog': 'journal.exemple.lan'}, auteur='adm',
             confirmation={**CONF, 'secret': 'un-nouveau-mot-de-passe'})
    assert r['n'] == 2


def test_s1_03_reset_admin_aussi_a_changer(env):
    m, _, _ = env
    m.confirmation_definir('un-mot-de-passe-long', 'reset-admin')
    assert m.mdp_a_changer() is True


def test_s1_03_service_sans_memoire_wx_ni_canal_vmware():
    s = unite(f'{NOM}.service')['Service']
    if not D.unite_propre:                  # service root qui lance ses propres programmes
        assert s['MemoryDenyWriteExecute'] == 'yes'
    caches = s['InaccessiblePaths'].split()
    assert '-/usr/bin/vmware-rpctool' in caches and '-/usr/lib/x86_64-linux-gnu/libguestlib.so.0' in caches


# ============================================================================================== S1-04
def test_s1_04_alerte_danger_acquittee_avec_confirmation(env):
    m, s, _ = env
    m.confirmation_definir('un-mot-de-passe-long', 'test')
    s.VERIFICATEUR = m.verificateur
    m.alerte('socle-integrite', 'danger', 'fichier exécutable sur le disque de données')
    m.alerte('socle-maj', 'warning', 'mise à jour disponible')
    with pytest.raises(s.SocleErreur):
        m.op('alerte_lever', code='socle-integrite', auteur='adm')
    assert 'socle-integrite' in m.alertes()
    m.op('alerte_lever', code='socle-maj', auteur='adm')             # alerte ordinaire : sans confirmation
    assert 'socle-maj' not in m.alertes()
    m.op('alerte_lever', code='socle-integrite', auteur='adm', confirmation=dict(CONF))
    assert 'socle-integrite' not in m.alertes()


# ============================================================================================== S1-08
@json_seul
def test_s1_08_motif_sur_une_ligne(env):
    m, s, _ = env
    module('cycle')._enregistrer(m.FORMAT.valider({}), 'essai', 'test')
    m.confirmation_definir('un-mot-de-passe-long', 'test')
    s.VERIFICATEUR = m.verificateur
    m.op('config_ecrire', modif={'syslog': 'journal.exemple.lan'}, auteur='adm', motif='a\nfaux journal\r\x1b[2J',
         confirmation=dict(CONF))
    motif = s.config_liste()[0]['motif']
    assert motif.startswith('a faux journal') and not re.search(r'[\x00-\x1f\x7f]', motif)
    assert m._motif('a\nb', 'd') == 'a b' and m._motif('\n', 'défaut') == 'défaut'


# ============================================================================================== S1-10
def test_s1_10_service_lie_au_pare_feu():
    u = unite(f'{NOM}.service')['Unit']
    assert 'nftables.service' in u['Requires'].split() and 'nftables.service' in u['After'].split()


# ============================================================================================== chaîne de construction
def _build() -> str:
    return (APPLIANCE / 'build-appli.sh').read_text()


def test_s2_01_cle_de_signature_jamais_sans_phrase_de_passe():
    b = _build()
    assert "--passphrase ''" not in b and '--passphrase ""' not in b
    # gestes de création de la clé : doc technique et fichier des gestes à faire à la main, absents de la copie publique
    doc = RACINE / 'docs' / 'systeme-immuable.md'
    assert doc.is_file() or not (RACINE / '.publication-ignore').is_file()
    for f in (*([doc] if doc.is_file() else []), *RACINE.glob('commandes-*.txt')):
        cg = f.read_text()
        assert not re.search(r'--export-secret-keys[^\n]*>', cg), f'{f.name} : export en clair de la clé privée'
        assert "--passphrase ''" not in cg and ' sign never' not in cg, f.name


def test_s2_01_cle_privee_ignoree_par_git():
    r = subprocess.run(['git', '-C', str(RACINE), 'check-ignore', '-q', f'{NOM}-signing-secret.asc'])
    if r.returncode == 128:
        pytest.skip('pas de dépôt git')
    assert r.returncode == 0


def test_s2_03_dossier_de_travail_controle():
    b = _build()
    i_build, i_tmp = b.index('install -d -m 0700 -o root -g root "$BUILD"'), b.index('mktemp -d "$BUILD/')
    assert i_build < i_tmp and '[ ! -L "$BUILD" ]' in b and 'stat -c %u:%a "$BUILD"' in b


def test_s2_04_provenance_arbre_propre_et_git_archive():
    b = _build()
    assert 'status --porcelain --untracked-files=all' in b and re.search(r'git (-c safe\.directory="\$RACINE" )?-C "\$RACINE" archive', b)
    assert 'echo inconnu' not in b
    assert not re.search(rf'cp -r "\$RACINE/(site|backend|server)/{D.paquet}"', b) and 'cp -r "$ICI/' + NOM + '_socle"' not in b


def test_s2_05_livrables_signes():
    b = _build()
    assert f'signer "$OUT/{NOM}_$V.manifeste"' in b and 'signer "$OUT/SHA256SUMS"' in b
    assert 'gpgv --keyring' in b and '"$OUT/SHA256SUMS.gpg"' in b
    assert D.unite_propre or re.search(r'MemoryDenyWriteExecute=yes', b)       # durcissement contrôlé dans l'image (S1-03)


def test_s2_05_script_toujours_valide():
    assert subprocess.run(['bash', '-n', str(APPLIANCE / 'build-appli.sh')]).returncode == 0


# ============================================================================================== S2-07
def test_s2_07_noyau_verrouille():
    """Verrou posé par l'initramfs du socle, sauf image à modules noyau."""
    t = (APPLIANCE / 'socle-immuable' / 'initramfs' / 'socle-couches').read_text()
    assert "echo integrity" in t and "grep -q '^NOYAU='" in t
    assert 'couche_verrouiller' in (APPLIANCE / 'socle-immuable' / 'initramfs' / 'socle').read_text()
    assert 'construire-couche.sh" modules' not in _build()


# ============================================================================================== S2-02
def test_s2_02_ksocle_avec_bornes_kbak():
    """Copie figée de ksocle ≥ 0.4.1 : décompression .kbak plafonnée et paramètres scrypt de la norme seulement."""
    vendor = VENDOR
    kbak = (vendor / 'ksocle' / 'kbak.py').read_text()
    assert 'KBAK_MAX_DECOMPRESSE' in kbak and 'trop_gros' in kbak
    v = re.search(r"^__version__ = '([0-9.]+)'", (vendor / 'ksocle' / '__init__.py').read_text(), re.M).group(1)
    assert tuple(int(x) for x in v.split('.')) >= (0, 4, 1)

# ============================================================================================== restes de la revue, corrigés
def test_s1_06_compte_du_service_aussi_enferme_que_le_service(env, monkeypatch):
    m, _, _ = env
    vus = []
    monkeypatch.setattr(m, '_run', lambda cmd, *a, **k: vus.append(cmd) or subprocess.CompletedProcess(cmd, 0, '', ''))
    monkeypatch.setattr(m, 'bus_present', lambda: True)
    m.en_compte(['/usr/bin/python3', '-c', 'pass'], 60, env={'A': 'b c'})
    cmd = vus[0]
    avant, apres = cmd[:cmd.index('--')], cmd[cmd.index('--') + 1:]
    assert avant[0] == 'systemd-run' and '--wait' in avant and '--expand-environment=no' in avant
    assert ([x for x in avant if x.startswith(('--uid', '--gid'))] == ([f'--uid={m.UID}', f'--gid={m.GID}'] if m.UID else [])
            and '--property=RuntimeMaxSec=65' in avant)
    assert '--property=DefaultDependencies=no' in avant          # sinon blocage pendant le démarrage
    assert apres[:2] == ['/usr/bin/env', '-i'] and 'A=b c' in apres and apres[-3:] == ['/usr/bin/python3', '-c', 'pass']
    props = dict(x.split('=', 2)[1:] for x in avant if x.startswith('--property='))
    svc = unite(f'{NOM}.service')['Service']
    for cle in ('NoNewPrivileges', 'ProtectSystem', 'ProtectHome', 'PrivateDevices', 'ProtectKernelTunables',
                'ProtectKernelModules', 'ProtectKernelLogs', 'ProtectControlGroups', 'ProtectClock', 'ProtectHostname',
                'RestrictSUIDSGID', 'RestrictNamespaces', 'RestrictRealtime', 'LockPersonality', 'SystemCallArchitectures',
                'ProtectProc', 'PrivateIPC', 'MemoryDenyWriteExecute', 'NoExecPaths', 'UMask'):
        if D.unite_propre:                                 # service root : ses commandes restent enfermées, lui moins
            assert props[cle] == {'ProtectSystem': 'strict', 'SystemCallArchitectures': 'native', 'ProtectProc': 'invisible', 'UMask': '0077',
                                  'NoExecPaths': '/ -/usr/lib/klibc'}.get(cle, 'yes'), cle
        elif cle in D.assouplir:                           # écart du service : jamais étendu aux commandes de root
            assert props[cle] == 'yes', cle
        else:
            assert props[cle] == svc[cle], cle
    # jamais plus large que le service : un complément de l'appli ne profite pas aux commandes de root
    assert props['SystemCallFilter'] == '@system-service' and (D.unite_propre or svc['SystemCallFilter'].split()[0] == '@system-service')
    # /tmp en propre même pendant l'arrêt, quand tmp.mount s'arrête déjà
    assert props['PrivateTmpEx'] == 'disconnected'
    assert props['PrivateNetwork'] == 'yes' and props['RestrictAddressFamilies'] == 'AF_UNIX' and props['ReadWritePaths'] == m.DONNEES_APP


def analyse_systemd_run(cmd):
    """Ce que le vrai systemd-run reproche à cette ligne de commande ('' : rien). Il analyse tout avant de l'envoyer : un faux bus
    suffit, rien n'est lancé. « --user » : même analyse, mais systemd n'a pas à tourner (conteneur des flux GitHub : en mode système,
    systemd-run s'arrête avant d'avoir rien lu). Obligatoire sur Debian 13 ; sauté ailleurs, avec un avertissement dans le flux GitHub."""
    exe = shutil.which('systemd-run')
    v = exe and re.search(r'systemd (\d+)', subprocess.run([exe, '--version'], capture_output=True, text=True, timeout=20).stdout)
    if not v or int(v.group(1)) < 257:
        os_release = Path('/etc/os-release').read_text()
        assert not re.search(r'^VERSION_ID="?13"?$', os_release, re.M) or not re.search(r'^ID=debian$', os_release, re.M), 'paquet systemd absent'
        print(f'\n::warning::{NOM} : lignes systemd-run non essayées (systemd 257 absent)', file=sys.__stdout__, flush=True)
        pytest.skip('systemd-run 257 absent')
    with tempfile.TemporaryDirectory(dir='/tmp') as d, socket.socket(socket.AF_UNIX) as bus:
        bus.bind(f'{d}/b')
        bus.listen()
        bus.settimeout(20)

        def raccrocher():                # muet une seconde : la ligne est analysée avant le premier échange ; puis coupé
            with contextlib.suppress(OSError):
                c = bus.accept()[0]
                time.sleep(1)
                c.close()
        fil = threading.Thread(target=raccrocher)
        fil.start()
        p = subprocess.run([exe, '--user', '--no-ask-password', *cmd[1:]], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL,
                           env={'PATH': '/usr/bin', 'LC_ALL': 'C', 'DBUS_SESSION_BUS_ADDRESS': f'unix:path={d}/b'})
        fil.join()
    assert p.returncode, 'le faux bus a répondu'
    return '' if re.search('Transport endpoint is not connected|Connection reset by peer', p.stderr) else p.stderr.strip()


@pytest.mark.parametrize('reseau', [False, True])
def test_systemd_run_accepte_la_ligne_de_en_compte(env, monkeypatch, reseau):
    m, _, _ = env
    vus = []
    monkeypatch.setattr(m, '_run', lambda cmd, *a, **k: vus.append(cmd) or subprocess.CompletedProcess(cmd, 0, '', ''))
    monkeypatch.setattr(m, 'bus_present', lambda: True)
    m.en_compte(['/usr/bin/true'], 60, env={'A': 'b c'}, reseau=reseau)
    assert analyse_systemd_run(vus[0]) == ''
    # contre-essais, systemd en marche ou non : l'analyse a bien lieu
    assert 'PrivateTmp' in analyse_systemd_run([x.replace('PrivateTmpEx', 'PrivateTmp') for x in vus[0]])
    assert 'ProprieteInventee' in analyse_systemd_run(['systemd-run', '--property=ProprieteInventee=oui', *vus[0][1:]])
    assert 'option-inventee' in analyse_systemd_run(['systemd-run', '--option-inventee', *vus[0][1:]])


# ---------------------------------------------------------------- sans D-Bus (réinitialisation : avant son démarrage ; arrêt : après)
def test_bus_present_seulement_s_il_repond(env, monkeypatch, tmp_path):
    m, _, _ = env
    with tempfile.TemporaryDirectory(dir='/tmp') as d:
        monkeypatch.setattr(m, 'BUS', f'{d}/b')
        assert not m.bus_present()
        for reponse in (b'OK 0123\r\n', b''):
            with socket.socket(socket.AF_UNIX) as bus:
                bus.bind(f'{d}/b')
                bus.listen()

                def servir(r=reponse, b=bus):
                    c = b.accept()[0]
                    assert c.recv(200).startswith(b'\0AUTH EXTERNAL ')
                    c.sendall(r)
                    c.close()
                fil = threading.Thread(target=servir)
                fil.start()
                assert m.bus_present() is bool(reponse)
                fil.join()
            assert not m.bus_present()                      # socket restée, plus personne derrière
            os.unlink(f'{d}/b')


@pytest.mark.parametrize('reseau', [False, True])
def test_sans_bus_meme_compte_meme_enfermement(env, monkeypatch, reseau):
    m, _, _ = env
    vus, secret = [], 'secret-de-l-entree'

    def run(cmd, *a, **k):
        vus.append(cmd)
        if cmd[0] == 'systemd-run' and '--wait' not in cmd:
            d = Path(next(x for x in cmd if 'StandardInput=' in x).split('file:')[1]).parent
            assert d.parent == Path(m.RUN) and d.stat().st_mode & 0o777 == 0o700
            assert {x.name: x.stat().st_mode & 0o777 for x in d.iterdir()} == dict.fromkeys(('entree', 'sortie', 'erreurs'), 0o600)
            assert (d / 'entree').read_text() == secret
        return subprocess.CompletedProcess(cmd, 0, '', '')
    monkeypatch.setattr(m, '_run', run)
    for present in (True, False):
        monkeypatch.setattr(m, 'bus_present', lambda p=present: p)
        m.en_compte(['/usr/bin/true'], 60, secret, env={'A': 'b c'}, reseau=reseau)
    avec, sans = (c[:c.index('--')] for c in vus[:2])
    propres = ('--property=RuntimeMaxSec', '--property=TimeoutStartSec', '--property=Standard', '--unit=')
    def communs(c):
        return sorted(x for x in c if x.startswith(('--uid', '--gid', '--property')) and not x.startswith(propres))
    assert communs(avec) == communs(sans) and vus[0][vus[0].index('--'):] == vus[1][vus[1].index('--'):]
    assert not {'--wait', '--pipe'} & set(sans) and '--property=TimeoutStartSec=65' in sans and secret not in ' '.join(vus[1])
    assert [c[1] for c in vus[2:]] == ['show', 'stop', 'reset-failed']
    assert not list(Path(m.RUN).glob('sans-bus-*'))
    assert analyse_systemd_run(['systemd-run', '--wait', *(x for x in sans[1:] if x not in ('--remain-after-exit', '--service-type=oneshot')), 'true']) == ''


@pytest.fixture
def sans_bus(env, monkeypatch):
    """Vrai systemd, celui du compte de l'essai, joint par sa propre socket : aucun D-Bus."""
    m, _, _ = env
    dossier = tempfile.TemporaryDirectory(dir='/tmp')      # jamais sous /home, que l'unité ne voit pas
    monkeypatch.setattr(m, 'DONNEES_APP', dossier.name)
    monkeypatch.setenv('DBUS_SESSION_BUS_ADDRESS', 'unix:path=/nulle/part')
    monkeypatch.setenv('DBUS_SYSTEM_BUS_ADDRESS', 'unix:path=/nulle/part')
    monkeypatch.setattr(m, 'BUS', '/nulle/part')
    # PrivateUsers : sans lui un compte ordinaire ne peut pas s'enfermer ; BindPaths : le dossier de l'essai est sous /tmp, que l'unité a en propre
    monkeypatch.setattr(m, 'SYSTEMD_RUN', ['systemd-run', '--user', '--property=PrivateUsers=yes', f'--property=BindPaths={m.DONNEES_APP}'])
    monkeypatch.setattr(m, '_run', lambda cmd, timeout=60, entree=None, brut=False: subprocess.run(cmd, capture_output=True, text=not brut, timeout=timeout, input=entree))
    monkeypatch.setattr(m, 'SYSTEMCTL', ['systemctl', '--user'])
    if exe := m.D.assouplir.get('ExecPaths'):              # programmes de l'image, peut-être absents d'ici : systemd refuserait l'unité
        ici = ' '.join(x for x in exe[0].split() if x.startswith('-') or os.path.exists(x))
        monkeypatch.setattr(m, 'D', dataclasses.replace(m.D, assouplir={**m.D.assouplir, 'ExecPaths': (ici, *exe[1:])}))
    monkeypatch.setattr(m, 'UID', 0)                       # pas d'autre compte à prendre ici
    try:
        if subprocess.run(['systemctl', '--user', 'show', '--property=Version'], capture_output=True, timeout=20).returncode:
            pytest.skip('pas de systemd pour ce compte')
    except OSError:
        pytest.skip('systemd absent')
    yield m
    assert not list(Path(m.RUN).glob('sans-bus-*'))
    reste = subprocess.run(['systemctl', '--user', 'list-units', '--all', '--no-legend', f'{NOM}-compte-*'], capture_output=True, text=True, timeout=20)
    assert reste.stdout.strip() == ''
    dossier.cleanup()


PY = ['/usr/bin/python3', '-I', '-c']


def test_vrai_systemd_run_sans_bus(sans_bus):
    m = sans_bus
    assert subprocess.run(['systemd-run', '--user', '--wait', '--pipe', 'true'], capture_output=True).returncode      # le défaut : l'ancienne ligne
    p = m.en_compte([*PY, 'import sys; d = sys.stdin.read(); print(d.upper()); print("é", file=sys.stderr)'], 30, 'entrée', env={'A': 'b'})
    assert (p.returncode, p.stdout, p.stderr) == (0, 'ENTRÉE\n', 'é\n')
    p = m.en_compte([*PY, 'import os, sys; sys.stdout.buffer.write(bytes(range(256)) * 999); sys.exit(7)'], 30, brut=True)
    assert p.returncode == 7 and p.stdout == bytes(range(256)) * 999
    p = m.en_compte([*PY, f'open({m.DONNEES_APP + "/ecrit"!r}, "w").write("x")'], 30)
    assert p.returncode == 0 and os.path.exists(m.DONNEES_APP + '/ecrit')
    p = m.en_compte([*PY, 'open("/var/lib/ailleurs", "w")'], 30)
    assert p.returncode and 'Read-only' in p.stderr                                                                     # toujours enfermé
    # NoExecPaths : sans effet pour un systemd de compte ordinaire ; test_sans_bus_meme_compte_meme_enfermement vérifie la ligne


def test_vrai_systemd_run_sans_bus_delai_depasse(sans_bus, monkeypatch):
    with pytest.raises(subprocess.TimeoutExpired):
        sans_bus.en_compte([*PY, 'import time; time.sleep(60)'], -3)                                             # 2 s accordées


def test_unite_du_service_fermee_pendant_une_reinitialisation():
    assert '\nConditionPathExists=!/run/socle/conf/reinit.json\n' in texte_unite(f'{NOM}.service')


def test_systemd_run_accepte_les_autres_proprietes_du_moteur(env):
    m, _, _ = env
    l = re.findall(r"'(--property=[A-Za-z]+=[^'{]+)'", Path(m.__file__).read_text())
    assert l and analyse_systemd_run(['systemd-run', '--wait', *l, 'true']) == ''


def test_s1_07_moteur_root_sans_ce_dont_il_ne_se_sert_pas():
    s = unite(f'{NOM}-socle.service')['Service']
    assert s['ExecStartPre'].startswith('+-') and 'dmi_sysfs' in s['ExecStartPre']
    assert s['CapabilityBoundingSet'].startswith('~') and 'CAP_SYS_MODULE' in s['CapabilityBoundingSet']
    assert 'CAP_SYS_ADMIN' not in s['CapabilityBoundingSet'] and 'CAP_SYS_BOOT' not in s['CapabilityBoundingSet']
    assert s['SystemCallFilter'].startswith('~') and '@module' in s['SystemCallFilter']
    assert not {'@mount', '@reboot', '@privileged'} & set(s['SystemCallFilter'].lstrip('~').split())
    assert {'AF_UNIX', 'AF_NETLINK', 'AF_ALG'} <= set(s['RestrictAddressFamilies'].split())
    assert s['LockPersonality'] == s['RestrictRealtime'] == s['MemoryDenyWriteExecute'] == 'yes'


def test_s1_09_alertes_simultanees_aucune_perdue(env):
    m, _, _ = env
    codes = [f'essai-{i}' for i in range(24)]
    fils = [threading.Thread(target=m.alerte, args=(c, 'warning', 'x')) for c in codes]
    [f.start() for f in fils]
    [f.join() for f in fils]
    assert set(codes) <= set(m.alertes())
    fils = [threading.Thread(target=m.lever_alerte, args=(c,)) for c in codes[:12]] + [
        threading.Thread(target=m.alerte, args=(f'neuve-{i}', 'danger', 'x')) for i in range(12)]
    [f.start() for f in fils]
    [f.join() for f in fils]
    d = m.alertes()
    assert not set(codes[:12]) & set(d) and {f'neuve-{i}' for i in range(12)} <= set(d)


def test_s3_12_un_compte_ne_bloque_pas_les_autres(env):
    m, _, _ = env
    m.confirmation_definir('un-mot-de-passe-long', 'test')
    for _ in range(12):
        assert m.verificateur('fautif', 'faux', {}) is False
    assert m.verificateur('fautif', 'un-mot-de-passe-long', {}) is False
    assert m.verificateur('autre', 'un-mot-de-passe-long', {}) is True
    for i in range(80):                       # noms inventés par un service compromis : plafond commun
        m.verificateur(f'nom{i}', 'faux', {})
    assert m.verificateur('encore-un', 'un-mot-de-passe-long', {}) is False
    assert len(m._ECHECS) == m.ECHECS_TOUS_MAX


def test_resolution_de_noms_locale_coupee():
    b = (APPLIANCE / 'build-appli.sh').read_text(encoding='utf-8')
    assert 'LLMNR=no' in b and 'MulticastDNS=no' in b and 'resolved.conf.d' in b


def test_s2_10_bibliotheque_commune_controlee_a_la_construction():
    b = (APPLIANCE / 'build-appli.sh').read_text(encoding='utf-8')
    assert 'ksocle.integrite()' in b and f'/{D.paquet}/_vendor' in b
    v = VENDOR
    r = subprocess.run([sys.executable, '-B', '-P', '-c', f'import sys; sys.path.insert(0, {str(v)!r}); import ksocle; '
                        'r = ksocle.integrite(); sys.exit(0 if r["ok"] else str(r))'], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
