# SPDX-License-Identifier: AGPL-3.0-or-later
"""Moteur root d'une appliance à deux images (docs/appliance.md) ; ce qui est propre à l'appli vient de sa déclaration
(`ksocle.appliance.declaration`), lue à l'import.

Rôle : outils de root, environnement du service, certificat HTTPS, bannière de la console, mot de passe de l'appliance
(confirmation des actions sensibles, détenu par root) et liste fermée d'actions servie au service par le socket local
(agent.py). La configuration signée est dans cycle.py, son format dans formats.py.

Disque de données (SOCLE_PERSISTE « /etc/<appli> /var/lib/<appli> », monté noexec, nosuid, nodev) :
    /etc/<appli>            root 0700 : état du premier démarrage, alertes, mot de passe de l'appliance (empreinte
                            scrypt), mot de passe initial affiché sur la console, copie de la configuration appliquée
    /var/lib/<appli>/data   compte de l'appli 0700 : base SQLite, base des comptes ksocle, sauvegardes .kbak locales
    /var/lib/<appli>/maj    compte de l'appli 0700 : fichiers d'une mise à jour envoyés depuis l'interface
    /var/lib/<appli>/tls    root:<appli> 0750 : certificat HTTPS (clé 0640, lisible par le service)
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import hmac
import importlib.util
import inspect
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

from . import COMMUNS, declaration
from .effacer import vider

D = declaration()
NOM, UID, GID, PORT_HTTPS = D.nom, D.uid, D.uid, D.port_https
N = NOM.upper().replace('-', '_')


def _p(cle: str, defaut: str) -> str:
    """Chemin système, remplaçable par l'environnement pour les tests (SOCLE_APPLI_<CLE>)."""
    return os.environ.get(f'SOCLE_APPLI_{cle}', defaut)


SOCLE_PY = _p('SOCLE_PY', '/usr/lib/socle-immuable/socle.py')
APP_DIR = _p('APP_DIR', f'/usr/lib/{NOM}')
ETC = _p('ETC', f'/etc/{NOM}')
VAR = _p('VAR', f'/var/lib/{NOM}')
RUN = _p('RUN', f'/run/{NOM}-socle')
RUN_ENV = _p('RUN_ENV', f'/run/{NOM}-env')
RUN_INIT = _p('RUN_INIT', f'/run/{NOM}-init')
ETC_SYS = _p('ETC_SYS', '/etc')
SOCK = os.path.join(RUN, 'socle.sock')
VERROU = os.path.join(RUN, 'verrou')
ENV_APP = os.path.join(RUN_ENV, f'{NOM}.env')
ADMIN_MDP_FICHIER = os.path.join(RUN_INIT, 'admin-password')
ETAT = os.path.join(ETC, 'premier.json')
SYSTEME = os.path.join(ETC, 'systeme.json')
ALERTES = os.path.join(ETC, 'socle-alertes.json')
CONFIRMATION = os.path.join(ETC, 'confirmation.json')
ADMIN_INITIAL = os.path.join(ETC, 'admin-initial.json')
CODE = os.path.join(RUN, 'enrolement.json')          # en RAM : dernier code de premier accès connu, pour la bannière
INSTALLATION = 'installation.json'
SETUP_REFUSE = os.path.join(RUN, 'setup-refuse.json')     # en RAM : console du démarrage où le fichier a été refusé
DONNEES_APP = os.path.join(VAR, 'data')
MAJ_DIR = os.path.join(VAR, 'maj')
TLS = os.path.join(VAR, 'tls')
RESEAU_DIR = os.path.join(ETC_SYS, 'systemd', 'network')
RESEAU_PREFIXE = f'10-{NOM}-'
NTP_CONF = os.path.join(ETC_SYS, 'systemd', 'timesyncd.conf.d', f'{NOM}.conf')
RSYSLOG_CONF = os.path.join(ETC_SYS, 'rsyslog.d', f'60-{NOM}-distant.conf')
ISSUE = os.path.join(ETC_SYS, 'issue.d', f'{NOM}.issue')         # agetty : console du socle désactivée ou en panne
ACCUEIL = os.path.join(ETC_SYS, 'issue.d', 'accueil.json')       # console du socle
MAJ_UNIT = f'{NOM}-socle-maj'
SERVICE = f'{NOM}.service'
COUPURE_DIR = _p('COUPURE_DIR', f'/var/lib/{NOM}-coupure')          # état root de la coupure sur faille, hors des données
ADMIN_USER_RE = re.compile(r'^[a-z][a-z0-9_-]{2,31}$')
CODE_RE = re.compile(r'^[a-z0-9-]{1,64}$')
CODE_ACTION_RE = re.compile(r'[a-z0-9_]{1,40}')
VERSION_RE = re.compile(r'^\d+\.\d+\.\d+(?:-(?:alpha|beta|rc))?$')
PERIPH_RE = re.compile(r'^/dev/[A-Za-z0-9/_.:-]{1,59}$')      # périphérique noté par l'initramfs (disque refusé)
DISQUE_RE = re.compile(r'^/dev/(sd[a-z]{1,2}|vd[a-z]{1,2}|xvd[a-z]{1,2}|nvme\d+n\d+)$')
SOURCE_RE = re.compile(r'^https://(?![0-9.]+(/|$))[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(/[A-Za-z0-9._~%/-]*)?$')
# fichiers d'une mise à jour : image du socle (SHA256SUMS signé), image de l'appli (manifeste signé), paires validées ; « arm64_ » devant ceux
# de l'architecture arm64 (le socle écarte ceux qui ne sont pas de la sienne)
NOM_MAJ_RE = re.compile(r'^(?:arm64_)?(SHA256SUMS(\.gpg)?|socle_\d+\.\d+\.\d+(_[0-9a-f-]{36}\.(root|verity)\.raw|\.efi)|' +
                        re.escape(NOM) + r'(_\d+\.\d+\.\d+(?:-(?:alpha|beta|rc))?(_[0-9a-f-]{36}\.appli(-verity)?\.raw|\.manifeste(\.sig)?)|'
                        r'\.paires(\.sig)?))$')
COUCHES = ('socle', 'appli')
MDP_MIN, MDP_MAX = 12, 256
_mod = None


class Refus(RuntimeError):
    """Action refusée (HTTP 409 dans l'API)."""


def run_appelant(uid: int) -> str:
    """Dossier d'un autre compte du moteur root (`appelants`) : son socket et sa copie de la pause."""
    return f'{RUN}-{uid}'


def sock_appelant(uid: int) -> str:
    return os.path.join(run_appelant(uid), 'socle.sock')


# ============================================================================================== outils
def actif() -> bool:
    if os.environ.get('SOCLE_APPLI_ACTIF') == '1':        # tests
        return True
    try:
        with open('/proc/cmdline') as f:
            return 'boot=socle' in f.read().split()
    except OSError:
        return False


def socle():
    """Module du socle (fichier de l'image système), chargé une fois."""
    global _mod
    if _mod is None:
        if not os.path.exists(SOCLE_PY):
            raise RuntimeError('socle immuable absent de cette machine')
        spec = importlib.util.spec_from_file_location('socle_immuable', SOCLE_PY)
        m = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = m
        spec.loader.exec_module(m)
        _mod = m
    return _mod


_messages = None
# réponses qui portent des messages du socle ; les autres (configuration, réglages…) sont rendues telles quelles
LIGNE_MAX = (6 << 20) + 4096             # une requête du service : la copie des accès (1 Mio au plus) en JSON échappé


def sceau():
    from .. import sceau as s
    return s


def setup():
    from .. import setup as s
    return s


ACTIONS_MESSAGES = {'etat', 'alertes', 'integrite', 'attester', 'maj_verifier', 'maj_statut', 'voie_etat', 'voie_decision',
                    'maj_activer'}


# textes du moteur et du crochet voie.py ; ceux des travaux de l'appli viennent de sa déclaration
ANGLAIS = {'mise en service d\'une mise à jour en cours : réessayer dans quelques minutes':
           'an update is being put into service: try again in a few minutes',
           'mise en service d\'une mise à jour': 'update being put into service',
           'redémarrage du système en cours : réessayer dans quelques minutes': 'the system is restarting: try again in a few minutes',
           'redémarrage du système en cours': 'the system is restarting', 'travaux en cours illisibles': 'work in progress unreadable', 'mise à jour par image': 'image update', 'action du système immuable en cours': 'immutable system action in progress',
           'écriture ou mise en service d\'une image': 'image being written or put into service',
           ' : attendre la fin, ni extinction ni redémarrage avant (travail figé : redémarrer depuis la console)': ': wait for it to finish, no shutdown or restart before (stuck task: restart from the console)',
           'retour de la configuration': 'configuration being restored', 'réinstallation de la machine': 'machine being reinstalled',
           'redémarrage sur l\'autre version': 'restart on the other version',
           ' : l\'extinction l\'interromprait (à confirmer)': ': the shutdown would interrupt it (to be confirmed)',
           'extinction refusée par systemd': 'shutdown refused by systemd',
           ' : le redémarrage complet l\'interromprait (à confirmer)': ': the full restart would interrupt it (to be confirmed)',
           'l\'appli en service ne répond pas normalement': 'the running application does not answer normally',
           'clé protégée par une phrase de passe : la donner sans': 'key protected by a passphrase: provide it without one',
           'la clé ne correspond pas au certificat': 'the key does not match the certificate',
           'clé ou signature trop faible : le service ne la chargerait pas': 'key or signature too weak: the service would not load it',
           'certificat ou clé illisible': 'certificate or key unreadable', 'certificat expiré': 'certificate expired',
           'certificat et clé PEM attendus': 'PEM certificate and key expected',
           ' : le changement de certificat l\'interromprait, réessayer plus tard': ': changing the certificate would interrupt it, try again later',
           ' : pas fini après ': ': not finished after ', ' s, réessayer plus tard': ' s, try again later'}


LIBELLES: dict = {}                      # libellés rendus par `occupe`, {fr: en}


def _en_anglais(o):
    if isinstance(o, str):
        for fr, en in ({**LIBELLES} | {x[0]: x[1] for x in (*D.travaux.values(), *COMMUNS.values(), *D.actions_intouchables.values())} | ANGLAIS).items():
            o = o.replace(fr, en)
        return o
    if isinstance(o, dict):
        return {k: _en_anglais(v) for k, v in o.items()}
    return [_en_anglais(x) for x in o] if isinstance(o, list) else o


# motif d'une version de la configuration signée, écrit par le moteur, le socle ou la console ; tout autre motif reste tel quel
_MOTIFS_EN = [(re.compile(fr), en) for fr, en in (
    (r'premier démarrage', 'first start'),
    (r'première mise en service', 'first start'),
    (r'réglages en service gardés', 'running settings kept'),
    (r'format de la version (.+)', r'format of version \1'),
    (r'modifiée depuis l\'interface', 'changed from the interface'),
    (r'changé depuis l\'interface \(mot de passe de l\'appliance confirmé, nom transmis par l\'application : (.+)\)',
     r'changed from the interface (appliance password confirmed, name given by the application: \1)'),
    (r'changé depuis l\'interface par (.+)', r'changed from the interface by \1'),
    (r'retour à la version (\d+)', r'return to version \1'),
    (r'choix au démarrage : version (\d+) \((.+)\) du (.+)', r'choice at boot: version \1 (\2) of \3'),
    (r'console \(essai réseau\) : (.+)', r'console (network trial): \1'),
    (r'console : (.+)', r'console: \1'))]


def _motif_en_anglais(v):
    for rx, en in _MOTIFS_EN:
        if isinstance(v, str) and (m := rx.fullmatch(v)):
            return m.expand(en)
    return v


def _catalogue():
    global _messages
    if _messages is None:
        spec = importlib.util.spec_from_file_location('socle_messages', os.path.join(os.path.dirname(SOCLE_PY), 'socle_messages.py'))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _messages = m
    return _messages


def erreur_en_anglais(e) -> str:
    """Raison d'une alerte écrite dans les deux langues ; le français plutôt que rien si le catalogue manque."""
    try:
        return _en_anglais(_catalogue().en(str(e)))
    except Exception:  # noqa: BLE001
        return str(e)


def traduire(reponse: dict, action: str, langue) -> dict:
    """Réponse du moteur dans la langue de l'interface (messages du socle : socle_messages.py, même dossier)."""
    if langue != 'en':
        return reponse
    try:
        m = _catalogue()
        if not reponse.get('ok'):
            return {**reponse, 'error': _en_anglais(m.en(str(reponse.get('error') or '')))}
        if action == 'config_liste':
            return {**reponse, 'result': [{**v, 'motif': _motif_en_anglais(v.get('motif'))} for v in reponse['result']]}
        return {**reponse, 'result': _en_anglais(m.traduire(reponse.get('result')))} if action in ACTIONS_MESSAGES else reponse
    except Exception as e:  # noqa: BLE001 - message en français plutôt qu'aucune réponse
        print(f'{NOM}-socle : traduction : {type(e).__name__}: {e}', flush=True)
        return reponse


@contextlib.contextmanager
def verrou():
    """Verrou global des actions qui écrivent ou redémarrent (moteur et <appli>-ctl : fichier dans /run)."""
    os.makedirs(RUN, mode=0o750, exist_ok=True)
    fd = os.open(VERROU, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refus('une action du système immuable est déjà en cours : réessayer dans un instant') from None
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def serialise(nom: str):
    """Lecture puis réécriture d'un fichier d'état par un seul processus à la fois (moteur, crochets du socle et console
    écrivent les mêmes) : on attend son tour, le temps d'une écriture ; sinon une alerte ou un mot de passe se perdrait."""
    os.makedirs(RUN, mode=0o750, exist_ok=True)
    fd = os.open(os.path.join(RUN, f'{nom}.verrou'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _run(cmd: list[str], timeout: float = 60, entree=None, brut: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=not brut, timeout=timeout, input=entree)


# même enfermement que le service lui-même pour ce que root lance sous son compte : un fichier piégé par un service
# compromis (base SQLite, réglages) n'est pas relu hors de cet enfermement (revue de sécurité S1-06)
# noms de systemd-run, pas ceux d'un fichier d'unité : PrivateTmp n'y prend que oui ou non (systemd 257, bus-unit-util.c)
ENFERMEMENT = ('NoNewPrivileges=yes', 'CapabilityBoundingSet=', 'AmbientCapabilities=', 'ProtectSystem=strict',
               'ProtectHome=yes', 'PrivateTmpEx=disconnected', 'PrivateDevices=yes', 'PrivateIPC=yes',
               'ProtectKernelTunables=yes', 'ProtectKernelModules=yes', 'ProtectKernelLogs=yes', 'ProtectControlGroups=yes',
               'ProtectClock=yes', 'ProtectHostname=yes', 'ProtectProc=invisible',
               'RestrictSUIDSGID=yes', 'RestrictNamespaces=yes', 'RestrictRealtime=yes', 'LockPersonality=yes',
               'MemoryDenyWriteExecute=yes', 'SystemCallArchitectures=native', 'SystemCallFilter=@system-service',
               'SystemCallErrorNumber=EPERM', 'NoExecPaths=/ -/usr/lib/klibc',
               'ExecPaths=/usr/bin/python3 /usr/bin/python3.13 /usr/bin/env /usr/lib /lib -/lib64', 'UMask=0077')


SYSTEMD_RUN, SYSTEMCTL, BUS = ['systemd-run'], ['systemctl'], '/run/dbus/system_bus_socket'


def bus_present() -> bool:
    """D-Bus répond : ni avant son démarrage, ni après son arrêt (sa socket peut alors exister encore, sans personne derrière)."""
    try:
        with socket.socket(socket.AF_UNIX) as c:
            c.settimeout(2)
            c.connect(BUS)
            c.sendall(b'\0AUTH EXTERNAL ' + str(os.geteuid()).encode().hex().encode() + b'\r\n')
            return c.recv(64).startswith(b'OK')
    except OSError:
        return False


def _sans_bus(options: list[str], cmd: list[str], timeout: float, entree, brut: bool) -> subprocess.CompletedProcess:
    """Même unité, sans D-Bus (systemd-run --wait et --pipe l'exigent) : systemd attend la fin d'une unité « oneshot », par sa
    propre socket. Entrée, sortie et erreurs dans des fichiers de /run lus par root seul, effacés ensuite."""
    os.makedirs(RUN, mode=0o750, exist_ok=True)
    d = tempfile.mkdtemp(prefix='sans-bus-', dir=RUN)
    unite = f'{NOM}-compte-{secrets.token_hex(8)}.service'
    f = {x: os.path.join(d, x) for x in ('entree', 'sortie', 'erreurs')}
    try:
        for nom, chemin in f.items():
            with os.fdopen(os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as x:
                if nom == 'entree' and entree:
                    x.write(entree if isinstance(entree, bytes) else entree.encode())
        # RuntimeMaxSec ne vaut pas pour « oneshot » : TimeoutStartSec (systemd.service(5))
        p = _run([*SYSTEMD_RUN, '--quiet', '--service-type=oneshot', '--remain-after-exit', f'--unit={unite}', '--expand-environment=no',
                  *options, f'--property=TimeoutStartSec={int(timeout) + 5}', f'--property=StandardInput=file:{f["entree"]}',
                  f'--property=StandardOutput=truncate:{f["sortie"]}', f'--property=StandardError=truncate:{f["erreurs"]}', '--', *cmd],
                 timeout + 15)
        e = dict(x.partition('=')[::2] for x in _run([*SYSTEMCTL, 'show', unite, '--property=Result,ExecMainStatus,ExecMainStartTimestampMonotonic'],
                                                     20).stdout.splitlines())
        if e.get('Result') == 'timeout':
            raise subprocess.TimeoutExpired(cmd, timeout)
        lance, code = e.get('ExecMainStartTimestampMonotonic') not in (None, '', '0'), int(e.get('ExecMainStatus') or 0)
        fait = p.returncode == 0 and lance and e.get('Result') == 'success' and code == 0
        sortie, erreurs = (lire_sans_lien(f[x], 1 << 30) or b'' for x in ('sortie', 'erreurs'))
        if not fait and not erreurs:                     # jamais lancée, ou refusée par systemd : sa raison
            erreurs = ((p.stderr or '').strip() or f'{unite} : {e.get("Result") or "non lancée"}, code {code}').encode()
        return subprocess.CompletedProcess(cmd, 0 if fait else code or 1, *((sortie, erreurs) if brut else
                                                                            (x.decode('utf-8', 'replace') for x in (sortie, erreurs))))
    finally:
        for c in ('stop', 'reset-failed'):               # arrêtée puis oubliée, même après un délai dépassé
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                _run([*SYSTEMCTL, c, unite], 30)
        shutil.rmtree(d, ignore_errors=True)


def en_compte(cmd: list[str], timeout: float = 60, entree=None, env: dict | None = None, reseau: bool = False,
              brut: bool = False) -> subprocess.CompletedProcess:
    """Commande lancée sous le compte du service (uid/gid fixes, sans groupe supplémentaire, sans privilège, environnement
    vidé), dans une unité éphémère aussi enfermée que le service : tout accès aux fichiers du compte se fait ainsi, jamais
    par root (lien symbolique posé par un service compromis). Sans dépendance par défaut : servie aussi pendant le
    démarrage et l'arrêt (/tmp en propre, « disconnected » : l'arrêt de tmp.mount, déjà demandé, ferait refuser l'unité).
    Bornée en durée par systemd, même si l'appelant n'attend plus. Sans réseau, sauf `reseau`. Avant D-Bus (réinitialisation) ou
    après son arrêt : `_sans_bus`, même enfermement."""
    ferme = ('RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6',) if reseau else ('PrivateNetwork=yes', 'RestrictAddressFamilies=AF_UNIX')
    e = ['/usr/bin/env', '-i', 'PATH=/usr/sbin:/usr/bin', 'LC_ALL=C.UTF-8', 'HOME=/nonexistent']
    e += [f'{k}={v}' for k, v in (env or {}).items()]
    exe = D.assouplir.get('ExecPaths')                    # mêmes programmes que le service, jamais plus
    enferme = [f'ExecPaths={exe[0]}' if exe and x.startswith('ExecPaths=') else x for x in ENFERMEMENT]
    options = [*((f'--uid={UID}', f'--gid={GID}') if UID else ()), '--property=DefaultDependencies=no',
               f'--property=ReadWritePaths={DONNEES_APP}', *(f'--property={x}' for x in (*enferme, *ferme))]
    if not bus_present():
        return _sans_bus(options, e + cmd, timeout, entree, brut)
    return _run([*SYSTEMD_RUN, '--quiet', '--pipe', '--wait', '--collect', '--expand-environment=no',
                 f'--property=RuntimeMaxSec={int(timeout) + 5}', *options, '--', *e, *cmd], timeout, entree, brut)


def reponse(cmd: list[str], timeout: float = 60, entree=None, env: dict | None = None, **k) -> subprocess.CompletedProcess:
    """en_compte pour une commande dont un code autre que 0 est une réponse normale (administrateur déjà créé, aucune destination) :
    la commande finit en 0 et l'écrit en dernière ligne de sa sortie d'erreur (ksocle.admin.ctl.attendu) ; rendu ici comme un code.
    SuccessExitStatus ne convient pas : systemd-run --wait rend alors 0 et la réponse est perdue."""
    p = en_compte(cmd, timeout, entree, {**(env or {}), 'KSOCLE_REPONSE': '1'}, **k)
    if p.returncode or p.stdout or not p.stderr:
        return p
    octets = isinstance(p.stderr, bytes)
    texte = p.stderr.decode('utf-8', 'replace') if octets else p.stderr
    x = re.search(r'(?:\A|\n)ksocle-reponse ([0-9]{1,3})\n?\Z', texte)
    if not x:
        return p
    reste = texte[:x.start()]
    return subprocess.CompletedProcess(p.args, int(x[1]), p.stdout, reste.encode() if octets else reste)


def ecrire_sur(chemin: str, contenu: str, mode: int = 0o644, gid: int | None = None) -> bool:
    """Écriture atomique par root (temporaire du même dossier puis renommage, jamais au travers d'un lien) ; False si
    le contenu est déjà celui-là. Dossiers root seulement (/etc, /etc/<appli>, /run/<appli>-*)."""
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode) and os.read(fd, 1 << 21).decode('utf-8', 'replace') == contenu \
                    and stat.S_IMODE(st.st_mode) == mode and (gid is None or st.st_gid == gid):
                return False
        finally:
            os.close(fd)
    except OSError:
        pass
    dossier = os.path.dirname(chemin)
    os.makedirs(dossier, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dossier, prefix=f'.{NOM}-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            os.fchmod(f.fileno(), mode)
            if gid is not None:
                os.fchown(f.fileno(), 0, gid)
            f.write(contenu)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, chemin)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return True


def lire_sans_lien(p: str, taille: int = 65536) -> bytes | None:
    """Fichier lu par root : jamais un lien ni une FIFO, fichier ordinaire, taille bornée ; None sinon."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > taille:
            return None
        return os.read(fd, taille + 1)[:taille]
    except OSError:
        return None
    finally:
        os.close(fd)


def lire_json_sans_lien(p: str, taille: int = 65536) -> dict | None:
    b = lire_sans_lien(p, taille)
    if b is None:
        return None
    try:
        d = json.loads(b)
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def ecrire_json(p: str, d: dict) -> None:
    ecrire_sur(p, json.dumps(d, ensure_ascii=False, indent=1, sort_keys=True) + '\n', 0o600)


def _env_quote(v) -> str:
    """Valeur d'un EnvironmentFile systemd entre guillemets doubles : \\ \" $ ` échappés."""
    return ''.join('\\' + c if c in '\\"$`' else c for c in str(v))


def ecrire_env(d: dict, p: str) -> bool:
    for k, v in d.items():
        if not re.fullmatch(r'[A-Z_][A-Z0-9_]*', k) or any(c in str(v) for c in '\n\r\0'):
            raise ValueError('variable d\'environnement invalide')
    os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
    return ecrire_sur(p, ''.join(f'{k}="{_env_quote(v)}"\n' for k, v in sorted(d.items())), 0o600)


def journal(m: str, prio: str = 'user.notice') -> None:
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        _run(['logger', '-t', NOM, '-p', prio, m[:900]], 10)


def raison(p, borne: int = 300) -> str:
    """Pourquoi une commande a échoué, pour l'écran : sa dernière ligne, jamais un bout de trace Python. Tout le reste au journal."""
    dit = p.stderr or p.stdout or ''
    dit = dit.decode('utf-8', 'replace') if isinstance(dit, bytes) else dit
    lignes = [x for x in (''.join(c for c in l if c.isprintable()).strip() for l in dit.splitlines()) if x]
    if not lignes:
        return f'code {p.returncode}'
    for l in lignes[-40:] if len(lignes) > 1 or len(lignes[0]) > borne else ():
        journal(f'détail : {l}', 'user.warning')
    return lignes[-1][:borne]


def _version() -> str:
    try:
        with open(os.path.join(APP_DIR, 'VERSION')) as f:
            return f.read().strip()
    except OSError:
        return '?'


def _commit() -> str:
    try:
        with open(os.path.join(APP_DIR, 'COMMIT')) as f:
            return f.read().strip()[:40]
    except OSError:
        return ''


def _auteur(a) -> str:
    return re.sub(r'[^\w@.() \\-]', '_', str(a or '?'))[:120]


def _transmis(a, prouve: bool = False) -> str:
    """Pour le journal de root : le mot de passe de l'appliance est commun, il ne prouve pas quelle personne agit."""
    return ('mot de passe de l\'appliance confirmé, ' if prouve else '') + f'nom transmis par l\'application : {_auteur(a)}'


# ============================================================================================== secrets root
def secret(nom: str, octets: int = 32) -> str:
    """Secret propre à l'appliance gardé par root dans /etc/<appli> (0600), créé au premier appel."""
    if not re.fullmatch(r'[a-z0-9-]{1,40}', nom):
        raise ValueError('nom de secret invalide')
    p = os.path.join(ETC, f'secret-{nom}')
    b = lire_sans_lien(p, 4096)
    v = (b or b'').decode('ascii', 'replace').strip()
    if re.fullmatch(r'[A-Za-z0-9_-]{20,200}', v):
        return v
    v = secrets.token_urlsafe(octets)
    os.makedirs(ETC, mode=0o700, exist_ok=True)
    ecrire_sur(p, v + '\n', 0o600)
    return v


def secret_renouveler(nom: str) -> str:
    p = os.path.join(ETC, f'secret-{nom}')
    if os.path.lexists(p):
        os.unlink(p)
    return secret(nom)


# ============================================================================================== cartes réseau
def cartes() -> list[str]:
    """Cartes Ethernet physiques ou virtuelles, dans l'ordre des emplacements PCI."""
    out = []
    base = os.path.join(_p('SYS', '/sys'), 'class', 'net')
    try:
        noms = sorted(os.listdir(base))
    except OSError:
        return []
    for n in noms:
        dev = os.path.join(base, n, 'device')
        if n == 'lo' or not os.path.exists(dev):
            continue
        out.append((os.path.basename(os.path.realpath(dev)), n))
    out.sort()
    return [n for _, n in out]


def premiere_carte() -> str:
    c = cartes()
    return c[0] if c else 'eth0'


# ============================================================================================== console
def verifier_console(utilisateur: str, secret_saisi: str) -> bool:
    """Crochet SOCLE_CONSOLE verifier : compte administrateur de l'appliance (propriété OVF admin_user) et mot de
    passe de l'appliance."""
    u = (lire_json_sans_lien(ETAT) or {}).get('admin_user') or f'{NOM}-admin'
    if not hmac.compare_digest(str(utilisateur).encode(), str(u).encode()):
        _mdp_ok('')                      # même coût, quel que soit le compte
        return False
    return verificateur(utilisateur, secret_saisi, {'contexte': 'console'})


# ============================================================================================== service
def adresse_courante(d: dict, delai: float = 90) -> str | None:
    """Adresse de gestion : la première fixe, sinon le bail DHCP d'une carte réglée. Une adresse posée par l'appli sur la
    même carte (BMC simulée, adresse de service) n'a pas de durée de bail : pas annoncée à sa place."""
    interfaces = _format().identite(d).get('interfaces') or []
    for x in interfaces:
        if x['mode'] == 'statique':
            return x['adresse'].split('/')[0]
    voulues = [f"{x['carte']}.{x['vlan']}" if x.get('vlan') else x['carte'] for x in interfaces]
    fin = time.time() + delai
    while True:
        vues = re.findall(r'^\d+: ([^\s@]+)\S*\s+inet (\d+\.\d+\.\d+\.\d+)/(.*)$',
                          _run(['ip', '-4', '-o', 'addr', 'show', 'scope', 'global'], 10).stdout, re.M)
        vues.sort(key=lambda v: voulues.index(v[0]) if v[0] in voulues else len(voulues))
        for _, adr, suite in vues:
            if ' dynamic ' in suite:
                return adr
        if time.time() >= fin:            # bail sans fin : rien ne le distingue d'une adresse posée, la première est prise
            return vues[0][1] if vues else None
        time.sleep(3)


def adresse_noter(d: dict, delai: float) -> str | None:
    """Adresse annoncée, gardée dans l'état : elle nomme l'interface dans la bannière et l'environnement du service."""
    adr = adresse_courante(d, delai)
    if adr:
        with serialise('etat'):
            etat = lire_json_sans_lien(ETAT) or {}
            if etat.get('adresse') != adr:
                ecrire_json(ETAT, {**etat, 'adresse': adr})
    return adr


def env_service(d: dict) -> dict:
    """Environnement du service (EnvironmentFile en RAM, root 0600, lu par systemd seulement)."""
    etat = lire_json_sans_lien(ETAT) or {}
    ident, langue = _format().identite(d), _format().langue(d)
    adr = etat.get('adresse') or ident['hostname']
    e = {D.var_donnees: DONNEES_APP, f'{N}_ADRESSE_ANNONCEE': f'https://{adr}',
         f'{N}_ADMIN_USER': etat.get('admin_user') or f'{NOM}-admin',
         f'{N}_ADMIN_TOTP': '1' if etat.get('admin_totp') else '0',
         f'{N}_ADMIN_PASSWORD_FILE': ADMIN_MDP_FICHIER, f'{N}_LANGUE': langue, f'{N}_DEPOT_MAJ': D.depot,
         f'{N}_EDITION': 'immuable', f'{N}_SOCLE_SOCK': SOCK, f'{N}_SOCLE_MAJ': MAJ_DIR,
         'TZ': ident['fuseau'], **coupure_env()}
    if D.env:
        e.update(D.env(adr, langue, secret))
    return e


def coupure_env() -> dict:
    """Réglages de la coupure sur faille, les mêmes pour le service et pour root. Des canaux machine sur le port de
    l'interface : le port reste ouvert et l'appli refuse elle-même l'administration."""
    return {f'{N}_COUPURE_RACINE': COUPURE_DIR, f'{N}_COUPURE_PORTS': '' if D.coupure_garder else str(PORT_HTTPS),
            f'{N}_COUPURE_GARDER': ','.join((D.sante, *D.coupure_garder))}


def ecrire_services(d: dict, relancer: bool = True) -> bool:
    """Environnement du service, et des autres services de l'appli, qu'elle relance elle-même sauf pendant le démarrage. Rend
    « le service principal est à relancer »."""
    change = ecrire_env(env_service(d), ENV_APP)
    return bool(D.services(d, relancer)) or change if D.services else change


def env_ctl() -> dict:
    """Environnement des commandes ksocle de l'appli (enroll-code, reset-admin), lancées sous le compte du service."""
    from . import cycle
    e = env_service(cycle.courante())
    garde = (D.var_donnees, f'{N}_ADMIN_USER', f'{N}_ADMIN_TOTP', f'{N}_ADRESSE_ANNONCEE', f'{N}_LANGUE')
    return {'PYTHONPATH': f'{APP_DIR}:{APP_DIR}/site-packages', 'PYTHONDONTWRITEBYTECODE': '1',
            **{k: e[k] for k in garde if k in e}}


def sceller_acces_console(reinitialise: bool) -> bool:
    """Après un geste de la console (reset-admin, nouveau code de premier accès) : ce qu'il change entre dans la copie que la
    machine garde, sinon il serait annulé au démarrage suivant (ksocle.sceau.geste_console). Lus sous le compte du service (jamais un fichier du
    disque de données ouvert par root), contrôlés et scellés ici ; partition de configuration non inscriptible : copie
    valable jusqu'à l'arrêt."""
    if not actif():
        return True
    try:
        p = en_compte(['/usr/bin/python3', '-P', '-s', '-m', D.module_ctl, 'acces-lire'], 60, env=env_ctl())
        b = (p.stdout or '').strip().split('\n')[-1].encode()
        sceau().geste_console(socle(), b, reinitialise)
        return True
    except Exception as e:  # noqa: BLE001 - dit à la console, le geste lui-même est fait
        print(f'accès non scellés : ils seront remis à leur ancien état au prochain démarrage ({type(e).__name__}: {e})',
              file=sys.stderr)
        return False


CODE_RE_ENROL = re.compile(r'([0-9A-F]{4}(?:-[0-9A-F]{4}){3})')
SANS_ENROLEMENT = 3                      # ksocle.admin.ctl enroll-code : un administrateur existe déjà


def code_enrolement() -> str | None:
    """Code de premier accès de l'interface, lu sous le compte du service ; '' : un administrateur existe ; None : on ne sait
    pas (base pas encore créée, commande en échec)."""
    if not os.path.isdir(DONNEES_APP):
        return None
    try:
        p = reponse(['/usr/bin/python3', '-P', '-s', '-m', D.module_ctl, 'enroll-code'], 60, env=env_ctl())
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode == SANS_ENROLEMENT:
        return ''
    x = CODE_RE_ENROL.search(p.stdout or '') if p.returncode == 0 else None
    return x.group(1) if x else None


def banniere_bientot() -> None:
    """Comptes changés dans l'interface : un code de premier accès qui ne sert plus quitte la console."""
    if (lire_json_sans_lien(CODE) or {}).get('code'):
        t = threading.Timer(5, banniere)
        t.daemon = True
        t.start()


# ============================================================================================== alertes
TITRES = {
    f'{NOM}-setup': ('Fichier de setup refusé', 'Setup file rejected'),
    'socle-config-ecart': ('Réglages en service différents de la configuration signée',
                           'Running settings differ from the signed configuration'),
    'socle-config-controle': ('Réglages en service non contrôlés', 'Running settings not checked'),
    'socle-config-arret': ('Configuration non contrôlée au dernier arrêt', 'Configuration not checked at the last shutdown'),
    f'{NOM}-maj-retenue': ('Mise à jour retenue par un travail en cours', 'Update held back by running work'),
    'socle-integrite': ('Contrôle d\'intégrité du système en échec', 'System integrity check failed'),
    'socle-config-refusee': ('Configuration modifiée hors de l\'interface : refusée',
                             'Configuration changed outside the interface: refused'),
    'socle-config-invalide': ('Configuration enregistrée invalide', 'Saved configuration is invalid'),
    'socle-config-cle': ('Clé de signature de la configuration absente du disque de données',
                         'Configuration signing key missing from the data disk'),
    'socle-config-indisponible': ('Configuration signée invérifiable : disque de données absent ou refusé',
                                  'Signed configuration cannot be verified: data disk missing or rejected'),
    'socle-config-enregistrement': ('Enregistrement de la configuration en échec', 'Saving the configuration failed'),
    'socle-donnees-ambigu': ('Plusieurs disques de données candidats : liaison refusée',
                             'Several candidate data disks: binding refused'),
    'socle-donnees-jeton-present': ('Jeton de liaison inconnu de la machine sur le disque de données',
                                    'Binding token unknown to the machine on the data disk'),
    'socle-proprietes-ignorees': ('Propriétés OVF modifiées ignorées', 'Changed OVF properties ignored'),
    'socle-config-retour-arriere': ('Configuration remise à une ancienne version hors de l\'interface',
                                    'Configuration rolled back outside the interface'),
    'socle-sante': ('Démarrage non sain', 'Unhealthy boot'),
    'socle-nettoyage': ('Redémarrage « nettoyage » non fait', '"Cleanup" restart not done'),
    'socle-sceau-mot-de-passe-appliance': ('Mot de passe de l\'appliance modifié hors de l\'interface : remis',
                                           'Appliance password changed outside the interface: restored'),
    'socle-publication-ancienne': ('Publication ancienne : mises à jour non garanties',
                                   'Old publication: updates not guaranteed'),
    f'{NOM}-donnees': ('Disque de données absent', 'Data disk missing'),
    f'{NOM}-reinit': ('Réinitialisation incomplète', 'Reset incomplete'),
    f'{NOM}-premier': ('Mise en service incomplète', 'First setup incomplete'),
    f'{NOM}-mdp-appliance': ('Mot de passe de l\'appliance à changer', 'Appliance password to change'),
}


def alertes() -> dict:
    return lire_json_sans_lien(ALERTES, 1 << 20) or {}


def titres_acces() -> dict:
    """Titres des alertes d'accès (ksocle.sceau) ; une alerte part même si ce fichier manque."""
    try:
        return sceau().TITRES
    except Exception:  # noqa: BLE001
        return {}


def alerte(code: str, niveau: str, message: str, message_en: str = '') -> int:
    """SOCLE_ALERTE (root) : alerte gardée dans /etc/<appli> (page Système immuable, journal du système) ; niveau
    « ok » : alerte levée."""
    if not CODE_RE.fullmatch(code or '') or niveau not in ('ok', 'info', 'warn', 'warning', 'danger'):
        print('alerte refusée : code ou niveau invalide', flush=True)
        return 2
    with serialise('alertes'):
        d = alertes()
        if niveau == 'ok':
            if d.pop(code, None) is None:
                return 0
        else:
            fr, en = TITRES.get(code) or titres_acces().get(code) or ('Système immuable', 'Immutable system')
            d[code] = {'niveau': 'warning' if niveau == 'warn' else niveau, 'ts': int(time.time()),
                       'titre': fr, 'titre_en': en, 'message': str(message)[:2000],
                       **({'message_en': str(message_en)[:2000]} if message_en else {})}
        os.makedirs(ETC, mode=0o700, exist_ok=True)
        ecrire_json(ALERTES, d)
    journal(f'socle {code} {niveau} {message}', 'user.warning' if niveau != 'ok' else 'user.info')
    return 0


def liaison_donnees() -> dict:
    """Ce que l'initramfs a noté sur le disque de données à ce démarrage (/run/socle/etat), pour la page Système
    immuable : « refuse », périphérique écarté parce qu'il porte l'étiquette et l'UUID du disque lié à la machine mais
    pas son jeton de liaison (None : aucun) ; « candidats », nombre de disques qui pouvaient être pris pour le disque
    de données (plus d'un sans jeton pour les départager : liaison refusée par le socle). Jamais le jeton ni son
    empreinte : le socle n'en rend qu'un booléen (etat()['donnees']['jeton'])."""
    try:
        ini = socle().etat_initramfs()
    except Exception:  # noqa: BLE001 - état de démarrage illisible : rien à signaler
        ini = {}
    dev = str(ini.get('donnees_refuse') or '').strip()
    cand = str(ini.get('donnees_candidats') or '').strip()
    return {'refuse': dev if PERIPH_RE.fullmatch(dev) else None,
            'candidats': int(cand) if cand.isdigit() and len(cand) <= 3 else None}


def lever_alerte(code: str, auteur: str = '?', prouve: bool = False) -> dict:
    with serialise('alertes'):
        d = alertes()
        if d.pop(code, None) is not None:
            ecrire_json(ALERTES, d)
            journal(f'socle {code} acquittée ({_transmis(auteur, prouve)})')
    return {'alertes': d}


# ============================================================================================== santé, accord
def _etat_service(unit: str) -> str:
    try:
        r = _run(['systemctl', 'show', '-p', 'ActiveState,UnitFileState,Job', unit], 10)
    except (OSError, subprocess.TimeoutExpired):
        return ''
    p = dict(x.split('=', 1) for x in r.stdout.splitlines() if '=' in x)
    if p.get('UnitFileState', '').strip() == 'masked':
        return 'masked'
    a = p.get('ActiveState', '').strip()
    return 'attente' if a == 'inactive' and p.get('Job', '').strip() else a


def _borne(f, delai: float):
    """f() dans un fil, abandonné après `delai` secondes : le délai de urllib vaut par lecture, une réponse au compte-gouttes
    durerait sans fin. Message d'erreur sans caractère de contrôle (texte venu du service)."""
    r: list = []

    def aller():
        try:
            r.append((f(), None))
        except Exception as e:  # noqa: BLE001 - rendue à l'appelant
            r.append((None, e))
    t = threading.Thread(target=aller, daemon=True)
    t.start()
    t.join(delai)
    if not r:
        raise RuntimeError('pas de réponse complète à temps')
    if r[0][1] is not None:
        raise RuntimeError(f'{type(r[0][1]).__name__} : ' + ''.join(c for c in str(r[0][1]) if c.isprintable())[:120])
    return r[0][0]


def repond(delai: float = 5) -> dict:
    """Une question à la route de santé : base lisible et tâches de fond vivantes (200), version de l'image en service. Lève
    une erreur sinon. Tant que les accès scellés (T-13) ne sont pas vérifiés, ksocle répond 503 : un 200 prouve qu'ils le sont."""
    import ssl
    import urllib.error
    import urllib.request
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    def lire():
        try:
            with urllib.request.urlopen(f'https://127.0.0.1:{PORT_HTTPS}{D.sante}', context=ctx, timeout=delai) as r:
                return r.status, r.read(65536)
        except urllib.error.HTTPError as e:
            return e.code, e.read(65536)
    code, brut = _borne(lire, 2 * delai)
    try:
        d = json.loads(brut)
    except ValueError:
        d = None
    d = d if isinstance(d, dict) else {}
    if code != 200:
        # défauts de app/sante.py, ou « key » d'un refus de ksocle (accès scellés pas encore vérifiés)
        defauts = [x for x in [*(d.get('defauts') or []), d.get('key')] if isinstance(x, str) and re.fullmatch(r'[a-z0-9_.-]{1,40}', x)][:5]
        raise RuntimeError(f'santé : HTTP {code}' + (f' ({", ".join(defauts)})' if defauts else ''))
    if d.get('version') and _version() != '?' and d['version'] != _version():
        raise RuntimeError(f'version servie différente de l\'image en service ({_version()})')
    arretees = [f'{u} {e or "inconnue"}' for u in D.unites if (e := _etat_service(u)) != 'active']
    if arretees:
        raise RuntimeError(', '.join(arretees))
    if D.sante_plus:
        _borne(D.sante_plus, 30)
    return d


def sain(attente: int = 600) -> int:
    """SOCLE_SAIN : service et moteur actifs, l'interface répond en HTTPS, base lisible, tâches de fond vivantes, accès scellés
    vérifiés, version de l'image. Après un remplacement à chaud (voie « services ») : 4 minutes au plus, l'ancienne version
    revient plus vite."""
    from . import voie
    pause = voie.en_pause()
    if pause and pause.get('voie') == 'services':
        attente = min(attente, 240)
    unites = (SERVICE, f'{NOM}-socle.service', *D.unites)
    debut, dernier = time.time(), ''
    while time.time() < debut + attente:
        etats = {u: _etat_service(u) for u in unites}
        ko = [f'{u} {e}' for u, e in etats.items() if e in ('failed', 'masked')
              or (e == 'inactive' and time.time() - debut > 180)]
        if ko:
            print(f'{NOM} non sain : {", ".join(ko)} ({dernier})', flush=True)
            return 1
        if all(e == 'active' for e in etats.values()):
            try:
                repond()
                # le service répond : le compte initial a été créé depuis le fichier en RAM (lu au démarrage)
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(ADMIN_MDP_FICHIER)
                _run(['systemctl', 'reset-failed', f'{NOM}-echec.service'], 10)      # panne passée : plus rien à montrer
                print(f'{NOM} {_version()} : service sain (interface HTTPS, base, tâches de fond, moteur root)', flush=True)
                admin_initial_controle()
                banniere()
                if not pause:                            # démarrage : ce qui attendait est en service
                    voie.plus_retenue()
                return 0
            except Exception as x:  # noqa: BLE001 - nouvel essai
                dernier = str(x)[:200]
        time.sleep(1)
    print(f'{NOM} non sain après {attente} s : {dernier}', flush=True)
    return 1


def maj_en_cours() -> bool:
    p = _run(['systemctl', 'show', f'{MAJ_UNIT}.service', '--property=ActiveState'])
    return p.stdout.strip().split('=', 1)[-1] in ('active', 'activating', 'reloading', 'deactivating')


def _veut_la_voie() -> bool:
    return 'voie' in inspect.signature(D.occupe).parameters


def occupe_appli(complet: bool = True, voie: str = '') -> tuple[list[str], list[str]]:
    """(ce que l'appli déclare impossible à couper, ce qu'elle tient pour bloqué) : `occupe`. Contrôle en panne : occupé, jamais libre par défaut ; il reste le
    redémarrage complet confirmé. `voie` : ce qui est demandé (services, soft-reboot, kexec, complet, nettoyage), vide = simple relevé."""
    if D.occupe is None:
        return [], []
    try:
        ici, bloques = ([(str(fr), str(en)) for fr, en in x] for x in (D.occupe(complet, voie=voie) if _veut_la_voie() else D.occupe(complet)))
    except Exception as e:  # noqa: BLE001
        journal(f'travaux de l\'appli illisibles : {type(e).__name__} : {e}', 'user.err')
        return ['travaux en cours illisibles'], []
    for fr, en in (*ici, *bloques):
        LIBELLES[fr] = en
    while len(LIBELLES) > 500:                               # libellés qui portent un nom : jamais gardés sans fin
        LIBELLES.pop(next(iter(LIBELLES)))
    return [fr for fr, _ in ici], [fr for fr, _ in bloques]


def operations_en_cours(pour: str = '') -> list[str]:
    """Opérations qu'un redémarrage interromprait : mise à jour par image, mise en service en cours, celles que l'appli
    déclare impossibles à couper, ses travaux intouchables."""
    from . import voie
    return (['mise à jour par image'] if maj_en_cours() else []) \
        + (['mise en service d\'une mise à jour'] if voie.en_pause() and not voie.arret_accorde() else []) + list(dict.fromkeys(voie.annonces_intouchables() + occupe_appli(voie=pour)[0]))


def redemarrage_permis() -> None:
    o = operations_en_cours()
    if o:
        raise Refus(f'{", ".join(o)} en cours : redémarrage refusé')


def nettoyage_pret(motif: str = 'planifie', reprise: int = 0) -> int:
    """SOCLE_NETTOYAGE_PRET : 0 = accord, 75 = plus tard (le socle réessaie dans 10 min ; reprise = numéro de l'essai)."""
    # travail du service : attendu par le seul nettoyage planifié, reports_max essais au plus (un service compromis ne le
    # repousse pas sans fin) ; jamais après un contrôle d'intégrité en échec ni sur demande d'un administrateur
    from . import voie
    o = operations_en_cours(voie.ARRET) + (voie.annonces() if motif == 'planifie' and reprise < D.reports_max else [])
    if not o:
        # rien ne démarre plus jusqu'au redémarrage ; relu une fois la pause posée : un travail commencé juste avant se voit
        try:
            voie.fermer_avant_arret()
        except Exception as e:  # noqa: BLE001 - l'appli n'a pas suivi la pause : rien n'est coupé
            journal(f'redémarrage remis : pause refusée ({type(e).__name__} : {e})', 'user.err')
            print('pause refusée par l\'appli : plus tard')
            return 75
        o = operations_en_cours(voie.ARRET) + (voie.annonces() if motif == 'planifie' and reprise < D.reports_max else [])
        if o:
            voie.rouvrir()
    if o:
        print(f'{", ".join(o)} en cours : plus tard')
        return 75
    print('aucune opération en cours : accord')
    return 0


# ============================================================================================== mot de passe (root)
# Le mot de passe de l'APPLIANCE confirme les actions sensibles (bascule, mise à jour, réinstallation, accès système,
# retour de configuration, réglages qui affaiblissent un contrôle) et ouvre la console tty1. Son empreinte scrypt est
# détenue par root (/etc/<appli>/confirmation.json, 0600) : ni la base de l'appli, ni une restauration .kbak, ni le
# service ne la changent. Fixé au premier démarrage (propriété OVF <appli>.admin_password, sinon généré et affiché
# sur la console), changé depuis la page Système immuable (ancien mot de passe exigé) ou par <appli>-ctl reset-admin.
_ECHECS: list[tuple[float, object, str]] = []     # (heure, ts du mot de passe, compte)
SCEAU_MDP = 'mot-de-passe-appliance'     # état scellé du socle (socle.sceller) : alerte socle-sceau-<nom>
ECHECS_MAX = 10                       # sur 5 minutes, par compte : un administrateur ne bloque pas les autres
ECHECS_TOUS_MAX = 60                  # sur 5 minutes, tous comptes (le service, compromis, pourrait changer de nom)
_VERROU_ECHECS = threading.Lock()
SCRYPT = {'n': 1 << 15, 'r': 8, 'maxmem': 64 << 20}
SCRYPT_P = 3                          # OWASP, comme les comptes de l'interface ; p=1 relu (empreinte d'une page de setup d'avant)


def _hacher(mdp: str, sel: bytes | None = None, p: int = SCRYPT_P) -> str:
    sel = sel or secrets.token_bytes(16)
    h = hashlib.scrypt(mdp.encode(), salt=sel, n=SCRYPT['n'], r=SCRYPT['r'], p=p, maxmem=SCRYPT['maxmem'],
                       dklen=32)
    return f'scrypt$15$8${p}${base64.b64encode(sel).decode()}${base64.b64encode(h).decode()}'


def _confirmation() -> dict:
    """État du mot de passe de l'appliance : copie scellée du socle (disque système), qui fait foi ; sinon celle du disque
    de données (partition de configuration absente, pas encore scellée ou illisible) : jamais d'administrateur enfermé
    dehors. Une copie changée sur le disque de données, machine éteinte, ne sert donc à rien (revue du socle, T-13)."""
    with contextlib.suppress(RuntimeError, OSError, ValueError):
        d = json.loads(socle().sceau_lire(SCEAU_MDP) or b'null')
        if isinstance(d, dict):
            return d
    return lire_json_sans_lien(CONFIRMATION) or {}


def _mdp_ok(mdp: str) -> bool:
    h = _confirmation().get('hash')
    if not isinstance(h, str) or not h.startswith(('scrypt$15$8$3$', 'scrypt$15$8$1$')):
        _hacher(mdp or 'x', b'\0' * 16)
        return False
    try:
        _, _, _, p, sel, attendu = h.split('$')
        calc = _hacher(mdp, base64.b64decode(sel), int(p)).split('$')[-1]
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(calc.encode(), attendu.encode())


def confirmation_definir(mdp: str, origine: str, empreinte: str = '') -> None:
    """`empreinte` : celle du fichier de setup, déjà au format de _hacher (le mot de passe n'y est pas en clair)."""
    if empreinte:
        if not setup().HASH_RE.fullmatch(empreinte):
            raise ValueError('empreinte du mot de passe refusée')
    elif not isinstance(mdp, str) or not MDP_MIN <= len(mdp) <= MDP_MAX or any(c in mdp for c in '\n\r\0'):
        raise ValueError(f'mot de passe de l\'appliance : {MDP_MIN} à {MDP_MAX} caractères, sur une ligne')
    os.makedirs(ETC, mode=0o700, exist_ok=True)
    t = json.dumps({'hash': empreinte or _hacher(mdp), 'ts': int(time.time()), 'origine': origine}) + '\n'
    # copie qui fait foi d'abord : si elle ne peut pas être écrite, le changement est refusé (il serait annulé au
    # démarrage suivant)
    with serialise('mot-de-passe'):               # interface et console (reset-admin) : jamais deux copies mêlées
        scelle = socle().sceller(SCEAU_MDP, t.encode())
        try:
            ecrire_sur(CONFIRMATION, t, 0o600)
        except OSError as e:
            if not scelle:
                raise
            journal(f'mot de passe de l\'appliance : copie du disque de données non écrite, remise au démarrage ({e})')
    journal(f'mot de passe de l\'appliance défini ({origine})', 'auth.notice')
    if origine in ('premier démarrage', 'reset-admin'):
        alerte(f'{NOM}-mdp-appliance', 'warning', 'mot de passe de l\'appliance encore celui du premier démarrage ou '
               'de reset-admin (lisible dans les propriétés de la VM ou sur la console) : le changer dans Système '
               'immuable')
    else:
        alerte(f'{NOM}-mdp-appliance', 'ok', 'mot de passe de l\'appliance changé')


ORIGINES_A_CHANGER = ('premier démarrage', 'reset-admin')


def mdp_a_changer() -> bool:
    """Mot de passe de l'appliance encore celui du premier démarrage (propriété OVF, lisible dans les propriétés de
    la VM et, par l'hyperviseur, depuis l'invité) ou de reset-admin : seul son changement est accepté depuis
    l'interface (revue de sécurité S1-03)."""
    return _confirmation().get('origine') in ORIGINES_A_CHANGER


def mdp_change_exige(action: str) -> None:
    if mdp_a_changer():
        raise Refus(f'{action} : changer d\'abord le mot de passe de l\'appliance (Système immuable › Mot de passe '
                    'de l\'appliance) ; celui du premier démarrage ne confirme que son propre changement')


def verificateur(utilisateur: str, secret_saisi: str, contexte: dict) -> bool:
    """socle.VERIFICATEUR : mot de passe de l'appliance vérifié DANS le moteur root (empreinte root). Au plus 10 échecs
    en 5 minutes par compte et 60 tous comptes ; l'échec est réservé avant le calcul (requêtes parallèles comptées), oublié si le
    mot de passe change."""
    if not isinstance(secret_saisi, str) or not secret_saisi or len(secret_saisi) > MDP_MAX:
        return False
    t, mdp = time.time(), _confirmation().get('hash')       # l'empreinte, pas l'heure : juste à la seconde près
    qui = str(utilisateur or '')[:120]
    jeton = (t, mdp, qui)
    with _VERROU_ECHECS:
        _ECHECS[:] = [x for x in _ECHECS if t - x[0] < 300 and x[1] == mdp]
        if len(_ECHECS) >= ECHECS_TOUS_MAX or sum(x[2] == qui for x in _ECHECS) >= ECHECS_MAX:
            return False
        _ECHECS.append(jeton)
    ok = _mdp_ok(secret_saisi)
    if ok:
        with _VERROU_ECHECS, contextlib.suppress(ValueError):
            _ECHECS.remove(jeton)
    return ok


verificateur.secret_partage = True       # le nom reçu n'est pas prouvé : le socle l'écrit dans son audit


def admin_initial_controle() -> None:
    """Mot de passe GÉNÉRÉ (premier démarrage ou reset-admin) : affiché sur la console tant qu'il est celui de
    l'appliance ; effacé dès qu'il a été changé."""
    d = lire_json_sans_lien(ADMIN_INITIAL)
    if not d or not isinstance(d.get('mdp'), str):
        return
    if not _mdp_ok(d['mdp']):
        os.unlink(ADMIN_INITIAL)
        print('mot de passe initial de l\'appliance changé : retiré de la console', flush=True)


def reset_admin() -> tuple[str, str]:
    """<appli>-ctl reset-admin (session de root à la console, ou machine dépannée depuis l'ISO) : nouveau mot de passe de l'appliance
    affiché sur la console jusqu'à son changement ; comptes administrateurs locaux de l'interface effacés et sessions
    fermées (ksocle, sous le compte du service), nouveau code de premier accès. Rend (mot de passe, code)."""
    mdp = secrets.token_urlsafe(15)
    confirmation_definir(mdp, 'reset-admin')
    ecrire_json(ADMIN_INITIAL, {'mdp': mdp, 'ts': int(time.time()), 'origine': 'reset-admin'})
    p = en_compte(['/usr/bin/python3', '-P', '-s', '-m', D.module_ctl, 'reset-admin'], 120, env=env_ctl())
    m = CODE_RE_ENROL.search(p.stdout or '')
    code = m.group(1) if p.returncode == 0 and m else ''
    if not code:
        print(f'reset-admin : comptes de l\'interface non réinitialisés : {raison(p)}', file=sys.stderr)
    else:
        sceller_acces_console(True)           # avant le redémarrage du service, qui compare la base à cette copie
    _run(['systemctl', 'try-restart', SERVICE], 60)
    banniere()
    journal(f'{NOM}-ctl reset-admin : mot de passe de l\'appliance et comptes administrateurs réinitialisés depuis '
            'la console', 'auth.notice')
    return mdp, code


# ============================================================================================== bannière, TLS
def _accueil() -> dict[str, list[list[str]]]:
    """Lignes de l'écran d'accueil, par langue : [libellé, valeur]. Adresse de l'interface et état de la machine : affichés par le socle."""
    if os.path.exists(REINIT_INACHEVEE):                 # aucun compte ni code : l'interface est fermée
        return {'fr': [['Réinitialisation', 'INCOMPLÈTE, interface fermée'], ['À faire', 'redémarrer : elle recommence'],
                       ['Si elle échoue encore', 'menu, Réinitialiser, données effacées']],
                'en': [['Reset', 'INCOMPLETE, interface closed'], ['To do', 'restart: it runs again'],
                       ['If it fails again', 'menu, Reset, data erased']]}
    etat, l = lire_json_sans_lien(ETAT) or {}, []
    u = etat.get('admin_user')
    if isinstance(u, str) and ADMIN_USER_RE.fullmatch(u):
        l.append(('Compte', 'Account', u, u))
    # demandé au service en marche seulement : avant, le compte du déploiement n'est pas encore créé et la base peut être en
    # cours de migration ; `sain` relit la bannière dès que le service répond
    connu = str((lire_json_sans_lien(CODE) or {}).get('code') or '')
    code = code_enrolement() if _etat_service(SERVICE) == 'active' else None
    if code is None:                      # service relancé ou muet : le dernier code connu reste affiché
        code = connu
    elif code != connu:
        ecrire_json(CODE, {'code': code})
    if code:
        l.append(('Code de premier accès', 'First access code', code, code))
    mdp = (lire_json_sans_lien(ADMIN_INITIAL) or {}).get('mdp')
    if isinstance(mdp, str):
        l.append(('Mot de passe initial', 'Initial password', mdp, mdp))
    if emp := empreinte_certificat():
        l.append(('Certificat (SHA-256)', 'Certificate (SHA-256)', emp, emp))
    if refus := lire_json_sans_lien(SETUP_REFUSE):
        l.append(('Fichier de setup refusé', 'Setup file rejected', str(refus.get('fr'))[:200], str(refus.get('en'))[:200]))
    propres = (D.banniere(etat.get('adresse')) if D.banniere else None) or {}
    return {'fr': [[f, v] for f, _, v, _ in l] + [list(x) for x in propres.get('fr', ())],
            'en': [[e, v] for _, e, _, v in l] + [list(x) for x in propres.get('en', ())]}


def banniere() -> None:
    """Accueil de la console réécrit d'un seul coup. Il porte un code ou un mot de passe : root seul, jamais le journal."""
    from . import cycle
    a = _accueil()
    ecrire_sur(ACCUEIL, json.dumps(a, ensure_ascii=False), 0o600)
    try:
        langue = _format().langue(cycle.courante())
    except (OSError, ValueError):
        langue = 'fr'
    ecrire_sur(ISSUE, '\n'.join(['', f'{NOM} {_version()}', 'https://\\4/', *(' : '.join(x) for x in a[langue]), '', '']), 0o600)
    if os.environ.get('SOCLE_APPLI_ACTIF') != '1':
        # Relecture seulement, jamais de relance de getty@tty1 : la console du socle y tourne et appelle ce code (essai
        # réseau, reset-admin) ; la relancer la tuerait en pleine application. Elle relit la bannière toutes les 5 s.
        _run(['agetty', '--reload'], 10)


def certificat(noms: list[str]) -> bool:
    """Certificat HTTPS autosigné créé s'il manque (adresse, nom et FQDN dans les SAN) ; un certificat déposé
    (cert.pem + key.pem) est gardé. Dossier root:<appli> 0750, clé 0640 lisible par le service."""
    os.makedirs(TLS, mode=0o750, exist_ok=True)
    os.lchown(TLS, 0, GID)
    os.chmod(TLS, 0o750)
    c, k = os.path.join(TLS, 'cert.pem'), os.path.join(TLS, 'key.pem')
    if lire_sans_lien(c, 1 << 20) and lire_sans_lien(k, 1 << 20):
        for f, m in ((c, 0o644), (k, 0o640)):
            os.lchown(f, 0, GID)
            os.chmod(f, m)
        return False
    san = []
    for n in noms:
        try:
            ipaddress.ip_address(n)
            san.append(f'IP:{n}')
        except ValueError:
            if n and re.fullmatch(r'[a-z0-9.-]{1,253}', n):
                san.append(f'DNS:{n}')
    san = san or [f'DNS:{NOM}']
    p = _run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
              '-days', '825', '-subj', f'/CN={noms[0] if noms else NOM}/O={NOM} appliance',
              '-addext', 'subjectAltName=' + ','.join(san), '-keyout', k + '.tmp', '-out', c + '.tmp'], 60)
    if p.returncode:
        raise RuntimeError(f'certificat : {raison(p)}')
    for f, m in ((k + '.tmp', 0o640), (c + '.tmp', 0o644)):
        os.chown(f, 0, GID)
        os.chmod(f, m)
    os.replace(k + '.tmp', k)
    os.replace(c + '.tmp', c)
    return True


def empreinte_certificat() -> str | None:
    try:
        p = _run(['openssl', 'x509', '-noout', '-fingerprint', '-sha256', '-in', os.path.join(TLS, 'cert.pem')], 20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r'=([0-9A-F:]{95})', p.stdout or '')
    return m.group(1) if p.returncode == 0 and m else None


# ============================================================================================== installateur de l'ISO
def fichier_setup() -> dict | None:
    """Réglages du fichier de setup (page <appli>-setup.html) d'une clé USB ou d'un CD « <LABEL>-CFG », mêmes clés que les propriétés
    OVF ; None sans fichier, ou fichier refusé : dit au journal, dans les alertes et sur la console, l'appliance continue sans lui."""
    s = setup()
    try:
        r = s.charger(NOM, socle().app_conf().get('SOCLE_LABEL', ''), D.setup_plus)
        if r is not None:
            _format().depuis_proprietes(r[1], strict=True)
    except (s.SetupErreur, ValueError, OSError) as e:
        fr, en = (e.texte('fr'), e.texte('en')) if isinstance(e, s.SetupErreur) else (str(e), str(e))
        journal(f'fichier de setup refusé : {fr}', 'user.warning')
        ecrire_json(SETUP_REFUSE, {'fr': fr[:500], 'en': en[:500]})
        alerte(f'{NOM}-setup', 'warning', f'fichier de setup refusé, rien n\'en a été appliqué : {fr}',
               f'setup file rejected, nothing was applied from it: {en}')
        return None
    if r is None:
        return None
    journal(f'fichier de setup lu : {r[2]}')
    return r[1]


def installation_auto() -> int:
    """SOCLE_INSTALLATION_AUTO : réponse de l'installateur sans question si un fichier de setup le demande ; rien sinon."""
    s = setup()
    try:
        r = s.charger(NOM, socle().app_conf().get('SOCLE_LABEL', ''), D.setup_plus)
        d = s.installation(r[0]) if r else None
    except (s.SetupErreur, OSError):                       # refus affiché par installation_questions
        return 0
    if d is not None:
        print(json.dumps(d))
    return 0


def installation_questions(langue: str, montage: str, mode: str) -> int:
    """SOCLE_INSTALLATION_QUESTIONS : nom et réseau, écrits sur le disque de données (persiste/etc/<appli>/installation.json, lus au
    premier démarrage comme les propriétés OVF). Fichier de setup branché : recopié là, aucune question, le support peut être retiré."""
    dst = os.path.join(montage, 'persiste', 'etc', NOM)
    fr = langue != 'en'

    def garder(p: dict) -> int:
        os.makedirs(dst, mode=0o700, exist_ok=True)
        fd = os.open(os.path.join(dst, INSTALLATION), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(p, f)
        return 0
    s = setup()
    try:
        r = s.charger(NOM, socle().app_conf().get('SOCLE_LABEL', ''), D.setup_plus)
        if r is not None:
            _format().depuis_proprietes(r[1], strict=True)
            print(('Fichier de setup lu : ' if fr else 'Setup file read: ') + r[2])
            return garder(r[1])
    except (s.SetupErreur, ValueError, OSError) as e:
        print(('Fichier de setup refusé : ' if fr else 'Setup file rejected: ')
              + (e.texte('fr' if fr else 'en') if isinstance(e, s.SetupErreur) else str(e)))
    if mode == 'auto':
        return 0

    def q(t_fr: str, t_en: str, defaut: str = '') -> str:
        try:
            v = input((t_fr if fr else t_en) + (f' [{defaut}]' if defaut else '') + ' : ').strip()
        except EOFError:
            v = ''
        return v or defaut
    while True:
        p = {f'{NOM}.hostname': q('Nom de la machine', 'Host name', NOM).lower(),
             f'{NOM}.ip': q('Adresse IPv4/préfixe (vide = DHCP)', 'IPv4 address/prefix (empty = DHCP)')}
        if p[f'{NOM}.ip']:
            p[f'{NOM}.gateway'] = q('Passerelle', 'Gateway')
            p[f'{NOM}.dns'] = q('Serveurs DNS (séparés par des virgules)', 'DNS servers (comma separated)',
                                p[f'{NOM}.gateway'])
        try:
            _format().depuis_proprietes(p, strict=True)
        except ValueError as e:
            print(('Valeur refusée : ' if fr else 'Rejected: ') + str(e))
            continue
        return garder(p)


def proprietes_installation() -> dict:
    """Réponses ou fichier de setup laissés par l'installateur (dossier de root)."""
    d = lire_json_sans_lien(os.path.join(ETC, INSTALLATION)) or {}
    return {k: v for k, v in d.items() if isinstance(v, str) and k.startswith(f'{NOM}.')}


# ============================================================================================== opérations (page)
def _source(src) -> str | None:
    if src in (None, ''):
        return None                     # releases publiques (SOCLE_GITHUB, SOCLE_DEPOT) ou miroir SOCLE_MAJ_URL
    if src == 'envoi':
        return MAJ_DIR
    if not SOURCE_RE.fullmatch(str(src)):
        raise ValueError('source : « envoi » (fichiers envoyés) ou une adresse https://')
    return str(src)


def _couche(v) -> str | None:
    """Image visée par une mise à jour ou une bascule ; vide = laissée au socle (prochaine étape du chemin)."""
    if v in (None, ''):
        return None
    if v not in COUCHES:
        raise ValueError('couche : socle ou appli')
    return str(v)


def _voie(v) -> str | None:
    from . import voie
    if v in (None, ''):
        return None
    if v not in voie.VOIES:
        raise ValueError('voie : services, soft-reboot, kexec ou complet')
    return v


def integrite_hors_processus() -> dict:
    """Contrôle d'intégrité dans un processus à part (/usr/sbin/socle integrite)."""
    try:
        p = _run(['/usr/sbin/socle', 'integrite'], 900)
    except subprocess.TimeoutExpired:
        raise Refus('contrôle d\'intégrité trop long (plus de 15 min)') from None
    try:
        r = json.loads(p.stdout)
    except ValueError:
        raise RuntimeError(f'contrôle d\'intégrité : réponse illisible ({raison(p)})') from None
    if not isinstance(r, dict) or 'ok' not in r:
        raise RuntimeError('contrôle d\'intégrité : réponse inattendue')
    return r


def affaiblit(cour: dict, nv: dict) -> bool:
    """Réglage qui affaiblit un contrôle : intégrité ou nettoyage coupés, contrôle plus espacé, nettoyage déplacé,
    redémarrage automatique sur échec coupé, console coupée."""
    g = lambda d, k: (d.get(k) or {}) if isinstance(d.get(k), dict) else {}   # noqa: E731
    ci, ni, cn, nn = g(cour, 'integrite'), g(nv, 'integrite'), g(cour, 'nettoyage'), g(nv, 'nettoyage')

    def num(d, k, defaut):
        v = d.get(k, defaut)
        return v if isinstance(v, int) and not isinstance(v, bool) else defaut

    off = lambda c, n: c.get('actif', True) and n.get('actif', True) is not True   # noqa: E731
    ck, nk, cc, nc = g(cour, 'console'), g(nv, 'console'), g(cour, 'configuration'), g(nv, 'configuration')
    coupe = lambda c, n, k: bool(c.get(k, True)) and k in n and n[k] is not True   # noqa: E731
    plus = lambda c, n, k, d: k in n and num(n, k, 10 ** 9) > num(c, k, d)          # noqa: E731
    # console tty1 coupée ou plus permissive, sauvegarde de la configuration coupée, historique raccourci : la
    # voie de secours locale et la trace des configurations sont des contrôles (revue de sécurité S1-02)
    if (coupe(ck, nk, 'actif') or plus(ck, nk, 'inactivite_min', 15) or plus(ck, nk, 'delai_confirmation_s', 120)
            or coupe(cc, nc, 'sauvegarde_arret') or coupe(cc, nc, 'choix_demarrage')
            or ('retention' in nc and num(nc, 'retention', -1) < num(cc, 'retention', 30))):
        return True
    # voies d'une mise en service : toujours confirmé, même sans changement (sinon un mauvais mot de passe serait accepté)
    if 'voies' in nv:
        return True
    return bool(off(ci, ni) or off(cn, nn)
                or ('intervalle_min' in ni and num(ni, 'intervalle_min', 0) != num(ci, 'intervalle_min', 60)
                    and num(ni, 'intervalle_min', 10 ** 9) > num(ci, 'intervalle_min', 60))
                or any(k in nn and nn[k] != cn.get(k) for k in ('jour', 'heure'))
                or (bool(ci.get('redemarrage_auto')) and 'redemarrage_auto' in ni and ni['redemarrage_auto'] is not True))


def _distante(a: dict) -> str:
    v = str(a.get('id') or '')
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,200}', v) or '..' in v:
        raise ValueError('configuration inconnue')
    return v


def _conf(a: dict):
    c = a.get('confirmation')
    return c if isinstance(c, dict) else None


def confirmer(a: dict, action: str) -> str:
    return socle().confirmer(_conf(a), action)


def confirmer_fort(a: dict, action: str) -> str:
    """Confirmation d'une action sensible depuis l'interface : refusée tant que le mot de passe de l'appliance est
    celui d'origine (S1-03)."""
    mdp_change_exige(action)
    return confirmer(a, action)


def _motif(v, defaut: str) -> str:
    """Motif saisi dans le navigateur, écrit dans le journal et le syslog distant : une ligne, sans caractère de
    contrôle (pas de fausse ligne de journal, revue de sécurité S1-08)."""
    t = re.sub(r'[\x00-\x1f\x7f\u2028\u2029]+', ' ', str(v or '')).strip()[:200]
    return t or defaut


# accès scellés (ksocle.sceau.ACTIONS_MOTEUR) : sans le verrou global, une mise à jour en cours ne bloque pas un changement
# de mot de passe ; le socle a son propre verrou pour la partition de configuration
ACTIONS_ACCES = {'acces_lire', 'acces_sceller', 'acces_alerter'}
ACTIONS_LECTURE = ACTIONS_ACCES | {'etat', 'apropos', 'alertes', 'alerte_lever', 'config_liste', 'config_lire', 'config_courante',
                   'maj_statut', 'reglages_lire', 'disques', 'certificat_lire', 'acces_systeme_lire', 'acces_systeme_fermer', 'voie_etat', 'redemarrage_complet', 'eteindre'}
# voie_decision et maj_activer relisent l'image entière ; hors du verrou global, que leur contrôle (voie.py) essaie de prendre,
# comme celui de reinitialiser (reinitialisation)
ACTIONS_LONGUES = {'integrite', 'attester', 'maj_verifier', 'distantes_lister', 'distante_lire', 'voie_decision', 'maj_activer', 'reinitialiser'}
ACTIONS_VERROU = {'maj_lancer', 'basculer', 'nettoyage', 'reglages_ecrire', 'acces_systeme_ouvrir', 'root_mot_de_passe', 'cles_ssh', 'config_retour',
                  'config_ecrire', 'config_garder', 'config_remettre', 'distante_reprendre', 'reinstaller', 'confirmation_changer', 'certificat_importer', 'certificat_refaire', 'certificat_reprendre'}
# actions d'un autre compte (`appelants`) : ni au service, ni sous le verrou global, qu'il pourrait garder occupé
ACTIONS_APPELANTS = {x for a in D.appelants.values() for x in a if x in D.actions}
ACTIONS_VERROU |= set(D.actions) - ACTIONS_APPELANTS


def _textes(v, nombre: int, longueur: int) -> list[str]:
    if not isinstance(v, list) or len(v) > nombre or not all(isinstance(x, str) and len(x) <= longueur for x in v):
        raise ValueError(f'liste de {nombre} textes au plus attendue')
    return v


REINITIALISATIONS = ('reglages', 'donnees')
REINIT_INACHEVEE = os.path.join(RUN, 'reinit-inachevee')          # posé par `premier` : accueil de la console


def reinit_en_attente() -> bool:
    """La marque du socle ne part qu'une fois tout effacé : encore là au démarrage, la réinitialisation n'est pas finie. Le service
    ne démarre pas (ConditionPathExists de son unité) ; le socle recommence au démarrage suivant."""
    return os.path.lexists(os.path.join(socle().CONF, 'reinit.json'))


def _choix_reinit(v) -> str:
    if v not in REINITIALISATIONS:
        raise ValueError('réinitialisation : reglages ou donnees')
    return v


def reinitialisation(a: list[str]) -> int:
    """SOCLE_REINITIALISER. « pret CHOIX » : 0, ou la raison du refus sur la sortie d'erreur. « appliquer CHOIX », au démarrage,
    avant le service : `reglages` efface réglages et comptes, les données de l'appli restent ; `donnees` : le socle a déjà
    vidé SOCLE_PERSISTE. Rejouable : une coupure au milieu est reprise au démarrage suivant."""
    from . import voie
    if len(a) != 2 or a[0] not in ('pret', 'appliquer') or a[1] not in REINITIALISATIONS:
        print('socle-reinitialiser pret|appliquer reglages|donnees', file=sys.stderr)
        return 2
    if a[0] == 'pret':
        occupe = voie.occupe()[0] + (['mise en service d\'une mise à jour'] if voie.en_pause() else [])
        if occupe:
            print(', '.join(occupe), file=sys.stderr)
        return 1 if occupe else 0
    if a[1] == 'donnees':
        return 0
    # la base d'abord, sous le compte du service : en échec rien d'autre n'est effacé et le socle recommence
    if os.path.isdir(DONNEES_APP):
        try:
            p = en_compte(['/usr/bin/python3', '-P', '-s', '-m', D.module_ctl, 'reglages-effacer', *D.tables_reglages], 300, env=env_ctl())
        except (OSError, subprocess.TimeoutExpired) as e:
            p = subprocess.CompletedProcess([], 1, '', type(e).__name__)
        if p.returncode:
            print(f'réglages et comptes non effacés : {raison(p)}', file=sys.stderr)
            return 1
    for d in (ETC, TLS, COUPURE_DIR):
        vider(d)                                          # le contenu seulement : le dossier est monté depuis le disque de données
    journal('réglages et comptes effacés, données gardées', 'auth.notice')
    return 0


def actions_connues() -> set:
    return ACTIONS_LECTURE | ACTIONS_LONGUES | ACTIONS_VERROU | ACTIONS_APPELANTS


def permis(uid: int, action: str) -> bool:
    """Appelants (SO_PEERCRED) : root ; le compte du service, sauf les actions réservées à un autre compte ; un compte déclaré
    (`appelants`), ses seules actions. Tout le reste est refusé."""
    if uid in D.appelants:
        return action in D.appelants[uid]
    return uid in (0, UID) and action in actions_connues() and (uid == 0 or action not in ACTIONS_APPELANTS)


# actions qu'aucun arrêt n'interrompt
INTOUCHABLES = {'config_retour': 'retour de la configuration', 'config_remettre': 'retour de la configuration', 'distante_reprendre': 'retour de la configuration',
                'reinstaller': 'réinstallation de la machine', 'maj_activer': 'mise en service d\'une mise à jour', 'basculer': 'redémarrage sur l\'autre version'}
ACTIONS_EN_COURS: dict = {}                            # {fil: (libellé, début)}, en mémoire du seul moteur : rien n'en reste s'il meurt
ACTION_MAX = 2 * 3600                                  # figée depuis plus longtemps : n'empêche plus l'arrêt


def actions_intouchables() -> list[str]:
    return [fr for fr, debut in list(ACTIONS_EN_COURS.values()) if time.monotonic() - debut < ACTION_MAX]


def op(action: str, **a):
    libelle = INTOUCHABLES.get(action) or (D.actions_intouchables.get(action) or ('',))[0]
    if not libelle:
        return _op(action, **a)
    fil = threading.get_ident()
    ACTIONS_EN_COURS[fil] = (libelle, time.monotonic())
    try:
        return _op(action, **a)
    finally:
        ACTIONS_EN_COURS.pop(fil, None)


def _arreter(a: dict, quoi: str, lancer, vers: str = ''):
    """Redémarrage complet ou extinction, mot de passe déjà vérifié : issue toujours ouverte, même travail bloqué ou service compromis,
    mais jamais par surprise (`forcer`), et jamais au milieu de ce qui laisserait la machine à moitié écrite (voie.intouchables)."""
    from . import voie

    def permis():
        ici = list(dict.fromkeys(voie.intouchables(verrou=True)))
        if ici:
            raise Refus(f'{", ".join(ici)} : attendre la fin, ni extinction ni redémarrage avant (travail figé : redémarrer depuis la console)')
    permis()
    if a.get('forcer') is not True:
        occupe = voie.occupe(voie=vers)[0]
        if occupe:
            raise Refus(f'{", ".join(occupe)} : {quoi} l\'interromprait (à confirmer)')
    posee = voie.suspendre_avant_arret()
    try:
        permis()                               # relu une fois les travaux suspendus : une restauration commencée juste avant se voit
        return lancer()
    except BaseException:
        if posee:
            voie.annuler_arret()
        raise


def _op(action: str, **a):
    """Opération de la page Système immuable (liste fermée, arguments validés ici). Les actions qui écrivent ou
    redémarrent passent sous le verrou global ; les actions sensibles sont confirmées par le mot de passe de
    l'appliance, vérifié ici (socle.confirmer → verificateur)."""
    from . import certificat as certificats
    from . import cycle, voie
    s = socle()
    if action in ACTIONS_ACCES:
        r = sceau().operation_moteur(s, alerte, action, **a)
        if action == 'acces_sceller':
            banniere_bientot()
        return r
    if action == 'etat':
        e = s.etat()
        e['operations'] = operations_en_cours()
        e['maj_en_cours'] = maj_en_cours()
        e['alertes'] = alertes()
        e['hostname'] = socket.gethostname().split('.')[0]     # le service a son propre espace UTS (ProtectHostname)
        e['propres'] = list(D.actions_page)                # actions propres ouvertes à la page Système immuable
        if isinstance(e.get('donnees'), dict):
            e['donnees'].update(liaison_donnees())               # disque refusé au démarrage, disques candidats
        e['confirmation'] = {'defini': bool(_confirmation().get('hash')),
                             'ts': _confirmation().get('ts')}
        return e
    if action == 'apropos':
        return {'version': _version(), 'commit': _commit(), 'hostname': socket.gethostname().split('.')[0]}
    if action == 'alertes':
        # alertes du socle : message en français seulement ; l'e-mail part sans langue d'interface
        return {c: {**x, 'message_en': x.get('message_en') or erreur_en_anglais(x.get('message') or '')} for c, x in alertes().items()}
    if action == 'alerte_lever':
        code = str(a.get('code') or '')
        if not CODE_RE.fullmatch(code):
            raise ValueError('code d\'alerte invalide')
        if (alertes().get(code) or {}).get('niveau') == 'danger':
            # une alerte « danger » (intégrité, configuration refusée…) ne s'efface pas sans le mot de passe de
            # l'appliance : un service compromis ne masque pas la trace (revue de sécurité S1-04)
            with verrou():
                confirmer(a, 'acquittement d\'une alerte')
                return lever_alerte(code, a.get('auteur'), True)
        return lever_alerte(code, a.get('auteur'))
    if action == 'config_liste':
        return s.config_liste()
    if action == 'config_courante':
        sg = cycle.signee()
        return {'n': sg.n, 'etat': sg.etat, 'config': _format().publique(sg.config if sg.config is not None else cycle.courante())}
    if action == 'config_lire':
        n = int(a['n'])
        try:
            d = _format().lire(s.config_lire(n))
        except ValueError:
            d = None
        if d is None:
            return {'n': n, 'config': None, 'diff': [], 'lisible': False}
        # différences : ce qu'un retour changerait vraiment ; aucun secret, même chiffré, ne sort du moteur
        cour = cycle.courante()
        return {'n': n, 'config': _format().publique(d), 'lisible': True,
                'diff': _format().diff(_format().publique(cour), _format().publique(cycle.revenir(cour, d)))}
    if action == 'integrite':
        return integrite_hors_processus()
    if action == 'attester':
        src = a.get('source')
        if src is not None and not SOURCE_RE.fullmatch(str(src)):
            raise ValueError('source : adresse https:// attendue')
        return s.attester(src)
    if action == 'maj_verifier':
        return s.maj_verifier(_source(a.get('source')))
    if action == 'maj_statut':
        p = _run(['systemctl', 'show', f'{MAJ_UNIT}.service', '--property=ActiveState,Result'])
        props = dict(x.split('=', 1) for x in p.stdout.splitlines() if '=' in x)
        j = _run(['journalctl', '-u', f'{MAJ_UNIT}.service', '-o', 'cat', '--no-pager', '-n', '200'])
        return {'etat': props.get('ActiveState'), 'resultat': props.get('Result'), 'journal': j.stdout[-8000:],
                **(lire_json_sans_lien(os.path.join(RUN, 'maj.json')) or {})}
    if action == 'reglages_lire':
        return s.reglages()
    if action == 'disques':
        demarrage = (s.etat_initramfs() or {}).get('disque')
        p = _run(['lsblk', '-J', '-d', '-b', '-o', 'NAME,PATH,SIZE,MODEL,TYPE'])
        try:
            liste = json.loads(p.stdout or '{}').get('blockdevices') or []
        except ValueError:
            liste = []
        return [{'path': x.get('path'), 'size': x.get('size'), 'model': (x.get('model') or '').strip()}
                for x in liste if x.get('type') == 'disk' and x.get('name') != demarrage
                and DISQUE_RE.fullmatch(x.get('path') or '')]
    if action == 'certificat_lire':
        return certificats.infos()
    if action == 'acces_systeme_lire':
        return s._acces().etat()
    if action == 'acces_systeme_fermer':
        return s._acces().fermer(_auteur(a.get('auteur')))
    if action == 'distantes_lister':
        return s.distantes_lister()
    if action == 'distante_lire':
        return {'id': _distante(a), 'differences': s.distantes_differences(_distante(a))}
    if action == 'voie_etat':
        occupe, bloques = voie.occupe()
        return {**s.voie_etat(), 'occupe': occupe, 'bloques': bloques, 'pause': bool(voie.en_pause()), 'intouchables': list(dict.fromkeys(voie.intouchables()))}
    if action == 'voie_decision':
        return s.voie_decision(_voie(a.get('voie')))
    if action == 'maj_activer':
        mdp_change_exige('mise en service')
        return s.maj_activer(_voie(a.get('voie')), _conf(a))
    if action == 'reinitialiser':
        mdp_change_exige('réinitialisation')
        voie.exiger_ouvert()
        return s._acces().reinitialiser(_choix_reinit(a.get('choix')), _auteur(a.get('auteur')), _conf(a))
    if action == 'redemarrage_complet':
        confirmer_fort(a, 'redémarrage complet')
        return _arreter(a, 'le redémarrage complet', lambda: s.redemarrage_complet(_conf(a)))
    if action == 'eteindre':
        confirmer_fort(a, 'extinction')

        def eteindre():
            journal(f'extinction demandée ({_transmis(a.get("auteur"), True)})', 'auth.notice')
            if os.environ.get('SOCLE_APPLI_ACTIF') != '1' and _run(['systemctl', 'poweroff', '--no-block'], 30).returncode:
                raise Refus('extinction refusée par systemd')
            return {'extinction': True}
        return _arreter(a, 'l\'extinction', eteindre, 'complet')
    if action in ACTIONS_APPELANTS:
        with serialise('appelants'):           # la pause attend la fin de l'action commencée (voie._poser)
            voie.exiger_ouvert()
            return D.op(action, a, confirmer_fort)
    voie.exiger_ouvert()
    with verrou():
        voie.exiger_ouvert()                   # pause posée pendant l'attente du verrou
        r = D.op(action, a, confirmer_fort) if action in D.actions else None
        if r is not None:
            return r
        if action == 'confirmation_changer':
            confirmer(a, 'mot de passe de l\'appliance')
            confirmation_definir(str(a.get('nouveau') or ''), f'changé depuis l\'interface ({_transmis(a.get("auteur"), True)})')
            return {'change': True}
        if action == 'config_ecrire':
            confirmer_fort(a, 'configuration')
            nv = _format().modifier(cycle.courante(), a.get('modif') or {})
            return cycle.changer(nv, _motif(a.get('motif'), 'modifiée depuis l\'interface'), a.get('auteur'))
        if action in ('config_garder', 'config_remettre'):
            mdp_change_exige('configuration')
            return getattr(s, action)(_conf(a))
        if action == 'distante_reprendre':
            mdp_change_exige('configuration')
            return s.distantes_reprendre(_distante(a), _conf(a))
        if action == 'maj_lancer':
            confirmer_fort(a, 'mise à jour')
            src, couche = _source(a.get('source')), _couche(a.get('couche'))
            if maj_en_cours():
                raise Refus('une mise à jour est déjà en cours')
            _run(['systemctl', 'reset-failed', f'{MAJ_UNIT}.service'])
            p = _run(['systemd-run', f'--unit={MAJ_UNIT}', '--property=RuntimeMaxSec=7200', '/usr/sbin/socle',
                      'maj-appliquer', *(['--source', src] if src else []), *(['--couche', couche] if couche else [])])
            if p.returncode:
                raise RuntimeError(f'mise à jour non lancée : {p.stderr.strip()[:500]}')
            ecrire_json(os.path.join(RUN, 'maj.json'), {'debut': int(time.time()), 'par': _auteur(a.get('auteur')),
                                                        'source': a.get('source') or 'GitHub', 'couche': couche})
            return {'unit': MAJ_UNIT}
        if action == 'basculer':
            v = str(a.get('version') or '')
            if not VERSION_RE.fullmatch(v):
                raise ValueError('version x.y.z attendue')
            mdp_change_exige('bascule')
            couche = _couche(a.get('couche'))
            if couche is None:
                raise ValueError('couche : socle ou appli')
            redemarrage_permis()
            s.confirmer(_conf(a), 'basculer')              # avant de suspendre les travaux : un mauvais mot de passe n'arrête rien
            voie.fermer_avant_arret()
            try:
                redemarrage_permis()
                return s.basculer(v, s.CONSOLE, couche)
            except BaseException:
                voie.rouvrir()
                raise
        if action == 'nettoyage':
            confirmer_fort(a, 'nettoyage')
            redemarrage_permis()
            return s.nettoyage(True, 'demande')
        if action == 'reglages_ecrire':
            nv = a.get('reglages') or {}
            if not isinstance(nv, dict):
                raise ValueError('réglages : objet attendu')
            if affaiblit(s.reglages(), nv):     # calculé ici, jamais repris du service
                confirmer_fort(a, 'réglages')
            val = s.valider_reglages(nv)
            s.ecrire_atomique(s.REGLAGES, json.dumps(val, indent=1), 0o600)
            return {'reglages': val, 'applique': s.reglages_appliquer()}
        if action == 'acces_systeme_ouvrir':
            mdp_change_exige('accès système')
            return s._acces().ouvrir(str(a.get('duree') or ''), a.get('ssh') is True, _textes(a.get('reseaux'), 16, 64),
                                     _auteur(a.get('auteur')), _conf(a))
        if action == 'root_mot_de_passe':
            mdp_change_exige('mot de passe root')
            return s._acces().root_mot_de_passe(str(a.get('nouveau') or ''), _auteur(a.get('auteur')), _conf(a))
        if action == 'cles_ssh':
            mdp_change_exige('clés SSH')
            return s._acces().cles_definir(_textes(a.get('cles'), 32, 5000), _auteur(a.get('auteur')), _conf(a))
        if action == 'certificat_importer':
            return certificats.importer(a, confirmer_fort)
        if action == 'certificat_refaire':
            return certificats.refaire(a, confirmer_fort)
        if action == 'certificat_reprendre':
            return certificats.reprendre(a)
        if action == 'config_retour':
            confirmer_fort(a, 'retour de configuration')
            n = int(a['n'])
            return cycle.retour(n, f'retour à la version {n}', a.get('auteur'))
        if action == 'reinstaller':
            disk = str(a.get('disk') or '')
            if not DISQUE_RE.fullmatch(disk):
                raise ValueError('disque : /dev/sdX, /dev/vdX ou /dev/nvmeXnY')
            mdp_change_exige('réinstallation')
            return s.reinstaller(disk, _conf(a))
    raise ValueError(f'action inconnue du système immuable : {action}')


def _format():
    """Format de la configuration, construit au premier usage : la déclaration peut importer le moteur, dans n'importe quel ordre."""
    g = globals()
    if 'FORMAT' not in g:
        from . import formats
        g['FORMAT'] = D.format() if D.format else formats.FormatJson(NOM)
    return g['FORMAT']


def __getattr__(nom: str):
    if nom == 'FORMAT':
        return _format()
    raise AttributeError(f'module {__name__!r} has no attribute {nom!r}')
