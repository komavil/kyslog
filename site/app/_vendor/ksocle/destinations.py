# SPDX-License-Identifier: AGPL-3.0-or-later
"""Destinations des sauvegardes de l'application (.kbak) : SMB 2/3, NFS v3, SFTP, dossier local.

Deux moteurs, même interface (envoyer, lister, recuperer, supprimer, tester, appliquer_retention) :
  - ``cli`` (appliances Debian) : ``smbclient`` (paquet smbclient), ``sftp`` + ``sshpass`` (openssh-client, sshpass),
    clé d'hôte SSH retenue au premier contact (accept-new) dans le dossier d'état ;
  - ``python`` (conteneurs) : ``smbprotocol`` et ``paramiko`` (pip), clé d'hôte SSH épinglée par son empreinte
    SHA256 (montrée au premier essai, à confirmer).
NFS v3 est commun : ``libnfs`` chargé par ctypes (paquet libnfs14 / libnfs13), sans montage ni droit root (un
client non-root utilise un port > 1024 : l'export doit l'accepter, option « insecure » sous Linux / TrueNAS). Le
dossier local (type ``local``) est un chemin absolu (volume monté par l'hôte).

Toute opération réseau a un délai : sans réponse, l'erreur est lisible (« pas de réponse en N s »), jamais une
exception brute (correctif de kastel 0.4.0, généralisé). Chaque envoi écrit ``<nom>.partiel`` puis le renomme : un
fichier .kbak présent sur la destination est toujours complet.

Ports à déclarer dans la page Ports de l'appli : SMB 445/TCP ; NFS 2049/TCP, plus le portmapper 111/TCP et mountd
(port propre au serveur) ; SFTP 22/TCP (ou le port choisi).
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.util
import hashlib
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading

from .erreurs import ErreurSauvegarde
from .kbak import BLOC, EXTENSION, nom_valide, hote_propre

CONFIGURATION = '.kconf'                  # configuration signée d'une appliance, exportée par le socle
TYPES = ('smb', 'nfs', 'sftp', 'local')
PORTS_DESTINATION = {'smb': 445, 'nfs': 2049, 'sftp': 22}
DELAI = 60
RECU_MAX = 8 << 30                       # fichier reçu d'une destination : taille annoncée, puis octets comptés

HOTE_RE = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$|^\[?[0-9A-Fa-f:.]{2,45}\]?$')
SEGMENT_RE = re.compile(r'^[A-Za-z0-9._ $@+-]{1,120}$')
UTIL_RE = re.compile(r'^[A-Za-z0-9._@\\-]{1,128}$')
DOMAINE_RE = re.compile(r'^[A-Za-z0-9._-]{0,128}$')
EMPREINTE_RE = re.compile(r'^SHA256:[A-Za-z0-9+/]{43}$')
# moteur python (aucune ligne de commande construite) : tout caractère imprimable hors séparateurs
SEGMENT_LIBRE_RE = re.compile(r'^[^\x00-\x1f/\\]{1,120}$')
UTIL_LIBRE_RE = re.compile(r'^[^\x00-\x1f:/\s]{1,128}$')


def _oublier(local: str) -> None:
    try:
        os.unlink(local)
    except FileNotFoundError:
        pass


def _copier(morceaux, local: str, maxi: int) -> None:
    n = 0
    with open(local, 'wb') as dst:
        for m in morceaux:
            n += len(m)
            if n > maxi:
                raise ErreurSauvegarde('trop_gros', limite=maxi >> 20)
            dst.write(m)


def _borne(cmd: list[str], maxi: int) -> list[str]:
    """Client en ligne de commande : le noyau refuse qu'il écrive un fichier plus grand."""
    return ['prlimit', f'--fsize={maxi}', '--', *cmd] if maxi and shutil.which('prlimit') else cmd


# ---------------------------------------------------------------------------------------------------------------
# Validation

def _chemin_relatif(v, champ: str, strict: bool = True) -> str:
    segs = [s for s in str(v or '').strip().replace('\\', '/').split('/') if s]
    if len(segs) > 20:
        raise ErreurSauvegarde('champ', champ=champ)
    for s in segs:
        if s in ('.', '..') or not (SEGMENT_RE if strict else SEGMENT_LIBRE_RE).match(s):
            raise ErreurSauvegarde('champ', champ=champ)
    return '/'.join(segs)


def destination_vide() -> dict:
    return {'type': 'smb', 'hote': '', 'partage': '', 'export': '', 'chemin': '', 'port': 22, 'utilisateur': '',
            'domaine': '', 'uid': None, 'gid': None, 'empreinte': ''}


def valider_destination(d: dict, types: tuple = ('smb', 'nfs', 'sftp'), strict: bool = True) -> dict:
    """Contrôle et normalise une destination saisie (valeurs venues de l'interface ou d'un import). `strict` :
    caractères sûrs dans une ligne de commande (moteur cli) ; sinon tout imprimable hors séparateurs."""
    d = d if isinstance(d, dict) else {}
    seg = SEGMENT_RE if strict else SEGMENT_LIBRE_RE
    util = UTIL_RE if strict else UTIL_LIBRE_RE
    t = d.get('type')
    if t not in types or t not in TYPES:
        raise ErreurSauvegarde('champ', champ='type')
    res = destination_vide()
    res['type'] = t
    if t == 'local':
        c = str(d.get('chemin') or '').strip()
        if not c.startswith('/') or '..' in c.split('/') or '\0' in c or len(c) > 500:
            raise ErreurSauvegarde('champ', champ='chemin')
        res['chemin'] = '/' + _chemin_relatif(c, 'chemin', strict)
        return res
    h = str(d.get('hote', d.get('serveur', ''))).strip()
    if not HOTE_RE.match(h):
        raise ErreurSauvegarde('champ', champ='hote')
    res.update(hote=h, chemin=_chemin_relatif(d.get('chemin', ''), 'chemin', strict))
    if t == 'smb':
        p = str(d.get('partage', '')).strip().strip('/\\')
        if not seg.match(p):
            raise ErreurSauvegarde('champ', champ='partage')
        u = str(d.get('utilisateur', '')).strip()
        if u and not util.match(u):
            raise ErreurSauvegarde('champ', champ='utilisateur')
        dom = str(d.get('domaine', '')).strip()
        if not DOMAINE_RE.match(dom):
            raise ErreurSauvegarde('champ', champ='domaine')
        res.update(partage=p, utilisateur=u, domaine=dom)
    elif t == 'nfs':
        e = '/' + _chemin_relatif(d.get('export', ''), 'export', strict)
        if e == '/':
            raise ErreurSauvegarde('champ', champ='export')
        res['export'] = e
        # identité AUTH_SYS présentée au serveur (facultative ; défaut : compte du service) : propriétaire du dossier
        # de destination quand l'export ne fait pas correspondre les comptes (pas d'anonuid)
        for k in ('uid', 'gid'):
            v = d.get(k)
            if v not in (None, ''):
                try:
                    v = int(v)
                except (TypeError, ValueError):
                    raise ErreurSauvegarde('champ', champ=k) from None
                if not 0 <= v <= 4294967294:
                    raise ErreurSauvegarde('champ', champ=k)
                res[k] = v
    else:
        try:
            port = int(d['port'] if d.get('port') not in (None, '', 0) else 22)
        except (TypeError, ValueError):
            raise ErreurSauvegarde('champ', champ='port') from None
        if not 1 <= port <= 65535:
            raise ErreurSauvegarde('champ', champ='port')
        u = str(d.get('utilisateur', '')).strip()
        if not util.match(u):
            raise ErreurSauvegarde('champ', champ='utilisateur')
        fp = str(d.get('empreinte') or '').strip()
        if fp and not EMPREINTE_RE.match(fp):
            raise ErreurSauvegarde('champ', champ='empreinte')
        # SFTP : chemin relatif au dossier du compte, ou absolu s'il commence par « / »
        if str(d.get('chemin') or '').strip().startswith('/') and res['chemin']:
            res['chemin'] = '/' + res['chemin']
        res.update(port=port, utilisateur=u, empreinte=fp)
    return res


def mot_de_passe_ailleurs(avant: dict, d: dict) -> bool:
    """Le mot de passe enregistré pour `avant` partirait vers une autre machine s'il servait à `d` (deux destinations passées par
    valider_destination) : à ressaisir. Un jeton ou une session volée ne le fait donc jamais envoyer à son propre serveur."""
    if d.get('type') not in ('smb', 'sftp'):
        return False                            # aucun mot de passe envoyé
    return any(avant.get(k) != d.get(k) for k in ('type', 'hote', 'port')) \
        or bool(avant.get('empreinte') and avant['empreinte'] != d.get('empreinte'))


def decrire(r: dict) -> str:
    """Adresse lisible de la destination (sans secret)."""
    t = r.get('type')
    if t == 'local':
        return r.get('chemin') or ''
    if t == 'smb':
        return f"smb://{r['hote']}/{r['partage']}/{r['chemin']}".rstrip('/')
    if t == 'nfs':
        return f"nfs://{r['hote']}{r['export']}/{r['chemin']}".rstrip('/')
    return f"sftp://{r['utilisateur']}@{r['hote']}:{r['port']}/{r['chemin']}".rstrip('/')


def a_supprimer(noms: list[str], appli: str, hote: str, garder: int) -> list[str]:
    """Fichiers de CETTE installation au-delà des `garder` plus récents (le nom porte la date)."""
    motif = re.compile(rf'^{re.escape(appli)}-{re.escape(hote_propre(hote))}-(\d{{8}}-\d{{6}})-v[0-9A-Za-z.+-]+'
                       r'\.kbak$')
    miens = sorted((motif.match(n).group(1), n) for n in noms if motif.match(n))
    return [n for _, n in miens[:-garder]] if garder > 0 and len(miens) > garder else []


# ---------------------------------------------------------------------------------------------------------------
# Destination

class Destination:
    """Partage distant (ou dossier local) des sauvegardes. ``moteur`` : « cli » (défaut) ou « python »."""

    def __init__(self, reglages: dict, mot_de_passe: str = '', dossier_etat: str | None = None, delai: int = DELAI,
                 moteur: str = 'cli', types: tuple = TYPES, suffixe: str = EXTENSION):
        if moteur not in ('cli', 'python'):
            raise ValueError(moteur)
        if suffixe not in (EXTENSION, CONFIGURATION):
            raise ValueError(suffixe)
        self.suffixe = suffixe
        self.r = valider_destination(reglages, types, strict=moteur == 'cli')
        self.mdp = mot_de_passe or ''
        self.etat = dossier_etat or tempfile.gettempdir()
        self.delai = int(delai)
        self.moteur = moteur

    @property
    def port(self) -> int:
        return self.r['port'] if self.r['type'] == 'sftp' else PORTS_DESTINATION.get(self.r['type'], 0)

    def decrire(self) -> str:
        return decrire(self.r)

    def _impl(self):
        t = self.r['type']
        if t == 'local':
            return _Local(self)
        if t == 'nfs':
            return _Nfs(self)
        if self.moteur == 'python':
            return {'smb': _SmbPy, 'sftp': _SftpPy}[t](self)
        return {'smb': _Smb, 'sftp': _Sftp}[t](self)

    def _nom(self, nom: str) -> str:
        """Nom sûr du suffixe de cette destination : une configuration ne s'écrit jamais sous le nom d'une sauvegarde."""
        if self.suffixe == EXTENSION:
            return nom_valide(nom)
        if not isinstance(nom, str) or not nom.endswith(self.suffixe):
            raise ErreurSauvegarde('nom')
        return nom_valide(nom[:-len(self.suffixe)] + EXTENSION)[:-len(EXTENSION)] + self.suffixe

    def envoyer(self, local: str, nom: str):
        self._impl().envoyer(str(local), self._nom(nom))

    def lister(self) -> list[dict]:
        return sorted(self._impl().lister(), key=lambda e: e['nom'])

    def recuperer(self, nom: str, local: str, maxi: int = RECU_MAX):
        """Un serveur hostile peut annoncer peu et envoyer beaucoup : la copie s'arrête à `maxi` octets, rien n'est gardé."""
        nom, local, impl = self._nom(nom), str(local), self._impl()
        if any(e['nom'] == nom and e['taille'] > maxi for e in impl.lister()):
            raise ErreurSauvegarde('trop_gros', limite=maxi >> 20)
        try:
            impl.recuperer(nom, local, maxi)
        except ErreurSauvegarde as e:
            plein = os.path.exists(local) and os.path.getsize(local) >= maxi       # client arrêté par la limite (RLIMIT_FSIZE)
            _oublier(local)
            raise ErreurSauvegarde('trop_gros', limite=maxi >> 20) if plein else e from None
        if os.path.getsize(local) > maxi:
            _oublier(local)
            raise ErreurSauvegarde('trop_gros', limite=maxi >> 20)

    def supprimer(self, nom: str):
        self._impl().supprimer(self._nom(nom))

    def tester(self) -> dict:
        """Écrit un petit fichier, le relit, le liste puis le supprime."""
        nom = f'kbak-test-{secrets.token_hex(4)}{self.suffixe}'
        with tempfile.TemporaryDirectory(prefix='kbak-test-') as t:
            a, b = os.path.join(t, 'a'), os.path.join(t, 'b')
            contenu = b'kbak destination test ' + secrets.token_bytes(16)
            with open(a, 'wb') as f:
                f.write(contenu)
            impl = self._impl()
            impl.envoyer(a, nom)
            try:
                impl.recuperer(nom, b, 1 << 20)
                with open(b, 'rb') as f:
                    relu = f.read()
                if relu != contenu:
                    raise ErreurSauvegarde('destination', detail='fichier relu différent')
                vus = [e['nom'] for e in impl.lister()]
                if nom not in vus:
                    raise ErreurSauvegarde('destination', detail='fichier absent de la liste')
            finally:
                impl.supprimer(nom)
        return {'ok': True, 'destination': self.decrire(), 'fichiers': len(vus) - 1}

    def appliquer_retention(self, appli: str, hote: str, garder: int) -> list[str]:
        partis = a_supprimer([e['nom'] for e in self.lister()], appli, hote, garder)
        for n in partis:
            self.supprimer(n)
        return partis


def _avec_delai(fn, delai: int):
    """Exécute fn() dans un fil avec un délai global : sans réponse, ErreurSauvegarde('delai') lisible."""
    res: dict = {}

    def courir():
        try:
            res['v'] = fn()
        except BaseException as e:      # noqa: BLE001 - relancée dans le fil appelant
            res['e'] = e
    t = threading.Thread(target=courir, daemon=True)
    t.start()
    t.join(delai)
    if t.is_alive():
        raise ErreurSauvegarde('delai', delai=delai)
    if 'e' in res:
        raise res['e']
    return res.get('v')


# ---------------------------------------------------------------------------------------------------------------
# Dossier local

class _Local:
    def __init__(self, d: Destination):
        self.d = d

    def _dossier(self) -> str:
        p = self.d.r['chemin']
        try:
            os.makedirs(p, exist_ok=True)
        except OSError as e:
            raise ErreurSauvegarde('destination', detail=str(e)[:300]) from None
        if not os.access(p, os.W_OK):
            raise ErreurSauvegarde('destination', detail=f'{p} : écriture refusée / not writable')
        return p

    def envoyer(self, local, nom):
        cible = os.path.join(self._dossier(), nom)
        if os.path.abspath(local) == os.path.abspath(cible):
            return
        tmp = cible + '.partiel'
        try:
            shutil.copyfile(local, tmp)
            os.chmod(tmp, 0o600)
            os.replace(tmp, cible)
        except OSError as e:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise ErreurSauvegarde('destination', detail=str(e)[:300]) from None

    def lister(self):
        p = self._dossier()
        return [{'nom': n, 'taille': os.path.getsize(os.path.join(p, n))} for n in os.listdir(p)
                if n.endswith(self.d.suffixe) and os.path.isfile(os.path.join(p, n))]

    def recuperer(self, nom, local, maxi):
        try:
            with open(os.path.join(self._dossier(), nom), 'rb') as src:
                _copier(iter(lambda: src.read(BLOC), b''), local, maxi)
        except OSError as e:
            raise ErreurSauvegarde('destination', detail=str(e)[:300]) from None

    def supprimer(self, nom):
        p = os.path.join(self._dossier(), nom)
        if os.path.exists(p):
            os.unlink(p)


# ---------------------------------------------------------------------------------------------------------------
# SMB, moteur cli (smbclient)

class _Smb:
    LS = re.compile(r'^\s{2}(.+?)\s+([A-Z]{0,8})\s+(\d+)\s+\w{3} \w{3}\s+\d+ \d\d:\d\d:\d\d \d{4}\s*$')

    def __init__(self, d: Destination):
        self.d = d

    def _lancer(self, commandes: str, tolerer: tuple = (), long: bool = False, maxi: int = 0) -> str:
        r = self.d.r
        if not shutil.which('smbclient'):
            raise ErreurSauvegarde('outil', outil='smbclient')
        os.makedirs(self.d.etat, exist_ok=True)
        fd, auth = tempfile.mkstemp(prefix='kbak-smb-', dir=self.d.etat)
        try:
            with os.fdopen(fd, 'w') as f:
                f.write(f"username = {r['utilisateur'] or 'guest'}\npassword = {self.d.mdp}\n")
                if r['domaine']:
                    f.write(f"domain = {r['domaine']}\n")
            cmd = ['smbclient', f"//{r['hote'].strip('[]')}/{r['partage']}", '-A', auth, '-t', str(self.d.delai),
                   '--option=client min protocol=SMB2', '--option=client max protocol=SMB3', '-c', commandes]
            if not r['utilisateur']:
                cmd.insert(2, '-N')
            # délai : connexion bornée par -t ; un transfert long (gros fichier) a droit à 10 min de plus
            limite = self.d.delai + (600 if long else 10)
            try:
                p = subprocess.run(_borne(cmd, maxi), capture_output=True, timeout=limite)
            except subprocess.TimeoutExpired:
                raise ErreurSauvegarde('delai', delai=limite) from None
        finally:
            os.unlink(auth)
        sortie = (p.stdout + p.stderr).decode('utf-8', 'replace')
        erreurs = [m for m in re.findall(r'NT_STATUS_[A-Z_]+', sortie) if m not in tolerer]
        if 'NT_STATUS_LOGON_FAILURE' in erreurs:
            raise ErreurSauvegarde('auth')
        if erreurs or p.returncode != 0:
            raise ErreurSauvegarde('destination', detail=(erreurs[0] if erreurs else sortie.strip()[-200:]
                                                          or f'code {p.returncode}'))
        return sortie

    def _cd(self) -> str:
        c = self.d.r['chemin']
        return f'cd "{c}"; ' if c else ''

    def envoyer(self, local, nom):
        cumul = []
        for s in [x for x in self.d.r['chemin'].split('/') if x]:
            cumul.append(s)
            self._lancer(f'mkdir "{"/".join(cumul)}"', tolerer=('NT_STATUS_OBJECT_NAME_COLLISION',))
        self._lancer(f'{self._cd()}put "{local}" "{nom}.partiel"; rename "{nom}.partiel" "{nom}"', long=True)

    def lister(self):
        try:
            sortie = self._lancer(f'{self._cd()}ls', tolerer=('NT_STATUS_NO_SUCH_FILE',))
        except ErreurSauvegarde as e:
            if re.search(r'NT_STATUS_OBJECT_(NAME|PATH)_NOT_FOUND', str(e.params)):
                return []
            raise
        res = []
        for ln in sortie.splitlines():
            m = self.LS.match(ln)
            if m and 'D' not in m.group(2) and m.group(1).endswith(self.d.suffixe):
                res.append({'nom': m.group(1), 'taille': int(m.group(3))})
        return res

    def recuperer(self, nom, local, maxi):
        self._lancer(f'{self._cd()}get "{nom}" "{local}"', long=True, maxi=maxi)

    def supprimer(self, nom):
        self._lancer(f'{self._cd()}del "{nom}"')


# ---------------------------------------------------------------------------------------------------------------
# SFTP, moteur cli (OpenSSH sftp + sshpass)

class _Sftp:
    def __init__(self, d: Destination):
        self.d = d

    def _lancer(self, lot: str, long: bool = False, maxi: int = 0) -> str:
        r = self.d.r
        for outil in ('sftp', 'sshpass'):
            if not shutil.which(outil):
                raise ErreurSauvegarde('outil', outil=outil)
        os.makedirs(self.d.etat, exist_ok=True)
        kh = os.path.join(self.d.etat, 'appbackup_known_hosts')
        # -o BatchMode=no AVANT -b : sftp ajoute « BatchMode yes » à la lecture de -b et ssh garde la première
        # valeur d'une option ; sans cet ordre, le mot de passe n'est jamais envoyé
        cmd = ['sshpass', '-e', 'sftp', '-o', 'BatchMode=no', '-o', 'StrictHostKeyChecking=accept-new',
               '-o', f'UserKnownHostsFile={kh}', '-o', 'PubkeyAuthentication=no',
               '-o', 'PreferredAuthentications=password,keyboard-interactive',
               '-o', f'ConnectTimeout={min(self.d.delai, 30)}', '-q', '-b', '-', '-P', str(r['port']),
               f"{r['utilisateur']}@{r['hote'].strip('[]')}"]
        limite = self.d.delai + (600 if long else 30)
        try:
            p = subprocess.run(_borne(cmd, maxi), input=lot.encode(), capture_output=True, timeout=limite,
                               env=dict(os.environ, SSHPASS=self.d.mdp))
        except subprocess.TimeoutExpired:
            raise ErreurSauvegarde('delai', delai=limite) from None
        sortie = (p.stdout + p.stderr).decode('utf-8', 'replace')
        if p.returncode != 0:
            lignes = [x.strip() for x in sortie.splitlines() if x.strip()]
            # codes de sortie de sshpass (man sshpass) : 5 mot de passe refusé, 6 clé d'hôte inconnue / changée
            if p.returncode == 5:
                raise ErreurSauvegarde('auth')
            connu = {6: "clé d'hôte SSH différente de celle retenue (host key changed)"}.get(p.returncode)
            raise ErreurSauvegarde('destination', detail=(connu or (lignes[-1] if lignes else
                                                                    f'code {p.returncode}'))[:300])
        return sortie

    def _cd(self) -> str:
        c = self.d.r['chemin']
        return f'cd "{c}"\n' if c else ''

    def envoyer(self, local, nom):
        lot, cumul = '', []
        racine = '/' if self.d.r['chemin'].startswith('/') else ''
        for s in [x for x in self.d.r['chemin'].split('/') if x]:
            cumul.append(s)
            lot += f'-mkdir "{racine}{"/".join(cumul)}"\n'
        lot += f'{self._cd()}put "{local}" "{nom}.partiel"\n-rm "{nom}"\nrename "{nom}.partiel" "{nom}"\n'
        self._lancer(lot, long=True)

    def lister(self):
        try:
            sortie = self._lancer(f'{self._cd()}ls -ln\n')
        except ErreurSauvegarde as e:
            if 'No such file' in str(e.params):
                return []
            raise
        res = []
        for ln in sortie.splitlines():
            ch = ln.split(None, 8)
            if len(ch) == 9 and ch[0].startswith('-') and ch[8].endswith(self.d.suffixe) and ch[4].isdigit():
                res.append({'nom': ch[8], 'taille': int(ch[4])})
        return res

    def recuperer(self, nom, local, maxi):
        self._lancer(f'{self._cd()}get "{nom}" "{local}"\n', long=True, maxi=maxi)

    def supprimer(self, nom):
        self._lancer(f'{self._cd()}rm "{nom}"\n')


# ---------------------------------------------------------------------------------------------------------------
# SMB, moteur python (smbprotocol)

def _erreur_py(e: Exception) -> ErreurSauvegarde:
    if isinstance(e, ErreurSauvegarde):
        return e
    if isinstance(e, (socket.timeout, TimeoutError)):
        return ErreurSauvegarde('delai', delai=DELAI)
    return ErreurSauvegarde('destination', detail=f'{type(e).__name__}: {e}'[:300])


class _SmbPy:
    def __init__(self, d: Destination):
        self.d = d
        try:
            import smbclient  # noqa: F401  (paquet smbprotocol)
        except ImportError:
            raise ErreurSauvegarde('outil', outil='smbprotocol') from None

    def _kw(self, cache: dict) -> dict:
        r = self.d.r
        u = f"{r['domaine']}\\{r['utilisateur']}" if r['domaine'] else r['utilisateur']
        return {'username': u, 'password': self.d.mdp, 'port': 445, 'connection_cache': cache,
                'connection_timeout': min(self.d.delai, 30)}

    def _segs(self) -> list[str]:
        return [x for x in self.d.r['chemin'].split('/') if x]

    def _p(self, nom: str = '') -> str:
        return '\\\\' + '\\'.join([self.d.r['hote'].strip('[]'), self.d.r['partage'], *self._segs()]
                                  + ([nom] if nom else []))

    def _faire(self, f):
        import smbclient
        from smbprotocol.exceptions import LogonFailure

        def courir():
            cache: dict = {}
            try:
                return f(smbclient, self._kw(cache))
            finally:
                try:
                    smbclient.reset_connection_cache(connection_cache=cache)
                except Exception:   # noqa: BLE001
                    pass
        try:
            return _avec_delai(courir, self.d.delai + 600)
        except LogonFailure:
            raise ErreurSauvegarde('auth') from None
        except Exception as e:      # noqa: BLE001
            raise _erreur_py(e) from None

    def envoyer(self, local, nom):
        def f(smb, kw):
            segs = self._segs()
            for i in range(1, len(segs) + 1):
                try:
                    smb.mkdir('\\\\' + '\\'.join([self.d.r['hote'].strip('[]'), self.d.r['partage'], *segs[:i]]),
                              **kw)
                except OSError:
                    pass                                  # déjà présent (ou refus, signalé à l'écriture)
            tmp = self._p(nom + '.partiel')
            with open(local, 'rb') as src, smb.open_file(tmp, mode='wb', **kw) as dst:
                for morceau in iter(lambda: src.read(BLOC), b''):
                    dst.write(morceau)
            try:
                smb.remove(self._p(nom), **kw)
            except OSError:
                pass
            smb.rename(tmp, self._p(nom), **kw)
        self._faire(f)

    def lister(self):
        def f(smb, kw):
            try:
                entrees = list(smb.scandir(self._p(), **kw))
            except FileNotFoundError:
                return []
            return [{'nom': e.name, 'taille': e.stat().st_size} for e in entrees
                    if e.is_file() and e.name.endswith(self.d.suffixe)]
        return self._faire(f)

    def recuperer(self, nom, local, maxi):
        def f(smb, kw):
            with smb.open_file(self._p(nom), mode='rb', **kw) as src:
                _copier(iter(lambda: src.read(BLOC), b''), local, maxi)
        self._faire(f)

    def supprimer(self, nom):
        self._faire(lambda smb, kw: smb.remove(self._p(nom), **kw))


# ---------------------------------------------------------------------------------------------------------------
# SFTP, moteur python (paramiko), clé d'hôte épinglée par empreinte

def empreinte_cle(cle) -> str:
    return 'SHA256:' + base64.b64encode(hashlib.sha256(cle.asbytes()).digest()).decode().rstrip('=')


class _SftpPy:
    def __init__(self, d: Destination):
        self.d = d
        try:
            import paramiko  # noqa: F401
        except ImportError:
            raise ErreurSauvegarde('outil', outil='paramiko') from None

    def _faire(self, f):
        import paramiko
        r = self.d.r

        def courir():
            t = None
            try:
                sock = socket.create_connection((r['hote'].strip('[]'), r['port']), timeout=min(self.d.delai, 30))
                t = paramiko.Transport(sock)
                t.start_client(timeout=min(self.d.delai, 30))
                vue = empreinte_cle(t.get_remote_server_key())
                if not r['empreinte']:
                    raise ErreurSauvegarde('empreinte_inconnue', empreinte=vue)
                if vue != r['empreinte']:
                    raise ErreurSauvegarde('empreinte_differente', empreinte=vue, attendue=r['empreinte'])
                t.auth_password(r['utilisateur'], self.d.mdp)
                sftp = paramiko.SFTPClient.from_transport(t)
                try:
                    return f(sftp)
                finally:
                    sftp.close()
            finally:
                if t is not None:
                    t.close()
        try:
            return _avec_delai(courir, self.d.delai + 600)
        except paramiko.AuthenticationException:
            raise ErreurSauvegarde('auth') from None
        except Exception as e:      # noqa: BLE001
            raise _erreur_py(e) from None

    def _p(self, nom: str = '') -> str:
        p = '/'.join([x for x in self.d.r['chemin'].split('/') if x] + ([nom] if nom else []))
        if self.d.r['chemin'].startswith('/'):
            return '/' + p
        return p or '.'

    def envoyer(self, local, nom):
        def f(sftp):
            cumul = '/' if self.d.r['chemin'].startswith('/') else ''
            for s in [x for x in self.d.r['chemin'].split('/') if x]:
                cumul = f'{cumul.rstrip("/")}/{s}' if cumul else s
                try:
                    sftp.stat(cumul)
                except OSError:
                    sftp.mkdir(cumul)
            tmp = self._p(nom + '.partiel')
            with open(local, 'rb') as src, sftp.open(tmp, 'wb') as dst:
                dst.set_pipelined(True)
                for morceau in iter(lambda: src.read(BLOC), b''):
                    dst.write(morceau)
            sftp.chmod(tmp, 0o600)
            try:
                sftp.posix_rename(tmp, self._p(nom))
            except OSError:
                try:
                    sftp.remove(self._p(nom))
                except OSError:
                    pass
                sftp.rename(tmp, self._p(nom))
        self._faire(f)

    def lister(self):
        def f(sftp):
            try:
                entrees = sftp.listdir_attr(self._p())
            except FileNotFoundError:
                return []
            return [{'nom': e.filename, 'taille': e.st_size or 0} for e in entrees if e.filename.endswith(self.d.suffixe)]
        return self._faire(f)

    def recuperer(self, nom, local, maxi):
        def f(sftp):
            with sftp.open(self._p(nom), 'rb') as src:
                src.prefetch(min(src.stat().st_size or 0, maxi))
                _copier(iter(lambda: src.read(BLOC), b''), local, maxi)
        self._faire(f)

    def supprimer(self, nom):
        self._faire(lambda sftp: sftp.remove(self._p(nom)))


# ---------------------------------------------------------------------------------------------------------------
# NFS v3 (libnfs, commun aux deux moteurs)

class _NfsDirent(ctypes.Structure):
    pass


_NfsDirent._fields_ = [('next', ctypes.POINTER(_NfsDirent)), ('name', ctypes.c_char_p), ('inode', ctypes.c_uint64),
                       ('type', ctypes.c_uint32), ('mode', ctypes.c_uint32), ('size', ctypes.c_uint64)]
_LIBNFS = None
_LIBNFS_VERROU = threading.Lock()


def libnfs():
    """Bibliothèque libnfs chargée une fois (KBAK_LIBNFS ou LIBNFS pour forcer un chemin)."""
    global _LIBNFS
    with _LIBNFS_VERROU:
        if _LIBNFS is None:
            noms = [os.environ.get('KBAK_LIBNFS', ''), os.environ.get('LIBNFS', ''),
                    ctypes.util.find_library('nfs') or '', 'libnfs.so.14', 'libnfs.so.13']
            lib = None
            for n in filter(None, noms):
                try:
                    lib = ctypes.CDLL(n)
                    break
                except OSError:
                    continue
            if lib is None:
                raise ErreurSauvegarde('outil', outil='libnfs (paquet libnfs14)')
            vp, cp, i, u64 = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint64
            for nom, res, args in (
                    ('nfs_init_context', vp, []), ('nfs_destroy_context', None, [vp]),
                    ('nfs_get_error', cp, [vp]), ('nfs_set_timeout', None, [vp, i]),
                    ('nfs_set_uid', None, [vp, i]), ('nfs_set_gid', None, [vp, i]),
                    ('nfs_mount', i, [vp, cp, cp]), ('nfs_mkdir', i, [vp, cp]),
                    ('nfs_creat', i, [vp, cp, i, ctypes.POINTER(vp)]),
                    ('nfs_open', i, [vp, cp, i, ctypes.POINTER(vp)]), ('nfs_close', i, [vp, vp]),
                    ('nfs_read', i, [vp, vp, u64, vp]), ('nfs_write', i, [vp, vp, u64, vp]),
                    ('nfs_unlink', i, [vp, cp]), ('nfs_rename', i, [vp, cp, cp]),
                    ('nfs_opendir', i, [vp, cp, ctypes.POINTER(vp)]), ('nfs_closedir', None, [vp, vp]),
                    ('nfs_readdir', ctypes.POINTER(_NfsDirent), [vp, vp])):
                fn = getattr(lib, nom)
                fn.restype, fn.argtypes = res, args
            _LIBNFS = lib
    return _LIBNFS


class _Nfs:
    def __init__(self, d: Destination):
        self.d = d

    def _faire(self, f, long: bool = False):
        """Session libnfs dans un fil borné : un serveur muet donne une erreur lisible (pas de blocage)."""
        lib = libnfs()

        def courir():
            ctx = lib.nfs_init_context()
            if not ctx:
                raise ErreurSauvegarde('destination', detail='nfs_init_context')
            try:
                lib.nfs_set_timeout(ctx, self.d.delai * 1000)
                r = self.d.r
                if r.get('uid') is not None:
                    lib.nfs_set_uid(ctx, r['uid'])
                if r.get('gid') is not None:
                    lib.nfs_set_gid(ctx, r['gid'])
                if lib.nfs_mount(ctx, r['hote'].strip('[]').encode(), r['export'].encode()) != 0:
                    raise ErreurSauvegarde('destination', detail=self._err(lib, ctx))
                return f(lib, ctx)
            finally:
                lib.nfs_destroy_context(ctx)
        return _avec_delai(courir, self.d.delai + (600 if long else 30))

    @staticmethod
    def _err(lib, ctx) -> str:
        return (lib.nfs_get_error(ctx) or b'erreur NFS').decode('utf-8', 'replace')[:300]

    def _p(self, nom: str = '') -> bytes:
        return ('/' + '/'.join(x for x in (self.d.r['chemin'], nom) if x)).encode()

    def envoyer(self, local, nom):
        def f(lib, ctx):
            cumul = ''
            for s in [x for x in self.d.r['chemin'].split('/') if x]:
                cumul += '/' + s
                lib.nfs_mkdir(ctx, cumul.encode())          # déjà présent : erreur ignorée
            fh = ctypes.c_void_p()
            tmp = self._p(nom + '.partiel')
            if lib.nfs_creat(ctx, tmp, 0o600, ctypes.byref(fh)) != 0:
                raise ErreurSauvegarde('destination', detail=self._err(lib, ctx))
            try:
                with open(local, 'rb') as src:
                    for morceau in iter(lambda: src.read(BLOC), b''):
                        tampon = ctypes.create_string_buffer(morceau, len(morceau))
                        fait = 0
                        while fait < len(morceau):
                            n = lib.nfs_write(ctx, fh, len(morceau) - fait, ctypes.byref(tampon, fait))
                            if n <= 0:
                                raise ErreurSauvegarde('destination', detail=self._err(lib, ctx))
                            fait += n
            finally:
                lib.nfs_close(ctx, fh)
            lib.nfs_unlink(ctx, self._p(nom))               # absent : erreur ignorée
            if lib.nfs_rename(ctx, tmp, self._p(nom)) != 0:
                raise ErreurSauvegarde('destination', detail=self._err(lib, ctx))
        self._faire(f, long=True)

    def lister(self):
        def f(lib, ctx):
            dh = ctypes.c_void_p()
            if lib.nfs_opendir(ctx, self._p() or b'/', ctypes.byref(dh)) != 0:
                return []
            res = []
            try:
                while True:
                    e = lib.nfs_readdir(ctx, dh)
                    if not e:
                        break
                    nom = e.contents.name.decode('utf-8', 'replace')
                    if nom.endswith(self.d.suffixe):
                        res.append({'nom': nom, 'taille': int(e.contents.size)})
            finally:
                lib.nfs_closedir(ctx, dh)
            return res
        return self._faire(f)

    def recuperer(self, nom, local, maxi):
        def f(lib, ctx):
            fh = ctypes.c_void_p()
            if lib.nfs_open(ctx, self._p(nom), os.O_RDONLY, ctypes.byref(fh)) != 0:
                raise ErreurSauvegarde('destination', detail=self._err(lib, ctx))
            try:
                tampon = ctypes.create_string_buffer(BLOC)

                def lire():
                    n = lib.nfs_read(ctx, fh, BLOC, tampon)
                    if n < 0:
                        raise ErreurSauvegarde('destination', detail=self._err(lib, ctx))
                    return tampon.raw[:n]
                _copier(iter(lire, b''), local, maxi)
            finally:
                lib.nfs_close(ctx, fh)
        self._faire(f, long=True)

    def supprimer(self, nom):
        def f(lib, ctx):
            if lib.nfs_unlink(ctx, self._p(nom)) != 0:
                raise ErreurSauvegarde('destination', detail=self._err(lib, ctx))
        self._faire(f)
