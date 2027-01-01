# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichier de setup d'une appliance : lu une seule fois, au premier démarrage ou par l'installateur de l'ISO.

Écrit par la page `<appli>-setup.html` (ksocle/page_setup/), sur un volume étiqueté « <LABEL>-CFG » (ou « CIDATA ») : clé USB en FAT
ou image ISO branchée en second lecteur CD. Deux formats :

  « <appli>-setup »   commun à toutes les applis (lire, valider, proprietes, installation) : nom, réseau, DNS, NTP, fuseau,
                      langue, syslog, compte administrateur, disques de l'installation, réglages propres à l'appli ;
  « <appli>-config »  fichier de configuration complet d'une appli qui en a un : seule la lecture du volume sert (support).

Rien n'est appliqué d'un fichier refusé : SetupErreur dit pourquoi, en français et en anglais, et l'appliance continue comme
sans fichier. Le mot de passe n'y est qu'en empreinte (scrypt, format des comptes de l'interface) ; les autres secrets sont
chiffrés par une phrase de passe, lue dans `<fichier>.pass` à côté du fichier. Mêmes règles que la page (ksocle/page_setup/src/commun.rs) :
corpus commun tests/donnees/setup-corpus.json.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import tempfile

TAILLE_MAX = 4 << 20                      # même borne que la page et les fichiers « <appli>-config »
TYPES = ('vfat', 'iso9660')               # clé USB, CD : pas de système de fichiers à droits ni à journal
KDF = {'scrypt-n15-r8-p3': 3, 'scrypt-n15-r8-p1': 1}       # p=1 : fichier écrit par une page d'avant
HASH_RE = re.compile(r'scrypt\$15\$8\$[13]\$[A-Za-z0-9+/]{22}==\$[A-Za-z0-9+/]{43}=')
_LABEL = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
_NOM = re.compile(rf'{_LABEL}(?:\.{_LABEL})*')
_FUSEAU = re.compile(r'[A-Za-z0-9_+-]{1,32}(/[A-Za-z0-9_+-]{1,32}){0,2}')
_SYSLOG = re.compile(r'[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?')
_COMPTE = re.compile(r'[a-z][a-z0-9_-]{2,31}')
_BYID = re.compile(r'/dev/disk/by-id/[A-Za-z0-9_.:+@=-]{1,200}')
_SERIE = re.compile(r'[A-Za-z0-9_.:+-]{1,128}')
ZONEINFO = '/usr/share/zoneinfo'

# section → champ → type ; tout autre champ est refusé
CHAMPS = {
    'system': {'hostname': str, 'timezone': str, 'ntp': list, 'language': ('fr', 'en'), 'syslog': str},
    'network': {'mode': ('dhcp', 'static'), 'address': str, 'gateway': str, 'dns': list, 'domain': str},
    'admin': {'username': str, 'password_hash': str, 'totp': bool},
    'install': {'unattended': bool, 'system_disk': str, 'data_disk': str, 'erase': bool, 'keep': bool},
}


class SetupErreur(ValueError):
    """Fichier refusé : liste de (chemin, message français, message anglais)."""

    def __init__(self, erreurs: list[tuple[str, str, str]]):
        self.erreurs = erreurs
        super().__init__(self.texte('fr'))

    def texte(self, langue: str = 'fr') -> str:
        i, sep = (1, ' : ') if langue != 'en' else (2, ': ')
        return ' ; '.join((e[0] + sep if e[0] else '') + e[i] for e in self.erreurs[:8])


def _refus(fr: str, en: str, chemin: str = ''):
    return SetupErreur([(chemin, fr, en)])


# ------------------------------------------------------------------------------------------------- lecture du volume
def _fichier(dossier: int, nom: str) -> bytes | None:
    """Fichier ordinaire de la racine du volume, jamais au travers d'un lien, borné."""
    try:
        fd = os.open(nom, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dossier)
    except OSError:
        return None
    with os.fdopen(fd, 'rb') as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        d = f.read(TAILLE_MAX + 1)
    if len(d) > TAILLE_MAX:
        raise _refus('fichier trop gros (4 Mio au plus)', 'file too large (4 MiB at most)', nom)
    return d


def support(label: str, base: str) -> tuple[str, str, str | None] | None:
    """(texte, source, phrase de passe) du fichier `<base>.yaml`, `.yml` ou `.json` d'un volume « <label>-CFG » ou « CIDATA » ;
    None sans volume ou sans fichier. À lancer en root. Le volume est monté en lecture seule, sans exécution, le temps de lire."""
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):              # clé USB lente à se déclarer au démarrage
        subprocess.run(['udevadm', 'settle', '--timeout=10'], capture_output=True, timeout=20)
    for etiquette in (f'{label}-CFG', 'CIDATA', 'cidata'):
        lien = f'/dev/disk/by-label/{etiquette}'
        devs = [os.path.realpath(lien)] if os.path.exists(lien) else []
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            p = subprocess.run(['blkid', '-c', '/dev/null', '-o', 'device', '-t', f'LABEL={etiquette}'], capture_output=True, text=True,
                               timeout=30)
            devs += p.stdout.split()
        for dev in dict.fromkeys(devs):
            r = _lire_volume(dev, base)
            if r:
                return r[0], f'{etiquette} ({dev}) : {r[1]}', r[2]
    return None


def _lire_volume(dev: str, base: str) -> tuple[str, str, str | None] | None:
    with tempfile.TemporaryDirectory(prefix='setup-', dir='/run' if os.access('/run', os.W_OK) else None) as m:
        for t in TYPES:
            try:
                p = subprocess.run(['mount', '-t', t, '-o', 'ro,nodev,nosuid,noexec', dev, m], capture_output=True, timeout=60)
            except (OSError, subprocess.TimeoutExpired):
                continue
            if p.returncode == 0:
                break
        else:
            return None
        d = os.open(m, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for nom in (f'{base}.yaml', f'{base}.yml', f'{base}.json'):
                b = _fichier(d, nom)
                if b is None:
                    continue
                pas = _fichier(d, f'{base}.pass')
                try:
                    return b.decode('utf-8-sig'), nom, pas.decode('utf-8-sig').strip('\r\n') if pas is not None else None
                except UnicodeDecodeError:
                    raise _refus('fichier illisible : UTF-8 attendu', 'unreadable file: UTF-8 expected', nom) from None
        finally:
            os.close(d)
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                subprocess.run(['umount', m], capture_output=True, timeout=60)
    return None


# ------------------------------------------------------------------------------------------------- texte → document
def lire(texte: str) -> dict:
    """YAML ou JSON → dictionnaire ; clé en double et alias YAML refusés."""
    if len(texte.encode('utf-8', 'replace')) > TAILLE_MAX:
        raise _refus('fichier trop gros (4 Mio au plus)', 'file too large (4 MiB at most)')

    def unique(paires):
        d = {}
        for k, v in paires:
            if k in d:
                raise _refus(f'clé en double : {str(k)[:60]}', f'duplicate key: {str(k)[:60]}')
            d[k] = v
        return d
    try:
        if texte.lstrip('\ufeff \t\r\n').startswith('{'):
            d = json.loads(texte.lstrip('\ufeff'), object_pairs_hook=unique)
        else:
            import yaml

            class Strict(yaml.SafeLoader):
                def compose_node(self, parent, index):
                    if self.check_event(yaml.AliasEvent):
                        raise _refus('alias YAML refusé', 'YAML alias not allowed')
                    return super().compose_node(parent, index)

            def table(ch, n, deep=False):
                if any(k.tag == 'tag:yaml.org,2002:merge' for k, _ in n.value):
                    raise _refus('alias YAML refusé', 'YAML alias not allowed')
                return unique((ch.construct_object(k, deep=True), ch.construct_object(v, deep=True)) for k, v in n.value)
            Strict.add_constructor('tag:yaml.org,2002:map', table)
            # types de YAML 1.2, comme la page : « yes », « 1:30 » ou « 0777 » restent du texte
            Strict.yaml_implicit_resolvers = {}
            for tag, motif, debuts in (('bool', r'^(?:true|True|TRUE|false|False|FALSE)$', 'tTfF'), ('null', r'^(?:~|null|Null|NULL|)$', ['~', 'n', 'N', '']),
                                       ('int', r'^(?:0|-?[1-9][0-9]*)$', '-0123456789'), ('float', r'^-?(?:0|[1-9][0-9]*)\.[0-9]+$', '-0123456789')):
                Strict.add_implicit_resolver(f'tag:yaml.org,2002:{tag}', re.compile(motif), list(debuts))
            d = yaml.load(texte, Loader=Strict)                    # noqa: S506 : dérivé de SafeLoader
    except SetupErreur:
        raise
    except Exception as e:  # noqa: BLE001 - texte piégé : jamais autre chose qu'un refus
        lg = getattr(getattr(e, 'problem_mark', None), 'line', None)
        ou = f' (ligne {lg + 1})' if lg is not None else ''
        raise _refus(f'fichier illisible{ou}', f'unreadable file{ou.replace("ligne", "line")}') from None
    if not isinstance(d, dict):
        raise _refus('document YAML/JSON (dictionnaire) attendu', 'YAML/JSON document (mapping) expected')
    return d


# ------------------------------------------------------------------------------------------------- règles
def _nom(v: str) -> bool:
    return len(v) <= 253 and bool(_NOM.fullmatch(v))


def _ip(v: str):
    try:
        return ipaddress.ip_address(v) if '%' not in v else None
    except ValueError:
        return None


def _hote_v4(a) -> bool:
    o = a.packed[0]
    return not (o == 0 or o >= 224 or a.is_loopback or a.is_link_local)


def _iface(v: str | None):
    """Adresse/préfixe IPv4, préfixe en nombre (comme la page)."""
    if not v or not re.fullmatch(r'[0-9.]{7,15}/[0-9]{1,3}', v):
        return None
    try:
        return ipaddress.IPv4Interface(v)
    except ValueError:
        return None


def _disque(v: str) -> bool:
    return bool(_BYID.fullmatch(v) or _SERIE.fullmatch(v))


# secrets acceptés par toutes les appliances, en plus de ceux de l'appli ; mêmes entrées dans ksocle/page_setup/generer.py
SECRETS_COMMUNS = ({'cle': 'root_password', 'motif': r'^[^\x00-\x1f\x7f]{12,256}$', 'secret': True},)


def valider(doc: dict, app: str, plus: tuple | list = ()) -> dict:
    """Document accepté tel quel, ou SetupErreur. `plus` : réglages propres à l'appli, {'cle', 'motif', 'secret'}."""
    if doc.get('format') != f'{app}-setup':
        raise _refus(f'fichier non reconnu (format: {app}-setup attendu)', f'unrecognised file (format: {app}-setup expected)', 'format')
    if type(doc.get('version')) is not int or doc['version'] != 1:
        raise _refus('version du format non prise en charge (1 attendu)', 'unsupported format version (1 expected)', 'version')
    e: list[tuple[str, str, str]] = []

    def non(ch, fr, en):
        e.append((ch, fr, en))
    connus = {'format', 'version', 'meta', 'options', 'secrets', *CHAMPS}
    for k in doc:
        if k not in connus:
            non(str(k)[:60], 'champ inconnu', 'unknown field')
    for k in ('meta', 'options', 'secrets', *CHAMPS):
        if k in doc and not isinstance(doc[k], dict):
            non(k, 'dictionnaire attendu', 'mapping expected')
    if e:
        raise SetupErreur(e)
    for s, champs in CHAMPS.items():
        for k, v in (doc.get(s) or {}).items():
            t = champs.get(k)
            ok = isinstance(v, list) and all(isinstance(x, str) for x in v) if t is list else \
                v in t if isinstance(t, tuple) and isinstance(v, str) else isinstance(t, type) and type(v) is t
            if not ok:
                non(f'{s}.{str(k)[:60]}', *(('champ inconnu', 'unknown field') if t is None else ('valeur refusée', 'value rejected')))
    for k, v in (doc.get('meta') or {}).items():
        if k not in ('comment', 'generator') or not isinstance(v, str) or len(v) > 500:
            non(f'meta.{str(k)[:60]}', 'champ inconnu', 'unknown field')
    sec = doc.get('secrets')
    if sec is not None and (set(sec) != {'kdf', 'cipher', 'salt', 'nonce', 'ct'} or not all(isinstance(x, str) for x in sec.values())
                            or sec['kdf'] not in KDF or sec['cipher'] != 'AES-256-GCM'):
        non('secrets', 'section chiffrée attendue', 'encrypted section expected')
    if e:
        raise SetupErreur(e)
    sy, n, a, i = ({**(doc.get(k) or {})} for k in CHAMPS)
    if 'hostname' in sy and not _nom(sy['hostname']):
        non('system.hostname', 'nom invalide (lettres, chiffres et tirets, 63 caractères au plus entre deux points)',
            'invalid name (letters, digits and hyphens, at most 63 characters between two dots)')
    if 'timezone' in sy and (not _FUSEAU.fullmatch(sy['timezone']) or not os.path.isfile(os.path.join(ZONEINFO, sy['timezone']))):
        non('system.timezone', 'fuseau horaire inconnu', 'unknown time zone')
    ntp = sy.get('ntp') or []
    if len(ntp) > 8:
        non('system.ntp', '8 serveurs au plus', 'at most 8 servers')
    if any(not _nom(x) and _ip(x) is None for x in ntp):
        non('system.ntp', 'nom ou adresse invalide', 'invalid name or address')
    if 'syslog' in sy:
        v = sy['syslog']
        if not _SYSLOG.fullmatch(v) or (':' in v and not 1 <= int(v.rsplit(':', 1)[1]) <= 65535):
            non('system.syslog', 'nom ou adresse[:port] attendu', 'name or address[:port] expected')
    if n.get('mode') == 'static':
        itf = _iface(n.get('address'))
        if itf is None:
            non('network.address', 'adresse IPv4/préfixe requise, par exemple 192.0.2.20/24',
                'IPv4 address/prefix required, for example 192.0.2.20/24')
        else:
            r = itf.network
            if not _hote_v4(itf.ip) or r.prefixlen < 8 or (r.prefixlen <= 30 and itf.ip in (r.network_address, r.broadcast_address)):
                non('network.address', 'adresse inutilisable pour une machine', 'address that a machine cannot use')
            if 'gateway' in n:
                g = _ip(n['gateway'])
                if g is None or g.version != 4 or not _hote_v4(g):
                    non('network.gateway', 'adresse IPv4 attendue', 'IPv4 address expected')
                elif g not in r:
                    non('network.gateway', 'passerelle hors du réseau', 'gateway outside the network')
                elif g == itf.ip:
                    non('network.gateway', 'passerelle identique à l\'adresse de la machine',
                        'gateway identical to the address of the machine')
    elif 'address' in n or 'gateway' in n:
        non('network', 'DHCP : ni adresse ni passerelle', 'DHCP: neither address nor gateway')
    dns = [_ip(x) for x in n.get('dns') or []]
    if len(dns) > 3:
        non('network.dns', '3 serveurs au plus', 'at most 3 servers')
    if any(x is None or x.is_unspecified or x.is_multicast for x in dns):
        non('network.dns', 'adresse IP attendue', 'IP address expected')
    if 'domain' in n and not _nom(n['domain']):
        non('network.domain', 'domaine invalide', 'invalid domain')
    if 'admin' in doc:
        if 'username' in a and not _COMPTE.fullmatch(a['username']):
            non('admin.username', 'minuscules, 3 à 32 caractères, lettre en tête', 'lowercase, 3 to 32 characters, starting with a letter')
        if not HASH_RE.fullmatch(a.get('password_hash') or ''):
            non('admin.password_hash', 'mot de passe à saisir (empreinte absente ou invalide)', 'password to enter (missing or invalid hash)')
    sd, dd = i.get('system_disk'), i.get('data_disk')
    if sd is not None and not _disque(sd):
        non('install.system_disk', 'numéro de série ou /dev/disk/by-id/… attendu', 'serial number or /dev/disk/by-id/… expected')
    if dd is not None and dd != 'partition' and not _disque(dd):
        non('install.data_disk', 'numéro de série, /dev/disk/by-id/… ou « partition » attendu',
            'serial number, /dev/disk/by-id/… or "partition" expected')
    if sd is not None and sd == dd:
        non('install', 'disque système et disque de données identiques', 'same disk for the system and for the data')
    if (i.get('erase') or i.get('keep')) and sd is None:
        non('install', 'effacer ou garder un disque : désigner le disque système', 'erase or keep a disk: name the system disk')
    if not i.get('unattended') and (sd is not None or dd is not None or i.get('erase') or i.get('keep')):
        non('install', 'disques choisis ici : seulement pour une installation sans question',
            'disks chosen here: only for an unattended installation')
    clairs = {p['cle']: p['motif'] for p in plus if not p.get('secret')}
    for k, v in (doc.get('options') or {}).items():
        if k not in clairs:
            non(f'options.{str(k)[:60]}', 'réglage inconnu', 'unknown setting')
        elif not isinstance(v, str) or not re.search(clairs[k], v) or '\n' in v:
            non(f'options.{k}', 'valeur refusée', 'value rejected')
    if e:
        raise SetupErreur(e)
    return doc


def dechiffrer(sec: dict | None, phrase: str | None, fmt: str) -> dict:
    """Section « secrets » → dictionnaire (AAD « <format>-file-1 », comme les fichiers « <appli>-config »)."""
    if not sec:
        return {}
    if not phrase:
        raise _refus('secrets chiffrés : phrase de passe absente du support', 'encrypted secrets: no passphrase on the medium', 'secrets')
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        sel, nonce, ct = (base64.b64decode(sec[k], validate=True) for k in ('salt', 'nonce', 'ct'))
        cle = hashlib.scrypt(phrase.encode(), salt=sel, n=2 ** 15, r=8, p=KDF[sec['kdf']], maxmem=64 << 20, dklen=32)
        d = json.loads(AESGCM(cle).decrypt(nonce, ct, f'{fmt}-file-1'.encode()))
        if not isinstance(d, dict):
            raise ValueError
        return d
    except Exception:  # noqa: BLE001 - base64, taille, étiquette GCM, JSON : même refus
        raise _refus('phrase de passe incorrecte ou secrets altérés', 'wrong passphrase or altered secrets', 'secrets') from None


# ------------------------------------------------------------------------------------------------- document → appliance
def proprietes(doc: dict, app: str, phrase: str | None = None, plus: tuple | list = ()) -> dict:
    """Document validé → mêmes clés que les propriétés OVF (`<appli>.hostname`…), plus `<appli>.timezone` et
    `<appli>.admin_hash` (empreinte à la place du mot de passe)."""
    sy, n, a, _ = ((doc.get(k) or {}) for k in CHAMPS)
    nom, _, reste = sy.get('hostname', '').lower().partition('.')
    p = {'hostname': nom, 'domain': n.get('domain', '').lower() or reste, 'timezone': sy.get('timezone', ''), 'ntp': ','.join(sy.get('ntp') or []),
         'syslog': sy.get('syslog', ''), 'language': sy.get('language', ''), 'ip': n.get('address', ''), 'gateway': n.get('gateway', ''),
         'dns': ','.join(n.get('dns') or []), 'admin_user': a.get('username', ''), 'admin_hash': a.get('password_hash', ''),
         'admin_totp': 'true' if a.get('totp') else ''}
    p.update(doc.get('options') or {})
    s = dechiffrer(doc.get('secrets'), phrase, f'{app}-setup')
    motifs = {x['cle']: x['motif'] for x in (*SECRETS_COMMUNS, *plus) if x.get('secret')}
    for k, v in s.items():
        if k not in motifs or not isinstance(v, str) or '\n' in v or not re.search(motifs[k], v):
            raise _refus('valeur refusée', 'value rejected', f'secrets.{str(k)[:60]}')
    p.update(s)
    return {f'{app}.{k}': v for k, v in p.items() if v}


def installation(doc: dict) -> dict | None:
    """Réponse à SOCLE_INSTALLATION_AUTO (installateur du socle) si le fichier demande une installation sans question ; None :
    l'installateur pose ses questions. « effacer » et « garder » ne passent que s'ils sont vrais."""
    i = doc.get('install') or {}
    if i.get('unattended') is not True:
        return None
    r = {'langue': (doc.get('system') or {}).get('language') or 'fr', 'systeme': i.get('system_disk'), 'donnees': i.get('data_disk'),
         'effacer': i.get('erase') is True or None, 'garder': i.get('keep') is True or None}
    return {k: v for k, v in r.items() if v is not None}


def charger(app: str, label: str, plus: tuple | list = ()) -> tuple[dict, dict, str] | None:
    """Fichier de setup du volume branché : (document, propriétés, source) ; None sans fichier ; SetupErreur s'il est refusé."""
    r = support(label, f'{app}-setup')
    if r is None:
        return None
    doc = valider(lire(r[0]), app, plus)
    return doc, proprietes(doc, app, r[2], plus), r[1]
