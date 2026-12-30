# SPDX-License-Identifier: AGPL-3.0-or-later
"""Format de la configuration signée d'une appliance (docs/appliance.md, « Format de la configuration »).

`Format` : ce qu'une appli fournit quand sa configuration est autre chose que l'identité, le renvoi syslog et la langue.
`FormatJson` : le format des applis web courantes, un document JSON
    {"format": "<appli>-config", "version": 1, "identite": {identité neutre du socle}, "syslog": "hôte[:port]",
     "langue": "fr"|"en"}
L'identité (nom, domaine, NTP, fuseau, cartes, VLAN, passerelle, DNS) est celle du socle (`socle.identite_valider`)."""
from __future__ import annotations

import ipaddress
import json
import os
import re

from . import moteur as m

SYSLOG_RE = re.compile(r'^[A-Za-z0-9.-]{1,253}(:\d{1,5})?$')
LANGUES = ('fr', 'en')


class Format:
    """Contrat ; chaque méthode sans défaut est à fournir."""

    def defaut(self) -> dict:
        raise NotImplementedError

    def valider(self, d) -> dict:
        raise NotImplementedError

    def texte(self, d: dict) -> str:
        raise NotImplementedError

    def lire(self, octets: bytes) -> dict:
        raise NotImplementedError

    def identite(self, d: dict) -> dict:
        return d['identite']

    def avec_identite(self, d: dict, identite: dict) -> dict:
        return self.valider({**d, 'identite': identite})

    def langue(self, d: dict) -> str:
        return d.get('langue') if d.get('langue') in LANGUES else 'fr'

    def depuis_proprietes(self, p: dict, strict: bool = False) -> dict | None:
        raise NotImplementedError

    def modifier(self, d: dict, modif: dict) -> dict:
        raise NotImplementedError

    def reels(self, signee: dict | None) -> dict:
        raise NotImplementedError

    def ecrire(self, d: dict) -> dict:
        raise NotImplementedError

    def appliquer(self, d: dict) -> dict:
        raise NotImplementedError

    REVENIR = ('identite', 'syslog', 'langue')     # réglages qu'un retour à une ancienne version remet ; les autres restent

    def revenir(self, courante: dict, ancienne: dict) -> dict:
        """Retour à une ancienne version : seuls les réglages de REVENIR sont repris. Tout le reste garde sa valeur en service,
        pour ne jamais rendre un accès retiré, un groupe ou un secret changé depuis ; à l'appli de nommer ce qui peut revenir."""
        repris = {k: ancienne[k] for k in self.REVENIR if k in ancienne}
        if not repris:
            raise ValueError('retour de configuration : aucun réglage à reprendre (Format.REVENIR ou Format.revenir à déclarer)')
        return {**courante, **repris}

    def publique(self, d: dict) -> dict:
        """Configuration montrée par la page et par le menu : sans aucun secret, même chiffré."""
        return d

    def diff(self, a: dict, b: dict) -> list[dict]:
        """Différences champ par champ, un niveau sous les objets."""
        def plat(d):
            out = {}
            for k, v in d.items():
                out.update({f'{k}.{x}': y for x, y in v.items()} if isinstance(v, dict) else {k: v})
            return out
        pa, pb = plat(a), plat(b)
        return [{'cle': k, 'actuel': pa.get(k), 'version': pb.get(k)} for k in sorted(pa.keys() | pb.keys())
                if pa.get(k) != pb.get(k)]


def liste(v) -> list[str]:
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x for x in re.split(r'[\s,;]+', str(v or '')) if x]


def identite_defaut() -> dict:
    return {'hostname': m.NOM, 'domaine': '', 'ntp': [], 'fuseau': 'Europe/Paris',
            'interfaces': [{'carte': m.premiere_carte(), 'vlan': 0, 'mode': 'dhcp', 'adresse': ''}],
            'passerelle': '', 'dns': []}


def identite_valider(ident) -> dict:
    s = m.socle()
    try:
        return s.identite_valider(ident)
    except s.IdentiteErreur as e:
        raise ValueError(str(e)) from None


def syslog_valider(v) -> str:
    """« hôte » ou « hôte:port » ; port 514 jamais écrit : une seule écriture par réglage."""
    sl = str(v or '').strip()
    if not sl:
        return ''
    if not SYSLOG_RE.fullmatch(sl):
        raise ValueError(f'serveur syslog invalide : {sl[:70]}')
    h, _, port = sl.partition(':')
    if port and not 1 <= int(port) <= 65535:
        raise ValueError('serveur syslog : port 1 à 65535')
    return h if not port or int(port) == 514 else f'{h}:{int(port)}'


# ============================================================================================== fichiers du système (/etc, en RAM)
def fichiers_reseau(ident: dict) -> dict[str, str]:
    """Fichiers systemd-networkd de l'identité validée (même logique que socle.reseau_netplan : passerelle sur la carte
    de son réseau, DNS et domaine sur cette carte, sinon la première adresse fixe, sinon la première carte DHCP)."""
    itf = ident['interfaces']
    gw = ident.get('passerelle') or ''
    porteuse = None
    if gw:
        porteuse = next((x for x in itf if x['mode'] == 'statique'
                         and ipaddress.IPv4Address(gw) in ipaddress.IPv4Interface(x['adresse']).network), None)
    dns_sur = porteuse or next((x for x in itf if x['mode'] == 'statique'), None) or \
        next((x for x in itf if x['mode'] == 'dhcp'), None)
    out: dict[str, str] = {}
    vlans: dict[str, list[str]] = {}
    for x in itf:
        if x['vlan']:
            vlans.setdefault(x['carte'], []).append(f'{x["carte"]}.{x["vlan"]}')

    def reseau(x: dict, nom: str) -> str:
        lg = ['[Match]', f'Name={nom}', '', '[Network]']
        if x['mode'] == 'dhcp':
            lg.append('DHCP=ipv4')
        elif x['mode'] == 'statique':
            lg.append(f'Address={x["adresse"]}')
        else:
            lg += ['LinkLocalAddressing=no', 'ConfigureWithoutCarrier=yes']
        if x is porteuse:
            lg.append(f'Gateway={gw}')
        if x is dns_sur:
            lg += [f'DNS={d}' for d in ident.get('dns') or []]
            if ident.get('domaine'):
                lg.append(f'Domains={ident["domaine"]}')
        if not x['vlan']:
            lg += [f'VLAN={v}' for v in vlans.get(nom, [])]
        if x['mode'] == 'dhcp' and x is not dns_sur:
            lg += ['', '[DHCPv4]', 'UseDNS=no', 'UseRoutes=no']
        return '\n'.join(lg) + '\n'

    physiques = {x['carte']: x for x in itf if not x['vlan']}
    for c in vlans:
        physiques.setdefault(c, {'carte': c, 'vlan': 0, 'mode': 'aucune', 'adresse': ''})
    for c, x in physiques.items():
        out[f'{m.RESEAU_PREFIXE}{c}.network'] = reseau(x, c)
    for x in itf:
        if x['vlan']:
            n = f'{x["carte"]}.{x["vlan"]}'
            out[f'{m.RESEAU_PREFIXE}{n}.netdev'] = f'[NetDev]\nName={n}\nKind=vlan\n\n[VLAN]\nId={x["vlan"]}\n'
            out[f'{m.RESEAU_PREFIXE}{n}.network'] = reseau(x, n)
    for t in out.values():
        if '\r' in t or '\0' in t:
            raise ValueError('caractère refusé dans une valeur du réseau')
    return out


def ecrire_reseau(ident: dict) -> bool:
    voulu = fichiers_reseau(ident)
    change = False
    os.makedirs(m.RESEAU_DIR, exist_ok=True)
    for n in os.listdir(m.RESEAU_DIR):
        if n.startswith(m.RESEAU_PREFIXE) and n not in voulu:
            os.unlink(os.path.join(m.RESEAU_DIR, n))
            change = True
    for n, t in voulu.items():
        change |= m.ecrire_sur(os.path.join(m.RESEAU_DIR, n), t, 0o644)
    return change


def rsyslog_conf(syslog: str) -> str:
    h, _, port = syslog_valider(syslog).partition(':')
    if not h:
        raise ValueError('serveur syslog invalide')
    return (f'# {m.NOM} : journaux du système (sessions de root comprises) vers le serveur syslog de la\n'
            '# configuration signée. Réécrit à chaque démarrage et à chaque changement de configuration.\n'
            f'*.* action(type="omfwd" target="{h}" port="{int(port or 514)}" protocol="udp" '
            'template="RSYSLOG_SyslogProtocol23Format" action.resumeRetryCount="-1" queue.type="LinkedList" '
            'queue.size="10000")\n')


def syslog_reel() -> str:
    """Renvoi syslog du fichier de rsyslog ; ValueError s'il existe et ne se lit pas."""
    if not os.path.lexists(m.RSYSLOG_CONF):
        return ''
    t = (m.lire_sans_lien(m.RSYSLOG_CONF) or b'').decode('utf-8', 'replace')
    x = re.search(r'^\*\.\* action\(type="omfwd" target="([^"]+)" port="(\d+)"', t, re.M)
    if not x:
        raise ValueError(f'{m.RSYSLOG_CONF} : renvoi syslog illisible')
    return syslog_valider(f'{x[1]}:{x[2]}')


def ecrire_identite(i: dict) -> bool:
    """Nom, hosts, fuseau, NTP et réseau dans /etc, sans relancer de service. Rend « le réseau a changé »."""
    hn, dom = i['hostname'], i.get('domaine') or ''
    m.ecrire_sur(os.path.join(m.ETC_SYS, 'hostname'), hn + '\n')
    m.ecrire_sur(os.path.join(m.ETC_SYS, 'hosts'),
                 f'127.0.0.1 localhost\n127.0.1.1 {hn}' + (f' {hn}.{dom}' if dom else '') + '\n')
    if os.environ.get('SOCLE_APPLI_ACTIF') != '1':
        m._run(['hostname', hn], 10)
    z = os.path.join(m._p('ZONEINFO', '/usr/share/zoneinfo'), i['fuseau'])
    if os.path.isfile(z):
        lt = os.path.join(m.ETC_SYS, 'localtime')
        if os.path.lexists(lt):
            os.unlink(lt)
        os.symlink(z, lt)
        m.ecrire_sur(os.path.join(m.ETC_SYS, 'timezone'), i['fuseau'] + '\n')
    if i['ntp']:
        m.ecrire_sur(m.NTP_CONF, '[Time]\nNTP=' + ' '.join(i['ntp']) + '\n')
    elif os.path.lexists(m.NTP_CONF):
        os.unlink(m.NTP_CONF)
    return ecrire_reseau(i)


def identite_reelle(signee: dict | None) -> dict:
    """Identité lue dans les fichiers du système (`socle.identite_en_service`) ; `signee` : ordre des cartes seulement."""
    return m.socle().identite_en_service(m.RESEAU_PREFIXE, signee, m.RESEAU_DIR, m.ETC_SYS, m.NTP_CONF)


def _reussi(quoi: str, *cmds: list[str]) -> list[str]:
    """Commandes lancées ; rend les échecs, nommés."""
    out = []
    for c in cmds:
        try:
            p = m._run(c, 60)
        except Exception as e:  # noqa: BLE001 - délai dépassé, commande absente
            out.append(f'{quoi} : {type(e).__name__}')
            continue
        if p.returncode:
            out.append(f'{quoi} : {(p.stderr or p.stdout or "").strip()[-200:] or f"code {p.returncode}"}')
    return out


def activer_identite(i: dict, reseau_change: bool) -> list[str]:
    """Services du système relancés sur l'identité écrite ; rend les échecs."""
    e = _reussi('réseau', ['networkctl', 'reload'])
    presentes = sorted({x['carte'] for x in i['interfaces']} & set(m.cartes()))       # carte réglée mais retirée : rien à relancer
    if reseau_change and presentes:
        e += _reussi('réseau', ['networkctl', 'reconfigure', *presentes])
    return e + _reussi('NTP ou syslog', ['systemctl', 'try-restart', 'systemd-timesyncd.service', 'rsyslog.service'])


class FormatJson(Format):
    VERSION = 1

    def __init__(self, nom: str):
        self.nom = nom
        self.format = f'{nom}-config'

    def defaut(self) -> dict:
        return self.valider({})

    def valider(self, d) -> dict:
        d = d if isinstance(d, dict) else {}
        if d.get('format') not in (None, self.format):
            raise ValueError(f'format de configuration inattendu : {str(d.get("format"))[:40]}')
        ident = d.get('identite') if isinstance(d.get('identite'), dict) else identite_defaut()
        return {'format': self.format, 'version': self.VERSION, 'identite': identite_valider(ident),
                'syslog': syslog_valider(d.get('syslog')), 'langue': self.langue(d)}

    def texte(self, d: dict) -> str:
        return json.dumps(self.valider(d), ensure_ascii=False, indent=1, sort_keys=True) + '\n'

    def lire(self, octets: bytes) -> dict:
        try:
            d = json.loads(octets.decode('utf-8', 'replace') if isinstance(octets, bytes) else octets)
        except ValueError:
            raise ValueError('configuration illisible (JSON attendu)') from None
        if not isinstance(d, dict) or d.get('format') != self.format:
            raise ValueError(f'configuration : format {self.format} attendu')
        return self.valider(d)

    def modifier(self, d: dict, modif: dict) -> dict:
        if not isinstance(modif, dict) or set(modif) - {'syslog', 'langue', 'identite'}:
            raise ValueError('modification : syslog, langue ou identite seulement')
        ident = modif.get('identite')
        if ident is not None and not isinstance(ident, dict):
            raise ValueError('identité : objet attendu')
        if modif.get('langue', 'fr') not in LANGUES:
            raise ValueError('langue : fr ou en')
        return self.valider({**d, **{k: modif[k] for k in ('syslog', 'langue') if k in modif},
                             'identite': {**d['identite'], **(ident or {})}})

    def depuis_proprietes(self, p: dict, strict: bool = False) -> dict | None:
        """strict : ValueError sur une valeur refusée (installateur, fichier de setup) ; sinon elle est ignorée et dite."""
        g = lambda k: str(p.get(f'{self.nom}.{k}') or '').strip()       # noqa: E731
        if not any(str(k).startswith(f'{self.nom}.') for k in p):
            return None
        ident = identite_defaut()
        if g('hostname'):
            # nom complet (conseillé par la propriété OVF) : le nom court, et le domaine s'il n'est pas donné à part
            ident['hostname'], _, ident['domaine'] = g('hostname').lower().partition('.')
        if g('timezone'):                                          # fichier de setup seulement
            ident['fuseau'] = g('timezone')
        if g('domain'):
            ident['domaine'] = g('domain').lower()
        if g('ntp'):
            ident['ntp'] = liste(g('ntp'))
        if g('ip'):
            ident['interfaces'][0].update(mode='statique', adresse=g('ip'))
            ident['passerelle'] = g('gateway')
        if g('dns'):
            ident['dns'] = liste(g('dns'))
        out = {'identite': ident, 'syslog': g('syslog'), 'langue': g('language') if g('language') in LANGUES else 'fr'}
        try:
            return self.valider(out)
        except ValueError:
            if strict:
                raise
        # valeur refusée : ce qui est valide est gardé, champ par champ (réseau en DHCP si l'adresse est refusée)
        base = self.defaut()
        for k in ('hostname', 'fuseau', 'domaine', 'ntp', 'dns'):
            try:
                base = self.valider({**base, 'identite': {**base['identite'], k: ident[k]}})
            except ValueError:
                m.journal(f'propriété {k} refusée : ignorée', 'user.warning')
        try:
            base = self.valider({**base, 'identite': {**base['identite'], 'interfaces': ident['interfaces'],
                                                      'passerelle': ident['passerelle']}})
        except ValueError:
            m.journal('adresse ou passerelle refusée : DHCP', 'user.warning')
        for k in ('syslog', 'langue'):
            try:
                base = self.valider({**base, k: out[k]})
            except ValueError:
                m.journal(f'propriété {k} refusée : ignorée', 'user.warning')
        return base

    def reels(self, signee: dict | None) -> dict:
        """Identité et syslog lus dans /etc, langue dans l'environnement donné au service (/run) : rien de ceci ne dépend
        du service, planté ou arrêté."""
        env = (m.lire_sans_lien(m.ENV_APP) or b'').decode('utf-8', 'replace')
        lg = re.search(rf'^{re.escape(m.N)}_LANGUE="(fr|en)"$', env, re.M)
        if not lg:
            raise ValueError(f'{m.ENV_APP} : langue en service illisible')
        return self.valider({'identite': identite_reelle((signee or {}).get('identite')), 'syslog': syslog_reel(),
                             'langue': lg[1]})

    def ecrire(self, d: dict) -> dict:
        i = d['identite']
        reseau = ecrire_identite(i)
        if d['syslog']:
            m.ecrire_sur(m.RSYSLOG_CONF, rsyslog_conf(d['syslog']))
        elif os.path.lexists(m.RSYSLOG_CONF):
            os.unlink(m.RSYSLOG_CONF)
        return {'hostname': i['hostname'], 'reseau_change': reseau, 'syslog': d['syslog'] or None,
                'interfaces': [f'{x["carte"]}{"." + str(x["vlan"]) if x["vlan"] else ""} {x["mode"]}'
                               for x in i['interfaces']]}

    def appliquer(self, d: dict) -> dict:
        """À chaud : /etc, réseau, NTP, syslog, environnement du service (relancé seulement s'il change)."""
        rep = self.ecrire(d)
        m.ecrire_json(m.SYSTEME, d)
        essai = os.environ.get('SOCLE_APPLI_ACTIF') == '1'
        echecs = [] if essai else activer_identite(d['identite'], rep['reseau_change'])
        m.adresse_noter(d, 0 if essai else 20)
        if m.ecrire_services(d) and not essai:
            # sans attendre : le service rend d'abord la réponse à la personne qui a fait le changement
            echecs += _reussi(m.SERVICE, ['systemctl', 'try-restart', '--no-block', m.SERVICE])
            rep['service'] = 'relancé'
        if not essai:
            m.banniere()
        if echecs:
            raise RuntimeError('réglages écrits, pas tous en service : ' + ' ; '.join(echecs))
        return rep
