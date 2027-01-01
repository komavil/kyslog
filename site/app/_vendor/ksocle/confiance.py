# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès de confiance : à qui le moteur root d'une appliance obéit, même si le service de l'appli est compromis.

Le service écrit la base et demande au moteur root de sceller les accès (ksocle.sceau). S'il est compromis, il peut donc y
ajouter un administrateur : cet accès ouvre l'interface, qu'il tient déjà, mais ne doit pas confirmer une action du système
(changer d'image, accès système, réinstallation). Root garde pour cela sa propre liste, dans un sceau à part que le service ne lit ni
n'écrit, et qu'une version d'avant laisse en place :

- `comptes` : empreinte du mot de passe de chaque administrateur local approuvé ; `connexions` : empreinte des réglages OIDC / AD ;
- `ouvert` : aucun premier administrateur reçu (machine neuve), ou `reset-admin` à la console ; seule root le remet à vrai ;
- `en_attente` : administrateurs scellés sans preuve, montrés dans une alerte.

Un administrateur nouveau, ou dont le mot de passe change, n'est approuvé que si le changement porte une preuve : le nom et le mot de
passe d'un administrateur DÉJÀ approuvé, vérifiés ici contre l'ANCIENNE copie. Un code à usage unique n'est pas une preuve : le
service lit la clé qui le calcule. Sans preuve, le changement est gardé (personne n'est enfermé dehors) et signalé ; un
administrateur approuvé, ou la console (`approuver`), l'approuve plus tard.

Une session OIDC n'est attestée que par le service : elle ne prouve rien ici. Reste possible à un service compromis : se servir du mot
de passe d'un administrateur qui le saisit pendant ce temps, prendre la place du premier administrateur d'une machine neuve, être déjà
là avant la version qui tient cette liste (docs/integration.md). Bibliothèque standard seulement.
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import re
import threading
import time

from . import sceau

SCEAU = 'confiance'
CHAMPS = {'hash', 'role', 'totp_secret', 'totp_etat', 'cree', 'origine'}      # un compte au format du socle
PREUVES_MAX = 20
REGLAGE_LIGNES, REGLAGE_LARGEUR = 60, 400        # une page de console, relue par une personne
ECHECS_MAX, ECHECS_S = 10, 300
ALERTE = 'acces-non-approuve'
ANNULE = 'reset-admin lancé à la console pendant ce changement'
FREIN = 'trop d\'essais de mot de passe auprès de la machine'
ALERTE_REPRIS = 'acces-approuves'
LEVEE = ('ok', 'Administrateurs approuvés vérifiés.', 'Approved administrators checked.')
SCRYPT = (15, 8, 3)            # log2(N), r, p : un des réglages de l'OWASP (Password Storage Cheat Sheet), 32 Mio par calcul
_echecs: list[float] = []
_verrou = threading.Lock()
_ecriture = threading.RLock()
_profondeur = 0


def verifier_mdp(mdp: str, stocke: str) -> bool:
    try:
        _, n, r, p, sel, h = stocke.split('$')
        if not (0 < int(n) <= 17 and 0 < int(r) <= 16 and 0 < int(p) <= 4):      # empreinte fournie par le service : calcul borné
            return False
        calc = hashlib.scrypt(mdp.encode(), salt=base64.b64decode(sel), n=2 ** int(n), r=int(r), p=int(p),
                              maxmem=64 << 20, dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(h))
    except (ValueError, TypeError, AttributeError, OverflowError, MemoryError):
        return False


def _empreinte(*v) -> str:
    return hashlib.sha256(sceau.canon(list(v))).hexdigest()


def _admins(acces: dict) -> dict[str, str]:
    """{compte: empreinte} des administrateurs locaux d'une copie."""
    return {u: _empreinte('compte', v.get('hash')) for u, v in (acces.get('comptes') or {}).items()
            if isinstance(v, dict) and v.get('role') == 'admin' and isinstance(v.get('hash'), str)}


def _connexions(acces: dict) -> dict[str, str]:
    out = {}
    for k, v in (acces.get('connexions') or {}).items():
        try:
            v = json.loads(v['valeur'])          # le même réglage, écrit autrement
        except (ValueError, TypeError, KeyError):
            pass
        out[k] = _empreinte('connexion', k, v)
    return out


def _active(acces: dict) -> bool:
    for v in (acces.get('connexions') or {}).values():
        try:
            if json.loads(v['valeur']).get('actif'):
                return True
        except (ValueError, TypeError, KeyError, AttributeError):
            continue
    return False


@contextlib.contextmanager
def verrou(socle):
    """Une seule écriture à la fois, moteur root et commandes de la console compris."""
    global _profondeur
    with _ecriture:
        run = getattr(socle, 'RUN', None)
        fd = None
        if not _profondeur and isinstance(run, str) and os.path.isdir(run):      # déjà pris par ce geste : pas deux fois
            fd = os.open(os.path.join(run, 'confiance.lock'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        _profondeur += 1
        try:
            if fd is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            _profondeur -= 1
            if fd is not None:
                os.close(fd)


def lire(socle) -> dict | None:
    """Liste gardée par root ; None : cette machine n'en a pas encore."""
    b = socle.sceau_lire(SCEAU)
    if b is None:
        return None
    try:
        c = json.loads(b.decode('utf-8', 'surrogatepass'))
        if not isinstance(c['comptes'], dict) or not isinstance(c['connexions'], dict):
            raise ValueError('format')
    except (ValueError, UnicodeError, TypeError, KeyError):
        c = {'comptes': {}, 'connexions': {}}        # abîmée : rien d'approuvé, la console débloque
    return {'comptes': dict(c['comptes']), 'connexions': dict(c['connexions']), 'ouvert': c.get('ouvert') is True,
            'en_attente': [str(x) for x in c.get('en_attente') or []], 'signales': [str(x) for x in c.get('signales') or []],
            'gestes': c['gestes'] if type(c.get('gestes')) is int else 0}


def _gestes(socle) -> int:
    return (lire(socle) or {}).get('gestes', 0)


def _ecrire(socle, c: dict, secours: bool = False) -> None:
    b = sceau.canon(c)
    if socle.sceau_lire(SCEAU) != b:
        socle.sceller(SCEAU, b, secours=secours)


def _acces(b: bytes | None) -> dict:
    try:
        return sceau.lire_document(b) if b else {}
    except (ValueError, UnicodeError):
        return {}


def initiale(ancien: bytes | None, acces: dict, convertir=None) -> dict:
    """Première liste d'une machine : les accès de la copie déjà gardée (`convertir` : au format d'une version d'avant) ; sinon ceux
    que cette version scelle pour la première fois (machine neuve)."""
    a = _acces(ancien)
    if a and convertir is not None:
        a = _acces(convertir(ancien))
    comptes = a.get('comptes')
    if comptes and all(isinstance(v, dict) and set(v) == CHAMPS for v in comptes.values()):
        acces = a
    c = {'comptes': _admins(acces), 'connexions': _connexions(acces), 'ouvert': False, 'en_attente': [], 'signales': [], 'gestes': 0}
    c['ouvert'] = not c['comptes'] and not _active(acces)
    return c


def compte_approuve(socle, utilisateur: str, convertir=None) -> dict | None:
    """Compte administrateur approuvé, tel que la copie des accès le garde."""
    b = sceau.DepotSocle(socle).lire()[1]
    if b and convertir is not None:
        b = convertir(b)
    c, acces = lire(socle) or initiale(b, {}), _acces(b)
    e = _admins(acces).get(utilisateur)
    return acces['comptes'][utilisateur] if e is not None and c['comptes'].get(utilisateur) == e else None


def connexion_approuvee(socle, cle: str, valeur: dict) -> bool:
    """Réglage AD (`valeur` : la ligne lue dans la base) approuvé et scellé. Pour une appli dont le moteur root l'accepte."""
    b = sceau.DepotSocle(socle).lire()[1]
    c = lire(socle) or initiale(b, {})
    e = _connexions({'connexions': {cle: valeur}})[cle]
    return c['connexions'].get(cle) == e and _connexions(_acces(b)).get(cle) == e


class _Frein(Exception):
    pass


@contextlib.contextmanager
def _essai():
    """Essai compté avant le calcul, rendu si `reussi[0]` est posé : des demandes lancées ensemble sont toutes comptées."""
    with _verrou:
        t = time.time()
        _echecs[:] = [x for x in _echecs if t - ECHECS_S < x <= t]
        if len(_echecs) >= ECHECS_MAX:
            raise _Frein
        _echecs.append(t)
    reussi = [False]
    try:
        yield reussi
    except BaseException:                # annuaire injoignable… : rien n'a été vérifié, rien n'est compté
        reussi[0] = True
        raise
    finally:
        if reussi[0]:
            with _verrou, contextlib.suppress(ValueError):
                _echecs.remove(t)


def verifier(socle, utilisateur, secret, convertir=None) -> dict | None:
    """Moteur root, confirmation d'une action du système : le compte (valeurs gardées par root) si c'est un administrateur approuvé et
    que `secret` est son mot de passe ; None sinon, partition de configuration absente comprise (rien n'y est vérifiable : la console
    reste ouverte)."""
    try:
        return _verifier(socle, utilisateur, secret, convertir)
    except _Frein:
        return None


def _verifier(socle, utilisateur, secret, convertir) -> dict | None:
    if not isinstance(utilisateur, str) or not isinstance(secret, str) or not 0 < len(secret) <= 1024:
        return None
    with _essai() as reussi:
        c = compte_approuve(socle, utilisateur, convertir)
        reussi[0] = c is not None and verifier_mdp(secret, c['hash'])
        return c if reussi[0] else None


def _preuves(preuves) -> list[dict]:
    return [p for p in (preuves[:PREUVES_MAX] if isinstance(preuves, list) else ())
            if isinstance(p, dict) and isinstance(p.get('cible'), str)]


def _preuves_autres(preuves, autre) -> dict[bytes, bool]:
    """Preuves d'une session AD : demandées à l'annuaire avant de prendre le verrou (un annuaire lent ne fait pas attendre
    `reset-admin`) et comptées par le même frein que les mots de passe locaux."""
    vues: dict[bytes, bool] = {}
    for p in _preuves(preuves) if autre is not None else ():
        q = {k: v for k, v in p.items() if k != 'cible'}
        cle = sceau.canon(q)
        if q.get('source', 'local') == 'local' or cle in vues:
            continue
        try:
            with _essai() as reussi:
                vues[cle] = reussi[0] = autre(q) is True
        except _Frein:
            raise RuntimeError(FREIN) from None
    return vues


def _cibles(socle, preuves, vues: dict[bytes, bool], convertir) -> dict[str, str]:
    """{accès (« comptes x », « connexions ad », « * ») approuvé par une preuve valable: qui l'a donnée}. `vues` : preuves AD déjà
    vérifiées."""
    out: dict[str, str] = {}
    vues = dict(vues)
    for p in _preuves(preuves):
        q = {k: v for k, v in p.items() if k != 'cible'}
        cle = sceau.canon(q)
        if cle not in vues:
            try:
                vues[cle] = q.get('source', 'local') == 'local' and \
                    _verifier(socle, q.get('utilisateur'), q.get('secret'), convertir) is not None
            except _Frein:               # preuve peut-être bonne : changement annulé, plutôt qu'un administrateur désapprouvé
                raise RuntimeError(FREIN) from None
        if vues[cle]:
            out[p['cible']] = f"{q.get('source', 'local')} {q.get('utilisateur')}"
    return out


def sceller(socle, nouveau: bytes, preuves=None, autre=None, alerter=None, convertir=None, secours: bool = False) -> list[str]:
    """Copie des accès envoyée par le service, écrite par root, puis la liste, que root décide. Rend les accès à approuver.
    `autre(preuve)` : preuve d'une session AD, dont le moteur root de l'appli vérifie lui-même le mot de passe auprès de l'annuaire
    approuvé (jamais une session OIDC : elle n'est attestée que par le service). Coupure entre les deux écritures : au pire un accès
    reste à approuver."""
    acces = sceau.lire_document(nouveau)
    gestes = _gestes(socle)
    vues, ok = _preuves_autres(preuves, autre), {}
    with verrou(socle):
        if _gestes(socle) != gestes:         # copie d'avant le reset-admin : elle remettrait les administrateurs qu'il a retirés
            raise RuntimeError(ANNULE)
        depot = sceau.DepotSocle(socle, secours=secours)
        partition, ancien = depot.lire()
        if not partition:
            depot.sceller(nouveau)
            return []
        avant = lire(socle)
        c = dict(avant) if avant else initiale(ancien, acces, convertir)
        admins, connexions = _admins(acces), _connexions(acces)
        repris = avant is None or c['ouvert']
        if c['ouvert']:
            c['comptes'], c['connexions'] = dict(admins), dict(connexions)
            c['ouvert'] = not admins and (avant is not None or not _active(acces))     # reset-admin : jusqu'au premier administrateur
        else:
            a_prouver = [u for u, e in admins.items() if c['comptes'].get(u) != e] + \
                        [k for k, e in connexions.items() if c['connexions'].get(k) != e]
            ok = _cibles(socle, preuves, vues, convertir) if a_prouver and preuves else {}
            for genre, lus in (('comptes', admins), ('connexions', connexions)):
                # retiré, rétrogradé ou changé sans preuve : confiance perdue, même si l'ancienne valeur revient ensuite
                c[genre] = {k: e for k, e in lus.items() if '*' in ok or f'{genre} {k}' in ok or c[genre].get(k) == e}
        c['en_attente'] = sorted(u for u, e in admins.items() if c['comptes'].get(u) != e)
        if autre is not None:            # le moteur accepte une session AD : son réglage compte aussi
            c['en_attente'] += [f'connexions {k}' for k, e in connexions.items() if k == 'ad' and c['connexions'].get(k) != e]
        # approuvés par le mot de passe d'un AUTRE administrateur : nommés tant qu'ils le restent, au cas où un service compromis
        # s'en serait servi (une alerte par code : la suivante ne doit pas cacher les précédents)
        neufs = [] if repris else [u for u, e in c['comptes'].items() if avant['comptes'].get(u) != e
                                   and (ok.get('*') or ok.get(f'comptes {u}')) != f'local {u}']
        if not repris and autre is not None and 'ad' in c['connexions'] and avant['connexions'].get('ad') != c['connexions']['ad']:
            neufs.append('connexions ad')
        # signalé tant qu'il est approuvé : son mot de passe changé ensuite, ce que peut faire le service, ne lève pas l'alerte
        tenus = set(c['comptes']) | {f'connexions {k}' for k in c['connexions']}
        if repris and len(c['comptes']) > 1:
            neufs = list(c['comptes'])
        c['signales'] = sorted({x for x in c['signales'] if x in tenus} | set(neufs))
        depot.sceller(nouveau)
        _ecrire(socle, c, secours)
    for g in ('comptes', 'connexions'):          # journal de root : la trace que le service ne peut pas effacer
        for k, e in c[g].items():
            if (avant or {}).get(g, {}).get(k) != e:
                print(f'accès approuvé pour les actions du système : {g} {k[:80]}', flush=True)
    if alerter is not None:
        if neufs:
            alerter(ALERTE_REPRIS, 'warning', *message(c['signales'], 'repris' if repris else 'nouveaux'))
        elif (avant or {}).get('signales') and not c['signales']:            # plus aucun n'est approuvé
            alerter(ALERTE_REPRIS, *LEVEE)
        if c['en_attente'] != (avant or {}).get('en_attente', []):
            signaler_attente(c['en_attente'], alerter)
    return c['en_attente']


def signaler_attente(attente: list[str], alerter) -> None:
    alerter(ALERTE, *(('warning', *message(attente)) if attente else ('ok', 'Administrateurs approuvés.', 'Administrators approved.')))


def vus(socle, alerter) -> None:
    """Liste des approuvés montrée à la console : l'alerte qui les nomme est levée. Jamais depuis l'interface, que tient le service."""
    with verrou(socle):
        c = lire(socle)
        if c is not None and c['signales']:
            c['signales'] = []
            _ecrire(socle, c)
    alerter(ALERTE_REPRIS, *LEVEE)


def reinitialiser(socle) -> None:
    """`reset-admin` à la console, root : la machine attend de nouveau son premier administrateur."""
    with verrou(socle):
        c = lire(socle) or {'connexions': _connexions(_acces(sceau.DepotSocle(socle).lire()[1]))}
        _ecrire(socle, {'comptes': {}, 'connexions': c['connexions'], 'ouvert': True, 'en_attente': [],
                         'signales': [], 'gestes': c.get('gestes', 0) + 1}, secours=True)


def reglage_ad(socle) -> tuple[list[tuple[str, str]], str] | None:
    """Réglage Active Directory gardé, à montrer EN ENTIER avant de l'approuver, et son empreinte. Écrit par le service : une ligne par
    valeur, caractères imprimables seulement, un secret jamais. None : aucun, ou illisible ; ValueError : trop long pour être montré,
    donc pas approuvable."""
    ad = (_acces(sceau.DepotSocle(socle).lire()[1]).get('connexions') or {}).get('ad')
    try:
        v = json.loads(ad['valeur'])
        items = sorted(v.items())
    except (ValueError, TypeError, KeyError, AttributeError):
        return None
    lignes = []
    for k, x in items:
        if x and re.search('mdp|passe|passw|secret', k, re.I):
            x = '***'
        elif k == 'ca_pem' and isinstance(x, str) and x:
            k, x = 'ca_pem (SHA-256)', hashlib.sha256(x.encode('utf-8', 'surrogatepass')).hexdigest()
        lignes += [(k, y if isinstance(y, str) else json.dumps(y, ensure_ascii=False)) for y in (x if isinstance(x, list) and x else [x])]
    if len(lignes) > REGLAGE_LIGNES or any(len(k) + len(x) > REGLAGE_LARGEUR for k, x in lignes):
        raise ValueError('réglage trop long')
    return [tuple(''.join(c if c.isprintable() else '?' for c in t) for t in x) for x in lignes], _connexions({'connexions': {'ad': ad}})['ad']


def approuver(socle, cle: str, secret: str | None = None, genre: str = 'comptes', empreinte: str | None = None) -> bool:
    """Console, root : approuve un administrateur que la machine garde sans preuve ; `secret` : SON mot de passe, sinon celui qu'un
    service compromis aurait mis à la place serait approuvé. `genre` « connexions » : le réglage « ad », seulement s'il est encore celui
    que l'administrateur a vu (`empreinte`, rendue par reglage_ad). Faux : pas d'accès gardé de ce nom, mauvais mot de passe, ou réglage
    changé."""
    with verrou(socle):
        partition, b = sceau.DepotSocle(socle).lire()
        acces = _acces(b)
        e = (_admins if genre == 'comptes' else _connexions)(acces).get(cle)
        if not partition or e is None or (e != empreinte if genre != 'comptes' else
                                          not verifier_mdp(secret or '', acces['comptes'][cle]['hash'])):
            return False
        c = lire(socle) or initiale(b, acces)
        c[genre][cle] = e
        c['ouvert'] = c['ouvert'] and genre != 'comptes'
        c['en_attente'] = [x for x in c['en_attente'] if x != (cle if genre == 'comptes' else f'{genre} {cle}')]
        _ecrire(socle, c)
        return True


def liste(socle) -> list[tuple[str, bool]]:
    """[(administrateur, approuvé)] gardés par root."""
    b = sceau.DepotSocle(socle).lire()[1]
    return [(u, compte_approuve(socle, u) is not None) for u in sorted(_admins(_acces(b)))]


def message(noms: list[str], cas: str = 'attente') -> tuple[str, str]:
    n = ', '.join(x[:80].replace('connexions ad', 'Active Directory') for x in noms[:20])
    if cas == 'repris':
        return (f'Administrateurs qui peuvent confirmer une action du système sur cette machine : {n}. Vérifier qu\'ils sont tous '
                'attendus, et supprimer les autres ; la commande « approuver » à la console les montre et lève cette alerte.',
                f'Administrators who can confirm a system action on this machine: {n}. Check that all of them are expected, and '
                'delete the others; the "approuver" command on the console lists them and clears this alert.')
    if cas == 'nouveaux':
        return (f'Approuvé pour les actions du système avec le mot de passe d\'un administrateur : {n}. Si ce n\'est pas vous, supprimer '
                'cet accès et lancer « reset-admin » à la console ; si c\'est vous, « approuver » à la console lève cette alerte.',
                f'Approved for system actions with an administrator\'s password: {n}. If this was not you, delete this access and run '
                '"reset-admin" on the console; if it was, "approuver" on the console clears this alert.')
    return (f'Accès administrateur ajouté ou changé sans la preuve d\'un administrateur déjà approuvé : {n}. Il ouvre l\'interface mais '
            'ne peut pas confirmer une action du système. L\'approuver dans Accès & sécurité, ou à la console ; le supprimer si ce '
            'n\'est pas vous.',
            f'Administrator access added or changed without proof from an already approved administrator: {n}. It can sign in but '
            'cannot confirm a system action. Approve it in Access & security or on the console; delete it if this was not you.')
