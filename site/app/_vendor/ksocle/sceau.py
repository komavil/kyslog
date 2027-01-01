# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès scellés : comptes, jetons d'API et réglages de connexion d'une appliance, protégés contre une écriture du disque
de données machine éteinte (constat T-13).

La base de l'appli est sur le disque de données. Qui l'écrit machine éteinte (disque rattaché à une autre VM, copie
modifiée) pouvait choisir le mot de passe d'un administrateur, ajouter un compte, un jeton, ou régler une connexion
d'entreprise à lui. L'appli garde donc une copie complète de ces accès dans le « sceau », sur la partition de
configuration du disque système (socle : `sceller`, `sceau_lire`, nom `acces`). Cette copie fait foi :

- au démarrage (`Garde.demarrer`) : accès modifié ou retiré = remis ; accès ajouté = retiré ; une alerte dit lesquels ;
- après chaque changement fait dans l'appli (`Intercepteur`, `Garde.valider`) : la copie est réécrite AVANT la réponse ;
  si elle ne peut pas l'être, le changement est abandonné et la requête échoue (503) ;
- à chaque connexion (`Garde.conforme`) : l'accès lu dans la base est comparé à la copie ;
- sans copie (première version qui scelle, disque système neuf) : les accès en place sont adoptés et signalés.

Copie complète et non signature (HMAC) des lignes : une signature garderait valable une ancienne base remise à la place
de la nouvelle, et ne permettrait pas de remettre l'accès d'un administrateur effacé. Hors d'une appliance (conteneur,
paquet) la garde est inactive : rien ne change.

Champs d'un genre changés = nouveau nom de genre (« comptes.2 ») : un genre absent de la copie est adopté, une version
plus ancienne ne remet donc jamais des valeurs qu'elle ne comprend pas. Bibliothèque standard seulement.
"""
from __future__ import annotations

import contextlib
import json
import os
import secrets
import shutil
import sqlite3
import threading
import time
from typing import Callable, Iterable

NOM = 'acces'
FORMAT = 1
TAILLE_MAX = 1 << 20                     # même borne que le socle (SCEAU_MAX)
LIGNE_MAX = 6 * TAILLE_MAX + 4096        # la même copie dans une ligne JSON du moteur root (échappements \uXXXX compris)
REESSAI_S = 5
PATIENCE_S = 3.0                         # console : temps laissé au service pour sceller le changement qu'il vient d'écrire
MESSAGES = {
    'attente': ('Connexions suspendues : la copie des accès gardée par la machine n\'a pas pu être vérifiée. Nouvel essai '
                'automatique ; si le message reste, redémarrer la machine.',
                'Sign-in suspended: the copy of the access settings kept by the machine could not be checked. Retrying '
                'automatically; if this message stays, restart the machine.'),
    'abandon': ('Changement annulé : la machine n\'a pas pu enregistrer sa copie des accès (partition de configuration). '
                'Rien n\'a été modifié.',
                'Change cancelled: the machine could not save its copy of the access settings (configuration partition). '
                'Nothing was changed.'),
    'frein': ('Changement annulé : trop d\'essais de mot de passe. Réessayer dans 5 minutes.',
              'Change cancelled: too many password attempts. Try again in 5 minutes.'),
    'retabli': ('Accès modifiés sur le disque de données hors de l\'application (ou coupure pendant un changement) : '
                'les accès gardés par la machine ont été remis. {detail}. Changer les mots de passe si ce n\'est pas vous.',
                'Access settings changed on the data disk outside the application (or power loss during a change): the '
                'ones kept by the machine were restored. {detail}. Change the passwords if this was not you.'),
    'adopte': ('Accès repris du disque de données : {detail}. À vérifier : la machine n\'en avait pas encore de copie.',
               'Access settings taken from the data disk: {detail}. Please check them: the machine had no copy yet.'),
    'refuse': ('Connexion refusée : « {detail} » a été modifié hors de l\'application. Redémarrer la machine remet l\'accès '
               'gardé ; « reset-admin » à la console en crée un nouveau.',
               'Sign-in refused: "{detail}" was changed outside the application. Restarting the machine restores the '
               'saved access; "reset-admin" on the console creates a new one.'),
    'sans_partition': ('Partition de configuration absente : les accès ne sont pas protégés contre une modification du '
                       'disque de données, et un accès changé maintenant sera annulé quand elle reviendra. Redémarrer la '
                       'machine ; si le message reste, vérifier le disque système.',
                       'Configuration partition missing: access settings are not protected against a change of the data '
                       'disk, and access changed now will be cancelled when it is back. Restart the machine; if this '
                       'message stays, check the system disk.'),
}
TITRES = {'acces-modifies': ('Accès modifiés hors de l\'interface : remis', 'Access settings changed outside the interface: restored'),
          'acces-adoptes': ('Accès repris du disque de données : à vérifier', 'Access settings taken from the data disk: please check'),
          'acces-refuse': ('Connexion refusée : accès modifié hors de l\'interface', 'Sign-in refused: access changed outside the interface'),
          'acces-sans-copie': ('Accès non protégés : partition de configuration absente',
                               'Access settings not protected: configuration partition missing'),
          'acces-non-approuve': ('Administrateur à approuver', 'Administrator to approve'),
          'acces-approuves': ('Administrateurs approuvés : à vérifier', 'Approved administrators: please check')}
ACTIONS_MOTEUR = ('acces_lire', 'acces_sceller', 'acces_alerter')
GESTES = {'modifies': ('remis', 'restored'), 'retires': ('remis (effacé)', 'restored (deleted)'),
          'ajoutes': ('retiré (ajouté)', 'removed (added)')}


class SceauErreur(Exception):
    """Copie illisible ou impossible à écrire. `cle` : MESSAGES."""

    def __init__(self, cle: str, cause: str = ''):
        super().__init__(MESSAGES[cle][0] + (f' ({cause})' if cause else ''))
        self.cle = cle

    def message(self, langue: str = 'fr') -> str:
        return MESSAGES[self.cle][langue == 'en']


def _json(o):
    if isinstance(o, (bytes, bytearray, memoryview)):
        return {'octets': bytes(o).hex()}
    raise TypeError(type(o).__name__)


def canon(v) -> bytes:
    return json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(',', ':'), default=_json).encode(
        'utf-8', 'surrogatepass')


def lire_document(b: bytes) -> dict[str, dict]:
    """Accès d'une copie ; ValueError si ce n'en est pas une. À appeler aussi par le moteur root avant de sceller ce que
    le service lui envoie."""
    if not 0 < len(b) <= TAILLE_MAX:
        raise ValueError('taille')
    d = json.loads(b.decode('utf-8', 'surrogatepass'))
    acces = d.get('acces') if isinstance(d, dict) else None
    if not isinstance(acces, dict) or d.get('format') != FORMAT or not all(isinstance(v, dict) for v in acces.values()):
        raise ValueError('format')
    return acces


def document(acces: dict[str, dict]) -> bytes:
    b = canon({'format': FORMAT, 'acces': acces})
    if len(b) > TAILLE_MAX:
        raise ValueError('taille')
    return b


# ============================================================================================== dépôts (où est la copie)
class DepotSocle:
    """Copie lue et écrite par root avec le module du socle. `secours` : si la partition de configuration n'est pas
    inscriptible, la copie vaut jusqu'à l'arrêt (reset-admin à la console doit toujours ouvrir l'accès). `nom` : un autre
    sceau que les accès, connu du socle (SCEAUX_APPLI ; « cluster » : clé et membres d'un cluster)."""

    def __init__(self, socle, secours: bool = False, nom: str = NOM):
        self.s, self.secours, self.nom = socle, secours, nom

    def lire(self) -> tuple[bool, bytes | None]:
        """(partition de configuration présente, copie)."""
        if not self.s.sceaux_possibles():
            return False, None
        return True, self.s.sceau_lire(self.nom)

    def sceller(self, b: bytes, preuves: list | None = None):
        """`preuves` : restauration appliquée par root lui-même, les administrateurs qu'elle porte sont approuvés avec elle
        (ksocle.confiance) ; sans preuve, la liste des approuvés ne change pas."""
        if preuves and self.nom == NOM:
            from . import confiance
            return {'en_attente': confiance.sceller(self.s, b, preuves, secours=self.secours)}
        self.s.sceller(self.nom, b, secours=self.secours)


class DepotMoteur:
    """Copie demandée au moteur root de l'appli : `appeler(operation, **arguments)`, opérations `acces_lire` et
    `acces_sceller` servies par `operation_root`."""

    def __init__(self, appeler: Callable):
        self.appeler, self.en_attente = appeler, []

    def lire(self):
        r = self.appeler('acces_lire')
        if not isinstance(r, dict) or not isinstance(r.get('partition'), bool):
            raise ValueError('réponse du moteur')
        self.en_attente = list(r.get('en_attente') or [])
        t = r.get('copie')
        return r['partition'], t.encode('utf-8', 'surrogatepass') if isinstance(t, str) else None

    def sceller(self, b: bytes, preuves: list | None = None):
        return self.appeler('acces_sceller', copie=b.decode('utf-8', 'surrogatepass'),
                            **({'preuves': preuves} if preuves else {}))


def operation_root(socle, operation: str, copie=None, preuves=None, autre=None, alerter=None, confiance: bool = False,
                   convertir=None) -> dict:
    """Côté moteur root : `acces_lire` et `acces_sceller`. Le contenu reçu est contrôlé avant d'être écrit ; ce qu'il change aux
    administrateurs n'est approuvé que sur preuve (ksocle.confiance) si l'appli confirme ses actions root avec ses comptes
    (`confiance`)."""
    d = DepotSocle(socle)
    if operation == 'acces_lire':
        partition, b = d.lire()
        r = {'partition': partition, 'copie': b.decode('utf-8', 'surrogatepass') if b is not None else None}
        if confiance:
            from . import confiance as _c
            r['en_attente'] = (_c.lire(socle) or {}).get('en_attente') or []
        return r
    if operation == 'acces_sceller':
        if not isinstance(copie, str):
            raise ValueError('copie des accès attendue')
        b = copie.encode('utf-8', 'surrogatepass')
        if not confiance:
            lire_document(b)
            d.sceller(b)
            return {'ok': True}
        from . import confiance as _c
        return {'ok': True, 'en_attente': _c.sceller(socle, b, preuves, autre, alerter, convertir)}
    raise ValueError('opération inconnue')


def operation_moteur(socle, alerter: Callable[[str, str, str, str], object], action: str, *, titres: dict | None = None,
                     confiance: bool = False, autre: Callable[[dict], bool] | None = None,
                     convertir: Callable[[bytes], bytes] | None = None, **a) -> dict:
    """Moteur root d'une appli : les trois actions d'ACTIONS_MOTEUR. `alerter(code, niveau, français, anglais)` garde une
    alerte ; codes connus seulement (TITRES, ou `titres` : ceux de l'appli compris), jamais « ok », ni celles de ksocle.confiance :
    le service ne lève pas une alerte par ici et ne réécrit pas ce que root a constaté. `confiance` : le moteur confirme ses actions avec les comptes de l'appli (ksocle.confiance.verifier) ;
    `autre(preuve)` : preuve d'une session AD, vérifiée par ce moteur ; `convertir` : copie d'une version d'avant."""
    if action != 'acces_alerter':
        return operation_root(socle, action, a.get('copie'), a.get('preuves'), autre, alerter, confiance, convertir)
    if a.get('code') not in (titres or TITRES) or a['code'] in ('acces-non-approuve', 'acces-approuves') or a.get('niveau') not in ('warning', 'danger') or \
            not all(isinstance(a.get(k), str) for k in ('fr', 'en')):
        raise ValueError('alerte inconnue')
    alerter(a['code'], a['niveau'], a['fr'][:1900], a['en'][:1900])
    return {'ok': True}


# ============================================================================================== garde
def geste_console(socle, copie: bytes, reinitialise: bool, convertir: Callable[[bytes], bytes] | None = None,
                  alerter: Callable[[str, str, str, str], object] | None = None) -> None:
    """Root, après `reset-admin` (`reinitialise`) ou `enroll-code --new` à la console. `copie` : accès lus dans la base, que
    le service n'a peut-être pas encore vérifiée. La copie gardée fait donc foi ; seul ce que le geste change est repris :
    administrateurs locaux retirés, nouveau code de premier accès (le compte initial déjà créé reste noté dans la copie : sinon il
    serait recréé depuis son fichier). Aucune copie, ou illisible : accès en place. `convertir` : copie au format d'une version
    d'avant (ksocle.admin.scelles.convertir_copie), pas encore remplacée par le service. `alerter` (applis à `confiance`) :
    lève l'alerte « à approuver » des administrateurs retirés."""
    from . import confiance
    with confiance.verrou(socle):            # une demande du service en cours n'annule pas ce geste
        depot = DepotSocle(socle, secours=True)
        lus, (_, gardes) = lire_document(copie), depot.lire()
        try:
            acces = lus
            if gardes:
                acces = lire_document(convertir(gardes) if convertir else gardes)
                enrolement = {k: v for k, v in acces.get('enrolement', {}).items() if k != 'code'}
                if 'code' in lus.get('enrolement', {}):
                    enrolement['code'] = lus['enrolement']['code']
                acces['enrolement'] = enrolement
        except (ValueError, UnicodeError):
            acces = lus
        if reinitialise:
            acces['comptes'] = {k: v for k, v in acces.get('comptes', {}).items() if v.get('role') != 'admin'}
        depot.sceller(document(acces))
        if reinitialise:
            confiance.reinitialiser(socle)
            if alerter is not None:
                confiance.signaler_attente([], alerter)
                alerter(confiance.ALERTE_REPRIS, *confiance.LEVEE)


class Garde:
    """`magasin.lire()` rend {genre: {clé: valeur}} (valeurs JSON) ; `magasin.remettre(genre, valeurs)` rend un genre
    exactement égal à `valeurs` ; `magasin.genres` les nomme. `alerter(code, niveau, français, anglais)` ne doit pas lever.
    `messages` remplace des entrées de MESSAGES (sceau qui ne porte pas des accès).
    `etat` : « attente » (avant `demarrer`, ou contrôle en échec : connexions refusées), « prete », « inactive »."""

    def __init__(self, magasin, depot, alerter: Callable[[str, str, str, str], None],
                 messages: dict[str, tuple[str, str]] | None = None):
        self.messages = {**MESSAGES, **(messages or {})}
        self.magasin, self.depot, self.alerter = magasin, depot, alerter
        self.etat = 'attente' if depot is not None else 'inactive'
        self.verrou = threading.RLock()
        self.abandons = 0
        self.erreur = ''
        self.rapport: dict = {}
        self._scelles: dict[str, dict] = {}
        self._preuves: dict[str, dict] = {}      # cible -> {fin, preuve, ecrit}
        self.en_attente: list[str] = []          # administrateurs que root n'a pas approuvés (ksocle.confiance)
        self._marque = False
        self._essai = 0.0

    # ------------------------------------------------------------------ démarrage
    def demarrer(self, patience: float = 0.0) -> dict:
        """Compare les accès de l'appli à la copie et remet celle-ci. SceauErreur : rien n'a pu être vérifié, les connexions
        restent refusées (jamais d'adoption sur une erreur). `patience` (console, service en marche) : un écart n'est jugé
        qu'après ce délai, le service est peut-être en train de sceller le changement qu'il vient d'écrire."""
        with self.verrou:
            if self.depot is None:
                self.rapport = {'etat': 'inactive'}
                return self.rapport
            self.etat, self._essai = 'attente', time.monotonic()
            try:
                partition, brut = self.depot.lire()
                self.en_attente = getattr(self.depot, 'en_attente', [])
                if not partition:
                    self.etat, self.rapport = 'inactive', {'etat': 'sans_partition'}
                    self._dire('acces-sans-copie', 'warning', 'sans_partition')
                    return self.rapport
                fin = time.monotonic() + patience
                while time.monotonic() < fin and self._ecart(brut):
                    time.sleep(0.05)
                    brut = self.depot.lire()[1]
                self._controler(brut)
            except Exception as e:
                self.erreur = f'{type(e).__name__}: {e}'
                raise SceauErreur('attente', self.erreur) from e
            self.etat, self.erreur, self._marque = 'prete', '', False
            return self.rapport

    def reessayer(self):
        """Contrôle en échec au démarrage (moteur root pas encore prêt) : repris au plus toutes les 5 s."""
        with self.verrou:
            if self.etat == 'attente' and time.monotonic() - self._essai >= REESSAI_S:
                try:
                    self.demarrer()
                except SceauErreur:
                    pass

    def _ecart(self, brut: bytes | None) -> bool:
        try:
            return brut is not None and canon(lire_document(brut)) != canon(self.magasin.lire())
        except (ValueError, UnicodeError):
            return False

    def _controler(self, brut: bytes | None):
        place = self.magasin.lire()
        try:
            foi = lire_document(brut) if brut is not None else {}
        except (ValueError, UnicodeError):
            foi = {}                     # la copie est sur le disque système : une écriture du disque de données ne mène pas ici
        ecarts: dict[str, list[str]] = {'modifies': [], 'retires': [], 'ajoutes': []}
        adoptes: list[str] = []
        for genre, valeurs in place.items():
            if genre not in foi:
                adoptes += [f'{genre} {c}' for c in valeurs]
                continue
            bon = foi[genre]
            m = [c for c in bon if c in valeurs and canon(bon[c]) != canon(valeurs[c])]
            r = [c for c in bon if c not in valeurs]
            a = [c for c in valeurs if c not in bon]
            for liste, cles in (('modifies', m), ('retires', r), ('ajoutes', a)):
                ecarts[liste] += [f'{genre} {c}' for c in cles]
            if m or r or a:
                self.magasin.remettre(genre, bon)
        final = self.magasin.lire()
        for genre, bon in foi.items():
            if genre in final and canon(final[genre]) != canon(bon):
                raise ValueError(f'accès non remis ({genre})')
        self._ecrire(final)
        touche = any(ecarts.values())
        self.rapport = {'etat': 'retabli' if touche else 'adopte' if adoptes else 'conforme', 'adoptes': adoptes, **ecarts}
        if touche:
            d = [', '.join(f'{c[:80]} : {GESTES[k][i]}' for k, v in ecarts.items() for c in v[:20]) for i in (0, 1)]
            self._dire('acces-modifies', 'danger', 'retabli', *d)
        if adoptes:
            self._dire('acces-adoptes', 'warning', 'adopte', ', '.join(c[:80] for c in adoptes[:20]))

    def _ecrire(self, acces: dict[str, dict]):
        b = document(acces)
        if canon(self._scelles) != canon(acces) or self.etat != 'prete':
            self._envoyer(b, acces)
        self._scelles = lire_document(b)

    def _envoyer(self, b: bytes, acces: dict[str, dict]):
        """Copie envoyée à root avec les preuves des accès qu'elle change."""
        t = time.monotonic()
        self._preuves = {c: v for c, v in self._preuves.items() if v['fin'] > t}

        def change(cible: str) -> bool:
            if cible == '*':
                return True
            genre, _, cle = cible.partition(' ')
            return canon(self._scelles.get(genre, {}).get(cle)) != canon(acces.get(genre, {}).get(cle))
        envoi = {c: v['preuve'] for c, v in self._preuves.items() if change(c)}
        r = self.depot.sceller(b, [{'cible': c, **p} for c, p in envoi.items()]) if envoi else self.depot.sceller(b)
        for c in envoi:
            self._preuves.pop(c, None)
        if isinstance(r, dict) and isinstance(r.get('en_attente'), list):
            self.en_attente = r['en_attente']

    @contextlib.contextmanager
    def prouver(self, cible: str, preuve: dict | None):
        """`with garde.prouver('comptes nom', preuve): écriture` : preuve d'un administrateur, transmise à root avec ce changement
        seulement (oubliée si l'écriture échoue ou une fois scellée, une minute au plus). « connexions ad » : un réglage ;
        « * » : tout ce que la copie change. Sans preuve, un administrateur est scellé mais pas approuvé."""
        if not preuve or self.etat == 'inactive':
            yield
            return
        p = {'fin': time.monotonic() + 60, 'preuve': preuve, 'ecrit': False}
        with self.verrou:
            self._preuves[cible] = p
        try:
            yield
        except BaseException:
            with self.verrou:
                if self._preuves.get(cible) is p:
                    del self._preuves[cible]
            raise
        p['ecrit'] = True

    def relire_attente(self) -> list[str]:
        """Administrateurs à approuver ; relus auprès de root s'il y en a : la console a pu les approuver entre-temps."""
        if self.en_attente and self.etat == 'prete':
            with self.verrou, contextlib.suppress(Exception):
                self.depot.lire()
                self.en_attente = list(getattr(self.depot, 'en_attente', []))
        return self.en_attente

    def approuver(self, cible: str, preuve: dict) -> bool:
        """Accès déjà scellé, approuvé maintenant par la preuve d'un administrateur."""
        with self.verrou:
            self.valider()
            r = self.depot.sceller(document(self._scelles), [{'cible': cible, **preuve}])
            self.en_attente = (r or {}).get('en_attente') or []
            return cible.removeprefix('comptes ') not in self.en_attente

    def _dire(self, code: str, niveau: str, cle: str, detail: str = '', detail_en: str | None = None):
        fr, en = self.messages[cle]
        try:
            self.alerter(code, niveau, fr.format(detail=detail), en.format(detail=detail if detail_en is None else detail_en))
        except Exception:
            pass

    # ------------------------------------------------------------------ en service
    def marquer(self):
        """L'appli vient d'écrire un accès : à sceller avant de répondre. À appeler APRÈS l'écriture (validée en base) :
        marqué avant, un scellement concurrent effacerait la marque sans voir le changement."""
        self._marque = True

    @property
    def marque(self) -> bool:
        return self._marque and self.etat != 'inactive'

    def valider(self, abandonner: bool = True):
        """Scelle les accès changés par l'appli. En échec : accès d'avant remis, SceauErreur(« abandon »)."""
        with self.verrou:
            if self.etat == 'inactive' or not self._marque:
                return
            if self.etat != 'prete':
                raise SceauErreur('attente', self.erreur)
            self._marque = False
            try:
                acces = self.magasin.lire()
                for _ in range(5):
                    self._ecrire(acces)
                    apres = self.magasin.lire()      # changé pendant le scellement par un autre processus (console) :
                    if canon(apres) == canon(acces):         # sa copie vient d'être remplacée par une lecture d'avant
                        break
                    acces = apres
                else:
                    raise RuntimeError('accès changés sans arrêt')
                self._preuves = {c: v for c, v in self._preuves.items() if not v['ecrit']}
            except Exception as e:
                if abandonner:
                    self.abandons += 1
                    self._relire()
                    for genre, valeurs in self.magasin.lire().items():
                        bon = self._scelles.get(genre, {})
                        if canon(valeurs) != canon(bon):
                            self.magasin.remettre(genre, bon)
                    self._marque = False
                from .confiance import FREIN
                raise SceauErreur('frein' if FREIN in str(e) else 'abandon', f'{type(e).__name__}: {e}') from e

    def annoncer(self, genre: str, cle: str, valeur=None):
        """Changement scellé juste AVANT que l'appli l'écrive (fichier remplacé d'un coup) : une coupure entre les deux
        est rattrapée au démarrage, vers la nouvelle valeur. None : retiré. SceauErreur : ne pas écrire."""
        with self.verrou:
            if self.etat == 'attente':
                self.demarrer()
            if self.etat == 'inactive':
                return
            self._relire()
            acces = {g: dict(v) for g, v in self._scelles.items()}
            acces.setdefault(genre, {})[cle] = valeur
            if valeur is None:
                del acces[genre][cle]
            try:
                self._ecrire(acces)
            except Exception as e:
                raise SceauErreur('abandon', f'{type(e).__name__}: {e}') from e

    def adopter(self, preuve: dict | None = None):
        """Accès en place scellés tels quels, sur ordre d'un administrateur (sauvegarde restaurée ; `preuve` : la sienne)."""
        with self.verrou:
            if self.depot is None or not self.depot.lire()[0]:
                self.etat = 'inactive'
                return
            self.etat = 'attente'
            with self.prouver('*', preuve):
                self._ecrire(self.magasin.lire())
            self.etat, self._marque = 'prete', False

    def vider(self):
        """Tous les accès effacés, puis scellés : dernier recours de reset-admin quand le contrôle est impossible."""
        with self.verrou:
            for genre in self.magasin.genres:
                self.magasin.remettre(genre, {})
            self.adopter()

    def _relire(self):
        """Copie relue : un autre processus (reset-admin à la console) l'a peut-être changée."""
        try:
            partition, brut = self.depot.lire()
            if partition and brut is not None:
                self._scelles = lire_document(brut)
        except Exception:
            pass

    def conforme(self, genre: str, cle: str, valeur=...) -> bool:
        """À chaque connexion. `valeur` : l'accès tel que l'appli vient de le lire (sinon relu dans le magasin)."""
        with self.verrou:
            if self.etat == 'inactive':
                return True
            if self.etat != 'prete':
                return False
            for essai in (0, 1):
                if self._marque:
                    try:
                        self.valider()
                    except SceauErreur:
                        return False
                v = self.magasin.lire().get(genre, {}).get(cle) if valeur is ... else valeur
                bon = self._scelles.get(genre, {}).get(cle)
                if canon(v) == canon(bon):
                    return True
                if not essai:
                    self._relire()
            self._dire('acces-refuse', 'danger', 'refuse', f'{genre} {cle}'[:120])
            return False


class Intercepteur:
    """Middleware ASGI, le plus à l'extérieur de l'appli : connexions refusées tant que les accès ne sont pas vérifiés ;
    accès changés scellés avant que la réponse parte. `libres` : chemins exacts (« / », page d'accueil) ou préfixes finis
    par « / » (« /static/ »), servis sans attendre la vérification."""

    def __init__(self, app, garde: Garde | Callable[[], Garde | None], libres: Iterable[str] = ()):
        self.app, self._garde, self.libres = app, garde, tuple(libres)

    async def __call__(self, scope, receive, send):
        g = self._garde if isinstance(self._garde, Garde) else self._garde()
        if g is None or g.etat == 'inactive' or scope['type'] not in ('http', 'websocket'):
            return await self.app(scope, receive, send)
        import asyncio
        if g.etat != 'prete':
            await asyncio.to_thread(g.reessayer)
        if g.etat not in ('prete', 'inactive') and not any(
                scope['path'] == p or (p != '/' and p.endswith('/') and scope['path'].startswith(p)) for p in self.libres):
            if scope['type'] == 'websocket':
                await receive()
                return await send({'type': 'websocket.close', 'code': 1013})
            return await self._refus(scope, send, 'attente')
        if scope['type'] == 'websocket':
            return await self.app(scope, receive, send)
        avant, coupe = g.abandons, False

        async def envoyer(m):
            nonlocal coupe
            if coupe:
                return
            if m['type'] == 'http.response.start':
                if g.marque:
                    try:
                        await asyncio.to_thread(g.valider)
                    except SceauErreur as e:
                        coupe = True
                        return await self._refus(scope, send, e.cle)
                if g.abandons != avant and scope['method'] not in ('GET', 'HEAD', 'OPTIONS'):
                    coupe = True         # un changement fait en même temps que celui-ci a été annulé : dans le doute, échec
                    return await self._refus(scope, send, 'abandon')
            await send(m)
        try:
            await self.app(scope, receive, envoyer)
        finally:
            if g.marque:                 # réponse partie avant l'écriture (tâche de fond), ou erreur : scellé quand même
                try:
                    await asyncio.to_thread(g.valider)
                except SceauErreur:
                    pass

    @staticmethod
    async def _refus(scope, send, cle):
        langue = next((v.decode('latin-1') for k, v in scope.get('headers') or () if k == b'accept-language'), '')
        b = json.dumps({'detail': MESSAGES[cle][langue.lower().startswith('en')], 'key': f'sceau.{cle}'},
                       ensure_ascii=False).encode()
        await send({'type': 'http.response.start', 'status': 503,
                    'headers': [(b'content-type', b'application/json; charset=utf-8'), (b'cache-control', b'no-store'),
                                (b'content-length', str(len(b)).encode()), (b'retry-after', b'5')]})
        await send({'type': 'http.response.body', 'body': b})


# ============================================================================================== magasin SQLite
class Table:
    """Accès rangés dans une table. `champs` : colonnes qui font l'accès (pas les dates de dernière connexion). `creation` :
    CREATE TABLE de l'appli. `retenir(clé)` : table partagée avec d'autres réglages, seules ces lignes sont des accès."""

    def __init__(self, table: str, cle: str, champs: Iterable[str], creation: str,
                 retenir: Callable[[str], bool] | None = None):
        self.table, self.cle, self.champs = table, cle, tuple(champs)
        self.creation, self.retenir = creation, retenir

    def _lignes(self, c) -> list[tuple]:
        cur = c.cursor()
        cur.row_factory = None
        return cur.execute(f'SELECT rowid, {self.cle}, {", ".join(self.champs)} FROM {self.table}').fetchall()

    def cle_primaire(self) -> list[str]:
        """Colonnes de la clé primaire de la table de l'appli (sans elle, ses écritures échoueraient)."""
        with contextlib.closing(sqlite3.connect(':memory:')) as m:
            m.execute(self.creation)
            return [r[1] for r in m.execute(f'PRAGMA table_xinfo({self.table})').fetchall() if r[5]]

    def _garde(self, k) -> bool:
        return self.retenir is None or self.retenir(k if isinstance(k, str) else str(k))

    def lire(self, c) -> dict:
        out: dict = {}
        for n, k, *v in self._lignes(c):
            if not self._garde(k):
                continue
            nom = k if isinstance(k, str) and k not in out else f'{str(k)[:60]} (ligne {n})'      # doublon, type inattendu
            out[nom] = dict(zip(self.champs, v))
        return out

    def remettre(self, c, valeurs: dict):
        vus = set()
        for n, k, *v in self._lignes(c):
            if not self._garde(k):
                continue
            if isinstance(k, str) and k not in vus and k in valeurs and \
                    canon(dict(zip(self.champs, v))) == canon(valeurs[k]):
                vus.add(k)
                continue
            c.execute(f'DELETE FROM {self.table} WHERE rowid=?', (n,))
        for k, v in valeurs.items():
            if k not in vus:
                c.execute(f'INSERT INTO {self.table}({self.cle}, {", ".join(self.champs)}) '
                          f'VALUES({", ".join("?" * (1 + len(self.champs)))})', (k, *(_valeur(v[x]) for x in self.champs)))
        if canon(self.lire(c)) != canon(valeurs):
            raise ValueError(f'table {self.table} : accès non remis')

    def refaire(self, c, valeurs: dict):
        """Table dont la définition a été changée : recréée, réglages qui ne sont pas des accès gardés."""
        try:
            autres = [] if self.retenir is None else [(k, *v) for _n, k, *v in self._lignes(c) if not self._garde(k)]
        except sqlite3.Error:
            autres = []
        c.execute(f'DROP TABLE IF EXISTS {self.table}')
        c.execute(self.creation)
        for ligne in autres:
            c.execute(f'INSERT OR IGNORE INTO {self.table}({self.cle}, {", ".join(self.champs)}) '
                      f'VALUES({", ".join("?" * len(ligne))})', ligne)
        self.remettre(c, valeurs)


def _valeur(v):
    return bytes.fromhex(v['octets']) if isinstance(v, dict) and set(v) == {'octets'} else v


class MagasinSQLite:
    """Genres rangés dans des tables, plus des fonctions propres à l'appli (`fichiers` : {genre: (lire, remettre)}).
    `transaction()` : gestionnaire de contexte qui rend la connexion, écritures validées à la sortie."""

    def __init__(self, transaction: Callable, tables: dict[str, Table], fichiers: dict[str, tuple] | None = None):
        self.transaction, self.tables, self.fichiers = transaction, tables, fichiers or {}

    @property
    def genres(self) -> list[str]:
        return [*self.tables, *self.fichiers]

    def lire(self) -> dict[str, dict]:
        out = {}
        if self.tables:
            with self.transaction() as c:
                out = {g: t.lire(c) for g, t in self.tables.items()}
        out.update({g: f[0]() for g, f in self.fichiers.items()})
        return out

    def remettre(self, genre: str, valeurs: dict):
        if genre in self.fichiers:
            return self.fichiers[genre][1](valeurs)
        t = self.tables[genre]
        with self.transaction() as c:
            c.execute('SAVEPOINT acces')
            try:
                t.remettre(c, valeurs)
            except (sqlite3.Error, ValueError):
                c.execute('ROLLBACK TO acces')
                t.refaire(c, valeurs)
            c.execute('RELEASE acces')


def fichiers_ordinaires(*chemins: str):
    """À appeler par root avant d'ouvrir une base (ou un fichier) du disque de données : un lien, un dossier ou un
    périphérique posé à sa place est retiré, la base est alors recréée et les accès reviennent de la copie."""
    for p in chemins:
        for f in (p, p + '-wal', p + '-shm', p + '-journal'):
            if os.path.isdir(f) and not os.path.islink(f):
                shutil.rmtree(f)
            elif os.path.islink(f) or (os.path.lexists(f) and not os.path.isfile(f)):
                os.unlink(f)


def assainir(c: sqlite3.Connection, tables: Iterable[Table]):
    """Base lue sur un disque qui a pu être écrit hors de l'appli, avant tout usage et avant la création du schéma :
    déclencheurs et vues retirés (l'appli recrée les siens), tables d'accès qui sont de vraies tables, index refaits.
    Voir https://www.sqlite.org/security.html, « Untrusted SQLite Database Files »."""
    cur = c.cursor()
    cur.row_factory = None
    c.execute('PRAGMA trusted_schema=OFF')
    c.execute('PRAGMA cell_size_check=ON')

    def q(n):
        return '"' + str(n).replace('"', '""') + '"'
    for genre, nom in cur.execute("SELECT type, name FROM sqlite_master WHERE type IN ('trigger', 'view')").fetchall():
        c.execute(f'DROP {genre.upper()} IF EXISTS {q(nom)}')
    for t in tables:
        sql = cur.execute("SELECT sql FROM sqlite_master WHERE type='table' AND lower(name)=lower(?)", (t.table,)).fetchone()
        if sql is None:
            continue
        for (nom,) in cur.execute("SELECT name FROM sqlite_master WHERE type='index' AND lower(tbl_name)=lower(?) AND sql IS "
                                  'NOT NULL', (t.table,)).fetchall():
            c.execute(f'DROP INDEX IF EXISTS {q(nom)}')
        colonnes = cur.execute(f'PRAGMA table_xinfo({q(t.table)})').fetchall()
        if not str(sql[0]).upper().startswith('CREATE TABLE') or any(r[6] for r in colonnes) or \
                [r[1] for r in colonnes if r[5]] != t.cle_primaire() or \
                'WITHOUT' in str(sql[0]).upper().rsplit(')', 1)[-1]:
            t.refaire(c, {})             # table virtuelle, colonne calculée, clé primaire retirée… : les accès reviennent de la copie
        else:
            c.execute(f'REINDEX {q(t.table)}')


# ============================================================================================== clé des sessions
def cle_volatile(chemin: str) -> str:
    """Clé de signature des sessions gardée en RAM (`/run/…`, dossier du service) : lue ou changée sur le disque de données,
    elle permettait de fabriquer une session. Un redémarrage de la machine demande donc une nouvelle connexion."""
    for _ in range(3):
        try:
            fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(fd) as f:
                k = f.read(4096).strip()
            if len(k) >= 32:
                return k
            os.unlink(chemin)
        except FileNotFoundError:
            pass
        k = secrets.token_urlsafe(48)
        tmp = f'{chemin}.{secrets.token_hex(4)}'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(k)
        try:
            os.link(tmp, chemin)         # deux processus en même temps : le premier gagne, l'autre relit
            return k
        except FileExistsError:
            continue
        finally:
            os.unlink(tmp)
    raise OSError('clé des sessions illisible')
