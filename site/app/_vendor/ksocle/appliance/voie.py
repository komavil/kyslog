# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mise en service d'une mise à jour sans vrai redémarrage : contrôle de l'appli avant et après la bascule (crochet
SOCLE_VOIE_PRETE du socle, <appli>-ctl socle-voie-prete ; règles du socle : bin/socle_voies.py). Les travaux de l'appli et
leur durée viennent de sa déclaration.

  verifier VOIE        0 = oui ; 75 = plus tard, un travail est en cours (rien n'est fait, pas même un redémarrage complet) ;
                       autre = pas cette voie, le socle essaie la suivante. N'arrête rien ; note
                       depuis quand la mise en service est refusée (alerte au bout d'un jour).
  avant VOIE           pose la pause (aucun nouveau travail ne démarre), attend la fin des travaux deux minutes au plus ;
                       sinon lève la pause et répond 75.
  apres VOIE RÉSULTAT  lève la pause dans tous les cas ; VOIE vaut aussi « nettoyage » : redémarrage accordé puis abandonné.

Un travail en cours est un fichier vide que le service pose dans <données>/travaux (ksocle.appliance.travaux) : root n'en lit que le nom
et la date. Au-delà de la durée prévue pour ce travail, il est dit bloqué et ne compte plus. Quoi qu'il arrive,
l'administrateur garde le redémarrage complet (page Système immuable, console, « socle redemarrer-complet ») : il n'appelle
pas ce crochet.

La pause est un fichier de /run, que seul root écrit ; il survit à un soft-reboot et expire seul au bout d'une heure : un
crochet « apres » jamais appelé n'arrête pas l'appli pour toujours.

Version à l'essai (redémarrage complet ou kexec : /run est vide, la pause d'avant a disparu) : un second fichier, essai.json,
suspend les seuls travaux du service jusqu'à la confirmation de la version ; posé avant le service (premier), levé par le moteur
(agent). Il ne ferme pas le moteur : un administrateur garde tous ses gestes."""
from __future__ import annotations

import contextlib
import itertools
import json
import os
import time

from . import COMMUNS, RESTAURATION
from . import moteur as m

VOIES = ('services', 'soft-reboot', 'kexec', 'complet')
PAUSE = os.path.join(m.RUN, 'pause.json')
PAUSE_MAX = 3600                      # secondes ; plus long que la bascule et son retour arrière réunis
ALERTE = f'{m.NOM}-maj-retenue'
RECENT = 60                           # secondes
ATTENTE = 120                         # fin des travaux attendue par « avant » (le socle laisse 600 s au crochet)
PAS = 1.0
PLUS_TARD = 75


def _horloge() -> float:
    return time.clock_gettime(time.CLOCK_BOOTTIME)      # ne saute pas avec l'heure, continue pendant un soft-reboot


def en_pause() -> dict | None:
    """Pause posée par « avant » et pas encore levée ni expirée."""
    d = m.lire_json_sans_lien(PAUSE)
    try:
        return d if d and _horloge() < float(d['fin']) else None
    except (KeyError, TypeError, ValueError):
        return None


def _copies() -> list[tuple[str, int]]:
    """Copie de la pause pour chaque autre compte du moteur (`appelants`), qui n'entre pas dans le dossier du service."""
    return [(os.path.join(m.run_appelant(u), 'pause.json'), u) for u in m.D.appelants]


def _ecrire(chemin: str, texte: str, gid: int) -> None:
    """Dossier root:<gid> 0750 comme chez le moteur (agent.ouvrir), qui peut ne pas avoir encore démarré : illisible pour le
    service, la pause ne compterait pas."""
    d = os.path.dirname(chemin)
    os.makedirs(d, mode=0o750, exist_ok=True)
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchown(fd, 0, gid)
        os.fchmod(fd, 0o750)
    finally:
        os.close(fd)
    m.ecrire_sur(chemin, texte, 0o640, gid)


def _prevenir(voie: str, duree: float) -> None:
    """`pause` de la déclaration, une fois la pause posée (`duree` en secondes) puis levée (0). Échec à la pose : rien n'est coupé, la
    voie est écartée ; à la levée : journal, l'appli compte aussi sur la durée."""
    if m.D.pause is None:
        return
    try:
        m.D.pause(voie, duree)
    except Exception as e:  # noqa: BLE001 - code de l'appli
        if duree:
            raise
        m.journal(f'levée de la pause ({voie}) non suivie par l\'appli : {type(e).__name__} : {e}', 'user.err')


def _poser(voie: str, duree: float = PAUSE_MAX) -> None:
    t = json.dumps({'voie': voie, 'debut': _horloge(), 'fin': _horloge() + duree})
    for chemin, gid in ((PAUSE, m.GID), *_copies()):
        _ecrire(chemin, t, gid)
    _prevenir(voie, duree)
    if m.D.appelants:                                        # action d'un autre compte commencée avant la pause : finie d'abord
        with m.serialise('appelants'):
            pass


ARRET = 'nettoyage'                   # pause posée entre l'accord d'un redémarrage et l'arrêt de la machine
ARRET_MAX = 600


def fermer_avant_arret() -> None:
    try:
        _poser(ARRET, ARRET_MAX)
    except BaseException:
        _lever()
        raise


def arret_accorde() -> bool:
    return (en_pause() or {}).get('voie') == ARRET


def exiger_ouvert() -> None:
    p = en_pause()
    if p:
        quoi = 'redémarrage du système' if p.get('voie') == ARRET else 'mise en service d\'une mise à jour'
        raise m.Refus(f'{quoi} en cours : réessayer dans quelques minutes')


def rouvrir() -> None:
    if arret_accorde():                                      # jamais la pause d'une mise en service
        _lever()


def _lever() -> None:
    voie = str((m.lire_json_sans_lien(PAUSE) or {}).get('voie') or '')
    for chemin, _ in ((PAUSE, 0), *_copies()):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(chemin)
    _prevenir(voie, 0)


ESSAI = 'essai.json'                  # à côté de la pause (ksocle.appliance.travaux)
ESSAI_MAX = 3900                      # le socle abandonne une version non confirmée avant ce délai
ESSAI_PAS = 5.0


def _essais() -> list[tuple[str, int]]:
    return [(os.path.join(os.path.dirname(p), ESSAI), g) for p, g in ((PAUSE, m.GID), *_copies())]


def a_l_essai() -> bool:
    """La version démarrée (système ou appli) n'est pas encore confirmée. État illisible : tenue pour à l'essai, ESSAI_MAX au plus."""
    try:
        s = m.socle()
        return bool((s.en_essai() and not s.essais_epuises()) or (s.deux_images() and s._couches().essai_en_cours()))
    except Exception as e:  # noqa: BLE001
        m.journal(f'essai de la version illisible : {type(e).__name__} : {e}', 'user.warning')
        return True


def suspendre_essai() -> bool:
    """Avant le service, à chaque démarrage : travaux suspendus si la version est à l'essai."""
    if not a_l_essai():
        lever_essai()
        return False
    t = json.dumps({'voie': 'essai', 'debut': _horloge(), 'fin': _horloge() + ESSAI_MAX})
    for chemin, gid in _essais():
        _ecrire(chemin, t, gid)
    m.journal('version à l\'essai : travaux suspendus jusqu\'à sa confirmation')
    return True


def lever_essai() -> bool:
    """Vrai si une suspension était posée."""
    levee = False
    for chemin, _ in _essais():
        with contextlib.suppress(FileNotFoundError):
            os.unlink(chemin)
            levee = True
    return levee


def suivre_essai() -> None:
    """Fil du moteur, démarré avec lui (avant ou après premier) : pose la même suspension, la lève dès la version confirmée."""
    fin = _horloge() + ESSAI_MAX
    try:
        suspendre_essai()
    except OSError as e:
        m.journal(f'travaux non suspendus pendant l\'essai : {e}', 'user.err')
    prevenue = False
    while _horloge() < fin and a_l_essai():
        if not prevenue:                                     # l'autre service de l'appli démarre peut-être encore : redit au tour suivant
            try:
                _prevenir('essai', fin - _horloge())
                prevenue = True
            except Exception as e:  # noqa: BLE001
                m.journal(f'suspension de l\'essai pas encore suivie par l\'appli : {type(e).__name__} : {e}', 'user.warning')
        time.sleep(ESSAI_PAS)
    if prevenue:
        _prevenir('essai', 0)
    if lever_essai():
        m.journal('version confirmée : travaux repris')


def _catalogue() -> dict:
    return {**m.D.travaux, **COMMUNS}


def annonces() -> list[str]:
    """Travaux annoncés, bloqués ou non : le nettoyage planifié les attend le temps que sa déclaration lui laisse. Dossier du
    service : jamais suivi si c'est un lien, 100 noms lus au plus, aucun fichier ouvert."""
    try:
        fd = os.open(os.path.join(m.DONNEES_APP, 'travaux'), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            noms = {e.name.split('-')[0] for e in itertools.islice(os.scandir(fd), 100)}
        finally:
            os.close(fd)
    except OSError:
        return []
    return [t.fr for n, t in _catalogue().items() if n in noms]


# travail intouchable déclaré sans durée (`duree=None`) : au-delà, sans preuve d'avancement, il n'interdit plus l'arrêt demandé par une personne
INTOUCHABLE_MAX = 4 * 3600


def travaux(recents: bool = True, limite: int | None = None) -> tuple[list[str], list[str]]:
    """(travaux en cours, travaux bloqués) : libellés. Service arrêté ou en échec : ses fichiers sont des restes, une
    version qui répare le service ne doit pas les attendre. `limite` : durée de ceux qui n'en déclarent pas."""
    if m._etat_service(m.SERVICE) in ('inactive', 'failed'):
        return [], []
    ici, bloques, catalogue = set(), set(), _catalogue()
    try:
        # dossier du service : jamais suivi si c'est un lien, 1000 noms lus au plus
        fd = os.open(os.path.join(m.DONNEES_APP, 'travaux'), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for e in itertools.islice(os.scandir(fd), 1000):
                nom = e.name.split('-')[0]
                if nom not in catalogue:
                    continue
                try:
                    age = time.time() - e.stat(follow_symlinks=False).st_mtime
                except OSError:                                             # travail fini entre-temps
                    continue
                duree = catalogue[nom].duree or limite
                # daté dans le futur : jamais attendu
                if age < -60 or (duree is not None and age > duree):
                    bloques.add(nom)
                elif recents or age > RECENT:
                    ici.add(nom)
        finally:
            os.close(fd)
    except OSError:
        pass
    # restauration d'une sauvegarde : faite au démarrage du service, avant qu'il puisse annoncer quoi que ce soit
    try:
        age = time.time() - os.stat(os.path.join(m.DONNEES_APP, 'appbackup/restauration/EN-ATTENTE'), follow_symlinks=False).st_mtime
        (ici if -60 <= age <= catalogue[RESTAURATION].duree else bloques).add(RESTAURATION)
    except OSError:
        pass
    return [t.fr for n, t in catalogue.items() if n in ici], [t.fr for n, t in catalogue.items() if n in bloques]


def annonces_intouchables() -> list[str]:
    """Restauration de l'application et travaux `intouchables` de la déclaration, au plus leur durée sans avancer (INTOUCHABLE_MAX s'ils
    n'en ont pas) : service mort ou travail figé ne comptent plus."""
    noms = {t.fr for n, t in _catalogue().items() if n in COMMUNS or n in m.D.intouchables}
    return [x for x in travaux(limite=INTOUCHABLE_MAX)[0] if x in noms]


def mise_en_service() -> bool:
    return (en_pause() or {}).get('voie') in VOIES


def _image_libre() -> bool:
    """Verrou des images du socle (flock, rendu à la mort du processus) : écriture ou mise en service lancée d'ailleurs, le shell de root."""
    try:
        with m.socle()._verrou_maj(attendre=False) as libre:
            return bool(libre)
    except OSError as e:
        m.journal(f'verrou des images illisible : {e}', 'user.warning')
        return True


def intouchables(verrou: bool = False) -> list[str]:
    """Ce que ni extinction ni redémarrage n'interrompt, même forcés : la machine, l'image ou les données resteraient à moitié écrites.
    `verrou` : essaie aussi celui des images, au moment d'agir seulement (un relevé répété ferait refuser une mise en service)."""
    ici = (['mise à jour par image'] if m.maj_en_cours() else []) + (['mise en service d\'une mise à jour'] if mise_en_service() else [])
    if verrou and not ici and not _image_libre():
        ici.append('écriture ou mise en service d\'une image')
    return ici + m.actions_intouchables() + annonces_intouchables()


def suspendre_avant_arret() -> bool:
    """Travaux neufs refusés entre l'accord et l'arrêt demandé par un administrateur. Le fichier seul : ni crochet de l'appli ni attente,
    un service compromis ne retient pas l'arrêt. Faux : une pause était déjà posée."""
    if en_pause():
        return False
    t = json.dumps({'voie': ARRET, 'debut': _horloge(), 'fin': _horloge() + ARRET_MAX})
    for chemin, gid in ((PAUSE, m.GID), *_copies()):
        with contextlib.suppress(OSError):
            _ecrire(chemin, t, gid)
    return True


def annuler_arret() -> None:
    for chemin, _ in ((PAUSE, 0), *_copies()):
        with contextlib.suppress(OSError):
            os.unlink(chemin)


def _moteur_libre() -> bool:
    """Aucune action du moteur root en cours (configuration, mot de passe, réglages… : verrou de moteur.py)."""
    try:
        with m.verrou():
            return True
    except m.Refus:
        return False


def occupe(recents: bool = True, voie: str = '') -> tuple[list[str], list[str]]:
    """`recents` à faux : sans les travaux qui viennent de commencer. Une suite de collectes courtes ferait sinon refuser presque
    chaque demande ; « avant » suspend la suite, attend celle qui tourne et tranche."""
    ici, bloques = travaux(recents)
    libre = _moteur_libre()                    # lu d'abord : une écriture d'image qu'il lance se voit forcément après
    if m.maj_en_cours():
        ici.append('mise à jour par image')
    if not libre:
        ici.append('action du système immuable en cours')
    propres, arretes = m.occupe_appli(voie == 'complet', voie)
    ici += [x for x in propres if x not in ici]
    return ici, [x for x in dict.fromkeys(bloques + arretes) if x not in ici]


def _dire_bloques(bloques: list[str]) -> None:
    if bloques:
        m.journal(f'mise en service : {", ".join(bloques)} depuis plus longtemps que prévu : travail tenu pour bloqué, il '
                  'n\'est plus attendu', 'user.warning')


RETENUE = os.path.join(m.RUN, 'retenue.json')
RETENUE_OUBLI = 7 * 86400
RETENUE_MAX = 24 * 3600               # refus répétés depuis plus longtemps : alerte, avec l'issue


def _noter(ici: list[str]) -> None:
    """Depuis quand une mise en service demandée est refusée. Note et alerte ne sont effacées que par `avant`, une fois la bascule
    accordée (mot de passe donné), ou par le démarrage suivant (`sain`) : jamais par une simple lecture, qu'un service compromis
    peut demander entre deux refus."""
    if not ici:
        return
    d, t = m.lire_json_sans_lien(RETENUE) or {}, _horloge()
    try:
        debut, dernier = float(d['debut']), float(d['dernier'])
    except (KeyError, TypeError, ValueError):
        debut = dernier = t
    if t - dernier > RETENUE_OUBLI:                          # autre demande, sans rapport
        debut = t
    os.makedirs(m.RUN, mode=0o750, exist_ok=True)
    m.ecrire_sur(RETENUE, json.dumps({'debut': debut, 'dernier': t}), 0o600, 0)
    if t - debut > RETENUE_MAX:
        m.alerte(ALERTE, 'warning', f'mise à jour installée mais retenue depuis plus d\'un jour ({", ".join(ici)}) : si rien '
                 'd\'utile ne tourne, demander un redémarrage complet, qui la met en service',
                 f'an installed update has been held back for more than a day ({m._en_anglais(", ".join(ici))}): if nothing useful '
                 'is running, ask for a full restart, which puts it into service')


def plus_retenue() -> None:
    try:
        os.unlink(RETENUE)
    except FileNotFoundError:
        pass
    m.alerte(ALERTE, 'ok', 'mise à jour plus retenue')


def verifier(voie: str) -> int:
    ici, bloques = occupe(recents=False, voie=voie)
    _noter(ici)
    if ici:
        print(', '.join(ici))
        return PLUS_TARD
    if voie == 'services':
        # l'état d'avant doit être bon : sinon l'échec du contrôle d'après serait mis au compte de la nouvelle version
        for essai in range(3):                               # un ralentissement passager n'impose pas une coupure plus longue
            try:
                m.repond()
                break
            except Exception as e:  # noqa: BLE001 - toute réponse anormale écarte cette voie, pas la mise à jour
                if essai == 2:
                    print(f'l\'appli en service ne répond pas normalement ({str(e)[:150]})')
                    return 1
                time.sleep(2 * PAS)
    _dire_bloques(bloques)
    return 0


def avant(voie: str) -> int:
    if arret_accorde():                                      # un seul des deux redémarrages part
        print('redémarrage du système en cours')
        return PLUS_TARD
    _poser(voie)
    fin = _horloge() + ATTENTE
    while True:
        ici, bloques = occupe(voie=voie)
        if not ici:
            _dire_bloques(bloques)
            plus_retenue()
            m.journal(f'mise en service ({voie}) : aucun travail en cours, nouveaux travaux suspendus')
            return 0
        if _horloge() >= fin:
            _lever()
            _noter(ici)                                      # travail apparu seulement une fois la pause posée
            print(f'{", ".join(ici)} : pas fini après {ATTENTE} s, réessayer plus tard')
            return PLUS_TARD
        time.sleep(PAS)


def apres(voie: str, resultat: str) -> int:
    _lever()
    m.journal(f'mise en service ({voie}) : {resultat}, travaux repris')
    return 0


def crochet(a: list[str]) -> int:
    """<appli>-ctl socle-voie-prete …"""
    if len(a) == 3 and a[0] == 'apres' and a[1] == ARRET:
        rouvrir()
        return 0
    if len(a) == 3 and a[0] == 'apres' and a[1] in VOIES:
        return apres(a[1], a[2][:40])
    if len(a) != 2 or a[0] not in ('verifier', 'avant') or a[1] not in VOIES:
        print('socle-voie-prete verifier|avant VOIE, apres VOIE RESULTAT')
        return 2
    try:
        return verifier(a[1]) if a[0] == 'verifier' else avant(a[1])
    except Exception as e:  # noqa: BLE001 - un crochet en panne n'empêche jamais le redémarrage complet
        m.journal(f'socle-voie-prete {" ".join(a)} : {type(e).__name__} : {e}', 'user.err')
        if a[1] == 'complet':
            # panne d'à côté (alerte ou pause impossible à écrire, disque plein) : un travail vu en cours n'est pas coupé pour autant
            try:
                ici = occupe(voie='complet')[0]
            except Exception:  # noqa: BLE001 - contrôle lui-même en panne : les travaux annoncés restent lisibles
                ici = []
                with contextlib.suppress(Exception):
                    ici = travaux()[0]
            if ici:
                _lever()
                print(', '.join(ici))
                return PLUS_TARD
            return 0
        _lever()
        print(f'contrôle impossible : {type(e).__name__}')
        return 1
