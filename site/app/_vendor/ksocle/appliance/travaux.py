# SPDX-License-Identifier: AGPL-3.0-or-later
"""Travaux en cours, annoncés au moteur root de l'appliance : un fichier vide par travail dans <données>/travaux,
nommé <nom>-<numéro>. Le redémarrage « nettoyage » planifié du système immuable attend leur fin (`reports_max` de la
déclaration), la mise en service d'une mise à jour aussi (ksocle.appliance.voie) : aucun
des deux ne coupe un travail au milieu. Ces fichiers n'autorisent et n'interdisent rien d'autre ; dossier vidé au démarrage
du service.

Dans l'autre sens, le moteur root pose une pause (<APPLI>_PAUSE, /run) juste avant la bascule : aucun nouveau travail ne
démarre, l'API répond 503 et les tâches de fond sautent leur tour. La pause expire seule. Même chose, par essai.json à côté,
tant que la version démarrée n'est pas confirmée : aucun travail ne change les données avec une version qui sera peut-être
abandonnée. Hors appliance : sans effet."""
import contextlib
import contextvars
import itertools
import json
import logging
import os
import re
import shutil
import time
from pathlib import Path

from . import RESTAURATION

log = logging.getLogger("travaux")
PAS = 5.0                                # secondes entre deux preuves d'avancement écrites
_dossier: Path | None = None
_pause = ""
_numeros = itertools.count(1)
_dedans = contextvars.ContextVar("travail", default=None)        # travail ouvert autour de ce code : ce qu'il lance n'est jamais refusé
MESSAGE = ("Mise en service d'une mise à jour : réessayer dans quelques minutes",
           "An update is being put into service: try again in a few minutes")


def demarrer(donnees: Path, nom: str = "") -> None:
    """À appeler une fois au démarrage : les restes d'un arrêt brutal sont effacés."""
    global _dossier
    _dossier = donnees / "travaux"
    surveiller(nom)
    _vider(_dossier)


def _vider(d: Path) -> None:
    """Même si une version compromise a laissé un lien ou des droits retirés : un reste retiendrait les mises à jour."""
    with contextlib.suppress(OSError):
        if d.is_symlink() or d.is_file():
            d.unlink()
            return
        os.chmod(d, 0o700)
        for racine, dossiers, _ in os.walk(d):               # de haut en bas : ouverts avant d'y descendre
            for x in dossiers:
                if not os.path.islink(p := os.path.join(racine, x)):
                    os.chmod(p, 0o700)
    shutil.rmtree(d, ignore_errors=True)


def surveiller(nom: str) -> None:
    """Pause seulement (processus qui n'annonce rien) : chemin dans <APPLI>_PAUSE."""
    global _pause
    _pause = os.environ.get(f"{nom.upper().replace('-', '_')}_PAUSE", "") if nom else ""


def en_pause() -> bool:
    """Mise en service en cours, ou version démarrée pas encore confirmée."""
    return bool(_pause) and (_posee(_pause) or _posee(os.path.join(os.path.dirname(_pause), "essai.json")))


def _posee(chemin: str) -> bool:
    try:
        with open(chemin, encoding="utf-8") as f:
            return time.clock_gettime(time.CLOCK_BOOTTIME) < float(json.loads(f.read(4096))["fin"])
    except (OSError, ValueError, KeyError, TypeError):
        return False


def exiger() -> None:
    """Refus clair (503) pendant une mise en service, sauf pour la suite d'un travail déjà commencé."""
    if en_pause() and _autour() is None:
        from ..admin.messages import MESSAGES, Refus
        MESSAGES.setdefault("travaux.pause", MESSAGE)
        raise Refus(503, "travaux.pause")


def _autour():
    """Travail encore ouvert dont ce code fait partie. Un travail fermé ailleurs (autre fil) ne couvre plus rien."""
    t = _dedans.get()
    while t is not None and not t.ouvert:
        t = t.parent
    return t


class Travail:
    """Travail annoncé ; appelé, il se termine."""

    def __init__(self, fichier=None):
        self._fichier, self._vu = fichier, 0.0
        self.ouvert, self.parent = True, _autour()

    def avance(self) -> None:
        """Preuve d'avancement (octets copiés, étape franchie, jamais un simple tour d'attente) : `duree` repart de là."""
        t = time.monotonic()
        if self._fichier is not None and t - self._vu >= PAS:     # une copie n'écrit pas la date à chaque bloc
            self._vu = t
            with contextlib.suppress(OSError):
                os.utime(self._fichier)

    def fermer(self) -> None:
        self.ouvert = False
        f, self._fichier = self._fichier, None
        if f is not None:
            with contextlib.suppress(OSError):
                f.unlink()

    __call__ = fermer


def ouvrir(nom: str, suite: bool = False, annonce_exigee: bool = False) -> Travail:
    """Annonce un travail ; rend ce qui le termine (travail fini dans un autre fil). Annoncé AVANT de lire la pause : le moteur
    pose la pause avant de lire les annonces, l'un des deux voit donc toujours l'autre. Disque plein ou en lecture seule :
    travail fait, non annoncé, sauf `annonce_exigee` (OSError : il pourrait être coupé). `suite` : partie d'un travail déjà
    accepté, jamais refusée."""
    if not re.fullmatch(r"[a-z_]{1,30}", nom):
        raise ValueError(nom)
    t = Travail()
    if _dossier is not None:
        f = _dossier / f"{nom}-{next(_numeros)}"
        try:
            _dossier.mkdir(mode=0o700, exist_ok=True)
            f.touch(mode=0o600)
            t._fichier = f
        except OSError as e:
            if annonce_exigee:
                raise
            log.warning("travail %s non annoncé : %s", nom, e)
    try:
        if not suite:
            exiger()
    except BaseException:
        t.fermer()
        raise
    return t


@contextlib.contextmanager
def en_cours(nom: str, suite: bool = False):
    """`with en_cours("audit"):` ; un générateur peut le fermer dans un autre fil que celui qui l'a ouvert."""
    t = ouvrir(nom, suite)
    jeton = _dedans.set(t)
    try:
        yield t
    finally:
        t.fermer()                                           # d'abord : rien ne doit laisser l'annonce en place
        with contextlib.suppress(ValueError):                # autre fil, autre contexte
            _dedans.reset(jeton)


def suivre_sauvegarde(sauvegarde) -> None:
    """Sauvegardes de l'application (ksocle) : annoncées comme les autres travaux ; la sauvegarde planifiée qui tombe pendant
    la pause attend le tour suivant au lieu d'être perdue pour la journée. Restauration : RESTAURATION, jamais interrompue. Une appli
    qui restaure elle-même l'annonce pareil : `with travaux.en_cours(travaux.RESTAURATION):`."""
    creer, executer, appliquer, tour = sauvegarde.creer, sauvegarde.executer, sauvegarde.appliquer, sauvegarde.tour

    def suivi(f, nom="sauvegarde"):
        def g(*a, **k):
            with en_cours(nom):
                return f(*a, **k)
        return g
    sauvegarde.creer, sauvegarde.executer, sauvegarde.appliquer = suivi(creer), suivi(executer), suivi(appliquer, RESTAURATION)
    sauvegarde.tour = lambda: None if en_pause() else tour()
