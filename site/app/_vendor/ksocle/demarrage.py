# SPDX-License-Identifier: AGPL-3.0-or-later
"""Démarrage de l'appli : erreur fatale déclarée au système.

Après une mise à jour, le socle de l'appliance garde la nouvelle version à l'essai et revient à la précédente si elle ne
démarre pas. Il ne devine rien dans les textes des journaux : l'appli déclare elle-même l'erreur qui l'empêche de démarrer,
par une ligne de journal structurée (MESSAGE_ID convenu, systemd.journal-fields(7)). Le retour est alors immédiat, et la
phrase est montrée à l'administrateur.

    surveiller()                     erreurs reconnues qui arrêtent le processus (posé par Appli.depuis_env)
    fatale(cause, message)           déclaration directe ; declarer(e) : si la cause de l'exception est reconnue
    raise ErreurFatale(cause, …)     même chose, à travers `surveiller`

Causes : base (illisible), migration (refusée), port (pris), configuration (invalide). À ne déclarer que si l'appli ne peut
PAS démarrer : une erreur passagère ou un service voisin absent feraient rejeter une bonne version.
Hors d'une unité systemd (conteneur, poste de développement) : rien n'est écrit au journal."""
from __future__ import annotations

import errno
import logging
import os
import socket
import sqlite3
import sys

MESSAGE_ID = "9e490e39207e4fce9a457c8f1fdabc54"          # le même que bin/socle_voies.py du socle
CAUSES = {"base": "base illisible", "migration": "migration de la base refusée", "port": "port déjà pris",
          "configuration": "configuration invalide"}
PRISE = "/run/systemd/journal/socket"
_BASE = {sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB, sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_READONLY}


class ErreurFatale(RuntimeError):
    """Démarrage impossible, cause connue."""

    def __init__(self, cause: str, message: str = ""):
        if cause not in CAUSES:
            raise ValueError(cause)
        super().__init__(message or CAUSES[cause])
        self.cause = cause


def fatale(cause: str, message: str = "") -> bool:
    """Déclare l'erreur fatale. Vrai si le journal du système l'a prise. Ne lève jamais (hors cause inconnue)."""
    texte = CAUSES[cause] + (f" ({' '.join(str(message).split())[:300]})" if str(message).strip() else "")
    if not os.environ.get("INVOCATION_ID"):              # systemd.exec(5) : posé pour tout processus d'une unité
        return False
    champs = f"MESSAGE={texte}\nMESSAGE_ID={MESSAGE_ID}\nPRIORITY=2\nSOCLE_CAUSE={cause}\n"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as s:
            s.settimeout(2)
            s.sendto(champs.encode("utf-8", "replace"), PRISE)
        return True
    except OSError:
        return False


def cause_de(e: BaseException | None) -> str | None:
    """Cause d'une erreur qui a arrêté le démarrage ; None : non reconnue (le système voit alors l'arrêt du service)."""
    vues = 0
    while e is not None and vues < 10:
        if isinstance(e, ErreurFatale):
            return e.cause
        if isinstance(e, OSError) and e.errno == errno.EADDRINUSE:
            return "port"
        if isinstance(e, sqlite3.Error):
            code = (getattr(e, "sqlite_errorcode", None) or 0) & 0xFF
            if code in _BASE:
                return "base"
            if code in (sqlite3.SQLITE_ERROR, sqlite3.SQLITE_CONSTRAINT, sqlite3.SQLITE_MISMATCH):
                return "migration"                       # table, colonne ou donnée que cette version ne sait pas reprendre
            return None                                  # base occupée, disque plein… : passager
        c = getattr(type(e), "cause_fatale", None)       # erreurs du socle commun (reprise refusée, adresse d'aide invalide)
        if c in CAUSES:
            return c
        e, vues = e.__cause__ or e.__context__, vues + 1
    return None


def declarer(e: BaseException) -> None:
    """Déclare l'erreur si sa cause est reconnue, une fois."""
    if (cause := cause_de(e)) and not getattr(e, "_declaree", False):
        fatale(cause, str(e))
        try:
            e._declaree = True
        except AttributeError:
            pass


class _PortPris(logging.Filter):
    """uvicorn rattrape l'erreur de liaison, l'écrit telle quelle (objet OSError) puis s'arrête : aucune exception ne sort."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, OSError) and cause_de(record.msg) == "port":
            declarer(record.msg)
        return True


_pose = False


def surveiller() -> None:
    """Une fois par processus. Seules comptent les erreurs qui l'arrêtent : celle d'une requête ou d'une tâche de fond n'y
    passe pas."""
    global _pose
    if _pose:
        return
    _pose = True
    avant = sys.excepthook

    def crochet(typ, e, tb):
        declarer(e)
        avant(typ, e, tb)

    sys.excepthook = crochet
    logging.getLogger("uvicorn.error").addFilter(_PortPris())
