# SPDX-License-Identifier: AGPL-3.0-or-later
"""Journal d'accès du serveur HTTP sans valeur de liaison OIDC.

uvicorn écrit la ligne de requête complète dans le journal `uvicorn.access` (`%s - "%s %s HTTP/%s" %d`, l'adresse
avec sa requête en 3ᵉ argument) : pour `/auth/callback?code=…&state=…` le code à usage unique et le `state` y
apparaîtraient. `masquer_journal_acces()` (posé par `socle.installer`) remplace leur valeur par `***` dans chaque
enregistrement de ce journal, avant tout formateur ou gestionnaire ; le reste de la ligne est inchangé.
"""
from __future__ import annotations

import logging
import re

SENSIBLES = ("code", "state", "session_state", "id_token", "id_token_hint", "access_token", "refresh_token")
_MOTIF = re.compile(r"([?&](?:%s)=)[^&#\s\"]*" % "|".join(SENSIBLES), re.I)


def masquer(texte: str) -> str:
    return _MOTIF.sub(r"\1***", texte)


class FiltreLiaison(logging.Filter):
    """Masque `code`, `state`… dans les arguments (et le message) d'un enregistrement ; ne retire jamais de ligne."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and record.args:
            record.args = tuple(masquer(a) if isinstance(a, str) else a for a in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: masquer(v) if isinstance(v, str) else v for k, v in record.args.items()}
        if isinstance(record.msg, str):
            record.msg = masquer(record.msg)
        return True


def masquer_journal_acces(nom: str = "uvicorn.access") -> FiltreLiaison:
    """Pose le filtre sur le journal (une seule fois) et le rend."""
    j = logging.getLogger(nom)
    for f in j.filters:
        if isinstance(f, FiltreLiaison):
            return f
    f = FiltreLiaison()
    j.addFilter(f)
    return f
