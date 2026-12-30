# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lecture bornée des réponses httpx du socle (mises à jour, OIDC, alertes e-mail OAuth).

Constat KF-SYS-03 (revue konfora 0.1.0) : les clients httpx du socle lisaient la réponse en entier (`r.json()`,
`iter_bytes()`) et httpx décode gzip / deflate / brotli / zstd **avant** tout contrôle de taille : une source
choisie par l'administrateur, compromise ou usurpée, rendait quelques Kio compressés qui devenaient des Gio en
mémoire (bombe de décompression).

Règle commune :
  - aucune compression demandée (`Accept-Encoding: identity`, `ENTETES`) ;
  - réponse annoncée compressée (`Content-Encoding` autre que identity) refusée sans être décodée ;
  - `Content-Length` contrôlé, puis octets reçus **bruts** comptés (`iter_raw` / `aiter_raw`), coupés au-delà du
    maximum ; durée totale bornée si une échéance est donnée (`time.monotonic()`).

Toujours à appeler sur une réponse ouverte par `client.stream(...)` : une requête ordinaire (`client.get`) a déjà
tout lu et décodé. Seul cas sans flux à lire : réponse déjà en mémoire, construite dans le processus (transport de
test `httpx.MockTransport`) ; sa taille est alors contrôlée de la même façon.
"""
from __future__ import annotations

import json
import time

ENTETES = {"Accept-Encoding": "identity"}


class ReponseRefusee(ValueError):
    """Réponse refusée : compressée, trop grande ou trop lente. ValueError : rattrapée par les appelants existants."""


def _controler(r, maximum: int) -> None:
    codage = (r.headers.get("content-encoding") or "identity").strip().lower()
    if codage not in ("", "identity"):
        raise ReponseRefusee(f"réponse compressée refusée ({codage[:40]})")
    lg = (r.headers.get("content-length") or "").strip()
    if lg.isdigit() and int(lg) > maximum:
        raise ReponseRefusee("réponse trop grande")


def _en_memoire(r, maximum: int) -> bytes | None:
    if not getattr(r, "is_stream_consumed", False):
        return None
    corps = r.content                       # transport en mémoire (tests) : rien n'a été reçu du réseau
    if len(corps) > maximum:
        raise ReponseRefusee("réponse trop grande")
    return corps


def lire(r, maximum: int, echeance: float | None = None) -> bytes:
    """Corps d'une réponse httpx ouverte en flux, borné à `maximum` octets reçus."""
    _controler(r, maximum)
    deja = _en_memoire(r, maximum)
    if deja is not None:
        return deja
    corps = bytearray()
    for morceau in r.iter_raw():
        corps += morceau
        if len(corps) > maximum:
            raise ReponseRefusee("réponse trop grande")
        if echeance is not None and time.monotonic() > echeance:
            raise ReponseRefusee("délai dépassé")
    return bytes(corps)


async def alire(r, maximum: int, echeance: float | None = None) -> bytes:
    """Variante asynchrone de `lire`."""
    _controler(r, maximum)
    deja = _en_memoire(r, maximum)
    if deja is not None:
        return deja
    corps = bytearray()
    async for morceau in r.aiter_raw():
        corps += morceau
        if len(corps) > maximum:
            raise ReponseRefusee("réponse trop grande")
        if echeance is not None and time.monotonic() > echeance:
            raise ReponseRefusee("délai dépassé")
    return bytes(corps)


def json_de(corps: bytes):
    """JSON du corps ; JSON trop imbriqué (RecursionError) rendu en ValueError comme un JSON mal formé."""
    try:
        return json.loads(corps)
    except RecursionError:
        raise ValueError("JSON trop imbriqué") from None
