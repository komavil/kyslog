# SPDX-License-Identifier: AGPL-3.0-or-later
"""Taille du corps des requêtes bornée avant toute identification : réponse 413 au-delà, octets reçus comptés (l'en-tête
Content-Length seul peut manquer ou mentir). Les routes d'envoi de fichier, qui écrivent sur disque par morceaux et ont leur
propre limite, sont nommées une à une."""
from __future__ import annotations

import json
import re

CORPS_MAX = 1 << 20


class TropGrand(Exception):
    pass


def motif(chemin: str) -> re.Pattern:
    """« /api/v1/fichiers/{nom} » : un segment quelconque à la place de {…}."""
    return re.compile("".join("[^/]+" if x.startswith("{") else re.escape(x) for x in re.split(r"(\{[^}/]+\})", chemin)) + "/?")


class LimiteCorps:
    """Middleware ASGI. `envois()` : {chemin: octets, ou None si la route compte elle-même}, relu à chaque requête."""

    def __init__(self, app, limite: int = CORPS_MAX, envois=dict):
        self.app, self.limite, self.envois, self._motifs = app, limite, envois, {}

    def _limite(self, chemin: str) -> int | None:
        for c, n in self.envois().items():
            if c not in self._motifs:
                self._motifs[c] = motif(c)
            if self._motifs[c].fullmatch(chemin):
                return n
        return self.limite

    async def __call__(self, scope, receive, send):
        limite = self._limite(scope["path"]) if scope["type"] == "http" else None
        if limite is None:
            return await self.app(scope, receive, send)
        entetes = {k.lower(): v for k, v in scope.get("headers") or ()}
        annonce = entetes.get(b"content-length", b"")
        if annonce.isdigit() and int(annonce[:20]) > limite:
            return await refuser(send, entetes, limite)
        recus, trop, commence = 0, False, False

        async def recevoir():
            nonlocal recus, trop
            if trop:
                raise TropGrand
            m = await receive()
            recus += len(m.get("body") or b"") if m["type"] == "http.request" else 0
            if recus > limite:
                trop = True
                raise TropGrand
            return m

        async def envoyer(m):
            nonlocal commence
            if trop and not commence:          # la réponse de la route à un corps coupé n'a pas de sens
                return
            commence = True
            await send(m)

        try:
            await self.app(scope, recevoir, envoyer)
        except BaseException:
            if not trop or commence:
                raise
        if trop and not commence:
            await refuser(send, entetes, limite)


async def refuser(send, entetes: dict, limite: int) -> None:
    fr = (entetes.get(b"x-langue") or entetes.get(b"accept-language", b"")).strip().lower().startswith(b"fr")
    n = limite >> 20 or 1
    corps = json.dumps({"detail": f"Requête trop grande ({n} Mio au plus)." if fr else f"Request too large ({n} MiB at most).",
                        "key": "corps.trop_grand", "params": {"n": n}}, ensure_ascii=False).encode()
    await send({"type": "http.response.start", "status": 413, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(corps)).encode()), (b"connection", b"close"),
        (b"x-content-type-options", b"nosniff")]})
    await send({"type": "http.response.body", "body": corps})
