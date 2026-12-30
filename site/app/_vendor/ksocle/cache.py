# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cache navigateur des fichiers d'interface : `Cache-Control: no-cache` sur les fichiers statiques et la page
d'entrée, pour qu'une mise à jour de l'appli soit vue tout de suite.

Pourquoi : Starlette `StaticFiles` (et `FileResponse`) envoient `ETag` et `Last-Modified` mais aucun `Cache-Control`.
Sans cet en-tête, le navigateur a le droit d'appliquer un cache « heuristique » (RFC 9111 § 4.2.2, souvent 10 % de
l'âge du fichier) : après une mise à jour, il peut garder l'ancien `pages/x.js` des heures ou des jours et le faire
tourner avec les nouvelles données de l'API (cas réel : `rows is undefined` sur la page Ports après une montée de
version). `no-cache` ne veut pas dire « pas de cache » : le navigateur garde sa copie mais la revalide avant chaque
usage (`If-None-Match` / `If-Modified-Since`) ; le serveur répond `304 Not Modified` sans corps tant que le fichier n'a
pas changé, donc le coût reste minime (MDN, « Cache-Control » › « Up-to-date contents always »).

Usage (FastAPI / Starlette), une ligne au démarrage de l'appli :

    from ksocle.cache import installer_cache
    installer_cache(app)                                   # /static/* et / (page d'entrée)
    installer_cache(app, prefixes=('/static/', '/plugin/ui/'), pages=('/', '/index.html'))

Un `Cache-Control` déjà posé par une route (ex. `max-age=31536000, immutable` sur des fichiers à empreinte dans le
nom, ou `no-store` sur une page sensible) est conservé : la brique ne fait que combler l'absence.
"""
from __future__ import annotations

from typing import Iterable

VALEUR = 'no-cache'
PREFIXES = ('/static/',)
PAGES = ('/',)


def concerne(chemin: str, prefixes: Iterable[str] = PREFIXES, pages: Iterable[str] = PAGES) -> bool:
    """Vrai si le chemin est un fichier d'interface à revalider (préfixe statique ou page d'entrée exacte)."""
    return chemin in tuple(pages) or any(chemin.startswith(p) for p in prefixes)


class CacheRevalidation:
    """Middleware ASGI pur (aucune dépendance) : ajoute `Cache-Control: <valeur>` aux réponses HTTP des chemins
    concernés qui n'en ont pas déjà un, y compris les 304 (que Starlette produit avec les en-têtes de cache)."""

    def __init__(self, app, prefixes: Iterable[str] = PREFIXES, pages: Iterable[str] = PAGES,
                 valeur: str = VALEUR):
        self.app = app
        self.prefixes = tuple(prefixes)
        self.pages = tuple(pages)
        self.valeur = valeur.encode('latin-1')

    async def __call__(self, scope, receive, send):
        if scope.get('type') != 'http' or not concerne(scope.get('path', ''), self.prefixes, self.pages):
            await self.app(scope, receive, send)
            return

        async def envoyer(message):
            if message.get('type') == 'http.response.start':
                entetes = list(message.get('headers') or [])
                if not any(k.lower() == b'cache-control' for k, _ in entetes):
                    entetes.append((b'cache-control', self.valeur))
                    message = {**message, 'headers': entetes}
            await send(message)

        await self.app(scope, receive, envoyer)


def installer_cache(app, prefixes: Iterable[str] = PREFIXES, pages: Iterable[str] = PAGES,
                    valeur: str = VALEUR):
    """Installe `CacheRevalidation` sur une appli Starlette / FastAPI (avant son démarrage). Rend l'appli."""
    app.add_middleware(CacheRevalidation, prefixes=tuple(prefixes), pages=tuple(pages), valeur=valeur)
    return app
