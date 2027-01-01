# SPDX-License-Identifier: AGPL-3.0-or-later
"""`python3 -m <paquet>._vendor.ksocle.serveur <arguments d'uvicorn>`, ou `lancer(app, …)` : uvicorn, arrêt sans attendre une page web ouverte.

À l'arrêt, uvicorn ferme les connexions au repos, mais en TLS asyncio attend l'adieu du navigateur, qui ne vient pas : tout le délai
d'arrêt passait. Ici une connexion au repos est coupée ; une requête en cours garde le délai entier."""
import asyncio
import sys

import uvicorn

ADIEU = 0.5          # secondes laissées au navigateur pour répondre à la fermeture TLS


def au_repos(connexion) -> bool:
    """Aucune requête en cours. WebSocket (pas de « cycle ») : jamais au repos, laissée à uvicorn."""
    if not hasattr(connexion, "cycle"):
        return False
    return connexion.cycle is None or connexion.cycle.response_complete


class Serveur(uvicorn.Server):
    async def _couper(self) -> None:
        while True:
            repos = [c for c in list(self.server_state.connections) if au_repos(c)]
            await asyncio.sleep(ADIEU)
            for c in repos:
                if c in self.server_state.connections and au_repos(c) and c.transport is not None:
                    c.transport.abort()

    async def shutdown(self, sockets=None) -> None:
        coupe = asyncio.create_task(self._couper())
        try:
            await super().shutdown(sockets)
        finally:
            coupe.cancel()


def lancer(app, **reglages) -> None:
    """Comme `uvicorn.run(app, …)`, pour une appli qui lance elle-même son service."""
    s = Serveur(uvicorn.Config(app, **reglages))
    s.run()
    if not s.started:
        sys.exit(3)                # même code qu'uvicorn : démarrage manqué, systemd relance


def principal() -> None:
    """Même ligne de commande que `python3 -m uvicorn` : seule la classe du serveur change."""
    m = sys.modules["uvicorn.main"]          # le module : `uvicorn.main` seul désigne la commande du même nom
    m.Server = Serveur
    m.main()


if __name__ == "__main__":
    principal()
