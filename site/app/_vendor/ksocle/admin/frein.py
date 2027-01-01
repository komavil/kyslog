# SPDX-License-Identifier: AGPL-3.0-or-later
"""Limite des essais de mot de passe et de code. L'essai est compté AVANT le calcul, puis rendu s'il réussit : des requêtes
lancées ensemble ne passent pas toutes.

- par adresse : ESSAIS_MAX échecs en ESSAIS_FENETRE secondes ; une adresse IPv6 compte pour son réseau /64 ;
- par compte : au-delà de COMPTE_MAX échecs venus de partout, chaque adresse n'a plus qu'un essai par fenêtre. Le compte n'est
  jamais fermé : un inconnu n'empêche pas l'administrateur d'entrer ;
- navigateur déjà connecté à ce compte (cookie signé) : son propre compteur, les échecs des autres n'y comptent pas (OWASP,
  « Slow Down Online Guessing Attacks with Device Cookies ») ;
- code TOTP : CODE_MAX échecs par compte, toutes adresses ; il faut déjà le mot de passe pour en arriver là."""
from __future__ import annotations

import ipaddress
import threading
import time

from .messages import Refus

ESSAIS_MAX, ESSAIS_FENETRE = 5, 300
COMPTE_MAX, CODE_MAX = 20, 10
CLES_MAX = 10000


def adresse(ip: str) -> str:
    try:
        a = ipaddress.ip_address(str(ip).split("%", 1)[0])
    except ValueError:
        return str(ip)[:64]
    a = getattr(a, "ipv4_mapped", None) or a
    return str(a) if a.version == 4 else str(ipaddress.ip_network((a, 64), strict=False))


class Essai:
    __slots__ = ("t", "cles", "rate")

    def __init__(self, t: float, cles: tuple[str, ...]):
        self.t, self.cles, self.rate = t, cles, False


class Frein:
    def __init__(self):
        self._essais: dict[str, list[Essai]] = {}
        self._verrou = threading.Lock()

    def _nombre(self, cle: str, t: float) -> int:
        l = [e for e in self._essais.get(cle, ()) if 0 <= t - e.t < ESSAIS_FENETRE]
        if l:
            self._essais[cle] = l
        else:
            self._essais.pop(cle, None)
        return len(l)

    def _purger(self, t: float) -> None:
        if len(self._essais) > CLES_MAX:
            for c in list(self._essais):
                self._nombre(c, t)

    def _limites(self, ip: str, compte: str, connu: str, session: bool, t: float) -> dict[str, int]:
        qui = compte.casefold()[:256]
        if session:                          # personne déjà entrée : ses gestes ne dépendent pas des essais d'un inconnu
            return {f"s:{qui}:{adresse(ip)}": ESSAIS_MAX}
        if connu:
            return {f"n:{connu}:{qui}": ESSAIS_MAX}
        attaque = bool(qui) and self._nombre(f"c:{qui}", t) >= COMPTE_MAX
        d = {f"a:{adresse(ip)}": 1 if attaque else ESSAIS_MAX}
        if qui:
            d[f"c:{qui}"] = 0                # compté, jamais fermé
        return d

    def reserver(self, ip: str, compte: str = "", *, connu: str = "", session: bool = False) -> Essai:
        """Compte l'essai, ou refuse (429)."""
        with self._verrou:
            t = time.time()
            self._purger(t)
            limites = self._limites(ip, compte, connu, session, t)
            if any(n and self._nombre(c, t) >= n for c, n in limites.items()):
                raise Refus(429, "auth.trop_essais")
            e = Essai(t, tuple(limites))
            for c in e.cles:
                self._essais.setdefault(c, []).append(e)
            return e

    def compter_code(self, e: Essai, compte: str) -> None:
        """Le mot de passe est bon, un code TOTP va être vérifié : compté aussi par compte, sauf navigateur connu."""
        if e.cles[0].startswith("n:"):
            return
        cle = f"t:{compte.casefold()[:256]}"
        with self._verrou:
            if self._nombre(cle, e.t) >= CODE_MAX:
                raise Refus(429, "auth.trop_essais")
            e.cles += (cle,)
            self._essais.setdefault(cle, []).append(e)

    def reserver_force(self, ip: str) -> Essai:
        """Échec d'une appli qui n'a pas réservé son essai (Acces.freiner puis Acces.echec) : compté quel que soit le nombre."""
        with self._verrou:
            t = time.time()
            self._purger(t)
            e = Essai(t, (f"a:{adresse(ip)}",))
            self._essais.setdefault(e.cles[0], []).append(e)
            return e

    def rendre(self, e: Essai) -> None:
        with self._verrou:
            for c in e.cles:
                l = [x for x in self._essais.get(c, ()) if x is not e]
                if l:
                    self._essais[c] = l
                else:
                    self._essais.pop(c, None)
