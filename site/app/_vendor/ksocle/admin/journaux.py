# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Journaux : envoi du journal du service et du journal d'audit à un serveur syslog distant (RFC 5424, sur UDP, TCP
ou TLS — RFC 5425, trames comptées), message d'essai, paquet de support.

Facultative (`Appli.pages` contient « logs ») : les appliances l'utilisent, une appli en conteneur laisse Docker faire.
Réglage : clé `syslog` de socle_reglages {enabled, host, port, protocol, ca_pem}. Envoi par un fil dédié et une file bornée :
un serveur muet ne retarde jamais une réponse. L'appli complète le paquet de support par `paquet_supplement`, une fonction
qui rend {nom de fichier: texte}, sans secrets, et retire elle-même ce qu'elle ne veut pas montrer."""
from __future__ import annotations

import collections
import io
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import tarfile
import threading
import time
from datetime import datetime, timezone

from .messages import Refus

DEFAUT = {"enabled": False, "host": "", "port": 514, "protocol": "udp", "ca_pem": ""}
SEVERITE = {logging.CRITICAL: 2, logging.ERROR: 3, logging.WARNING: 4, logging.INFO: 6, logging.DEBUG: 7}
FILE_MAX, LIGNES_MAX = 2000, 5000
_HOTE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")


def _hote_valide(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return bool(_HOTE.match(h))


class Syslog:
    def __init__(self, nom: str, hote: str = ""):
        self.nom = nom
        self.hote = re.sub(r"[^\x21-\x7e]", "-", hote or socket.gethostname())[:255] or "-"
        self.cfg: dict = dict(DEFAUT)
        self.derniere_erreur: str | None = None
        self.perdus = 0
        self._file: collections.deque = collections.deque()
        self._evt = threading.Event()
        self._verrou = threading.Lock()
        self._sock: socket.socket | None = None
        self._fil: threading.Thread | None = None

    def configurer(self, cfg: dict) -> None:
        with self._verrou:
            if cfg != self.cfg:
                self.cfg = dict(cfg)
                self._fermer()
        if cfg.get("enabled") and self._fil is None:
            self._fil = threading.Thread(target=self._boucle, daemon=True, name=f"{self.nom}-syslog")
            self._fil.start()

    def trame(self, severite: int, msgid: str, message: str) -> bytes:
        """<PRI>1 HORODATAGE HÔTE APPLI PROCID MSGID - MESSAGE (local0). Une ligne, quel que soit le message."""
        h = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        m = re.sub(r"[\x00-\x1f\x7f]", " ", message)[:4000]
        mid = re.sub(r"[^\x21-\x7e]", "-", msgid)[:32] or "-"
        return f"<{16 * 8 + severite}>1 {h} {self.hote} {self.nom} {os.getpid()} {mid} - {m}".encode()

    def envoyer(self, severite: int, msgid: str, message: str) -> None:
        if not self.cfg.get("enabled"):
            return
        if len(self._file) >= FILE_MAX:
            self._file.popleft()
            self.perdus += 1
        self._file.append(self.trame(severite, msgid, message))
        self._evt.set()

    def essai(self) -> None:
        if not self.cfg.get("host"):
            raise Refus(422, "logs.serveur")
        with self._verrou:
            self._fermer()
            try:
                self._emettre(self.trame(6, "test", f"{self.nom} : message d'essai / test message"))
            except OSError as e:
                raise Refus(502, "logs.injoignable", e=str(e)[:200]) from None

    def _fermer(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None

    def _emettre(self, t: bytes) -> None:
        c = self.cfg
        try:
            if c["protocol"] == "udp":
                fam, _, _, _, adr = socket.getaddrinfo(c["host"], c["port"], type=socket.SOCK_DGRAM)[0]
                with socket.socket(fam, socket.SOCK_DGRAM) as s:
                    s.sendto(t, adr)
                return
            if self._sock is None:
                s = socket.create_connection((c["host"], c["port"]), timeout=10)
                if c["protocol"] == "tls":
                    s = ssl.create_default_context(cadata=c["ca_pem"] or None).wrap_socket(s, server_hostname=c["host"])
                self._sock = s
            self._sock.sendall(str(len(t)).encode() + b" " + t)
        except OSError:                                  # ssl.SSLError en est une
            self._fermer()
            raise

    def _boucle(self) -> None:
        while True:
            self._evt.wait(5)
            self._evt.clear()
            while self._file and self.cfg.get("enabled"):
                t = self._file[0]
                try:
                    with self._verrou:
                        self._emettre(t)
                except (OSError, ValueError) as e:       # ValueError : autorité PEM refusée par OpenSSL
                    self.derniere_erreur = str(e)[:300]
                    break
                self.derniere_erreur = None
                if self._file and self._file[0] is t:
                    self._file.popleft()


class Tampon(logging.Handler):
    """Dernières lignes du journal du service (paquet de support) et relais vers syslog."""

    def __init__(self, syslog: Syslog, n: int = LIGNES_MAX):
        super().__init__(logging.INFO)
        self.lignes: collections.deque = collections.deque(maxlen=n)
        self.syslog = syslog
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))

    def emit(self, r: logging.LogRecord) -> None:
        try:
            self.lignes.append(self.format(r))
            self.syslog.envoyer(SEVERITE.get(r.levelno, 6), r.name, f"{r.levelname} {r.getMessage()}")
        except Exception:                                # noqa: BLE001 : un journal ne fait jamais échouer l'appli
            pass


class Journaux:
    def __init__(self, appli, stock, audit):
        self.appli, self.stock, self.audit = appli, stock, audit
        self.syslog = Syslog(appli.nom, appli.hote)
        self.tampon: Tampon | None = None
        self.paquet_supplement = None                    # () -> {nom: texte}, fourni par l'appli
        self.apres_reglage: list = []                    # f(cfg) : l'appli règle aussi rsyslog, un autre service…

    def cfg(self) -> dict:
        return {**DEFAUT, **(self.stock.reglage("syslog", {}) or {})}

    def demarrer(self, racine: logging.Logger | None = None) -> None:
        """À appeler une fois, dans le processus du service : suit le journal Python et l'audit."""
        if self.tampon is None:
            self.tampon = Tampon(self.syslog)
            (racine or logging.getLogger()).addHandler(self.tampon)
            self.audit.ecouteurs.append(self._audit)
        self.syslog.configurer(self.cfg())

    def _audit(self, r: dict) -> None:
        self.syslog.envoyer(6 if r["resultat"] == "ok" else 4, "audit", json.dumps(
            {k: r[k] for k in ("acteur", "action", "objet", "methode", "resultat", "adresse")}, ensure_ascii=False))

    def publique(self) -> dict:
        return {"config": self.cfg(), "derniere_erreur": self.syslog.derniere_erreur, "perdus": self.syslog.perdus}

    def normaliser(self, corps: dict) -> dict:
        c = self.cfg()
        for k, v in corps.items():
            if k == "enabled":
                if not isinstance(v, bool):
                    raise Refus(422, "champ.booleen", champ=k)
            elif k == "host":
                if not isinstance(v, str) or (v.strip() and not _hote_valide(v.strip())):
                    raise Refus(422, "logs.serveur")
                v = v.strip()
            elif k == "port":
                if not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 65535:
                    raise Refus(422, "champ.entier", champ=k, min=1, max=65535)
            elif k == "protocol":
                if v not in ("udp", "tcp", "tls"):
                    raise Refus(422, "champ.choix", champ=k, choix="udp, tcp, tls")
            elif k == "ca_pem":
                if not isinstance(v, str) or len(v) > 20000 or (v.strip() and "-----BEGIN CERTIFICATE-----" not in v):
                    raise Refus(422, "acces.ad_pem")
                v = v.strip()
            else:
                continue
            c[k] = v
        if c["enabled"] and not c["host"]:
            raise Refus(422, "logs.serveur")
        return c

    def poser(self, corps: dict) -> dict:
        c = self.normaliser(corps)
        self.stock.poser("syslog", c)
        self.syslog.configurer(c)
        for f in self.apres_reglage:
            f(c)
        return c

    def paquet(self, nom_dossier: str) -> bytes:
        """Archive .tar.gz : version, journal du service, audit et contrôle de sa chaîne, fichiers de l'appli."""
        fichiers = {
            "version.txt": f"{self.appli.nom} {self.appli.version}\n",
            "service.log": "\n".join(self.tampon.lignes) + "\n" if self.tampon else "",
            "audit.json": json.dumps(self.audit.lister(limite=2000)["entrees"], ensure_ascii=False, indent=1),
            "audit-verification.json": json.dumps(self.audit.verifier()),
            **(self.paquet_supplement() if self.paquet_supplement else {})}
        sortie = io.BytesIO()
        with tarfile.open(fileobj=sortie, mode="w:gz") as t:
            for n, contenu in fichiers.items():
                b = contenu.encode()
                ti = tarfile.TarInfo(f"{nom_dossier}/{n}")
                ti.size, ti.mtime, ti.mode = len(b), int(time.time()), 0o644
                t.addfile(ti, io.BytesIO(b))
        return sortie.getvalue()
