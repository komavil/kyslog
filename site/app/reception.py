"""Réception syslog UDP (RFC 5426) et TCP (RFC 6587 : comptage d'octets ou fin de ligne), file d'attente bornée
en nombre et en octets, insertion par lots dans un fil dédié, diffusion aux clients du direct (SSE).

Arrêt (`arreter`) : plus rien n'est lu des prises (le noyau garde la suite, app/prises.py), les trames TCP commencées
finissent, puis la file est rangée dans la base jusqu'au dernier message avant que celle-ci soit fermée."""
from __future__ import annotations

import asyncio
import logging
import os
import socket
import time

from .analyse import analyser
from .base import Base
from .prises import ATTENTE_TCP, ouvrir

log = logging.getLogger("kyslog.reception")


def _env_entier(nom: str, defaut: int) -> int:
    v = os.environ.get(nom, "").strip()
    try:
        return max(0, int(v)) if v else defaut
    except ValueError:
        log.warning("%s=%r ignoré (entier attendu)", nom, v)
        return defaut


TAILLE_MAX = 65535            # trame plus longue : tronquée (UDP ne dépasse pas 64 Kio)
FILE_MAX = 50000              # au-delà, les trames sont rejetées et comptées (jamais de RAM sans borne)
SURCOUT = 128                 # octets comptés en plus de la trame pour chaque entrée de la file (tuple, IP)
# plafond de la file en octets (64 Mio : tient dans le mem_limit 384m du compose, ~1 000 trames de 64 Kio)
FILE_OCTETS_MAX = _env_entier("KYSLOG_FILE_MAX_MO", 64) * 1024 * 1024
LOT_MAX = 1000
TCP_CLIENTS_MAX = 512
ARRET_TCP = 3                 # secondes laissées aux connexions pour finir la trame en cours
ARRET_FILE = 40               # secondes laissées à la file pour être rangée (unité : TimeoutStopSec)
TCP_PAR_IP = _env_entier("KYSLOG_TCP_PAR_IP", 32)                        # connexions TCP simultanées par IP
TCP_INACTIVITE = _env_entier("KYSLOG_TCP_INACTIVITE_S", 300)             # délai sans aucun octet reçu : fermeture
TCP_TRAME = _env_entier("KYSLOG_TCP_TRAME_S", 30)                        # délai pour finir une trame commencée


class Reception:
    def __init__(self, base: Base):
        self.base = base
        self.file: asyncio.Queue = asyncio.Queue(maxsize=FILE_MAX)
        self.abonnes: set[asyncio.Queue] = set()
        self.recus = 0
        self.rejetes = 0
        self.ecoute = {"udp": None, "tcp": None}
        self._taches: list[asyncio.Task] = []
        self._transport = None
        self._serveur = None
        self._tcp_clients = 0
        self._tcp_par_ip: dict[str, int] = {}
        self.tampon_udp = 0
        self.octets_file = 0
        self.file_octets_max = FILE_OCTETS_MAX
        self.tcp_par_ip, self.tcp_inactivite, self.tcp_trame = TCP_PAR_IP, TCP_INACTIVITE, TCP_TRAME
        self._place = asyncio.Event()
        self._connexions: dict[asyncio.Task, list] = {}      # connexion TCP → [entre deux trames ?, transport]
        self._fin = False
        self._reprises: set[asyncio.Task] = set()            # connexions acceptées pendant l'arrêt du service
        self.reveil = asyncio.Event()

    @property
    def taches(self) -> list[asyncio.Task]:
        return self._taches

    # --- entrée ---
    def _plein(self, taille: int) -> bool:
        return self.file.full() or self.octets_file + taille > self.file_octets_max

    def deposer(self, trame: bytes, ip: str, protocole: str) -> bool:
        """Dépôt sans attente (UDP) : file pleine en nombre ou en octets = trame rejetée et comptée."""
        if not trame.strip():
            return True
        trame = trame[:TAILLE_MAX]
        if self._plein(len(trame) + SURCOUT):
            self.rejetes += 1
            return False
        self.file.put_nowait((trame, ip, protocole))
        self.octets_file += len(trame) + SURCOUT
        self.reveil.set()
        return True

    async def deposer_attente(self, trame: bytes, ip: str, protocole: str) -> None:
        """Dépôt TCP : attend qu'il y ait de la place plutôt que de rejeter ; l'émetteur est ralenti par la fenêtre
        TCP (on ne lit pas plus vite que la file ne se vide)."""
        trame = trame[:TAILLE_MAX]
        while trame.strip() and self._plein(len(trame) + SURCOUT):
            self._place.clear()
            await self._place.wait()
        self.deposer(trame, ip, protocole)

    def _compter_sortie(self, entree: tuple) -> tuple:
        self.octets_file -= len(entree[0]) + SURCOUT
        self._place.set()
        return entree

    def _retirer(self) -> tuple:
        return self._compter_sortie(self.file.get_nowait())

    async def demarrer(self, hote: str, port_udp: int, port_tcp: int) -> None:
        boucle = asyncio.get_running_loop()
        recep = self

        class Udp(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                recep.deposer(data, addr[0], "udp")

        prises, gardes = ouvrir(hote, port_udp, port_tcp)
        if port_udp:
            sock = prises["syslog-udp"]
            self._transport, _ = await boucle.create_datagram_endpoint(Udp, sock=sock)
            self.tampon_udp = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            self.ecoute["udp"] = port_udp
        if port_tcp:
            self._serveur = await asyncio.start_server(self._client_tcp, sock=prises["syslog-tcp"], backlog=ATTENTE_TCP,
                                                       limit=TAILLE_MAX + 16)
            self.ecoute["tcp"] = port_tcp
        self._taches.append(asyncio.create_task(self._ecrivain()))
        for data, addr in gardes.get("syslog-udp", ()):          # reçus pendant l'arrêt : les premiers rangés
            await self.deposer_attente(data, addr[0], "udp")
        for conn in gardes.get("syslog-tcp", ()):
            conn.setblocking(False)
            try:
                flux = await asyncio.open_connection(sock=conn, limit=TAILLE_MAX + 16)
            except OSError:                                      # raccrochée entre-temps
                conn.close()
                continue
            t = asyncio.create_task(self._client_tcp(*flux))
            self._reprises.add(t)
            t.add_done_callback(self._reprises.discard)
        log.info("écoute udp=%s tcp=%s", port_udp, port_tcp)

    async def _client_tcp(self, lecteur: asyncio.StreamReader, ecrivain: asyncio.StreamWriter) -> None:
        ip = ecrivain.get_extra_info("peername")[0]
        if self._tcp_clients >= TCP_CLIENTS_MAX or self._tcp_par_ip.get(ip, 0) >= self.tcp_par_ip:
            ecrivain.close()
            return
        self._tcp_clients += 1
        self._tcp_par_ip[ip] = self._tcp_par_ip.get(ip, 0) + 1
        moi = asyncio.current_task()
        try:
            while True:
                self._connexions[moi] = [True, ecrivain.transport]
                # inactivité : aucun octet pendant tcp_inactivite s ; trame commencée : finie en tcp_trame s
                debut = await asyncio.wait_for(lecteur.read(1), self.tcp_inactivite or None)
                if not debut:
                    break
                self._connexions[moi][0] = False
                trame = await asyncio.wait_for(self._lire_trame(lecteur, debut), self.tcp_trame or None)
                await self.deposer_attente(trame, ip, "tcp")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, ValueError, TimeoutError):
            pass
        finally:
            self._connexions.pop(moi, None)
            self._tcp_clients -= 1
            if self._tcp_par_ip.get(ip, 0) <= 1:
                self._tcp_par_ip.pop(ip, None)
            else:
                self._tcp_par_ip[ip] -= 1
            ecrivain.close()

    @staticmethod
    async def _lire_trame(lecteur: asyncio.StreamReader, debut: bytes) -> bytes:
        if debut.isdigit():
            # RFC 6587 §3.4.1 « octet counting » : LONGUEUR SP TRAME. Les chiffres sont lus un à un (5 au plus,
            # TAILLE_MAX = 65535) : une ligne qui commence par un chiffre sans espace derrière (« 12\n »,
            # « 2026-12-20 … ») n'avale plus les trames suivantes jusqu'au prochain espace.
            chiffres = debut
            while len(chiffres) <= 5:
                c = await lecteur.readexactly(1)
                if not c.isdigit():
                    break
                chiffres += c
            else:
                c = b""
            if c == b" " and 0 < int(chiffres) <= TAILLE_MAX:
                return await lecteur.readexactly(int(chiffres))
            if c == b"\n":
                return chiffres + c
            return chiffres + c + await lecteur.readuntil(b"\n")   # texte libre commençant par un chiffre : une ligne
        # §3.4.2 « non-transparent framing » : fin de ligne (LF, ou NUL chez certains équipements)
        return debut + await lecteur.readuntil(b"\n")

    # --- insertion par lots ---
    async def _ecrivain(self) -> None:
        while True:
            # réveillé par un message ou par l'arrêt : la file vide ET l'arrêt demandé finissent la tâche
            while self.file.empty():
                if self._fin:
                    return
                self.reveil.clear()
                await self.reveil.wait()
            lot = [self._retirer()]
            while len(lot) < LOT_MAX:
                try:
                    lot.append(self._retirer())
                except asyncio.QueueEmpty:
                    break
            try:   # analyse + insertion hors de la boucle : elle reste libre pour vider le tampon UDP du noyau
                inseres = await asyncio.to_thread(self._traiter, lot)
            except Exception:   # erreur de la base elle-même (disque, verrou) : les erreurs de donnée sont isolées
                log.exception("insertion SQLite en échec : %d messages perdus", len(lot))
                self.rejetes += len(lot)
                await asyncio.sleep(1)
                continue
            self.recus += len(inseres)
            for q in list(self.abonnes):
                for m in inseres:
                    try:
                        q.put_nowait(m)
                    except asyncio.QueueFull:     # client du direct trop lent : on saute, il n'est pas bloquant
                        break

    def _traiter(self, lot: list) -> list[dict]:
        analyses = []
        for trame, ip, proto in lot:
            try:
                analyses.append(analyser(trame, ip, proto))
            except Exception:          # une trame pathologique ne doit pas bloquer les autres
                log.exception("analyse impossible (%s)", ip)
                self.rejetes += 1
        if not self.base.controler_espace():     # plafond de la base (purge) puis réserve d'espace libre du disque
            log.warning("espace libre du disque sous la réserve : %d messages refusés", len(analyses))
            self.rejetes += len(analyses)
            return []
        inseres = self.base.inserer(analyses)
        self.rejetes += len(analyses) - len(inseres)    # données rejetées une à une, le reste du lot est gardé
        return inseres

    async def arreter(self) -> None:
        """Rien de ce qui a été lu n'est perdu ; les deux attentes sont bornées."""
        if self._transport:
            self._transport.close()
        if self._serveur:
            self._serveur.close()
        fin, suspendues = time.monotonic() + ARRET_TCP, set()
        while self._connexions:
            for t, (repos, transport) in list(self._connexions.items()):
                if time.monotonic() >= fin or (repos and t in suspendues):
                    t.cancel()                               # rien en attente, ou trame jamais finie
                elif repos:                                  # plus de lecture ; ce qui vient d'arriver est traité d'ici le tour suivant
                    transport.pause_reading()
                    suspendues.add(t)
                elif t in suspendues:                        # trame commencée entre-temps : sa fin est attendue
                    transport.resume_reading()
                    suspendues.discard(t)
            await asyncio.sleep(0.02)
        self._fin = True
        self.reveil.set()
        if self._taches:
            await asyncio.wait(self._taches, timeout=ARRET_FILE)
        if not self.file.empty() or not all(t.done() for t in self._taches):
            log.error("arrêt : environ %d messages reçus non rangés en %d s", self.file.qsize(), ARRET_FILE)
        for t in self._taches:
            t.cancel()
