# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prises d'écoute syslog gardées par systemd pendant un redémarrage du service (sd_notify(3) FDSTORE, unité :
FileDescriptorStoreMax / FileDescriptorStorePreserve). Le noyau continue d'y ranger les datagrammes UDP (tampon de 8 Mio) et
d'accepter les connexions TCP pendant que kyslog est remplacé ; la nouvelle version les lit en premier. Sans systemd
(conteneur, essais) : prises ouvertes ici, comme avant.

Une prise rendue vient du service précédent, peut-être compromis : elle est vidée de ce qu'elle contient puis fermée, jamais
gardée (une option posée dessus, comme UDP_ENCAP ou IP_MINTTL, rendrait la réception muette d'une version à l'autre). Une
neuve la remplace : en UDP elle est ouverte avant que l'ancienne soit vidée, aucun message ne tombe entre les deux ; en TCP,
quelques millisecondes sans écoute. Une prise qui n'est pas l'écoute attendue est fermée sans être lue."""
from __future__ import annotations

import array
import errno
import logging
import os
import socket
import time

log = logging.getLogger("kyslog.prises")
SO_DETACH_FILTER, SO_LOCK_FILTER = 27, 44          # asm-generic/socket.h, absents du module socket
TAMPON = 8 * 1024 * 1024
ATTENTE_TCP = 512                                  # connexions acceptées par le noyau pendant la coupure
BIND_MAX = 2                                       # secondes
VIDER_MAX = 5                                      # secondes
NOMS = {"syslog-udp": socket.SOCK_DGRAM, "syslog-tcp": socket.SOCK_STREAM}


def _dire(texte: str, *fds: int) -> bool:
    """Message à systemd (NOTIFY_SOCKET) ; False sans systemd ou en échec : la prise n'est alors pas gardée, rien de plus."""
    adresse = os.environ.get("NOTIFY_SOCKET", "")
    if not adresse:
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as s:
            s.connect("\0" + adresse[1:] if adresse[0] == "@" else adresse)
            s.sendmsg([texte.encode()], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else [])
        return True
    except OSError as e:
        log.warning("prise non gardée par systemd : %s", e)
        return False


def _recues() -> dict[str, list[socket.socket]]:
    """Prises rendues par systemd (sd_listen_fds(3)) : une seule fois, variables retirées."""
    pid, n, noms = (os.environ.pop(f"LISTEN_{x}", "") for x in ("PID", "FDS", "FDNAMES"))
    if pid != str(os.getpid()) or not n.isdigit():
        return {}
    r: dict[str, list[socket.socket]] = {}
    noms = noms.split(":")
    for i in range(min(int(n), 64)):
        rendues = r.setdefault(noms[i] if i < len(noms) else "", [])
        try:
            s = socket.socket(fileno=3 + i)
        except OSError:                            # pas une prise
            os.close(3 + i)
        else:
            os.set_inheritable(s.fileno(), False)
            rendues.append(s)
    return r


def _conforme(s: socket.socket, type_: int, hote: str, port: int) -> bool:
    try:
        if (s.family, s.type, s.getsockname()) != (socket.AF_INET, type_, (hote, port)):
            return False
        if s.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT) or s.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16).strip(b"\0") \
                or bool(s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)) != (type_ == socket.SOCK_STREAM) \
                or s.getsockopt(socket.SOL_SOCKET, SO_LOCK_FILTER):
            return False
        if type_ == socket.SOCK_STREAM and not s.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR):
            return False                           # ses connexions, une fois acceptées puis fermées, tiendraient le port une minute
        try:
            s.getpeername()
            return False                           # UDP connectée : ne recevrait plus que d'une seule source
        except OSError:
            pass
        try:
            s.setsockopt(socket.SOL_SOCKET, SO_DETACH_FILTER, 0)
        except FileNotFoundError:                  # aucun filtre
            pass
        return True
    except OSError:
        return False


def _neuve(type_: int, hote: str, port: int, partage: bool = False) -> socket.socket:
    s = socket.socket(socket.AF_INET, type_)
    try:
        if type_ == socket.SOCK_STREAM or partage:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if type_ == socket.SOCK_DGRAM:
            # tampon agrandi avant de recevoir (rafales) ; le noyau le plafonne à net.core.rmem_max de l'hôte
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, TAMPON)
        fin = time.monotonic() + (0 if partage else BIND_MAX)
        while True:
            try:
                s.bind((hote, port))
                break
            except OSError as e:                   # systemd peut fermer l'ancienne prise un instant après avoir répondu
                if e.errno != errno.EADDRINUSE or time.monotonic() >= fin:
                    raise
                time.sleep(0.01)
        if type_ == socket.SOCK_STREAM:
            s.listen(ATTENTE_TCP)
        elif partage:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        s.setblocking(False)
        return s
    except BaseException:
        s.close()
        raise


def _vider(s: socket.socket, type_: int) -> list:
    """Ce que le noyau a gardé pendant l'arrêt : [(message, adresse)] en UDP, [connexion] en TCP. Borné en nombre et en temps."""
    r, fin = [], time.monotonic() + VIDER_MAX
    s.setblocking(False)
    try:
        while len(r) < (200_000 if type_ == socket.SOCK_DGRAM else 2 * ATTENTE_TCP) and time.monotonic() < fin:
            r.append(s.recvfrom(65535) if type_ == socket.SOCK_DGRAM else s.accept()[0])
    except OSError:                                # BlockingIOError : plus rien
        pass
    return r


def ouvrir(hote: str, port_udp: int, port_tcp: int) -> tuple[dict[str, socket.socket], dict[str, list]]:
    """({nom: prise neuve en écoute, non bloquante}, {nom: reçu pendant l'arrêt}) pour chaque port non nul ; confiées à systemd."""
    recues, out, gardes = _recues(), {}, {}
    ecoutes = {"syslog-udp": port_udp, "syslog-tcp": port_tcp}
    # d'abord tout ce qui n'est pas repris : un double laissé sous un autre nom tiendrait le port et empêcherait de démarrer
    a_retirer = [nom for nom, l in recues.items() if not (ecoutes.get(nom) and len(l) == 1
                 and _conforme(l[0], NOMS[nom], hote, ecoutes[nom]))]
    for nom in a_retirer:
        log.warning("prise rendue par systemd refusée : %s", nom if nom in NOMS else "nom inconnu")
        for x in recues.pop(nom):
            x.close()
        _dire(f"FDSTOREREMOVE=1\nFDNAME={nom}")
    if a_retirer:
        _attendre_retrait()
    # TCP d'abord : si son port est refusé, les messages UDP gardés n'ont pas encore été sortis du noyau
    for nom, port in (("syslog-tcp", port_tcp), ("syslog-udp", port_udp)):
        type_, bonne = NOMS[nom], next(iter(recues.get(nom, ())), None)
        s, garde = None, []
        if bonne is not None and type_ == socket.SOCK_DGRAM:
            try:                                   # la dernière ouverte reçoit : rien ne tombe entre les deux
                bonne.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s = _neuve(type_, hote, port, True)
            except OSError as e:
                log.warning("prise %s : ancienne fermée avant d'ouvrir la neuve (%s)", nom, e)
        if bonne is not None:
            garde = _vider(bonne, type_)
            bonne.close()
            _dire(f"FDSTOREREMOVE=1\nFDNAME={nom}")
            _attendre_retrait()
        if not port:
            continue
        s = s or _neuve(type_, hote, port)
        _dire(f"FDSTORE=1\nFDPOLL=0\nFDNAME={nom}", s.fileno())
        if garde:
            log.info("%s : %d reçus pendant le redémarrage, repris", nom, len(garde))
        out[nom], gardes[nom] = s, garde
    return out, gardes


def _attendre_retrait() -> None:
    """systemd doit avoir fermé l'ancienne prise avant que le port soit repris : BARRIER=1 (sd_notify_barrier(3)) rend la main
    quand tous les messages déjà envoyés sont traités."""
    r, w = os.pipe2(os.O_CLOEXEC)
    try:
        envoye = _dire("BARRIER=1", w)
        os.close(w)
        w = -1
        if envoye:
            import select
            p = select.poll()
            p.register(r, 0)                       # POLLHUP : systemd a fermé son bout
            p.poll(5000)
    finally:
        os.close(r)
        if w >= 0:
            os.close(w)
