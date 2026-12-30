# SPDX-License-Identifier: AGPL-3.0-or-later
"""Messages syslog reçus pendant que kyslog est remplacé (mise en service d'une mise à jour sans vrai redémarrage) : prises
gardées par systemd (simulé ici : même protocole, sd_notify(3) et sd_listen_fds(3)), file rangée jusqu'au dernier message."""
import array
import asyncio
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from app import prises
from app.base import Base
from app.reception import Reception

SITE = Path(__file__).resolve().parents[1]
SERVICE = '''
import asyncio, sys
from pathlib import Path
from app.base import Base
from app.reception import Reception
async def vie():
    b = Base(Path(sys.argv[1])); r = Reception(b)
    await r.demarrer("127.0.0.1", int(sys.argv[2]), int(sys.argv[2]))
    print("pret", flush=True)
    await asyncio.to_thread(sys.stdin.readline)
    await r.arreter(); b.fermer()
asyncio.run(vie())
'''


class Systemd:
    """Garde les prises que le service lui confie et les rend au suivant, à partir du descripteur 3."""

    def __init__(self, t):
        self.t, self.garde = t, {}
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.s.bind(str(t / "notify"))
        self.s.settimeout(.2)
        self.port = libre()

    def lire(self):
        while True:
            try:
                texte, anc, _, _ = self.s.recvmsg(4096, 1024)
            except TimeoutError:
                return
            fds = array.array("i")
            for _, _, d in anc:
                fds.frombytes(d[:len(d) - len(d) % 4])
            [os.set_inheritable(f, False) for f in fds]          # comme systemd : jamais transmises en double
            c = dict(x.split("=", 1) for x in texte.decode().split("\n"))
            if c.get("FDSTORE"):
                assert c["FDPOLL"] == "0"
                self.garde[c["FDNAME"]] = fds[0]
            elif c.get("FDSTOREREMOVE"):
                fd = self.garde.pop(c["FDNAME"], None)
                fd is not None and os.close(fd)
            else:
                [os.close(f) for f in fds]

    def service(self):
        noms = list(self.garde)

        def prises_en_3():
            hautes = [os.dup2(self.garde[n], 100 + i, inheritable=False) for i, n in enumerate(noms)]
            for i, f in enumerate(hautes):
                os.dup2(f, 3 + i, inheritable=True)
        env = os.environ | {"PYTHONPATH": f"{SITE}:{SITE}/app/_vendor", "NOTIFY_SOCKET": str(self.t / "notify"),
                            "LISTEN_FDS": str(len(noms)), "LISTEN_FDNAMES": ":".join(noms)}
        p = subprocess.Popen(["/bin/sh", "-c", 'LISTEN_PID=$$ exec "$@"', "sh", sys.executable, "-c", SERVICE, str(self.t / "k.sqlite"),
                              str(self.port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env, cwd=self.t,
                             close_fds=False, preexec_fn=prises_en_3)
        # systemd lit ses messages pendant que le service démarre : il ferme son double des anciennes prises
        fini = threading.Event()
        lecteur = threading.Thread(target=lambda: [self.lire() for _ in iter(fini.is_set, True)])
        lecteur.start()
        try:
            assert p.stdout.readline() == "pret\n"
        finally:
            fini.set()
            lecteur.join()
        self.lire()
        return p


def libre() -> int:
    for _ in range(50):
        with socket.socket() as a, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as b:
            a.bind(("127.0.0.1", 0))
            try:
                b.bind(a.getsockname())
                return a.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("aucun port libre")


def arreter(p):
    p.communicate("\n", timeout=60)
    assert p.returncode == 0


def test_aucun_message_perdu_pendant_le_remplacement(tmp_path):
    sd = Systemd(tmp_path)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.connect(("127.0.0.1", sd.port))
    p = sd.service()
    assert set(sd.garde) == {"syslog-udp", "syslog-tcp"}
    tcp = socket.create_connection(("127.0.0.1", sd.port))
    for i in range(300):
        udp.send(f"<14>Dec 20 14:00:00 h app: avant {i}".encode())
        tcp.sendall(f"<14>Dec 20 14:00:00 h app: tcp avant {i}\n".encode())
    # la connexion ouverte reçoit la fin de sa trame avant l'arrêt
    fin = time.monotonic() + 20
    c = Base(tmp_path / "vide.sqlite")
    c.fermer()
    while compter(tmp_path, "avant") < 600 and time.monotonic() < fin:
        time.sleep(.05)
    arreter(p)
    # aucun service : le noyau garde
    for i in range(300):
        udp.send(f"<14>Dec 20 14:00:00 h app: pendant {i}".encode())
    t2 = socket.create_connection(("127.0.0.1", sd.port), timeout=5)
    t2.sendall(b"<14>Dec 20 14:00:00 h app: tcp pendant\n")
    p = sd.service()
    udp.send(b"<14>Dec 20 14:00:00 h app: apres")
    fin = time.monotonic() + 20
    while compter(tmp_path, "pendant") + compter(tmp_path, "apres") < 302 and time.monotonic() < fin:
        time.sleep(.05)
    arreter(p)
    assert (compter(tmp_path, "avant"), compter(tmp_path, "pendant"), compter(tmp_path, "apres")) == (600, 301, 1)


def compter(t, mot) -> int:
    import sqlite3
    c = sqlite3.connect(f"file:{t}/k.sqlite?mode=ro", uri=True)
    try:
        return c.execute("SELECT count(*) FROM messages WHERE message LIKE ?", (f"%{mot}%",)).fetchone()[0]
    finally:
        c.close()


def test_arret_range_toute_la_file(tmp_path):
    """Avant : le dernier lot, en cours d'insertion, n'était pas attendu et la base se fermait sous lui."""
    async def scenario():
        b = Base(tmp_path / "k.sqlite")
        r = Reception(b)
        vrai = r._traiter
        r._traiter = lambda lot: (time.sleep(.3), vrai(lot))[1]
        port = libre()
        await r.demarrer("127.0.0.1", port, port)
        _, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(b"<14>Dec 20 14:00:00 h app: trame com")
        for i in range(2500):
            r.deposer(f"<14>Dec 20 14:00:00 h app: lot {i}".encode(), "192.0.2.1", "udp")
        await asyncio.sleep(.1)
        a = asyncio.create_task(r.arreter())
        await asyncio.sleep(.1)
        w.write(b"mencee\n")
        await a
        b.fermer()
        w.close()
        return r
    r = asyncio.run(scenario())
    assert compter(tmp_path, "lot") == 2500 and compter(tmp_path, "trame commencee") == 1
    assert r.recus == 2501 and r.rejetes == 0 and not r._connexions


def test_arret_borne_malgre_une_trame_jamais_finie(tmp_path):
    async def scenario():
        b = Base(tmp_path / "k.sqlite")
        r = Reception(b)
        port = libre()
        await r.demarrer("127.0.0.1", port, port)
        _, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(b"<14>jamais finie")
        await asyncio.sleep(.1)
        t = time.monotonic()
        await r.arreter()
        b.fermer()
        w.close()
        return time.monotonic() - t
    assert 2.9 <= asyncio.run(scenario()) < 5


@pytest.mark.parametrize("piege", ["autre port", "connectee", "partagee", "filtre verrouille", "tcp sans ecoute", "bon", "filtre"])
def test_prise_rendue_controlee(piege):
    """La prise vient du service précédent, peut-être compromis : rien ne doit pouvoir rendre le journal sourd ou partiel."""
    port, type_ = libre(), socket.SOCK_STREAM if piege.startswith("tcp") else socket.SOCK_DGRAM
    s = socket.socket(socket.AF_INET, type_)
    if piege == "partagee":
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind(("127.0.0.1", port))
    if piege == "connectee":
        s.connect(("127.0.0.1", 9))
    if piege.startswith("filtre"):
        # « ret #0 » : tout est jeté par le noyau
        prog = array.array("B", struct.pack("HBBI", 6, 0, 0, 0))
        s.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HL", 1, prog.buffer_info()[0]))
        if piege == "filtre verrouille":
            s.setsockopt(socket.SOL_SOCKET, prises.SO_LOCK_FILTER, 1)
    with s:
        assert prises._conforme(s, type_, "127.0.0.1", port + (piege == "autre port")) is (piege in ("bon", "filtre"))
        if piege in ("bon", "filtre"):
            s.settimeout(2)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as e:
                e.sendto(b"x", ("127.0.0.1", port))
            assert s.recv(10) == b"x"


def test_prise_piegee_remplacee(tmp_path):
    sd = Systemd(tmp_path)
    m = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    m.bind(("127.0.0.1", sd.port))
    m.connect(("127.0.0.1", 9))
    sd.garde = {"syslog-udp": m.detach(), "inconnue": os.open("/dev/null", os.O_RDONLY)}
    # l'ancienne prise tient encore le port : le service attend que systemd l'ait lâchée (BARRIER)
    p = sd.service()
    assert set(sd.garde) == {"syslog-udp", "syslog-tcp"}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as e:
        e.sendto(b"<14>Dec 20 14:00:00 h app: neuve", ("127.0.0.1", sd.port))
    fin = time.monotonic() + 10
    while compter(tmp_path, "neuve") < 1 and time.monotonic() < fin:
        time.sleep(.05)
    arreter(p)
    assert compter(tmp_path, "neuve") == 1


@pytest.mark.parametrize("option", [(socket.IPPROTO_UDP, 100, 2), None])
def test_option_sourde_ne_survit_pas(monkeypatch, option):
    """Prise conforme mais rendue sourde (UDP_ENCAP) par le service précédent : la neuve reçoit. Sans piège : tout ce qui
    attendait est rendu, et rien n'est perdu d'un émetteur qui continue pendant l'échange."""
    port = libre()
    vieille = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    vieille.bind(("127.0.0.1", port))
    if option:
        vieille.setsockopt(*option)
    monkeypatch.setattr(prises, "_recues", lambda: {"syslog-udp": [vieille]})
    monkeypatch.setattr(prises, "_dire", lambda *a: False)
    e = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for i in range(50):
        e.sendto(b"attente %d" % i, ("127.0.0.1", port))
    fini, n = threading.Event(), [0]

    def emettre():
        while not fini.is_set() and n[0] < 150:
            e.sendto(b"pendant %d" % n[0], ("127.0.0.1", port))
            n[0] += 1
    t = threading.Thread(target=emettre)
    t.start()
    out, gardes = prises.ouvrir("127.0.0.1", port, 0)
    fini.set()
    t.join()
    e.sendto(b"apres", ("127.0.0.1", port))
    s, recus = out["syslog-udp"], [d for d, _ in gardes["syslog-udp"]]
    assert vieille.fileno() == -1 and s.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 0
    s.settimeout(1)
    while recus[-1:] != [b"apres"]:
        recus.append(s.recv(100))
    if not option:
        assert len(recus) == 50 + n[0] + 1
    e.close(), s.close()


@pytest.mark.parametrize("nom", ["cachee", "syslog-udp"])
def test_double_de_l_ecoute_tcp_sous_un_autre_nom(tmp_path, nom):
    """Laissé à systemd par un service compromis : il tiendrait le port et la version suivante ne démarrerait plus."""
    sd = Systemd(tmp_path)
    m = socket.create_server(("127.0.0.1", sd.port))
    sd.garde = {"syslog-tcp": m.fileno(), nom: os.dup(m.fileno())}
    m.detach()
    p = sd.service()
    assert set(sd.garde) == {"syslog-udp", "syslog-tcp"}
    socket.create_connection(("127.0.0.1", sd.port), timeout=5).close()
    arreter(p)


def test_ecoute_tcp_sans_reuseaddr_ne_bloque_pas_le_port(tmp_path):
    """Laissée par un service compromis avec une connexion en attente : acceptée puis fermée, elle tiendrait le port une minute."""
    sd = Systemd(tmp_path)
    m = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    m.bind(("127.0.0.1", sd.port))
    m.listen(8)
    client = socket.create_connection(("127.0.0.1", sd.port), timeout=5)
    client.sendall(b"<13>piege\n")
    sd.garde = {"syslog-tcp": m.detach()}
    p = sd.service()
    socket.create_connection(("127.0.0.1", sd.port), timeout=5).close()
    client.close()
    arreter(p)


def test_port_libere_un_instant_trop_tard():
    port = libre()
    m = socket.create_server(("127.0.0.1", port))
    threading.Timer(.3, m.close).start()
    prises._neuve(socket.SOCK_STREAM, "127.0.0.1", port).close()
    with socket.create_server(("127.0.0.1", port)), pytest.raises(OSError):
        prises._neuve(socket.SOCK_STREAM, "127.0.0.1", port)


def test_sans_systemd_rien_ne_change(monkeypatch):
    for x in ("NOTIFY_SOCKET", "LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        monkeypatch.delenv(x, raising=False)
    port = libre()
    r, gardes = prises.ouvrir("127.0.0.1", port, 0)
    assert gardes == {"syslog-udp": []} and set(r) == {"syslog-udp"} and r["syslog-udp"].getsockname() == ("127.0.0.1", port)
    r["syslog-udp"].close()


def test_unite_garde_les_prises_et_laisse_le_temps_de_ranger():
    from app import reception
    from ksocle import appliance
    commune = (Path(appliance.__file__).parents[1] / "systeme/service.in").read_text()
    u = commune + (SITE.parent / "appliance/systemd/kyslog.service.d/kyslog.conf").read_text()
    assert {"NotifyAccess=main", "FileDescriptorStoreMax=4", "FileDescriptorStorePreserve=yes"} <= set(u.splitlines())
    grace = int(re.search(r"--timeout-graceful-shutdown (\d+)", u)[1])
    assert int(re.findall(r"(?m)^TimeoutStopSec=(\d+)$", u)[-1]) >= grace + reception.ARRET_TCP + reception.ARRET_FILE + 10
