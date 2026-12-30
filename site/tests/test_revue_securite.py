"""Non-régression de la revue de sécurité S3 (réception, analyse, stockage)."""
import asyncio
import time
from datetime import datetime

import pytest

from app.analyse import FUSEAU, analyser
from app.base import Base, iso, ligne_vers_dict
from app.reception import SURCOUT, TAILLE_MAX, Reception

PIEGES = [b"<13>1 0001-01-01T00:00:00+23:59 h a - - - x",
          b"<13>1 9999-12-31T23:59:59-23:59 h a - - - x",
          b"<13>Jan  1 0001 00:00:00 h a: x"]
LEGITIMES = [f"<14>Dec 20 14:00:{i:02d} srv{i} app[{i}]: ligne {i}".encode() for i in range(10)]


@pytest.fixture
def base(tmp_path):
    b = Base(tmp_path / "k.sqlite")
    b.reserve = 0
    yield b
    b.fermer()


def nb_messages(b: Base) -> int:
    return b._ecr.execute("SELECT COUNT(*) FROM messages").fetchone()[0]


# --- S3-01 : horodatage extrême = None, jamais le lot entier perdu, pas de pause d'une seconde
def test_s3_01_horodatages_extremes_ignores():
    for t in PIEGES:
        m = analyser(t, "192.0.2.1", "udp")
        assert m["horodatage"] is None and m["message"] == "x", t


def test_s3_01_lot_garde_malgre_pieges(base):
    async def scenario():
        r = Reception(base)
        tache = asyncio.create_task(r._ecrivain())
        debut = time.monotonic()
        for t in LEGITIMES[:5] + PIEGES + LEGITIMES[5:]:
            r.deposer(t, "192.0.2.1", "udp")
        while r.recus < 13 and time.monotonic() - debut < 5:
            await asyncio.sleep(0.01)
        tache.cancel()
        return r, time.monotonic() - debut

    r, duree = asyncio.run(scenario())
    assert r.recus == 13 and r.rejetes == 0 and nb_messages(base) == 13
    assert duree < 1


def test_s3_01_message_en_erreur_isole(base):
    lot = [analyser(t, "192.0.2.1", "udp") for t in LEGITIMES[:3]]
    lot[1]["hote"] = None            # NOT NULL : erreur de donnée sur un seul message
    lot[2]["horodatage"] = datetime(1, 1, 1, tzinfo=FUSEAU)    # inconvertible : horodatage None, message gardé
    sortie = base.inserer(lot)
    assert len(sortie) == 2 and nb_messages(base) == 2 and sortie[1]["horodatage"] is None


# --- S3-02 : 9999-12-31T23:30 UTC n'est plus stocké ; une valeur extrême déjà en base se lit sans erreur
def test_s3_02_lecture_tolerante(base):
    assert analyser(b"<11>1 9999-12-31T23:30:00+00:00 h a - - - x", "192.0.2.1", "udp")["horodatage"] is None
    assert iso(253402299000.0) is None and iso(1e300) is None and iso(0.0).startswith("1970-01-01")
    base.inserer([analyser(LEGITIMES[0], "192.0.2.1", "udp")])
    base._ecr.execute("UPDATE messages SET horodatage = 253402299000.0")
    with base.lecteur() as c:
        d = ligne_vers_dict(c.execute("SELECT * FROM messages").fetchone())
    assert d["horodatage"] is None and d["recu"]


# --- S3-03 : file bornée en octets ; en TCP, attente de place au lieu de rejeter
def test_s3_03_file_bornee_en_octets(base):
    async def scenario():
        r = Reception(base)
        r.file_octets_max = 4 * 1024 * 1024
        grosse = b"<13>" + b"A" * (TAILLE_MAX * 2)
        for _ in range(500):
            r.deposer(grosse, "192.0.2.1", "udp")
            assert r.octets_file <= r.file_octets_max
        return r

    r = asyncio.run(scenario())
    assert r.file.qsize() == r.file_octets_max // (TAILLE_MAX + SURCOUT)
    assert r.rejetes == 500 - r.file.qsize()


def test_s3_03_tcp_attend_de_la_place(base):
    async def scenario():
        r = Reception(base)
        r.file_octets_max = 3 * (1000 + SURCOUT)
        trame = b"<13>" + b"B" * 996
        for _ in range(3):
            r.deposer(trame, "192.0.2.1", "tcp")
        attente = asyncio.create_task(r.deposer_attente(trame, "192.0.2.1", "tcp"))
        await asyncio.sleep(0.05)
        bloque = not attente.done()
        r._retirer()
        await asyncio.wait_for(attente, 1)
        return r, bloque

    r, bloque = asyncio.run(scenario())
    assert bloque and r.rejetes == 0 and r.file.qsize() == 3 and r.octets_file == 3 * (1000 + SURCOUT)


# --- S3-04 : plafond de taille de la base (plus anciens purgés) et réserve d'espace libre
def test_s3_04_plafond_purge_les_plus_anciens(base):
    base.plafond = 2 * 1024 * 1024
    r = Reception(base)
    for n in range(40):
        lot = [(f"<14>Dec 20 14:00:00 h app: lot {n} {i} ".encode() + b"x" * 2000, "192.0.2.1", "udp")
               for i in range(100)]
        r._traiter(lot)
        assert base.taille() <= base.plafond + 512 * 1024      # un lot au plus au-dessus avant la purge suivante
    base.controler_espace()
    assert base.taille() <= base.plafond and base.purges_taille > 0
    premier, dernier = base._ecr.execute("SELECT MIN(id), MAX(id) FROM messages").fetchone()
    assert premier > 1 and dernier == 4000
    assert base._ecr.execute("SELECT COUNT(*) FROM messages_fts WHERE messages_fts MATCH 'lot'").fetchone()[0] \
        == nb_messages(base)


def test_s3_04_reserve_libre_refuse(base):
    base.reserve = 1 << 62
    r = Reception(base)
    assert r._traiter([(t, "192.0.2.1", "udp") for t in LEGITIMES]) == []
    assert r.rejetes == 10 and nb_messages(base) == 0


def test_s3_04_reglages_env(tmp_path, monkeypatch):
    monkeypatch.setenv("KYSLOG_BASE_MAX_GO", "0.5")
    monkeypatch.setenv("KYSLOG_RESERVE_LIBRE_MO", "64")
    b = Base(tmp_path / "e.sqlite")
    assert b.plafond == 512 * 1024 ** 2 and b.reserve == 64 * 1024 ** 2
    b.fermer()
    monkeypatch.setenv("KYSLOG_BASE_MAX_GO", "")
    b = Base(tmp_path / "f.sqlite")
    assert 0 < b.plafond < b._disque().total
    b.fermer()


# --- S3-05 : délais TCP (inactivité, trame commencée) et plafond par IP
def test_s3_05_tcp_delais_et_plafond_par_ip(base):
    async def ferme(lecteur, delai):
        try:
            return await asyncio.wait_for(lecteur.read(100), delai) == b""
        except ConnectionError:
            return True

    async def scenario():
        r = Reception(base)
        r.tcp_inactivite, r.tcp_trame, r.tcp_par_ip = 0.4, 0.2, 2
        serveur = await asyncio.start_server(r._client_tcp, "127.0.0.1", 0)
        port = serveur.sockets[0].getsockname()[1]
        res = {}
        lent, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(b"<13>trame jamais finie")                 # slowloris : trame commencée, jamais terminée
        await w1.drain()
        debut = time.monotonic()
        res["trame"] = await ferme(lent, 2) and time.monotonic() - debut < 1
        muet, w2 = await asyncio.open_connection("127.0.0.1", port)
        debut = time.monotonic()
        res["inactif"] = await ferme(muet, 2) and 0.3 < time.monotonic() - debut < 1.5
        conns = [await asyncio.open_connection("127.0.0.1", port) for _ in range(3)]
        await asyncio.sleep(0.05)
        res["par_ip"] = await ferme(conns[2][0], 0.15)
        for _, w in conns + [(lent, w1), (muet, w2)]:
            w.close()
        serveur.close()
        return res

    assert asyncio.run(scenario()) == {"trame": True, "inactif": True, "par_ip": True}


# --- S3-07 : champs RFC 5424 bornés, hostname invalide = IP source
def test_s3_07_champs_5424_bornes():
    m = analyser(f"<13>1 - {'h' * 56000} {'a' * 100} {'p' * 200} {'i' * 50} - x".encode(), "192.0.2.9", "udp")
    assert m["hote"] == "192.0.2.9" and len(m["appli"]) == 48 and len(m["pid"]) == 128 and len(m["msgid"]) == 32
    assert analyser("<13>1 - hôte a - - - x".encode(), "192.0.2.9", "udp")["hote"] == "192.0.2.9"
    assert analyser(f"<13>1 - {'h' * 255} a - - - x".encode(), "192.0.2.9", "udp")["hote"] == "h" * 255


# --- S3-17 : une ligne qui commence par des chiffres sans espace n'avale pas les trames suivantes
def test_s3_17_comptage_octets_non_ambigu():
    async def trames(donnees: bytes) -> list[bytes]:
        lecteur = asyncio.StreamReader()
        lecteur.feed_data(donnees)
        lecteur.feed_eof()
        sortie = []
        while debut := await lecteur.read(1):
            sortie.append(await Reception._lire_trame(lecteur, debut))
        return sortie

    assert asyncio.run(trames(b"12\n<14>a b: c\n")) == [b"12\n", b"<14>a b: c\n"]
    assert asyncio.run(trames(b"8 <13>abcd2026-12-20 x\n")) == [b"<13>abcd", b"2026-12-20 x\n"]
    assert asyncio.run(trames(b"1234567 y\n")) == [b"1234567 y\n"]
