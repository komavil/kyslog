"""Stockage SQLite (WAL) des messages + index plein texte FTS5 (contenu externe, tenu à jour par déclencheurs).

Un seul écrivain (le fil d'insertion par lots) ; les lectures ouvrent leur propre connexion en lecture seule.
Toutes les requêtes sont paramétrées : les filtres utilisateur ne sont jamais concaténés dans le SQL.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path

from .analyse import FACILITES, FUSEAU, GRAVITES, utc_ou_none

log = logging.getLogger("kyslog.base")

# Espace disque (le disque de données est partagé) : la base est plafonnée en taille (les plus anciens messages sont
# purgés au-delà) et l'insertion est refusée tant que l'espace libre du disque est sous la réserve minimale.
#   KYSLOG_BASE_MAX_GO     plafond de la base en Gio ; vide ou 0 = 70 % de la capacité du disque de données
#   KYSLOG_RESERVE_LIBRE_MO  espace libre minimal du disque en Mio (défaut 1024) ; 0 = pas de réserve
BASE_MAX_POURCENT = 70
RESERVE_LIBRE_DEFAUT_MO = 1024


def _env_nombre(nom: str, defaut: float) -> float:
    v = os.environ.get(nom, "").strip()
    try:
        return max(0.0, float(v)) if v else defaut
    except ValueError:
        log.warning("%s=%r ignoré (nombre attendu)", nom, v)
        return defaut

SCHEMA = """
PRAGMA auto_vacuum=INCREMENTAL;
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY,
  recu REAL NOT NULL,
  horodatage REAL,
  hote TEXT NOT NULL,
  ip_source TEXT NOT NULL,
  facilite INTEGER NOT NULL,
  gravite INTEGER NOT NULL,
  appli TEXT,
  pid TEXT,
  msgid TEXT,
  message TEXT NOT NULL,
  protocole TEXT NOT NULL,
  format TEXT NOT NULL,
  brut TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_recu ON messages(recu);
CREATE INDEX IF NOT EXISTS ix_hote ON messages(hote, recu);
CREATE INDEX IF NOT EXISTS ix_gravite ON messages(gravite, recu);
CREATE INDEX IF NOT EXISTS ix_appli ON messages(appli, recu);
CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
  message, hote, appli, content='messages', content_rowid='id', tokenize='unicode61 remove_diacritics 2');
CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
  INSERT INTO messages_fts(rowid, message, hote, appli) VALUES (new.id, new.message, new.hote, new.appli);
END;
CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
  INSERT INTO messages_fts(messages_fts, rowid, message, hote, appli)
  VALUES ('delete', old.id, old.message, old.hote, old.appli);
END;
CREATE TABLE IF NOT EXISTS reglages (cle TEXT PRIMARY KEY, valeur TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS comptes_locaux (
  utilisateur TEXT PRIMARY KEY, hash TEXT NOT NULL, totp TEXT NOT NULL, cree REAL NOT NULL, derniere REAL);
CREATE TABLE IF NOT EXISTS sources (
  hote TEXT NOT NULL, ip_source TEXT NOT NULL, premier REAL NOT NULL, dernier REAL NOT NULL, total INTEGER NOT NULL,
  PRIMARY KEY (hote, ip_source));
"""

COLONNES = "id, recu, horodatage, hote, ip_source, facilite, gravite, appli, pid, msgid, message, protocole, format"


def iso(t: float | None) -> str | None:
    if t is None:
        return None
    try:   # valeur extrême déjà en base (versions antérieures) : None plutôt qu'une erreur 500 à la lecture
        return datetime.fromtimestamp(t, FUSEAU).isoformat(timespec="milliseconds")
    except (OverflowError, ValueError, OSError):
        return None


def ligne_vers_dict(r: sqlite3.Row) -> dict:
    d = dict(r)
    d["recu"] = iso(d["recu"])
    d["horodatage"] = iso(d["horodatage"])
    d["facilite_nom"] = FACILITES[d["facilite"]] if 0 <= d["facilite"] < len(FACILITES) else str(d["facilite"])
    d["gravite_nom"] = GRAVITES[d["gravite"]]
    return d


_MOT_FTS = re.compile(r"^(?:\w+\*?|AND|OR|NOT|NEAR|\(|\))$")


def preparer_fts(q: str) -> str:
    """Rend utilisable une saisie libre : un mot contenant des caractères que FTS5 refuse hors guillemets (tiret,
    point, deux-points, barre, @… : adresses IP, noms d'hôte, chemins) est mis entre guillemets = recherche de phrase.
    Les "phrases", préfixes*, AND/OR/NOT/NEAR et parenthèses saisis par l'utilisateur sont gardés tels quels."""
    sortie = []
    for m in re.finditer(r'"[^"]*"|\S+', q):
        jeton = m.group(0)
        if jeton.startswith('"') and jeton.endswith('"') and len(jeton) > 1:
            sortie.append(jeton)
        elif _MOT_FTS.match(jeton):
            sortie.append(jeton)
        else:
            sortie.append('"' + jeton.replace('"', '""') + '"')
    return " ".join(sortie)


class Filtres:
    """Filtres communs à /api/messages, /api/direct, /api/stats et /api/export.csv."""

    def __init__(self, q: str | None = None, hotes: list[str] | None = None, applis: list[str] | None = None,
                 ip: str | None = None, gravite_max: int | None = None, facilites: list[int] | None = None,
                 depuis: float | None = None, jusqua: float | None = None):
        self.q = (q or "").strip() or None
        self.hotes = [h for h in (hotes or []) if h]
        self.applis = [a for a in (applis or []) if a]
        self.ip = ip or None
        self.gravite_max = gravite_max
        self.facilites = facilites or []
        self.depuis, self.jusqua = depuis, jusqua

    def sql(self) -> tuple[str, list]:
        c, p = [], []
        if self.q:
            c.append("m.id IN (SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?)")
            p.append(preparer_fts(self.q))
        if self.hotes:
            c.append(f"m.hote IN ({','.join('?' * len(self.hotes))})")
            p += self.hotes
        if self.applis:
            c.append(f"m.appli IN ({','.join('?' * len(self.applis))})")
            p += self.applis
        if self.ip:
            c.append("m.ip_source = ?")
            p.append(self.ip)
        if self.gravite_max is not None:
            c.append("m.gravite <= ?")
            p.append(self.gravite_max)
        if self.facilites:
            c.append(f"m.facilite IN ({','.join('?' * len(self.facilites))})")
            p += self.facilites
        if self.depuis is not None:
            c.append("m.recu >= ?")
            p.append(self.depuis)
        if self.jusqua is not None:
            c.append("m.recu <= ?")
            p.append(self.jusqua)
        return (" AND ".join(c) or "1"), p

    def accepte(self, m: dict) -> bool:
        """Même filtre en mémoire, pour le direct (le plein texte : tous les mots, sans opérateurs FTS)."""
        if self.hotes and m["hote"] not in self.hotes:
            return False
        if self.applis and m["appli"] not in self.applis:
            return False
        if self.ip and m["ip_source"] != self.ip:
            return False
        if self.gravite_max is not None and m["gravite"] > self.gravite_max:
            return False
        if self.facilites and m["facilite"] not in self.facilites:
            return False
        if self.q:
            texte = f"{m['message']} {m['hote']} {m['appli'] or ''}".lower()
            mots = [w.strip('"*').lower() for w in self.q.split() if w.upper() not in ("AND", "OR", "NOT")]
            if not all(w in texte for w in mots if w):
                return False
        return True


class Base:
    def __init__(self, chemin: Path):
        self.chemin = chemin
        chemin.parent.mkdir(parents=True, exist_ok=True)
        self._ecr = sqlite3.connect(chemin, check_same_thread=False, isolation_level=None)
        self._ecr.executescript(SCHEMA)
        self._ecr.execute("PRAGMA synchronous=NORMAL")
        self._verrou = threading.Lock()
        go = _env_nombre("KYSLOG_BASE_MAX_GO", 0)
        self.plafond = int(go * 1024 ** 3) if go else int(self._disque().total * BASE_MAX_POURCENT / 100)
        self.reserve = int(_env_nombre("KYSLOG_RESERVE_LIBRE_MO", RESERVE_LIBRE_DEFAUT_MO) * 1024 ** 2)
        self.purges_taille = 0

    def _disque(self):
        return shutil.disk_usage(self.chemin.parent)

    # --- lecture ---
    def lecteur(self) -> sqlite3.Connection:
        c = sqlite3.connect(f"file:{self.chemin}?mode=ro", uri=True, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA query_only=1")
        return c

    # --- écriture ---
    def taille(self) -> int:
        """Octets occupés par les données : pages utilisées (les pages libérées par une purge sont réutilisées, même
        sur une base créée sans auto_vacuum). Le journal WAL n'est pas compté : il est borné par le point de contrôle
        automatique et ne rétrécit pas tant qu'un lecteur le tient (le compter ferait tout purger)."""
        with self._verrou:
            pages, libres, taille_page = (self._ecr.execute(f"PRAGMA {p}").fetchone()[0]
                                          for p in ("page_count", "freelist_count", "page_size"))
        return (pages - libres) * taille_page

    def controler_espace(self, par_lot: int = 2000) -> bool:
        """Appelé avant chaque lot : purge les plus anciens messages tant que la base dépasse son plafond (jusqu'à
        90 % du plafond), puis renvoie False si l'espace libre du disque est sous la réserve (lot à refuser)."""
        if self.plafond and self.taille() > self.plafond:
            cible, total = int(self.plafond * 0.9), 0
            while (taille := self.taille()) > cible:
                with self._verrou:
                    mini, maxi = self._ecr.execute("SELECT MIN(id), MAX(id) FROM messages").fetchone()
                    nb = (maxi - mini + 1) if mini is not None else 0     # estimation sans parcourir la table
                    # part de messages proportionnelle à l'excès (taille moyenne), par lots de par_lot au plus
                    a_supprimer = max(1, min(par_lot, -(-nb * (taille - cible) // taille)))
                    n = self._ecr.execute("DELETE FROM messages WHERE id IN "
                                          "(SELECT id FROM messages ORDER BY id LIMIT ?)", (a_supprimer,)).rowcount
                total += n
                if not n:
                    break
            with self._verrou:
                plus_ancien = self._ecr.execute("SELECT MIN(recu) FROM messages").fetchone()[0]
                if plus_ancien is not None:
                    self._ecr.execute("DELETE FROM sources WHERE dernier < ?", (plus_ancien,))
                self._ecr.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self._ecr.execute("PRAGMA incremental_vacuum")
            self.purges_taille += total
            log.warning("base au-delà de son plafond (%d octets) : %d messages les plus anciens supprimés",
                        self.plafond, total)
        return not self.reserve or self._disque().free >= self.reserve

    def inserer(self, lot: list[dict]) -> list[dict]:
        """Insère un lot dans une transaction, met à jour les sources ; renvoie les messages insérés avec leur id.
        Chaque message est isolé par un SAVEPOINT : une donnée pathologique n'annule jamais le reste du lot (elle
        est absente du résultat : l'appelant la compte en rejet)."""
        sortie = []
        with self._verrou:
            cur = self._ecr.cursor()
            cur.execute("BEGIN")
            try:
                for m in lot:
                    recu = utc_ou_none(m["recu"]) or time.time()
                    h = utc_ou_none(m["horodatage"])
                    cur.execute("SAVEPOINT msg")
                    try:
                        self._inserer_un(cur, m, recu, h, sortie)
                    except Exception:
                        log.warning("message rejeté à l'insertion (%s)", m.get("ip_source"), exc_info=True)
                        cur.execute("ROLLBACK TO msg")
                    cur.execute("RELEASE msg")
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return sortie

    @staticmethod
    def _inserer_un(cur: sqlite3.Cursor, m: dict, recu: float, h: float | None, sortie: list) -> None:
        cur.execute(
            "INSERT INTO messages (recu, horodatage, hote, ip_source, facilite, gravite, appli, pid, msgid,"
            " message, protocole, format, brut) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (recu, h, m["hote"], m["ip_source"], m["facilite"], m["gravite"], m["appli"], m["pid"],
             m["msgid"], m["message"], m["protocole"], m["format"], m["brut"]))
        ident = cur.lastrowid      # avant l'upsert des sources (une nouvelle source changerait lastrowid)
        cur.execute(
            "INSERT INTO sources (hote, ip_source, premier, dernier, total) VALUES (?,?,?,?,1) "
            "ON CONFLICT(hote, ip_source) DO UPDATE SET dernier=excluded.dernier, total=total+1",
            (m["hote"], m["ip_source"], recu, recu))
        sortie.append({"id": ident, "recu": recu, "horodatage": h, "hote": m["hote"],
                       "ip_source": m["ip_source"], "facilite": m["facilite"], "gravite": m["gravite"],
                       "appli": m["appli"], "pid": m["pid"], "msgid": m["msgid"], "message": m["message"],
                       "protocole": m["protocole"], "format": m["format"]})

    def reglage(self, cle: str, defaut: str) -> str:
        r = self._ecr.execute("SELECT valeur FROM reglages WHERE cle=?", (cle,)).fetchone()
        return r[0] if r else defaut

    def poser_reglage(self, cle: str, valeur: str) -> None:
        with self._verrou:
            self._ecr.execute("INSERT INTO reglages (cle, valeur) VALUES (?,?) "
                              "ON CONFLICT(cle) DO UPDATE SET valeur=excluded.valeur", (cle, valeur))

    def purger(self, avant: float, par_lot: int = 5000) -> int:
        """Supprime les messages reçus avant `avant` par petits lots (verrou rendu entre deux lots)."""
        total = 0
        while True:
            with self._verrou:
                n = self._ecr.execute(
                    "DELETE FROM messages WHERE id IN (SELECT id FROM messages WHERE recu < ? ORDER BY id LIMIT ?)",
                    (avant, par_lot)).rowcount
            total += n
            if n < par_lot:
                break
            time.sleep(0.05)
        if total:
            with self._verrou:
                self._ecr.execute("DELETE FROM sources WHERE dernier < ?", (avant,))
                self._ecr.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self._ecr.execute("PRAGMA incremental_vacuum")
        return total

    def fermer(self) -> None:
        with self._verrou:
            self._ecr.close()
