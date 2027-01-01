# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sauvegarde de l'application (norme docs/norme-sauvegarde-applis.md du workspace) : fichier `.kbak` qui contient
TOUT l'état de l'appli, distinct du fichier de configuration (page Configuration, YAML déclaratif).

Contenu : tout le dossier de données (<données>, /data dans le conteneur) — bases SQLite copiées par l'API de
sauvegarde de SQLite (cohérentes à chaud), secrets (<données>/secrets : secrets Keycloak / AD / SMTP, phrase de
passe des sauvegardes chiffrée ; jamais la clé de signature des sessions, voir EXCLUS_SECRETS), autres fichiers tels quels — sauf ce que l'appli exclut (`exclure`,
motifs relatifs à <données>) et le dossier de travail <données>/appbackup (copies locales, fichiers reçus). L'appli
peut ajouter des sources hors du dossier de données (`extras` : dossiers ou fichiers, même en lecture seule) et élaguer une copie
(`elaguer`, ex. journaux au-delà de N jours, selon ses `options`).

Restauration : contrôle (appli, version ≤ installée, déchiffrement, sha256), aperçu, sauvegarde automatique de l'état
courant (<données>/appbackup/avant-restauration), puis le fichier vérifié est posé en attente et le processus s'arrête ;
au démarrage suivant (`restauration_au_demarrage`, appelé par l'appli AVANT d'ouvrir ses bases), les fichiers sont
remplacés à l'identique (les fichiers absents de la sauvegarde sont retirés), la clé de signature des sessions est
effacée (régénérée par l'appli au démarrage : toute session ouverte avant est fermée), puis l'appli démarre sur
l'état restauré.
Le conteneur doit redémarrer seul (restart: unless-stopped).

Sauvegarde planifiée : tous les jours à l'heure dite (02:00 par défaut), vers une destination (destinations.py),
rétention N fichiers (14 par défaut) ; échec ou retard = problème d'alerte (e-mail si les alertes sont réglées) et
message syslog si réglé. La phrase de passe et le mot de passe de la destination sont gardés chiffrés
(AES-256-GCM, clé de la machine <données>/secrets/appbackup.key), jamais renvoyés par l'API.
"""
from __future__ import annotations

import asyncio
import base64
import fnmatch
import json
import logging
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import destinations as dest
from . import kbak
from ..sceau import SceauErreur
from .messages import Refus

log = logging.getLogger("socle.sauvegarde")

DOSSIER = "appbackup"                     # <données>/appbackup : hors sauvegarde
# coupure automatique (ksocle.coupure) : état jamais sauvegardé ni écrasé / effacé par une restauration (une
# restauration ne rouvre pas une interface coupée)
EXCLUS_TOUJOURS = (f"{DOSSIER}/*", "*-wal", "*-shm", "*-journal", "*.tmp", "*.partiel", "securite/coupure.json",
                   "securite/coupure-console.json")
# clé de signature des cookies de session : jamais dans un .kbak (qui a la sauvegarde et sa phrase forgerait une session
# administrateur, revue kuvago 0.1.0 KV-ATK-06) ; une ancienne sauvegarde qui la contient est restaurée sans elle, et
# la restauration l'efface : l'appli en tire une neuve au démarrage (Acces), les sessions d'avant ne valent plus
EXCLUS_SECRETS = ("secrets/session.key",)
SQLITE_MAGIC = b"SQLite format 3\x00"
GARDE_LOCALE = 3                          # copies gardées dans <données>/appbackup/fichiers si la destination est ailleurs
GARDE_AVANT = 3                           # sauvegardes automatiques avant restauration gardées
MAX_RECU = 8 << 30                        # taille maximale d'un fichier reçu (8 Gio)
RETARD = 26 * 3600
_HEURE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
_HOTE = re.compile(r"^[A-Za-z0-9._-]{0,63}$")
_ID = re.compile(r"^[A-Za-z0-9_-]{8,40}$")
DEFAUT = {"planif": {"actif": False, "heure": "02:00", "depuis": None}, "retention": 14, "hote": "",
          "destination": {"type": "local", "chemin": "", "serveur": "", "port": 0, "partage": "", "export": "",
                          "utilisateur": "", "domaine": "", "empreinte": ""},
          "options": {}, "syslog": {"actif": False, "serveur": "", "port": 514}}
TITRES = {
    "appbackup.echec": ("Sauvegarde de l'application en échec : {e}", "Application backup failed: {e}"),
    "appbackup.retard": ("Aucune sauvegarde de l'application réussie depuis {h} h", "No successful application backup for {h} h"),
}


# ---------------------------------------------------------------------------------------------- périmètre
def _exclu(rel: str, exclure) -> bool:
    return any(fnmatch.fnmatchcase(rel, m) or fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1], m)
               for m in (*EXCLUS_TOUJOURS, *exclure)) or rel.startswith(DOSSIER + "/") or rel in EXCLUS_SECRETS


def lister(racine: Path, exclure=()) -> list[str]:
    """Fichiers réguliers de `racine` compris dans la sauvegarde (chemins relatifs POSIX, triés)."""
    racine = Path(racine)
    sortie = []
    if not racine.is_dir():
        return sortie
    for dossier, sous, fichiers in os.walk(racine, followlinks=False):
        d = Path(dossier)
        rel_d = d.relative_to(racine).as_posix()
        if rel_d == DOSSIER or rel_d.startswith(DOSSIER + "/"):
            sous[:] = []
            continue
        sous[:] = sorted(s for s in sous if not (d / s).is_symlink())
        for f in sorted(fichiers):
            p = d / f
            rel = p.relative_to(racine).as_posix()
            if p.is_symlink() or not p.is_file() or _exclu(rel, exclure):
                continue
            sortie.append(rel)
    return sortie


def est_sqlite(p: Path) -> bool:
    try:
        with open(p, "rb") as f:
            return f.read(16) == SQLITE_MAGIC
    except OSError:
        return False


def copier_sqlite(source: Path, cible: Path) -> None:
    """Copie cohérente à chaud (API de sauvegarde de SQLite), sans WAL dans la copie."""
    s = sqlite3.connect(str(source), timeout=30)
    d = sqlite3.connect(str(cible))
    try:
        s.backup(d)
        d.execute("PRAGMA journal_mode=DELETE")
    finally:
        d.close()
        s.close()


def _ecrire_fichier(source: Path, cible: Path) -> None:
    cible.parent.mkdir(parents=True, exist_ok=True)
    tmp = cible.with_name(cible.name + ".restau-tmp")
    shutil.copyfile(source, tmp)
    os.chmod(tmp, 0o600)
    os.replace(tmp, cible)


def restauration_au_demarrage(racine: Path, exclure=(), extras: dict | None = None) -> dict | None:
    """À appeler par l'appli au démarrage, AVANT d'ouvrir ses bases : applique une restauration posée en attente."""
    racine = Path(racine)
    attente = racine / DOSSIER / "restauration" / "EN-ATTENTE"
    if not attente.is_file():
        return None
    try:
        info = json.loads(attente.read_text())
        rid = info["id"]
        if not _ID.match(rid):
            raise ValueError(rid)
        source = racine / DOSSIER / "restauration" / rid / "data"
        manifeste = json.loads((racine / DOSSIER / "restauration" / rid / "manifest.json").read_text())
    except (OSError, ValueError, KeyError) as e:
        log.error("restauration en attente illisible (%s) : abandonnée", e)
        attente.unlink(missing_ok=True)
        return None
    presents = {f["path"] for f in manifeste["files"]}
    fichiers = sorted(p[len("data/files/"):] for p in presents if p.startswith("data/files/")
                      and p[len("data/files/"):] not in EXCLUS_SECRETS)     # .kbak d'avant ksocle 0.5.2 : clé ignorée
    for rel in fichiers:                                   # contrôle des chemins avant toute écriture
        if _exclu(rel, ()) or rel.startswith("/") or ".." in rel.split("/"):
            log.error("restauration refusée : chemin %s", rel)
            attente.unlink(missing_ok=True)
            return None
    for rel in lister(racine, exclure):
        if rel not in fichiers:
            (racine / rel).unlink(missing_ok=True)
    for rel in fichiers:
        cible = racine / rel
        if est_sqlite(source / "files" / rel):
            for suffixe in ("-wal", "-shm", "-journal"):
                Path(str(cible) + suffixe).unlink(missing_ok=True)
        _ecrire_fichier(source / "files" / rel, cible)
    for rel in EXCLUS_SECRETS:                             # nouvelle clé des sessions au démarrage (Acces)
        (racine / rel).unlink(missing_ok=True)
    secrets_dir = racine / "secrets"
    if secrets_dir.is_dir():
        os.chmod(secrets_dir, 0o700)
    en_attente = {}
    for nom, cible_extra in (extras or {}).items():
        prefixe = f"data/extra/{nom}/"
        rels = sorted(p[len(prefixe):] for p in presents if p.startswith(prefixe))
        if not rels:
            continue
        cible_extra = Path(cible_extra)
        if cible_extra.is_file() or (not cible_extra.exists() and "." in cible_extra.name and len(rels) == 1):
            cible_extra = cible_extra.parent                   # extra « fichier seul »
        if cible_extra.is_dir() and os.access(cible_extra, os.W_OK) and all(
                os.access(cible_extra / r, os.W_OK) for r in rels if (cible_extra / r).exists()):
            for rel in rels:
                _ecrire_fichier(source / "extra" / nom / rel, cible_extra / rel)
        else:                                              # source en lecture seule : fichiers rendus à part
            garde = racine / DOSSIER / "restaures" / time.strftime("%Y%m%d-%H%M%S") / nom
            for rel in rels:
                _ecrire_fichier(source / "extra" / nom / rel, garde / rel)
            en_attente[nom] = str(garde)
    fait = {"id": rid, "ts": time.time(), "fichier": info.get("fichier"), "entete": info.get("entete"),
            "acteur": info.get("acteur"), "methode": info.get("methode"), "adresse": info.get("adresse"),
            "fichiers": len(fichiers), "extras_a_part": en_attente}
    (racine / DOSSIER / "restauration-faite.json").write_text(json.dumps(fait))
    attente.unlink(missing_ok=True)
    shutil.rmtree(racine / DOSSIER / "restauration" / rid, ignore_errors=True)
    log.warning("sauvegarde %s restaurée (%d fichiers)", info.get("fichier"), len(fichiers))
    return fait


def _quitter() -> None:
    """Arrêt du processus après la réponse HTTP : le conteneur redémarre (restart: unless-stopped)."""
    def f():
        time.sleep(1.5)
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(20)
        os._exit(3)
    threading.Thread(target=f, daemon=True).start()


# ---------------------------------------------------------------------------------------------- sauvegarde
def autre_cible(avant: dict, d: dict) -> bool:
    """Le mot de passe enregistré irait ailleurs : autre serveur ou port, empreinte SSH changée ou retirée."""
    return any(avant.get(k) != d.get(k) for k in ("type", "serveur", "port")) \
        or bool(avant.get("empreinte") and avant["empreinte"] != d.get("empreinte"))


class Sauvegarde:
    def __init__(self, appli, stock, acces, audit, alertes, lecture: bool = False):
        """`lecture` : commande de secours qui lit les réglages à côté du service ; ni dossier ni état écrits."""
        self.appli, self.stock, self.acces, self.audit, self.alertes = appli, stock, acces, audit, alertes
        self.nom = appli.nom
        self.racine = Path(appli.donnees)
        self.dossier = self.racine / DOSSIER
        self.fichiers = self.dossier / "fichiers"
        self.exclure: list[str] = []                 # motifs relatifs à <données> exclus de la sauvegarde
        self.extras: dict[str, Path] = {}            # sources hors du dossier de données
        self.elaguer = None                          # (rel, copie sqlite, options) -> None
        self.options_schema: dict = {}               # nom -> {"type": "booleen"|"entier", "defaut", "min", "max", "fr", "en"}
        self.decrire = None                          # (racine des fichiers) -> [(libellé fr, libellé en, valeur)]
        self.quitter = _quitter
        self._verrou = threading.Lock()
        self._restaurations: dict[str, dict] = {}
        for d in () if lecture else (self.dossier, self.fichiers):
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        alertes.sources.append(self.problemes)
        for k, v in TITRES.items():
            alertes.titres.setdefault(k, v)
        if not lecture:
            self._apres_restauration()

    # ------------------------------------------------------------------ secrets scellés (clé de la machine)
    def _cle(self) -> bytes:
        v = self.acces.lire_secret("appbackup.key")
        if not v:
            v = base64.b64encode(secrets.token_bytes(32)).decode()
            self.acces.ecrire_secret("appbackup.key", v)
        return base64.b64decode(v)

    def _sceller(self, nom: str, valeur: str) -> None:
        n = secrets.token_bytes(12)
        self.acces.ecrire_secret(nom, base64.b64encode(n + AESGCM(self._cle()).encrypt(n, valeur.encode(), nom.encode())).decode())

    def _desceller(self, nom: str) -> str:
        v = self.acces.lire_secret(nom)
        if not v:
            return ""
        try:
            b = base64.b64decode(v)
            return AESGCM(self._cle()).decrypt(b[:12], b[12:], nom.encode()).decode()
        except (InvalidTag, ValueError):
            log.error("secret %s illisible (clé de la machine changée ?)", nom)
            return ""

    # ------------------------------------------------------------------ réglages
    def cfg(self) -> dict:
        c = json.loads(json.dumps(DEFAUT))
        r = self.stock.reglage("appbackup", {}) or {}
        for k, v in r.items():
            if isinstance(v, dict) and isinstance(c.get(k), dict):
                c[k].update(v)
            else:
                c[k] = v
        opts = {k: s.get("defaut") for k, s in self.options_schema.items()}
        opts.update({k: v for k, v in (c.get("options") or {}).items() if k in self.options_schema})
        c["options"] = opts
        return c

    def hote(self, c: dict | None = None) -> str:
        return kbak.hote_propre((c or self.cfg())["hote"] or socket.gethostname())

    def etat(self) -> dict:
        return self.stock.reglage("appbackup_etat", {}) or {}

    def _etat_poser(self, **k) -> None:
        e = self.etat()
        e.update(k)
        self.stock.poser("appbackup_etat", e)

    def prochaine(self, c: dict | None = None) -> float | None:
        c = c or self.cfg()
        if not c["planif"]["actif"]:
            return None
        h, m = map(int, c["planif"]["heure"].split(":"))
        maint = datetime.now()
        p = maint.replace(hour=h, minute=m, second=0, microsecond=0)
        if self.etat().get("planif_jour") == maint.strftime("%F"):
            p += timedelta(days=1)                       # déjà faite aujourd'hui : demain
        elif p < maint:
            p = maint                                    # heure passée, pas encore faite : au prochain tour (1 min)
        return p.timestamp()

    def publique(self) -> dict:
        c = self.cfg()
        return {**c, "phrase_definie": bool(self._desceller("appbackup-phrase")),
                "mot_de_passe_defini": bool(self._desceller("appbackup-dest-mdp")),
                "hote_effectif": self.hote(c), "destination_libelle": dest.libelle(c["destination"], self.fichiers),
                "options_schema": self.options_schema, "etat": self.etat(), "prochaine": self.prochaine(c),
                "locaux": self.locaux(), "ports": dest.PORTS, "en_cours": self._verrou.locked()}

    def statut(self) -> dict:
        """Résumé pour le tableau de bord (rôle lecture)."""
        c, e = self.cfg(), self.etat()
        return {"planif": c["planif"]["actif"], "heure": c["planif"]["heure"], "derniere": e.get("derniere"),
                "derniere_reussite": e.get("derniere_reussite"), "prochaine": self.prochaine(c),
                "destination": c["destination"]["type"], "en_cours": self._verrou.locked()}

    def poser(self, corps: dict, ident=None, adresse: str = "") -> dict:
        if not isinstance(corps, dict):
            raise Refus(400, "corps.json")
        c = self.cfg()
        avant_actif = c["planif"]["actif"]
        if "planif" in corps:
            p = corps["planif"]
            if not isinstance(p, dict):
                raise Refus(422, "corps.json")
            if "actif" in p:
                if not isinstance(p["actif"], bool):
                    raise Refus(422, "champ.booleen", champ="planif.actif")
                c["planif"]["actif"] = p["actif"]
            if "heure" in p:
                if not isinstance(p["heure"], str) or not _HEURE.match(p["heure"]):
                    raise Refus(422, "appbackup.heure")
                c["planif"]["heure"] = p["heure"]
        if c["planif"]["actif"] and (not avant_actif or not c["planif"].get("depuis")):
            c["planif"]["depuis"] = time.time()
        if c["planif"]["actif"] and ("planif" in corps):
            # première exécution à la prochaine échéance (pas de rattrapage le jour même si l'heure est passée)
            maint = datetime.now()
            jour = maint.strftime("%F")
            if maint.strftime("%H:%M") >= c["planif"]["heure"]:
                self._etat_poser(planif_jour=jour)
            elif self.etat().get("planif_jour") == jour:
                self._etat_poser(planif_jour=None)
        if "retention" in corps:
            r = corps["retention"]
            if not isinstance(r, int) or isinstance(r, bool) or not 1 <= r <= 365:
                raise Refus(422, "champ.entier", champ="retention", min=1, max=365)
            c["retention"] = r
        if "hote" in corps:
            if not isinstance(corps["hote"], str) or not _HOTE.match(corps["hote"].strip()):
                raise Refus(422, "appbackup.hote")
            c["hote"] = corps["hote"].strip()
        if "destination" in corps:
            nouvelle = dest.normaliser({**c["destination"], **(corps["destination"] or {})}, self.fichiers)
            if autre_cible(c["destination"], nouvelle) and "mot_de_passe" not in corps:
                self.acces.effacer_secret("appbackup-dest-mdp")      # autre serveur : l'ancien mot de passe ne vaut plus
            if nouvelle["type"] == "sftp" and nouvelle["serveur"] != c["destination"]["serveur"] \
                    and not (corps["destination"] or {}).get("empreinte"):
                nouvelle["empreinte"] = ""
            c["destination"] = nouvelle
        if "options" in corps:
            o = corps["options"]
            if not isinstance(o, dict):
                raise Refus(422, "corps.json")
            for k, v in o.items():
                s = self.options_schema.get(k)
                if not s:
                    raise Refus(422, "config.section", s=k)
                if s["type"] == "booleen" and not isinstance(v, bool):
                    raise Refus(422, "champ.booleen", champ=k)
                if s["type"] == "entier" and (not isinstance(v, int) or isinstance(v, bool)
                                              or not s.get("min", 0) <= v <= s.get("max", 10 ** 9)):
                    raise Refus(422, "champ.entier", champ=k, min=s.get("min", 0), max=s.get("max", 10 ** 9))
                c["options"][k] = v
        if "syslog" in corps:
            s = corps["syslog"]
            if not isinstance(s, dict):
                raise Refus(422, "corps.json")
            sl = dict(c["syslog"])
            if "actif" in s:
                if not isinstance(s["actif"], bool):
                    raise Refus(422, "champ.booleen", champ="syslog.actif")
                sl["actif"] = s["actif"]
            if "serveur" in s:
                v = str(s["serveur"] or "").strip()
                if v and not dest._HOTE.match(v):
                    raise Refus(422, "appbackup.dest_serveur")
                sl["serveur"] = v
            if "port" in s:
                if not isinstance(s["port"], int) or isinstance(s["port"], bool) or not 1 <= s["port"] <= 65535:
                    raise Refus(422, "champ.entier", champ="syslog.port", min=1, max=65535)
                sl["port"] = s["port"]
            if sl["actif"] and not sl["serveur"]:
                raise Refus(422, "appbackup.dest_serveur")
            c["syslog"] = sl
        secrets_changes = []
        if corps.get("phrase") is not None:
            ph = corps["phrase"]
            if not isinstance(ph, str) or len(ph) < 12 or len(ph) > 1024:
                raise Refus(422, "config.phrase")
            if corps.get("phrase_confirmation") is not None and corps["phrase_confirmation"] != ph:
                raise Refus(422, "appbackup.phrase_conf")
            self._sceller("appbackup-phrase", ph)
            secrets_changes.append("phrase")
        if corps.get("mot_de_passe"):
            if not isinstance(corps["mot_de_passe"], str) or len(corps["mot_de_passe"]) > 1024:
                raise Refus(422, "champ.texte", champ="mot_de_passe", n=1024)
            self._sceller("appbackup-dest-mdp", corps["mot_de_passe"])
            secrets_changes.append("mot_de_passe")
        if corps.get("effacer_mot_de_passe") is True:
            self.acces.effacer_secret("appbackup-dest-mdp")
            secrets_changes.append("mot_de_passe")
        if c["planif"]["actif"] and not self._desceller("appbackup-phrase"):
            raise Refus(422, "appbackup.sans_phrase")
        a_ecrire = {k: v for k, v in c.items()}
        self.stock.poser("appbackup", a_ecrire)
        if ident is not None:
            detail = {k: corps[k] for k in ("planif", "retention", "hote", "options", "syslog") if k in corps}
            if "destination" in corps:
                detail["destination"] = c["destination"]
            if secrets_changes:
                detail["secrets"] = secrets_changes
            self.audit.ecrire(ident.utilisateur, ident.methode, "appbackup.settings", "", detail, "ok", adresse)
        return self.publique()

    # ------------------------------------------------------------------ destination
    def _destination(self, brouillon: dict | None = None, mdp: str | None = None):
        c = self.cfg()
        d = dest.normaliser({**c["destination"], **(brouillon or {})}, self.fichiers) if brouillon else c["destination"]
        if mdp is None:
            mdp = self._desceller("appbackup-dest-mdp")
            if mdp and autre_cible(c["destination"], d):
                raise Refus(422, "appbackup.dest_mdp")
        return d, dest.ouvrir(d, mdp, self.fichiers)

    def destination_de(self, suffixe: str):
        """Destination réglée, limitée aux fichiers de ce suffixe (configurations signées de l'appliance)."""
        return dest.ouvrir(self.cfg()["destination"], self._desceller("appbackup-dest-mdp"), self.fichiers, suffixe)

    def tester(self, brouillon: dict | None = None, mdp: str | None = None) -> dict:
        d, o = self._destination(brouillon, mdp or None)
        r = o.tester()
        return {**r, "destination": dest.libelle(d, self.fichiers)}

    def lister_destination(self, brouillon: dict | None = None, mdp: str | None = None) -> list[dict]:
        _, o = self._destination(brouillon, mdp or None)
        return self._trier(o.lister())

    def _trier(self, l: list[dict]) -> list[dict]:
        for f in l:
            m = re.search(r"-(\d{8}-\d{6})-v(.+)\.kbak$", f["nom"])
            f["date"] = datetime.strptime(m.group(1), "%Y%m%d-%H%M%S").timestamp() if m else None
            f["version"] = m.group(2) if m else None
            f["appli"] = f["nom"].startswith(self.nom + "-")
        return sorted(l, key=lambda f: (f["date"] or 0, f["nom"]), reverse=True)

    def locaux(self) -> list[dict]:
        if not self.fichiers.is_dir():
            return []
        return self._trier([{"nom": f.name, "taille": f.stat().st_size} for f in self.fichiers.iterdir()
                            if f.is_file() and kbak.nom_valide(f.name)])

    def chemin_local(self, nom: str) -> Path:
        if not kbak.nom_valide(nom) or not (self.fichiers / nom).is_file():
            raise Refus(404, "appbackup.fichier_inconnu")
        return self.fichiers / nom

    def supprimer_local(self, nom: str, ident, adresse: str) -> None:
        self.chemin_local(nom).unlink()
        self.audit.ecrire(ident.utilisateur, ident.methode, "appbackup.delete", nom, None, "ok", adresse)

    def _retention(self, o, garde: int, hote: str) -> list[str]:
        prefixe = f"{self.nom}-{hote}-"
        miens = [f for f in self._trier(o.lister()) if f["nom"].startswith(prefixe) and kbak.nom_valide(f["nom"])]
        retires = []
        for f in miens[garde:]:
            try:
                o.supprimer(f["nom"])
                retires.append(f["nom"])
            except Refus as e:
                log.warning("rétention : %s non supprimé (%s)", f["nom"], e.message)
        return retires

    # ------------------------------------------------------------------ création
    def creer(self, phrase: str | None = None, dossier: Path | None = None) -> tuple[Path, dict]:
        """Crée un fichier .kbak (phrase donnée, sinon celle des sauvegardes planifiées) ; renvoie chemin et en-tête."""
        phrase = phrase or self._desceller("appbackup-phrase")
        if not phrase:
            raise Refus(422, "appbackup.sans_phrase")
        if len(phrase) < 12:
            raise Refus(422, "config.phrase")
        c = self.cfg()
        t = time.time()
        hote = self.hote(c)
        meta = {"app": self.nom, "version": self.appli.version, "created": kbak.horodatage(t), "host": hote}
        travail = self.dossier / f".travail-{secrets.token_hex(6)}"
        sortie_dir = dossier or self.fichiers
        sortie_dir.mkdir(parents=True, exist_ok=True)
        try:
            (travail / "data").mkdir(parents=True)
            elements: list[tuple[str, Path]] = []
            bases = []
            for rel in lister(self.racine, self.exclure):
                src, copie = self.racine / rel, travail / "data" / "files" / rel
                copie.parent.mkdir(parents=True, exist_ok=True)
                try:
                    if est_sqlite(src):
                        copier_sqlite(src, copie)
                        if self.elaguer:
                            self.elaguer(rel, copie, c["options"])
                        bases.append(rel)
                    else:
                        shutil.copyfile(src, copie)
                except FileNotFoundError:
                    continue                                   # fichier disparu pendant la sauvegarde
                elements.append((f"data/files/{rel}", copie))
            for nom, racine_extra in self.extras.items():
                racine_extra = Path(racine_extra)
                if racine_extra.is_file():                     # fichier seul (ex. catalogue) : rangé sous son nom
                    racine_extra, rels = racine_extra.parent, [racine_extra.name]
                else:
                    rels = lister(racine_extra)
                for rel in rels:
                    copie = travail / "data" / "extra" / nom / rel
                    copie.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(racine_extra / rel, copie)
                    elements.append((f"data/extra/{nom}/{rel}", copie))
            info = travail / "data" / "meta.json"
            info.write_text(json.dumps({"app": self.nom, "version": self.appli.version, "options": c["options"],
                                        "bases": bases, "extras": sorted(self.extras),
                                        "exclus": [*EXCLUS_TOUJOURS, *EXCLUS_SECRETS, *self.exclure]}, ensure_ascii=False))
            elements.insert(0, ("data/meta.json", info))
            manifeste = {**meta, "files": [{"path": n, "size": p.stat().st_size, "sha256": kbak.sha256_fichier(p)}
                                           for n, p in elements]}
            archive = travail / "archive.tar.zst"
            kbak.ecrire_archive(archive, manifeste, elements, t)
            nom = kbak.nom_fichier(self.nom, hote, self.appli.version, t)
            final = sortie_dir / nom
            tmp = sortie_dir / (nom + ".partiel")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                entete = kbak.chiffrer(archive, f, meta, phrase)
            os.replace(tmp, final)
            return final, entete
        finally:
            shutil.rmtree(travail, ignore_errors=True)

    def executer(self, declencheur: str = "manuel", ident=None, adresse: str = "") -> dict:
        """Sauvegarde complète : création, envoi vers la destination, rétention ; état, audit, syslog."""
        if not self._verrou.acquire(blocking=False):
            raise Refus(409, "appbackup.occupe")
        debut = time.time()
        c = self.cfg()
        res = {"ts": debut, "declencheur": declencheur, "ok": False, "destination": dest.libelle(c["destination"], self.fichiers)}
        try:
            chemin, entete = self.creer()
            res.update(nom=chemin.name, taille=chemin.stat().st_size, sha256=entete["sha256"])
            d = c["destination"]
            locale = d["type"] == "local" and not d["chemin"]
            if not locale:
                o = dest.ouvrir(d, self._desceller("appbackup-dest-mdp"), self.fichiers)
                o.envoyer(chemin, chemin.name)
                res["retires"] = self._retention(o, c["retention"], self.hote(c))
                self._retention(dest.ouvrir({"type": "local", "chemin": ""}, "", self.fichiers), GARDE_LOCALE, self.hote(c))
            else:
                res["retires"] = self._retention(dest.ouvrir(d, "", self.fichiers), c["retention"], self.hote(c))
            res["ok"] = True
        except Refus as e:
            res["erreur"] = e.message
            res["cle"] = e.cle
        except Exception as e:                               # noqa: BLE001 : toute panne est notée et signalée
            log.exception("sauvegarde de l'application en échec")
            res["erreur"] = f"{type(e).__name__}: {e}"[:300]
        finally:
            self._verrou.release()
        res["duree"] = round(time.time() - debut, 2)
        maj = {"derniere": res}
        if res["ok"]:
            maj["derniere_reussite"] = res
        self._etat_poser(**maj)
        acteur, methode = (ident.utilisateur, ident.methode) if ident else ("systeme", "planif")
        self.audit.ecrire(acteur, methode, "appbackup.run", res.get("nom", ""),
                          {k: res.get(k) for k in ("declencheur", "destination", "taille", "erreur", "duree")},
                          "ok" if res["ok"] else "echec", adresse)
        self._syslog(res, c)
        if not res["ok"]:
            log.error("sauvegarde de l'application en échec : %s", res.get("erreur"))
        else:
            log.info("sauvegarde de l'application %s -> %s (%d octets)", res["nom"], res["destination"], res["taille"])
        return res

    def _syslog(self, res: dict, c: dict) -> None:
        s = c["syslog"]
        if not (s.get("actif") and s.get("serveur")):
            return
        grav = 6 if res["ok"] else 3
        texte = (f"appbackup ok {res.get('nom')} {res.get('taille')} octets -> {res.get('destination')}" if res["ok"]
                 else f"appbackup ECHEC : {res.get('erreur')} (destination {res.get('destination')})")
        trame = f"<{8 + grav}>1 {kbak.horodatage()} {self.hote(c)} {self.nom} - appbackup - {texte}".encode("utf-8")[:2048]
        try:
            for fam, _, _, _, adr in socket.getaddrinfo(s["serveur"], s["port"], type=socket.SOCK_DGRAM)[:1]:
                with socket.socket(fam, socket.SOCK_DGRAM) as so:
                    so.sendto(trame, adr)
        except OSError as e:
            log.warning("syslog %s:%s injoignable : %s", s["serveur"], s["port"], e)

    def problemes(self) -> list[dict]:
        c, e = self.cfg(), self.etat()
        out = []
        d = e.get("derniere")
        if d and not d.get("ok"):
            out.append({"cle": "appbackup.echec", "niveau": "crit", "code": "appbackup.echec",
                        "params": {"e": d.get("erreur") or "?"}})
        if c["planif"]["actif"]:
            ref = (e.get("derniere_reussite") or {}).get("ts") or c["planif"].get("depuis") or time.time()
            if time.time() - ref > RETARD:
                out.append({"cle": "appbackup.retard", "niveau": "warn", "code": "appbackup.retard",
                            "params": {"h": int((time.time() - ref) // 3600)}})
        return out

    # ------------------------------------------------------------------ planification
    def tour(self) -> None:
        c = self.cfg()
        if not c["planif"]["actif"]:
            return
        maint = datetime.now()
        jour = maint.strftime("%F")
        if maint.strftime("%H:%M") < c["planif"]["heure"] or self.etat().get("planif_jour") == jour:
            return
        self._etat_poser(planif_jour=jour)
        try:
            self.executer("planifiee")
        except Refus as e:
            log.warning("sauvegarde planifiée non lancée : %s", e.message)

    async def boucle(self) -> None:
        while True:
            try:
                await asyncio.to_thread(self.tour)
            except Exception:
                log.exception("tour de la sauvegarde planifiée en échec")
            await asyncio.sleep(60)

    # ------------------------------------------------------------------ restauration
    def _nettoyer(self) -> None:
        maint = time.time()
        for k, v in list(self._restaurations.items()):
            if v["exp"] < maint:
                self._restaurations.pop(k, None)
                shutil.rmtree(self.dossier / "restauration" / k, ignore_errors=True)
                (self.dossier / "recus" / f"{k}.kbak").unlink(missing_ok=True)

    def recevoir_debut(self) -> tuple[str, Path]:
        self._nettoyer()
        rid = secrets.token_urlsafe(12)
        d = self.dossier / "recus"
        d.mkdir(parents=True, exist_ok=True)
        return rid, d / f"{rid}.kbak"

    def recevoir_fin(self, rid: str, chemin: Path, nom: str = "") -> dict:
        try:
            with open(chemin, "rb") as f:
                h, _ = kbak.lire_entete(f)
        except Refus:
            chemin.unlink(missing_ok=True)
            raise
        self._restaurations[rid] = {"exp": time.time() + 1800, "fichier": chemin, "nom": nom or chemin.name,
                                    "entete": h, "phrase": None, "pret": False}
        return {"id": rid, "entete": h, "nom": nom or chemin.name, "taille": chemin.stat().st_size,
                "compatible": self._compatibilite(h)}

    def _compatibilite(self, h: dict) -> dict:
        try:
            kbak.controler_entete(h, self.nom, self.appli.version)
            return {"ok": True}
        except Refus as e:
            return {"ok": False, "detail": e.message, "key": e.cle}

    def depuis_destination(self, nom: str, brouillon: dict | None = None, mdp: str | None = None) -> dict:
        if not kbak.nom_valide(nom):
            raise Refus(404, "appbackup.fichier_inconnu")
        _, o = self._destination(brouillon, mdp or None)
        rid, chemin = self.recevoir_debut()
        try:
            o.recuperer(nom, chemin, MAX_RECU)
        except Refus:
            chemin.unlink(missing_ok=True)
            raise
        return self.recevoir_fin(rid, chemin, nom)

    def depuis_local(self, nom: str) -> dict:
        src = self.chemin_local(nom)
        rid, chemin = self.recevoir_debut()
        shutil.copyfile(src, chemin)
        return self.recevoir_fin(rid, chemin, nom)

    def _resume_bases(self, racine: Path) -> list[dict]:
        out = []
        for rel in lister(racine, self.exclure):
            p = racine / rel
            if not est_sqlite(p):
                continue
            try:
                con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
                try:
                    tables = [r[0] for r in con.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' "
                        "AND sql NOT LIKE 'CREATE VIRTUAL%' ORDER BY name")]
                    tables = [x for x in tables if "_fts" not in x][:60]
                    out.append({"base": rel, "tables": {x: con.execute(f'SELECT count(*) FROM "{x}"').fetchone()[0]
                                                        for x in tables}})
                finally:
                    con.close()
            except sqlite3.Error as e:
                out.append({"base": rel, "erreur": str(e)[:200]})
        return out

    def resumer(self, racine: Path) -> list:
        """Lignes (libellé fr, libellé en, nombre) de l'aperçu : tables du socle puis celles de l'appli (`decrire`)."""
        lignes = []
        try:
            rel = Path(self.appli.base).resolve().relative_to(self.racine.resolve())
        except ValueError:
            rel = None
        if rel is not None and (racine / rel).is_file():
            try:
                con = sqlite3.connect(f"file:{racine / rel}?mode=ro", uri=True)
                try:
                    for table, fr, en in (("socle_comptes", "Comptes locaux", "Local accounts"),
                                          ("socle_jetons", "Jetons d'API", "API tokens"),
                                          ("socle_audit", "Entrées du journal d'audit", "Audit log entries"),
                                          ("socle_revisions", "Révisions de configuration", "Configuration revisions")):
                        lignes.append((fr, en, con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]))
                finally:
                    con.close()
            except sqlite3.Error:
                pass
        if self.decrire:
            try:
                lignes += list(self.decrire(racine))
            except Exception as e:                       # noqa: BLE001 : l'aperçu reste affichable
                log.warning("aperçu de l'appli impossible : %s", e)
        return lignes

    def apercu(self, rid: str, phrase: str) -> dict:
        r = self._restaurations.get(rid or "")
        if not r or r["exp"] < time.time():
            raise Refus(400, "appbackup.restau_expiree")
        kbak.controler_entete(r["entete"], self.nom, self.appli.version)
        cible = self.dossier / "restauration" / rid
        shutil.rmtree(cible, ignore_errors=True)
        cible.mkdir(parents=True)
        archive = cible / "archive.tar.zst"
        try:
            kbak.dechiffrer(r["fichier"], phrase, archive)
            manifeste = kbak.extraire_archive(archive, cible, self.nom)
        except Refus:
            shutil.rmtree(cible, ignore_errors=True)
            raise
        finally:
            archive.unlink(missing_ok=True)
        (cible / "manifest.json").write_text(json.dumps(manifeste))
        r.update(phrase=phrase, pret=True, exp=time.time() + 1800, manifeste=manifeste)
        fichiers = cible / "data" / "files"
        meta = {}
        try:
            meta = json.loads((cible / "data" / "meta.json").read_text())
        except (OSError, ValueError):
            pass
        resume = {"sauvegarde": self.resumer(fichiers), "actuel": self.resumer(self.racine)}
        return {"id": rid, "entete": r["entete"], "nom": r["nom"], "options": meta.get("options", {}),
                "fichiers": [{"path": f["path"], "size": f["size"]} for f in manifeste["files"]],
                "taille": sum(f["size"] for f in manifeste["files"]), "bases": self._resume_bases(fichiers),
                "resume": resume, "extras": meta.get("extras", [])}

    def appliquer(self, rid: str, ident, adresse: str, preuve: dict | None = None) -> dict:
        r = self._restaurations.get(rid or "")
        if not r or not r.get("pret") or r["exp"] < time.time():
            raise Refus(400, "appbackup.restau_expiree")
        if not self._verrou.acquire(blocking=False):
            raise Refus(409, "appbackup.occupe")
        try:
            avant = self.dossier / "avant-restauration"
            chemin, _ = self.creer(self._desceller("appbackup-phrase") or r["phrase"], dossier=avant)
            self._retention(dest.ouvrir({"type": "local", "chemin": str(avant)}, "", self.fichiers), GARDE_AVANT,
                            self.hote())
            info = {"id": rid, "fichier": r["nom"], "entete": r["entete"], "avant": chemin.name,
                    "acteur": ident.utilisateur, "methode": ident.methode, "adresse": adresse, "ts": time.time()}
            if self.acces.garde is not None:               # accès de la sauvegarde scellés avant qu'elle soit appliquée
                try:
                    self.acces.garde.accepter_restauration(self.dossier / "restauration" / rid / "data" / "files",
                                                           str(Path(self.appli.base).relative_to(self.racine)), preuve=preuve)
                except SceauErreur as e:
                    log.error("%s", e)
                    raise Refus(503, "appbackup.sceau") from e
            attente = self.dossier / "restauration" / "EN-ATTENTE"
            attente.write_text(json.dumps(info))
        finally:
            self._verrou.release()
        self.audit.ecrire(ident.utilisateur, ident.methode, "appbackup.restore", r["nom"],
                          {"version": r["entete"]["version"], "created": r["entete"]["created"],
                           "host": r["entete"]["host"], "avant": chemin.name}, "ok", adresse)
        (self.dossier / "recus" / f"{rid}.kbak").unlink(missing_ok=True)
        self._restaurations.pop(rid, None)
        log.warning("restauration de %s programmée : arrêt du processus", r["nom"])
        self.quitter()
        return {"ok": True, "redemarrage": True, "avant": chemin.name}

    def _apres_restauration(self) -> None:
        f = self.dossier / "restauration-faite.json"
        if not f.is_file():
            return
        try:
            info = json.loads(f.read_text())
        except (OSError, ValueError):
            info = {}
        f.unlink(missing_ok=True)
        self._etat_poser(derniere_restauration={k: info.get(k) for k in ("ts", "fichier", "acteur", "fichiers",
                                                                           "extras_a_part")},
                         planif_jour=datetime.now().strftime("%F"))
        self.audit.ecrire(info.get("acteur") or "systeme", info.get("methode") or "systeme", "appbackup.restored",
                          info.get("fichier") or "", {"fichiers": info.get("fichiers"),
                                                      "extras_a_part": info.get("extras_a_part")}, "ok",
                          info.get("adresse") or "")
