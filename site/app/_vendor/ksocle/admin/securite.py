# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Administration › Sécurité : CVE des paquets embarqués et état du durcissement.

- Inventaire : paquets Debian du système (dpkg), dépendances Python de l'appli, SBOM CycloneDX livré par l'appli
  (`Appli.sbom` / `<APPLI>_SBOM`, ou `socle.securite.sbom`) ; VEX livré par l'appli (`Appli.vex` / `<APPLI>_VEX`,
  plusieurs chemins séparés par « : »).
- Bases : Debian Security Tracker (téléchargée en entier, comparée ici) et OSV.dev (requête par lots : écosystème,
  nom et version de chaque paquet, rien d'autre). Accès réseau **désactivé tant qu'un administrateur n'a pas donné son
  accord** ; adresses réglables (miroir) ; hors ligne : base Debian ou export OSV importés à la main.
- Contrôle au démarrage puis une fois par jour, et « Vérifier maintenant » ; résultat gardé dans
  `<données>/securite/resultat.json`.
- Nouvelle CVE critique ou haute (hors « non concerné ») : problème de la page Alertes (e-mail si réglé), journal
  d'audit (`security.new_cve`), journal du serveur et syslog si réglé.
- Durcissement : `socle.securite.durcissement = () -> [{id, etat, detail_fr, detail_en}]` (immuable, verity,
  secureboot, tls, ports ou propres à l'appli) ; à défaut, ce que le socle sait lire lui-même, sinon « non fourni ».
- Ligne « Socle » (appliance immuable à images superposées) : `socle.securite.socle = dict | () -> dict | None`,
  `{"version": "0.0.1", "publiee": "0.0.2" | None, "verifie": <secondes epoch> | None}` (+ `publiees` ou `retard`
  facultatifs pour compter les versions de retard) ; absent ou `None` (image Docker) : ligne non affichée.
"""
from __future__ import annotations

import asyncio
import gzip
import json
import logging
import os
import secrets
import shutil
import socket
import ipaddress
import threading
import time
import re
from pathlib import Path

from .. import cve
from .messages import Refus

log = logging.getLogger("socle.securite")

PERIODE = 24 * 3600
MAX_IMPORT = 768 << 20
MAX_PROBLEME_IDS = 5
INTERVALLE_MANUEL = 300          # « Vérifier maintenant » : un contrôle manuel toutes les 5 minutes au plus
DEFAUT = {"actif": False, "consenti_par": None, "consenti_le": None, "debian_url": cve.DEBIAN_URL,
          "osv_url": cve.OSV_URL, "syslog": {"actif": False, "serveur": "", "port": 514}}
TITRES = {
    "securite.non_compares": ("Sécurité : {n} paquet(s) non comparé(s) à une base de CVE, absence de faille non vérifiée",
                              "Security: {n} package(s) not compared with a CVE database, absence of vulnerabilities not verified"),
    "securite.cve": ("Sécurité : {n} CVE critique(s) ou haute(s) à traiter, nouvelles : {ids}",
                     "Security: {n} critical or high CVE(s) to handle, new: {ids}"),
    "securite.echec": ("Sécurité : le contrôle des CVE a échoué ({e}), le résultat affiché est celui du contrôle "
                       "précédent", "Security: the CVE check failed ({e}), the result shown is the previous one"),
}
DURCISSEMENT = ("immuable", "verity", "secureboot", "tls", "ports")
ETATS_DURCISSEMENT = ("ok", "attention", "ko", "non_fourni")
ETATS_SOCLE = ("a_jour", "en_retard", "ancienne", "inconnu")
PUBLICATION_MAX = 90 * 86400     # au-delà, « à jour » ne prouve plus rien (même durée que le socle, ANCIEN_JOURS)
_VERSION_SOCLE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+~_-]{0,39}")


def _ecrire_json(chemin: Path, v) -> None:
    tmp = chemin.with_suffix(chemin.suffix + f".{secrets.token_hex(4)}.tmp")
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        json.dump(v, f, ensure_ascii=False)
    os.replace(tmp, chemin)


def _lire_json(chemin: Path, defaut=None):
    try:
        return json.loads(chemin.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return defaut


def _chemins(v) -> list[Path]:
    if not v:
        return []
    if isinstance(v, (list, tuple)):
        return [Path(x) for x in v if x]
    return [Path(x) for x in str(v).split(":") if x]


def _ip_proc(hexa: str):
    """Adresse de /proc/net/{tcp,udp}[6] : mots de 32 bits en ordre de la machine (petit-boutiste sur amd64/arm64)."""
    b = bytes.fromhex(hexa)
    if len(b) not in (4, 16):
        raise ValueError(hexa)
    return ipaddress.ip_address(b"".join(b[i:i + 4][::-1] for i in range(0, len(b), 4)))


def ports_ecoute(proc: Path = Path("/proc/net")) -> list[dict]:
    """Ports TCP en écoute et UDP liés (/proc/net/tcp, tcp6, udp, udp6) : protocole, adresse, port."""
    out, vus = [], set()
    for nom, proto in (("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")):
        try:
            lignes = (proc / nom).read_text().splitlines()[1:]
        except OSError:
            continue
        for li in lignes:
            ch = li.split()
            if len(ch) < 4:
                continue
            if proto == "tcp" and ch[3] != "0A":          # LISTEN
                continue
            if proto == "udp" and ch[3] != "07":          # UNCONN (lié)
                continue
            adr, _, port = ch[1].rpartition(":")
            try:
                p = int(port, 16)
                ip = _ip_proc(adr)
            except ValueError:
                continue
            tous = ip.is_unspecified
            boucle = ip.is_loopback or bool(getattr(ip, "ipv4_mapped", None) and ip.ipv4_mapped.is_loopback)
            cle = (proto, p, "local" if boucle else "toutes" if tous else "autre")
            if cle not in vus:
                vus.add(cle)
                out.append({"proto": proto, "port": p, "portee": cle[2]})
    return sorted(out, key=lambda x: (x["proto"], x["port"]))


def _version_socle(v) -> str | None:
    v = v.strip() if isinstance(v, str) else ""
    return v if _VERSION_SOCLE.fullmatch(v) else None


def _epoch(v) -> float | None:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 < v < 1e11 else None


def etat_socle(d) -> dict | None:
    """Ligne « Socle » de la page : version installée du socle du système immuable comparée à la dernière publiée.

    `d` vient de l'appli (lu de `socle etat` / `socle maj-verifier`) : `version` (installée), `publiee` (dernière
    version publiée, `None` si jamais vérifiée), `verifie` (secondes epoch de la dernière vérification, ou `None`) ;
    facultatifs : `publiees` (liste des versions publiées) ou `retard` (entier), pour compter les versions de retard ;
    `datee` (secondes epoch) : date signée de la publication lue (`publication.date` de `socle maj-verifier`).
    Rend `None` (ligne non affichée) sans version installée lisible ; sinon `etat` = `a_jour`, `en_retard` (`retard`
    = nombre de versions publiées après l'installée, `None` s'il n'est pas connu), `ancienne` (rien de plus récent, mais
    d'après une publication de plus de 90 jours ou datée du futur : source peut-être figée) ou `inconnu`."""
    if not isinstance(d, dict):
        return None
    version = _version_socle(d.get("version"))
    if not version:
        return None
    publiee = _version_socle(d.get("publiee"))
    v = d.get("verifie")
    verifie, datee = _epoch(v), _epoch(d.get("datee"))
    out = {"version": version, "publiee": publiee, "verifie": verifie, "datee": datee, "etat": "inconnu", "retard": None}
    if not publiee:
        return out
    if cve.comparer_generique(publiee, version) <= 0:
        age = time.time() - datee if datee else 0
        out["etat"] = "a_jour" if -86400 <= age <= PUBLICATION_MAX else "ancienne"
        return out
    out["etat"] = "en_retard"
    lst = d.get("publiees")
    if isinstance(lst, (list, tuple)):
        apres = {x for x in (_version_socle(y) for y in lst[:500]) if x and cve.comparer_generique(x, version) > 0}
        out["retard"] = len(apres | {publiee})
    elif isinstance(d.get("retard"), int) and not isinstance(d.get("retard"), bool) and 0 < d["retard"] < 10000:
        out["retard"] = d["retard"]
    return out


def rattacher(constats: list[dict]) -> None:
    """Appliance à deux images : chaque faille porte l'image à mettre à jour (« socle », « appli »). Paquets Debian de
    l'image de l'appli : liste écrite à la construction ; Python hors Debian : toujours l'appli. Ailleurs : rien."""
    appli = {p["nom"] for p in cve.inventaire_image()}
    if not appli:
        return
    socle = {p["nom"] for p in cve.inventaire_dpkg()}
    for c in constats:
        if c.get("ecosysteme") != "debian":
            c["images"] = ["appli"]
        else:
            b = set(c.get("binaires") or [c.get("paquet")])
            c["images"] = [n for n, s in (("socle", socle), ("appli", appli)) if b & s] or ["socle"]


def durcissement_detecte(https: bool | None = None, racine: Path = Path("/")) -> dict:
    """Ce que le socle sait lire seul : Secure Boot (efivars), dm-verity (ligne de commande du noyau), TLS (requête),
    ports en écoute. Ce qu'il ne sait pas lire reste absent (affiché « non fourni »)."""
    d: dict[str, dict] = {}
    try:
        for f in (racine / "sys/firmware/efi/efivars").glob("SecureBoot-*"):
            b = f.read_bytes()
            if len(b) >= 5:
                d["secureboot"] = {"etat": "ok" if b[4] == 1 else "ko", "code": "actif" if b[4] == 1 else "inactif"}
            break
    except OSError:
        pass
    try:
        mots = (racine / "proc/cmdline").read_text().split()
        coupe = any(m.split("=", 1)[1].lower() in ("0", "no", "false", "off")
                    for m in mots if m.startswith("systemd.verity="))
        if any(m.startswith(("roothash=", "usrhash=")) for m in mots):
            d["verity"] = {"etat": "ko", "code": "inactif"} if coupe else {"etat": "ok", "code": "actif"}
    except OSError:
        pass
    if https is not None:
        d["tls"] = {"etat": "ok" if https else "ko", "code": "https" if https else "http"}
    p = ports_ecoute(racine / "proc/net")
    if p:
        ext = [x for x in p if x["portee"] != "local"]
        d["ports"] = {"etat": "ok", "code": "ports", "ports": p[:100], "n": len(ext)}
    return d


class Securite:
    def __init__(self, appli, stock, audit, alertes, maj):
        self.appli, self.stock, self.audit, self.alertes, self.maj = appli, stock, audit, alertes, maj
        self.dossier = Path(appli.donnees) / "securite"
        self.sbom = getattr(appli, "sbom", None)        # chemin (ou appelable -> dict) du SBOM CycloneDX de l'appli
        self.vex = getattr(appli, "vex", None)          # chemin(s) du ou des fichiers VEX (CycloneDX ou OpenVEX)
        self.durcissement = None                        # () -> [{id, etat, detail_fr, detail_en}] (facultatif)
        self.socle = None                               # dict | () -> dict | None : ligne « Socle » (etat_socle)
        self.dpkg = True                                # inventaire des paquets Debian du système
        self.python = True                              # inventaire des dépendances Python de l'interpréteur
        self.client = cve.Client("ksocle", delai=120)  # User-Agent neutre : ni l'appli ni sa version ne partent
        self.release = None                             # nom de code Debian forcé (sinon détecté)
        self._verrou = threading.Lock()
        self.en_cours = False
        self._dernier_manuel = 0.0
        self._refs: dict = {}
        alertes.sources.append(self.problemes)
        for k, v in TITRES.items():
            alertes.titres.setdefault(k, v)

    # ------------------------------------------------------------------ réglages
    def cfg(self) -> dict:
        c = json.loads(json.dumps(DEFAUT))
        v = self.stock.reglage("securite", {}) or {}
        for k in ("actif", "consenti_par", "consenti_le", "debian_url", "osv_url"):
            if k in v:
                c[k] = v[k]
        if isinstance(v.get("syslog"), dict):
            c["syslog"].update({k: v["syslog"][k] for k in ("actif", "serveur", "port") if k in v["syslog"]})
        return c

    def poser(self, corps: dict, ident=None) -> dict:
        """Réglages (administrateur) : accord pour l'accès réseau, adresses des bases, syslog."""
        if not isinstance(corps, dict):
            raise Refus(400, "corps.json")
        c = self.cfg()
        if "actif" in corps:
            if not isinstance(corps["actif"], bool):
                raise Refus(422, "champ.booleen", champ="actif")
            if corps["actif"] and not c["actif"]:
                c["consenti_par"] = ident.utilisateur if ident else "?"
                c["consenti_le"] = time.time()
            if not corps["actif"]:
                c["consenti_par"] = c["consenti_le"] = None
            c["actif"] = corps["actif"]
        for k in ("debian_url", "osv_url"):
            if k in corps:
                v = corps[k]
                if v in ("", None):
                    c[k] = DEFAUT[k]
                    continue
                try:
                    c[k] = cve.valider_url(v, k)
                except cve.ErreurCve:
                    raise Refus(422, "securite.url", champ=k) from None
        if "syslog" in corps:
            s = corps["syslog"]
            if not isinstance(s, dict):
                raise Refus(422, "champ.texte", champ="syslog", n=0)
            sl = dict(c["syslog"])
            if "actif" in s:
                if not isinstance(s["actif"], bool):
                    raise Refus(422, "champ.booleen", champ="syslog.actif")
                sl["actif"] = s["actif"]
            if "serveur" in s:
                v = s["serveur"]
                if not isinstance(v, str) or len(v) > 253 or not all(x.isalnum() or x in ".-:[]" for x in v):
                    raise Refus(422, "alertes.serveur")
                sl["serveur"] = v.strip()
            if "port" in s:
                p = s["port"]
                if not isinstance(p, int) or isinstance(p, bool) or not 1 <= p <= 65535:
                    raise Refus(422, "champ.entier", champ="syslog.port", min=1, max=65535)
                sl["port"] = p
            if sl["actif"] and not sl["serveur"]:
                raise Refus(422, "alertes.serveur")
            c["syslog"] = sl
        self.stock.poser("securite", c)
        return c

    def section_config(self) -> tuple:
        """Section « security » de l'export de configuration (sans l'accord : il se redonne à la main)."""
        def lire():
            c = self.cfg()
            return {k: c[k] for k in ("debian_url", "osv_url", "syslog")}
        return lire, lambda v: self.poser({k: x for k, x in (v or {}).items() if k in ("debian_url", "osv_url",
                                                                                         "syslog")}), \
            {"debian_url": "url", "osv_url": "url", "syslog": {"actif": "booléen", "serveur": "hôte",
                                                               "port": "1-65535"}}

    # ------------------------------------------------------------------ inventaire
    def _sbom(self) -> tuple[list[dict], dict, str | None]:
        s = self.sbom
        if not s:
            return [], {}, None
        try:
            bom = s() if callable(s) else json.loads(Path(s).read_text(encoding="utf-8"))
            p, info = cve.lire_sbom(bom)
            self._refs = cve.refs_sbom(bom)
            return p, info, None
        except (OSError, ValueError, RecursionError, cve.ErreurCve) as e:
            return [], {}, getattr(e, "cle", "securite.sbom_format")

    def _vex(self) -> tuple[list[dict], list[dict]]:
        """Déclarations VEX de l'appli ; erreurs : fichier illisible, ou déclarations écartées (cible absente,
        « not_affected » sans justification)."""
        decl, err = [], []
        for ch in _chemins(self.vex):
            ign: list = []
            try:
                decl += cve.lire_vex(json.loads(ch.read_text(encoding="utf-8")), self._refs, ign)
            except (OSError, ValueError, RecursionError, cve.ErreurCve):
                err.append({"source": "vex", "cle": "securite.vex_format", "params": {"f": ch.name[:100]}})
                continue
            if ign:
                err.append({"source": "vex", "cle": "securite.vex_cible", "params": {"f": ch.name[:100], "n": len(ign)}})
        return decl, err

    def inventaire(self) -> dict:
        systeme = cve.inventaire_dpkg() if self.dpkg else []
        deb = systeme + cve.inventaire_image() if self.dpkg else []
        # machine Debian dont la liste ne se lit pas (service sans droit d'exécuter dpkg-query) : jamais passé sous silence
        muet = self.dpkg and not systeme and cve.ETAT_DPKG.is_file()
        py = cve.inventaire_python() if self.python else []
        sb, info, err = self._sbom()
        tous = cve.fusionner(deb, sb, py)
        release = self.release or cve.release_systeme() or info.get("release", "")
        return {"paquets": tous, "release": release, "dpkg_muet": muet, "sbom": {"fourni": bool(self.sbom), "erreur": err, **info},
                "compte": {"debian": sum(p["ecosysteme"] == "debian" for p in tous),
                           "python": sum(p["ecosysteme"] == "PyPI" for p in tous),
                           "autres": sum(p["ecosysteme"] not in ("debian", "PyPI") for p in tous),
                           "total": len(tous)}}

    # ------------------------------------------------------------------ bases
    def _f(self, nom: str) -> Path:
        self.dossier.mkdir(parents=True, exist_ok=True, mode=0o700)
        return self.dossier / nom

    def meta(self) -> dict:
        return _lire_json(self._f("bases.json"), {}) or {}

    def _meta_poser(self, quoi: str, v: dict | None) -> None:
        m = self.meta()
        if v is None:
            m.pop(quoi, None)
        else:
            m[quoi] = v
        _ecrire_json(self._f("bases.json"), m)

    def importer(self, chemin: Path, nom: str, ident=None) -> dict:
        """Fichier de base importé à la main (mode hors ligne) : JSON Debian (brut ou .gz) ou export OSV (zip, JSON).
        Sous le verrou du contrôle : jamais deux imports ni un import pendant un contrôle."""
        if not self._verrou.acquire(blocking=False):
            chemin.unlink(missing_ok=True)
            raise Refus(409, "securite.en_cours")
        try:
            return self._importer(chemin, nom, ident)
        finally:
            self._verrou.release()

    def _importer(self, chemin: Path, nom: str, ident=None) -> dict:
        nom = cve.sans_controle(nom, 200)
        try:
            nature = cve.nature_fichier(chemin)
            if nature == "debian":
                info = cve.verifier_base_debian(chemin)
                dest = self._f("debian.json.gz")
                with open(chemin, "rb") as src:
                    gz = src.read(2) == b"\x1f\x8b"
                    src.seek(0)
                    tmp = dest.with_name(f"debian.{secrets.token_hex(6)}.tmp")
                    try:
                        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                            if gz:
                                shutil.copyfileobj(src, f)
                            else:
                                with gzip.GzipFile(fileobj=f, mode="wb", mtime=0) as z:
                                    shutil.copyfileobj(src, z)
                        os.replace(tmp, dest)
                    finally:
                        tmp.unlink(missing_ok=True)
                r = {"type": "debian", "mode": "importee", "date": time.time(), "fichier": nom[:200],
                     "paquets": info["paquets"], "releases": info["releases"]}
            else:
                inv = self.inventaire()
                noms = {(p["ecosysteme"], cve.nom_normalise(p["ecosysteme"], p["nom"])) for p in inv["paquets"]
                        if p["ecosysteme"] != "debian"}
                ecos: set = set()
                fiches = cve.lire_export_osv(chemin, noms, ecos)
                anciennes = {f["id"]: f for f in _lire_json(self._f("osv-import.json"), []) or []}
                anciennes.update({f["id"]: f for f in fiches})
                _ecrire_json(self._f("osv-import.json"), list(anciennes.values()))
                r = {"type": "osv", "mode": "importee", "date": time.time(), "fichier": nom[:200],
                     "fiches": len(anciennes), "ajoutees": len(fiches),
                     "ecosystemes": sorted(ecos | set((self.meta().get("osv_import") or {}).get("ecosystemes")
                                                      or []))[:20],
                     "inventaire": sorted({p["ecosysteme"] for p in inv["paquets"] if p["ecosysteme"] != "debian"})}
        except cve.ErreurCve as e:
            raise Refus(422, e.cle, **e.params) from None
        except OSError:
            raise Refus(422, "securite.base_format", base="?") from None
        finally:
            chemin.unlink(missing_ok=True)
        self._meta_poser(r["type"] if r["type"] == "osv" else "debian", r)
        if r["type"] == "osv":
            self._meta_poser("osv_import", r)
        if ident:
            self.audit.ecrire(ident.utilisateur, ident.methode, "security.import", r["type"],
                              {k: r[k] for k in r if k in ("fichier", "paquets", "fiches", "ajoutees")})
        return r

    def oublier(self, quoi: str, ident=None) -> None:
        if quoi == "debian":
            self._f("debian.json.gz").unlink(missing_ok=True)
            self._meta_poser("debian", None)
        elif quoi == "osv":
            self._f("osv-import.json").unlink(missing_ok=True)
            self._meta_poser("osv_import", None)
            if (self.meta().get("osv") or {}).get("mode") == "importee":
                self._meta_poser("osv", None)
        else:
            raise Refus(404, "securite.base_inconnue")
        if ident:
            self.audit.ecrire(ident.utilisateur, ident.methode, "security.forget", quoi)

    def recevoir_debut(self) -> Path:
        d = self._f("recus")
        d.mkdir(exist_ok=True, mode=0o700)
        for f in d.glob("*"):
            if time.time() - f.stat().st_mtime > 3600:
                f.unlink(missing_ok=True)
        return d / secrets.token_urlsafe(12)

    # ------------------------------------------------------------------ contrôle
    def _controler(self, declencheur: str, ident=None) -> dict:
        c = self.cfg()
        inv = self.inventaire()
        paquets, release = inv["paquets"], inv["release"]
        erreurs, constats = [], []
        compares, manques = 0, 0        # paquets réellement comparés ; paquets qu'une base aurait dû couvrir et n'a pas couverts
        n_deb = sum(p["ecosysteme"] == "debian" for p in paquets)
        n_osv = len(paquets) - n_deb
        base_deb = self._f("debian.json.gz")
        a_deb = any(p["ecosysteme"] == "debian" for p in paquets)
        a_osv = any(p["ecosysteme"] != "debian" for p in paquets)
        if not paquets:
            erreurs.append({"source": "inventaire", "cle": "securite.inventaire_vide", "params": {}})
        if inv["dpkg_muet"]:
            erreurs.append({"source": "inventaire", "cle": "securite.dpkg_illisible", "params": {}})
        if c["actif"] and a_deb:
            try:
                cve.valider_url(c["debian_url"], "debian_url")   # résolution DNS refaite à chaque contrôle
                r = self.client.telecharger(c["debian_url"], base_deb)
                self._meta_poser("debian", {"type": "debian", "mode": "en_ligne", "date": time.time(),
                                            "publiee": r.get("date"), "url": cve._url_affichee(c["debian_url"])})
            except cve.ErreurCve as e:
                erreurs.append({"source": "debian", "cle": e.cle, "params": e.params})
        if a_deb:
            if not release:
                erreurs.append({"source": "debian", "cle": "securite.release_inconnue", "params": {}})
            elif base_deb.is_file():
                try:
                    constats += cve.analyser_debian(paquets, base_deb, release)
                    compares += n_deb
                except cve.ErreurCve as e:
                    erreurs.append({"source": "debian", "cle": e.cle, "params": e.params})
            else:
                erreurs.append({"source": "debian", "cle": "securite.base_absente", "params": {"base": "Debian"}})
            if c["actif"] and any(x["origine"] == "debian" for x in constats):
                cache_d = self._f("osv-cache-debian.json")
                try:
                    cve.valider_url(c["osv_url"], "osv_url")
                    _ecrire_json(cache_d, cve.scores_debian(constats, paquets, self.client, c["osv_url"], release,
                                                            _lire_json(cache_d, {}) or {}))
                except cve.ErreurCve as e:
                    erreurs.append({"source": "osv", "cle": e.cle, "params": e.params})
        if a_osv:
            fait = False
            if c["actif"]:
                cache_f = self._f("osv-cache.json")
                try:
                    cve.valider_url(c["osv_url"], "osv_url")
                    trouves, cache = cve.analyser_osv(paquets, self.client, c["osv_url"],
                                                      _lire_json(cache_f, {}) or {})
                    _ecrire_json(cache_f, cache)
                    constats += trouves
                    fait = True
                    compares += n_osv
                    self._meta_poser("osv", {"type": "osv", "mode": "en_ligne", "date": time.time(),
                                             "url": cve._url_affichee(c["osv_url"])})
                except cve.ErreurCve as e:
                    erreurs.append({"source": "osv", "cle": e.cle, "params": e.params})
            if not fait:
                imp = _lire_json(self._f("osv-import.json"), None)
                if imp:
                    constats += cve.analyser_osv_local(paquets, imp)
                    couverts = set((self.meta().get("osv_import") or {}).get("ecosystemes") or [])
                    manque = sorted({p["ecosysteme"] for p in paquets if p["ecosysteme"] != "debian"} - couverts)
                    n_manque = sum(p["ecosysteme"] in manque for p in paquets)
                    compares += n_osv - n_manque
                    if manque:
                        erreurs.append({"source": "osv", "cle": "securite.non_couvert", "params": {
                            "n": n_manque, "eco": ", ".join(manque)}})
                        manques -= n_manque     # limite connue de l'import, dite dans la page : pas une panne
                    self._meta_poser("osv", dict(self.meta().get("osv_import") or {}, mode="importee"))
                elif not c["actif"]:
                    erreurs.append({"source": "osv", "cle": "securite.base_absente", "params": {"base": "OSV"}})
        decl, err_vex = self._vex()
        erreurs += err_vex
        nc = inv["sbom"].get("systeme_non_couvert") or {}
        if nc:
            erreurs.append({"source": "sbom", "cle": "securite.non_couvert",
                            "params": {"n": sum(nc.values()), "eco": ", ".join(nc)}})
        if inv["sbom"].get("erreur"):
            erreurs.append({"source": "sbom", "cle": inv["sbom"]["erreur"], "params": {}})
        constats = cve.trier(cve.appliquer_vex(constats, decl))
        manques += len(paquets) - compares
        total = len(paquets) + sum(nc.values())
        # base demandée par l'administrateur (accès autorisé ou import) : son absence est alors une panne à signaler
        m = self.meta()
        surveille = c["actif"] or bool(m.get("debian") or m.get("osv_import"))
        res = {"verifie": time.time(), "declencheur": declencheur, "release": release, "en_ligne": c["actif"],
               "inventaire": inv["compte"], "sbom": inv["sbom"], "vex": {"fourni": bool(_chemins(self.vex)),
                                                                         "declarations": len(decl)},
               "erreurs": erreurs, "resume": cve.resume(constats), "constats": constats,
               "couverture": {"total": total, "compares": compares, "complete": 0 < total == compares and not inv["dpkg_muet"]},
               "non_compares": manques if surveille else 0}
        self._nouvelles(res, ident)
        _ecrire_json(self._f("resultat.json"), res)
        return res

    def _nouvelles(self, res: dict, ident=None) -> None:
        """Nouvelles CVE critiques ou hautes : problème d'alerte, audit, journal, syslog."""
        graves = sorted({f"{x['id']}|{x['paquet']}" for x in res["constats"]
                         if x["statut"] != "non_concerne" and x["severite"] in ("critique", "haute")})
        etat = self.stock.reglage("securite_alerte", {}) or {}
        connues = set(etat.get("connues") or [])
        nouvelles = [g for g in graves if g not in connues]
        etat["graves"] = graves
        etat["non_compares"] = res.get("non_compares") or 0
        etat["critique"] = any(x["severite"] == "critique" and x["statut"] != "non_concerne" for x in res["constats"])
        if nouvelles:
            etat["connues"] = sorted(connues | set(graves))[-5000:]
            etat["derniere"] = {"ts": res["verifie"], "ids": [g.split("|")[0] for g in nouvelles]}
            ids = ", ".join(sorted({g.split("|")[0] for g in nouvelles})[:20])
            self.audit.ecrire(ident.utilisateur if ident else "systeme", ident.methode if ident else "planif",
                              "security.new_cve", str(len(nouvelles)), {"ids": ids[:1000]})
            log.warning("sécurité : %d nouvelle(s) CVE critique(s) ou haute(s) : %s", len(nouvelles), ids)
            self._syslog(len(nouvelles), ids)
        self.stock.poser("securite_alerte", etat)

    def _syslog(self, n: int, ids: str) -> None:
        s = self.cfg()["syslog"]
        if not (s.get("actif") and s.get("serveur")):
            return
        from ..kbak import horodatage
        texte = cve.sans_controle(f"security {n} new critical/high CVE: {ids}", 1500)
        hote = cve.sans_controle(socket.gethostname(), 255).replace(" ", "-") or "-"
        trame = f"<{8 * 1 + 4}>1 {horodatage()} {hote} {self.appli.nom} - security - {texte}"
        try:
            for fam, _, _, _, adr in socket.getaddrinfo(s["serveur"], s["port"], type=socket.SOCK_DGRAM)[:1]:
                with socket.socket(fam, socket.SOCK_DGRAM) as so:
                    so.sendto(trame.encode("utf-8")[:2048], adr)
        except OSError as e:
            log.warning("syslog %s:%s injoignable : %s", s["serveur"], s["port"], e)

    def problemes(self) -> list[dict]:
        e = self.stock.reglage("securite_alerte", {}) or {}
        out = []
        echec = e.get("echec")
        if isinstance(echec, dict):
            out.append({"cle": f"securite.echec:{int(echec.get('ts') or 0)}", "niveau": "warn",
                        "code": "securite.echec", "params": {"e": str(echec.get("e") or "")[:100]}})
        if isinstance(e.get("non_compares"), int) and e["non_compares"] > 0:
            out.append({"cle": "securite.non_compares", "niveau": "warn", "code": "securite.non_compares",
                        "params": {"n": e["non_compares"]}})
        graves = e.get("graves") or []
        if not graves:
            return out
        d = e.get("derniere") or {}
        return out + [{"cle": f"securite.cve:{int(d.get('ts') or 0)}", "niveau": "crit" if e.get("critique") else "warn",
                 "code": "securite.cve", "params": {"n": len(graves),
                                                    "ids": ", ".join((d.get("ids") or [])[:MAX_PROBLEME_IDS]) +
                                                    (" …" if len(d.get("ids") or []) > MAX_PROBLEME_IDS else "")}}]

    def controler(self, declencheur: str = "manuel", ident=None) -> dict:
        if not self._verrou.acquire(blocking=False):
            raise Refus(409, "securite.en_cours")
        self.en_cours = True
        try:
            res = self._controler(declencheur, ident)
            self._echec(None)
            return res
        except Exception as e:
            log.exception("contrôle des CVE en échec")
            self._echec(e, declencheur)
            raise
        finally:
            self.en_cours = False
            self._verrou.release()

    def _echec(self, e: Exception | None, declencheur: str = "") -> None:
        """Contrôle levé : le résultat précédent reste affiché, avec l'erreur en tête ; problème d'alerte."""
        etat = self.stock.reglage("securite_alerte", {}) or {}
        if e is None:
            if etat.pop("echec", None) is not None:
                self.stock.poser("securite_alerte", etat)
            return
        nom = type(e).__name__[:60]
        etat["echec"] = {"ts": time.time(), "e": nom}
        self.stock.poser("securite_alerte", etat)
        r = _lire_json(self._f("resultat.json"), None) or {"constats": [], "resume": cve.resume([])}
        r["erreurs"] = [{"source": "controle", "cle": "securite.echec", "params": {"e": nom}}] + [
            x for x in r.get("erreurs") or [] if x.get("source") != "controle"]
        r["echec"] = {"ts": time.time(), "declencheur": declencheur}
        _ecrire_json(self._f("resultat.json"), r)

    async def lancer(self, declencheur: str = "manuel", ident=None) -> bool:
        """Contrôle en tâche de fond ; faux si un contrôle est déjà en cours. Manuel : un toutes les 5 minutes
        au plus (Refus 429), chaque contrôle en ligne téléchargeant ≈ 18 Mio et interrogeant OSV."""
        if self.en_cours or self._verrou.locked():
            return False
        if declencheur == "manuel":
            reste = INTERVALLE_MANUEL - (time.monotonic() - self._dernier_manuel)
            if self._dernier_manuel and reste > 0:
                raise Refus(429, "securite.trop_tot", s=int(reste) + 1)
            self._dernier_manuel = time.monotonic()
        self.en_cours = True

        async def tache():
            try:
                await asyncio.to_thread(self.controler, declencheur, ident)
            except Exception:      # déjà journalisé par controler() ; Refus 409 : contrôle concurrent
                pass
            finally:
                self.en_cours = self._verrou.locked()
        asyncio.get_running_loop().create_task(tache())
        return True

    async def boucle(self) -> None:
        while True:
            try:
                r = _lire_json(self._f("resultat.json"), {}) or {}
                vu = float(r.get("verifie") or 0)
            except Exception:                   # noqa: BLE001 - résultat abîmé : contrôle refait
                vu = 0
            if time.time() - vu >= PERIODE:
                try:
                    await asyncio.to_thread(self.controler, "planifie")
                except Exception:
                    log.exception("contrôle planifié des CVE en échec")
            await asyncio.sleep(3600)

    # ------------------------------------------------------------------ page
    def etat_durcissement(self, https: bool | None) -> list[dict]:
        auto = durcissement_detecte(https)
        fourni: dict[str, dict] = {}
        if self.durcissement:
            try:
                for x in self.durcissement() or []:
                    if isinstance(x, dict) and isinstance(x.get("id"), str):
                        fourni[x["id"][:40]] = x
            except Exception:
                log.exception("crochet de durcissement de l'appli en échec")
        out = []
        for k in list(DURCISSEMENT) + [k for k in fourni if k not in DURCISSEMENT]:
            x = fourni.get(k) or auto.get(k)
            if not x:
                out.append({"id": k, "etat": "non_fourni", "source": None})
                continue
            etat = x.get("etat") if x.get("etat") in ETATS_DURCISSEMENT else "non_fourni"
            e = {"id": k, "etat": etat, "source": "appli" if k in fourni else "socle"}
            for c in ("code", "detail_fr", "detail_en", "titre_fr", "titre_en"):
                if isinstance(x.get(c), str):
                    e[c] = x[c][:300]
            if k == "ports" and isinstance(x.get("n"), int):
                e["n"] = x["n"]
            if k == "ports" and isinstance(x.get("ports"), list):
                e["ports"] = [{"proto": str(p.get("proto", ""))[:5], "port": int(p.get("port", 0)),
                               "portee": str(p.get("portee", ""))[:10]}
                              for p in x["ports"][:100] if isinstance(p, dict) and str(p.get("port", "")).isdigit()]
            out.append(e)
        return out

    def etat_socle(self) -> dict | None:
        s = self.socle
        if callable(s):
            try:
                s = s()
            except Exception:
                log.exception("crochet « socle » de l'appli en échec")
                return None
        return etat_socle(s)

    def publique(self, https: bool | None = None) -> dict:
        c = self.cfg()
        r = _lire_json(self._f("resultat.json"), None)
        if isinstance(r, dict):
            rattacher(r.get("constats") or [])
        m = self.meta()
        maj = self.maj.resume() if self.maj else {}
        return {"reglages": c, "defauts": {"debian_url": cve.DEBIAN_URL, "osv_url": cve.OSV_URL},
                "en_cours": self.en_cours, "bases": {"debian": m.get("debian"), "osv": m.get("osv"),
                                                     "osv_import": m.get("osv_import")},
                "resultat": r, "maj": {"maj_disponible": bool(maj.get("maj_disponible")),
                                       "derniere": maj.get("derniere"), "active": bool(maj.get("active"))},
                "durcissement": self.etat_durcissement(https), "socle": self.etat_socle()}
