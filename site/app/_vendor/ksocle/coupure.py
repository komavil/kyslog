# SPDX-License-Identifier: AGPL-3.0-or-later
"""Coupure automatique de l'interface d'administration sur CVE des modules de connexion (profils local et client).

Idée validée le 2026-12-28 (docs/idee-ksocle-coupure-cve-login-2026-12-28.md du workspace) : désactivée par défaut ;
quand une CVE haute ou critique (seuil réglable) couvre la VERSION EXACTE d'un module qui sert à la connexion
(PyJWT, httpx, h11, ldap3, qrcode, plus ceux que l'appli ajoute), un e-mail part vers deux adresses, puis l'interface
d'administration est coupée (443 et API d'admin) ; tout le service rendu continue. Remise en service UNIQUEMENT depuis
la console de la machine (console de la VM, iDRAC / iLO, `docker exec` sur l'hôte) : à chaque connexion à la console,
tant que l'interface est coupée, la question « remettre l'interface d'administration en service ? (o/N) » est posée.

Ce module (bibliothèque standard seule) porte tout ce qui ne dépend pas de l'interface web :

- inventaire exact : `versions_embarquees()` lit la version installée de chaque module (importlib.metadata), pas
  celle d'un SBOM ;
- correspondance : `declencheurs()` ne retient une fiche OSV que si elle est publiée (non retirée), porte un
  identifiant CVE, que NOTRE comparaison d'une plage `ECOSYSTEM` du paquet visé (événements introduced / fixed /
  last_affected / limit, tous en PEP 440 valide ; la seule liste `versions` ne suffit pas) contient la version
  installée, que la gravité de CE paquet atteint le seuil (score CVSS d'abord, jamais « inconnue ») et qu'aucune
  déclaration VEX « non concerné » de l'appli ne la vise ; tous les identifiants de la fiche (CVE, GHSA, PYSEC) sont
  gardés pour l'acquittement ;
- interrogation : `interroger()` = OSV `POST /v1/querybatch` (écosystème, nom, version seulement) puis
  `GET /v1/vulns/<id>`, en https avec certificat vérifié, sans redirection, réponses bornées (`ksocle.cve.Client`) ;
- état : `Coupure` — côté appli (non privilégié) `<données>/securite/coupure.json` (en service / en attente /
  coupée) ; côté root (console) `<racine>/coupure-console.json`, que le service web ne peut pas écrire : une coupure
  vue par root ne se lève que par `retablir()` (console), même si le fichier de l'appli est modifié ou effacé ;
- application réseau (root) : table nftables `inet ksocle_coupure` qui rejette les ports déclarés par l'appli
  (`ports`), unités systemd arrêtées (`unites`) ; les canaux machine (HA, plugin vCenter…) restent sur leurs ports ;
- `MiddlewareCoupure` (ASGI pur) : 503 sur toute route sauf les préfixes gardés (canaux machine sur le même port),
  avant toute identification ; page neutre sans détail de la faille ;
- textes des e-mails (`email_coupure`, `email_retablissement`) : CVE, module, version, ce qui est coupé, comment
  rétablir ; ni adresse IP, ni chemin, ni inventaire, ni texte venu de la base (résumé OSV jamais recopié) ;
- `main()` : commandes console (`etat`, `retablir`, `appliquer`, `question`), reprises par `<appli>-ctl coupure`.

Sources : OSV API <https://google.github.io/osv.dev/api/> (querybatch, vulns/<id>) ; schéma OSV
<https://ossf.github.io/osv-schema/> (ranges, events, ECOSYSTEM, withdrawn) ; PEP 440
<https://peps.python.org/pep-0440/> (ordre des versions PyPI) ; nftables <https://wiki.nftables.org/>.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import cve

MODULES_CONNEXION = ("PyJWT", "httpx", "h11", "ldap3", "qrcode")
SEUILS = ("critique", "haute")
CONFIRMATION = 1800              # une détection doit être revue 30 min plus tard (2 contrôles) avant la coupure
PERIODE = 6 * 3600               # contrôle des modules de connexion toutes les 6 h
HORS_LIGNE = 24 * 3600           # sans contrôle réussi depuis 24 h : alerte « surveillance impossible »
ETATS = ("en_service", "en_attente", "coupee")
TABLE_NFT = "ksocle_coupure"
FICHIER = "coupure.json"
FICHIER_CONSOLE = "coupure-console.json"
MAX_FICHIER = 1 << 20
MAX_DECLENCHEURS = 50
NEGATIFS = 2                     # une attente n'est annulée qu'après 2 contrôles réussis consécutifs sans la CVE
# préfixes jamais « gardés » (canaux machine) : connexion, accès, sécurité, configuration, assistant, sauvegardes, MAJ
SENSIBLES = ("/api/v1/auth", "/api/v1/access", "/api/v1/security", "/api/v1/config", "/api/v1/setup",
             "/api/v1/appbackup", "/api/v1/updates", "/api/v1/about", "/auth", "/login", "/index.html")
_PEP440 = re.compile(r"^([1-9][0-9]*!)?(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*((a|b|rc)(0|[1-9][0-9]*))?"
                     r"(\.post(0|[1-9][0-9]*))?(\.dev(0|[1-9][0-9]*))?(\+[a-z0-9]+(\.[a-z0-9]+)*)?$")
_ALIAS = re.compile(r"^(CVE-\d{4}-\d{4,7}|GHSA(-[0-9a-z]{4}){3}|PYSEC-\d{4}-\d{1,7})$")
_CLE = re.compile(r"^[A-Za-z0-9._:-]{1,100}\|[A-Za-z0-9._-]{1,100}\|[A-Za-z0-9.+!_-]{1,100}$")
_UNITE = re.compile(r"^[A-Za-z0-9@._-]{1,120}\.(service|socket)$")


class ErreurCoupure(Exception):
    def __init__(self, cle: str, **params):
        super().__init__(cle)
        self.cle, self.params = cle, params


# ====================================================================== inventaire et correspondance
def versions_embarquees(modules=MODULES_CONNEXION, lire=None) -> tuple[list[dict], list[str]]:
    """(paquets PyPI à leur version installée exacte, modules absents). `lire(nom) -> version` remplaçable."""
    if lire is None:
        from importlib import metadata

        def lire(nom):
            return metadata.version(nom)
    paquets, absents, vus = [], [], set()
    for m in modules:
        n = cve.nom_normalise("PyPI", str(m))
        if n in vus or not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", str(m)):
            continue
        vus.add(n)
        try:
            v = lire(m)
        except Exception:           # PackageNotFoundError, métadonnées abîmées
            v = None
        if isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9.+!_-]{1,100}", v):
            paquets.append(cve.paquet("PyPI", str(m), v, origine="connexion"))
        else:
            absents.append(str(m))
    return paquets, absents


def _ids(fiche: dict) -> list[str]:
    """Identifiants reconnus de la fiche (CVE, GHSA, PYSEC), triés ; tout autre texte est ignoré."""
    return sorted({x for x in [fiche.get("id", ""), *(fiche.get("aliases") or [])]
                   if isinstance(x, str) and _ALIAS.match(x)})[:20]


def _id_cve(fiche: dict) -> str:
    """CVE de la fiche : la plus petite si elle en porte plusieurs (choix stable quel que soit l'ordre des alias)."""
    return next((x for x in _ids(fiche) if x.startswith("CVE-")), "")


def version_pep440(v) -> bool:
    """Version PyPI valide (forme normalisée PEP 440) ; tout autre texte venu de la base est écarté."""
    if not isinstance(v, str) or len(v) > 40 or not _PEP440.match(v):
        return False
    if cve._Version is not None:
        try:
            cve._Version(v)
        except cve._InvalidVersion:
            return False
    return True


def _entrees_paquet(fiche: dict, p: dict) -> list[dict]:
    n = cve.nom_normalise(p["ecosysteme"], p["nom"])
    return [a for a in fiche.get("affected") or [] if isinstance(a, dict)
            and ((a.get("package") or {}).get("ecosystem") == p["ecosysteme"])
            and cve.nom_normalise(p["ecosysteme"], str((a.get("package") or {}).get("name", ""))) == n]


def plage_couvre(fiche: dict, p: dict) -> tuple[bool, str]:
    """(la version exacte est dans une plage ECOSYSTEM du paquet visé, plus petite version corrigée au-dessus).
    Une plage dont un événement n'est pas du PEP 440 valide est écartée en entier (jamais de comparaison
    approximative pour couper) ; la liste `versions` seule ne suffit pas."""
    cmp = cve.comparateur(p["ecosysteme"])
    couvre, corriges = False, []
    for a in _entrees_paquet(fiche, p):
        for rg in a.get("ranges") or []:
            if not isinstance(rg, dict) or rg.get("type") != "ECOSYSTEM":
                continue
            ev = [e for e in rg.get("events") or [] if isinstance(e, dict) and e]
            valeurs = [next(iter(e.values())) for e in ev]
            if not ev or any(len(e) != 1 or not (x == "0" and "introduced" in e or version_pep440(x))
                             for e, x in zip(ev, valeurs)):
                continue
            if cve._evenements_concernent(ev, p["version"], cmp):
                couvre = True
            corriges += [e["fixed"] for e in ev if "fixed" in e]
    import functools
    apres = sorted((f for f in corriges if cmp(f, p["version"]) > 0), key=functools.cmp_to_key(cmp))
    return couvre, (apres[0] if apres else "")


def severite_paquet(fiche: dict, p: dict) -> tuple[str, float | None]:
    """Gravité pour CE paquet : score CVSS de la fiche s'il se calcule, sinon libellé de la base ou de l'entrée du
    paquet visé (jamais celui d'une autre entrée `affected`)."""
    f = dict(fiche, affected=_entrees_paquet(fiche, p))
    sev, score = cve.severite_osv(f)
    if score is not None:
        return cve.severite_score(score), score
    return sev, score


def cle_declencheur(d: dict) -> str:
    return f"{d['id']}|{d['module']}|{d['version']}"


def cles_declencheur(d: dict) -> list[str]:
    """Clés d'acquittement : une par identifiant de la fiche (CVE, GHSA, PYSEC) pour ce module et cette version."""
    return [f"{x}|{d['module']}|{d['version']}" for x in dict.fromkeys([d["id"], *(d.get("alias") or [])])]


def declencheurs(trouves: list[tuple[dict, dict]], seuil: str = "haute", vex: list[dict] | None = None,
                 acquittes=()) -> list[dict]:
    """Fiches qui coupent : [(paquet, fiche OSV)] -> déclencheurs triés (gravité, id). Toute fiche douteuse est
    écartée : la coupure ne part jamais sur un simple nom de module."""
    if seuil not in SEUILS:
        seuil = "haute"
    acq = set(acquittes or ())
    out: dict[str, dict] = {}
    exclus: set[tuple] = set()                          # (CVE, module) déclarés « non concerné » par une fiche
    for p, f0 in trouves:
        f = cve.reduire_fiche(f0)
        if not f or f.get("withdrawn"):
            continue
        ident = _id_cve(f)
        if not ident:
            continue                                    # pas de CVE (MAL-, PYSEC sans alias…) : jamais de coupure
        concerne, corr = plage_couvre(f, p)
        if not concerne:
            continue                                    # aucune plage ECOSYSTEM ne contient la version exacte
        sev, score = severite_paquet(f, p)
        if sev not in cve.RANG or sev == "inconnue" or cve.RANG[sev] < cve.RANG[seuil]:
            continue
        alias = [x for x in _ids(f) if x != ident]
        constat = cve._constat_osv(f, p, corr)
        constat["id"], constat["alias"] = ident, alias
        if vex and cve.appliquer_vex([constat], vex)[0]["statut"] == "non_concerne":
            exclus.add((ident, p["nom"]))
            continue
        d = {"id": ident, "alias": alias, "module": p["nom"], "version": p["version"], "severite": sev,
             "score": score, "corrigee": corr if version_pep440(corr) else "",
             "lien": cve.FICHE_OSV.format(id=ident)}
        if any(k in acq for k in cles_declencheur(d)):
            continue
        k = cle_declencheur(d)
        if k not in out or cve.RANG[sev] > cve.RANG[out[k]["severite"]]:
            out[k] = d
    # même faille sous deux fiches (GHSA et PYSEC) : si l'une est déclarée « non concerné », aucune ne coupe
    return sorted((d for d in out.values() if (d["id"], d["module"]) not in exclus), key=lambda d: (-cve.RANG[d["severite"]], d["id"], d["module"]))[:MAX_DECLENCHEURS]


def interroger(paquets: list[dict], client, url: str = cve.OSV_URL) -> list[tuple[dict, dict]]:
    """OSV en ligne : querybatch (écosystème, nom, version), puis chaque fiche (lue à neuf, sans cache). Erreur
    réseau ou réponse illisible : ErreurCve (jamais de « rien trouvé » silencieux)."""
    base = cve.valider_url(url, "osv_url").rstrip("/")
    if not paquets:
        return []
    trouves = cve._querybatch(cve.requete_osv(paquets), client, base)
    fiches: dict = {}
    cve._lire_fiches({vid for _, vid, _ in trouves}, client, base, fiches)
    return [(paquets[k], fiches[vid]) for k, vid, _ in trouves if vid in fiches]


# ====================================================================== fichiers
def _ecrire(chemin: Path, v: dict, mode: int = 0o600) -> None:
    """Écriture atomique (fichier temporaire, fsync, rename) DANS le dossier ouvert sans suivre de lien : un lien posé
    à la place du dossier par le service web ne fait jamais écrire root ailleurs."""
    chemin.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        dfd = os.open(chemin.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        raise ErreurCoupure("coupure.fichier", e=type(e).__name__) from None
    tmp = f".{chemin.name}.{secrets.token_hex(4)}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=dfd)
        with open(fd, "w", encoding="utf-8") as f:
            json.dump(v, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
            if os.geteuid() == 0:              # root (console) écrit l'état de l'appli : propriétaire du dossier gardé
                st = os.fstat(dfd)
                os.fchown(f.fileno(), st.st_uid, st.st_gid)
        os.replace(tmp, chemin.name, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
    finally:
        try:
            os.unlink(tmp, dir_fd=dfd)
        except FileNotFoundError:
            pass
        os.close(dfd)


def verifier_racine(racine: Path, donnees: Path) -> None:
    """Root : la racine de la console doit être un dossier root 0700 (et son fichier root 0600), hors des données
    écrites par le service web ; sinon le service pourrait rouvrir sans la console (ErreurCoupure)."""
    import stat
    try:
        r = racine.resolve(strict=False)
        d = donnees.resolve(strict=False)
    except OSError:
        raise ErreurCoupure("coupure.racine", motif="chemin") from None
    if r == d or d in r.parents:
        raise ErreurCoupure("coupure.racine", motif="dans_les_donnees")
    racine.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(racine)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        raise ErreurCoupure("coupure.racine", motif="droits")
    f = racine / FICHIER_CONSOLE
    try:
        sf = os.lstat(f)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(sf.st_mode) or sf.st_uid != 0 or sf.st_mode & 0o077:
        raise ErreurCoupure("coupure.racine", motif="fichier")


def _lire(chemin: Path):
    """dict lu ; None si absent ; ValueError si présent mais illisible (lien, trop gros, JSON faux)."""
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    except OSError as e:
        raise ValueError(str(e)) from None
    with os.fdopen(fd, "rb") as f:
        import stat
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError("pas un fichier")
        b = f.read(MAX_FICHIER + 1)
    if len(b) > MAX_FICHIER:
        raise ValueError("trop gros")
    v = json.loads(b.decode("utf-8"))
    if not isinstance(v, dict):
        raise ValueError("objet attendu")
    return v


def _signature(chemin: Path) -> str:
    """Identifiant d'une occurrence (fichier illisible ou sans identifiant) : empreinte de son inode, de sa date et de
    sa taille ; un nouveau fichier abîmé est une nouvelle coupure, jamais une clé fixe déjà rétablie."""
    import hashlib
    try:
        st = os.lstat(chemin)
        base = f"{st.st_ino}:{st.st_mtime_ns}:{st.st_size}:{st.st_ctime_ns}"
    except OSError:
        base = secrets.token_hex(16)
    return hashlib.sha256(base.encode()).hexdigest()[:32]


def _decl_propres(liste) -> list[dict]:
    out = []
    for d in (liste if isinstance(liste, list) else [])[:MAX_DECLENCHEURS]:
        if not isinstance(d, dict):
            continue
        x = {k: cve.sans_controle(d.get(k, ""), 100) for k in ("id", "module", "version", "severite", "corrigee")}
        if x["severite"] not in cve.RANG or not _CLE.match(cle_declencheur(x)):
            continue
        if not version_pep440(x["corrigee"]):
            x["corrigee"] = ""
        x["alias"] = [a for a in (d.get("alias") or [])[:20] if isinstance(a, str) and _ALIAS.match(a)] \
            if isinstance(d.get("alias"), list) else []
        sc = d.get("score")
        x["score"] = float(sc) if isinstance(sc, (int, float)) and not isinstance(sc, bool) and 0 <= sc <= 10 else None
        x["lien"] = cve.FICHE_OSV.format(id=x["id"])
        out.append(x)
    return out


# ====================================================================== état
class Coupure:
    """État de la coupure.

    - `donnees` : dossier de l'appli (le service web l'écrit) ; état dans `<donnees>/securite/coupure.json`.
    - `racine` : dossier root seulement (0700), hors des chemins inscriptibles du service ; sur l'appliance, sur le
      disque de données (persistant, compatible OS immuable). Absent (Docker, essais) : `<donnees>/securite`.
    - `ports` : ports TCP coupés par nftables (ceux où l'interface écoute, publics et internes) ; vide = pas de règle
      réseau (canal machine sur le même port : coupure par `MiddlewareCoupure` seulement).
    - `adresses` : adresses IP de l'interface d'administration ; vide = le port est coupé sur toutes les adresses
      (une appli qui sert le même port sur d'autres adresses, une BMC simulée par adresse par exemple, les déclare).
    - `unites` : unités systemd arrêtées pendant la coupure (interface d'administration dans son propre service).
    - `executer(argv, entree) -> (code, sortie)` : remplaçable dans les tests (nft, systemctl).
    - `root` : contrôles propres à root (racine 0700 hors des données) ; par défaut, vrai si le processus est root.
    """

    def __init__(self, donnees, racine=None, ports=(), unites=(), executer=None, appli: str = "", adresses=(),
                 root: bool | None = None):
        import ipaddress
        self.donnees = Path(donnees)
        self.fichier = self.donnees / "securite" / FICHIER
        self.racine = Path(racine) if racine else self.donnees / "securite"
        self.racine_declaree = bool(racine)
        self.fichier_console = self.racine / FICHIER_CONSOLE
        self.ports = tuple(int(p) for p in ports if str(p).isdigit() and 1 <= int(p) <= 65535)
        self.unites = tuple(u for u in unites if _UNITE.match(str(u)))
        ad = []
        for a in adresses or ():
            try:
                ad.append(ipaddress.ip_address(str(a).strip()))
            except ValueError:
                continue
        self.adresses = tuple(ad)
        self.executer = executer or _executer
        self.appli = appli
        self.root = (os.geteuid() == 0) if root is None else root
        self._cache: tuple | None = None
        self._vu_coupee = False         # coupure vue par ce processus : un fichier effacé ne rouvre pas

    # ------------------------------------------------------------------ côté appli (non privilégié)
    def etat(self) -> dict:
        """État lu ; fichier présent mais illisible = coupée (on ne rouvre jamais sur un doute)."""
        try:
            v = _lire(self.fichier)
        except (ValueError, UnicodeDecodeError):
            return {"etat": "coupee", "illisible": True, "occurrence": _signature(self.fichier), "declencheurs": [],
                    "acquittes": []}
        if v is None:
            return {"etat": "en_service", "declencheurs": [], "acquittes": []}
        e = v.get("etat") if v.get("etat") in ETATS else "coupee"
        out = {"etat": e, "declencheurs": _decl_propres(v.get("declencheurs")),
               "acquittes": [k for k in (v.get("acquittes") or [])[-500:] if isinstance(k, str) and _CLE.match(k)]}
        for k in ("depuis", "coupee_le"):
            if isinstance(v.get(k), (int, float)) and not isinstance(v.get(k), bool):
                out[k] = float(v[k])
        if isinstance(v.get("vus"), dict):
            out["vus"] = {k: float(t) for k, t in list(v["vus"].items())[:MAX_DECLENCHEURS]
                          if isinstance(k, str) and _CLE.match(k) and isinstance(t, (int, float))
                          and not isinstance(t, bool)}
        if isinstance(v.get("id"), str) and re.fullmatch(r"[0-9a-f]{16,64}", v["id"]):
            out["id"] = v["id"]
        elif e == "coupee":
            out["occurrence"] = _signature(self.fichier)
        if isinstance(v.get("negatifs"), int) and not isinstance(v.get("negatifs"), bool):
            out["negatifs"] = max(0, min(v["negatifs"], 99))
        for k in ("email", "retablie"):
            if isinstance(v.get(k), dict):
                out[k] = {x: cve.sans_controle(y, 200) if isinstance(y, str) else y
                          for x, y in v[k].items() if x in ("envoye", "erreur", "a", "par", "ts", "ids")
                          and isinstance(y, (str, bool, int, float, list))}
        return out

    def coupee(self) -> bool:
        """Pour le middleware : relu quand le fichier change (mtime, taille, inode), sinon toutes les 2 s. Une coupure
        vue par ce processus le reste tant que le fichier ne dit pas « remise en service par la console » (champ
        `retablie`) : effacer ou réécrire le fichier ne rouvre pas l'interface."""
        try:
            st = os.stat(self.fichier, follow_symlinks=False)
            sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        except FileNotFoundError:
            sig = None
        except OSError:
            return True
        maint = time.monotonic()
        if self._cache and self._cache[0] == sig and maint - self._cache[2] < 2:
            return self._cache[1]
        e = self.etat()
        if e["etat"] == "coupee":
            self._vu_coupee = True
        elif self._vu_coupee and e.get("retablie"):
            self._vu_coupee = False
        c = e["etat"] == "coupee" or self._vu_coupee
        self._cache = (sig, c, maint)
        return c

    def _poser(self, v: dict) -> None:
        _ecrire(self.fichier, v)
        self._cache = None

    def noter_attente(self, decl: list[dict], maintenant: float | None = None) -> dict:
        """Détection : en attente de confirmation (la coupure n'est pas encore faite) ; chaque déclencheur garde la
        date où il a été vu la première fois (`vus`)."""
        e = self.etat()
        if e["etat"] == "coupee":
            return e
        maint = maintenant or time.time()
        anciens = e.get("vus", {}) if e["etat"] == "en_attente" else {}
        decl = _decl_propres(decl)
        vus = {cle_declencheur(d): anciens.get(cle_declencheur(d), maint) for d in decl}
        v = {"etat": "en_attente", "depuis": min(vus.values()) if vus else maint, "vus": vus,
             "declencheurs": decl, "acquittes": e["acquittes"], "negatifs": 0}
        self._poser(v)
        return self.etat()

    def annuler_attente(self) -> dict:
        """Attente effacée (fonction désactivée ou réactivée : on repart de zéro, dates de détection comprises)."""
        e = self.etat()
        if e["etat"] == "en_attente":
            self._poser({"etat": "en_service", "declencheurs": [], "acquittes": e["acquittes"]})
        return self.etat()

    def negatif(self) -> bool:
        """Contrôle réussi sans la CVE pendant une attente : annulée au NEGATIFS-ième contrôle consécutif (une seule
        réponse vide de la base ne lève jamais une attente). Vrai si l'attente est annulée."""
        e = self.etat()
        if e["etat"] != "en_attente":
            return False
        n = e.get("negatifs", 0) + 1
        if n >= NEGATIFS:
            self.annuler_attente()
            return True
        v = _lire(self.fichier) or {}
        v["negatifs"] = n
        self._poser(v)
        return False

    def confirmee(self, decl: list[dict], maintenant: float | None = None) -> list[dict]:
        """Déclencheurs vus à un contrôle précédent au moins CONFIRMATION secondes plus tôt, et revus maintenant."""
        e = self.etat()
        if e["etat"] != "en_attente":
            return []
        maint = maintenant or time.time()
        vus = e.get("vus", {})
        return [d for d in decl if maint - vus.get(cle_declencheur(d), maint) >= CONFIRMATION]

    def couper(self, decl: list[dict], email: dict | None = None) -> dict:
        e = self.etat()
        if e["etat"] == "coupee" and e.get("id"):
            return e
        v = {"etat": "coupee", "id": secrets.token_hex(16), "coupee_le": time.time(),
             "depuis": e.get("depuis") or time.time(), "declencheurs": _decl_propres(decl),
             "acquittes": e["acquittes"], "email": email or {}}
        self._poser(v)
        return self.etat()

    def noter_email(self, email: dict) -> None:
        e = self.etat()
        if e["etat"] == "coupee" and not e.get("illisible"):
            v = _lire(self.fichier) or {}
            v["email"] = email
            self._poser(v)

    # ------------------------------------------------------------------ côté root (console)
    def _console(self) -> dict:
        try:
            v = _lire(self.fichier_console) or {}
        except (ValueError, UnicodeDecodeError):
            v = {"illisible": True}
        v.setdefault("vues", {})
        v.setdefault("retablies", {})
        v.setdefault("acquittes", [])
        return v

    def synchroniser(self) -> dict:
        """Root : enregistre toute coupure vue ; si l'état de l'appli a été rouvert sans la console (fichier modifié
        ou effacé), il est remis à « coupée ». Rend {"coupee": bool, "declencheurs", "ids"}."""
        if self.root:
            verifier_racine(self.racine, self.donnees)
        c = self._console()
        e = self.etat()
        change = False
        if e["etat"] == "coupee":
            ident = e.get("id") or e.get("occurrence") or secrets.token_hex(16)
            if ident not in c["vues"] and ident not in c["retablies"]:
                c["vues"][ident] = {"ts": e.get("coupee_le") or time.time(), "declencheurs": e["declencheurs"]}
                change = True
        ouvertes = [i for i in c["vues"] if i not in c["retablies"]]
        if c.get("illisible"):            # fichier de la console abîmé : coupé jusqu'à la console (occurrence neuve)
            ouvertes = ouvertes or [_signature(self.fichier_console)]
        if change or c.get("illisible"):
            c.pop("illisible", None)
            _ecrire(self.fichier_console, c)
        decl = []
        for i in ouvertes:
            decl += _decl_propres(((c["vues"].get(i) or {}) if isinstance(c["vues"].get(i), dict) else {})
                                  .get("declencheurs"))
        if ouvertes and e["etat"] != "coupee":           # rouverte sans la console : on recoupe
            v = {"etat": "coupee", "id": ouvertes[-1] if re.fullmatch(r"[0-9a-f]{16,64}", ouvertes[-1])
                 else secrets.token_hex(16), "coupee_le": time.time(), "declencheurs": decl,
                 "acquittes": e["acquittes"], "email": {}}
            self._poser(v)
        return {"coupee": bool(ouvertes), "declencheurs": decl, "ids": ouvertes}

    def retablir(self, qui: str) -> dict:
        """Root, console seulement : lève toutes les coupures ouvertes ; les CVE qui les ont causées ne recoupent plus
        (acquittées pour cette version du module) ; une nouvelle CVE recoupera."""
        s = self.synchroniser()
        if not s["coupee"]:
            return {"retablie": False, **s}
        c = self._console()
        qui = cve.sans_controle(qui, 120)
        maint = time.time()
        for i in s["ids"]:
            c["retablies"][i] = {"par": qui, "ts": maint}
        acq = list(dict.fromkeys([*c["acquittes"], *(k for d in s["declencheurs"] for k in cles_declencheur(d))]))
        acq = acq[-500:]
        c["acquittes"] = acq
        c["vues"] = dict(list(c["vues"].items())[-200:])
        c["retablies"] = {k: v for k, v in c["retablies"].items() if k in c["vues"]}
        _ecrire(self.fichier_console, c)
        e = self.etat()
        self._poser({"etat": "en_service", "declencheurs": [],
                     "acquittes": list(dict.fromkeys([*e["acquittes"], *acq]))[-500:],
                     "retablie": {"par": qui, "ts": maint, "ids": [d["id"] for d in s["declencheurs"]][:20]}})
        return {"retablie": True, "par": qui, "ts": maint, "declencheurs": s["declencheurs"]}

    # ------------------------------------------------------------------ réseau (root)
    def regles_nft(self) -> str:
        """Rejet (reset TCP) des ports déclarés, sur le port vu APRÈS une redirection (`tcp dport`) comme sur le port
        demandé par le client AVANT elle (`ct original proto-dst` : une redirection 443 -> 8443 ne fait pas passer la
        connexion à côté) ; la boucle locale reste ouverte (contrôles de santé) ; limité aux adresses déclarées."""
        ports = ", ".join(str(p) for p in sorted(set(self.ports)))
        v4 = ", ".join(str(a) for a in self.adresses if a.version == 4)
        v6 = ", ".join(str(a) for a in self.adresses if a.version == 6)
        filtres = ([f"ip daddr {{ {v4} }} "] if v4 else []) + ([f"ip6 daddr {{ {v6} }} "] if v6 else []) \
            if self.adresses else [""]
        lignes = []
        for f in filtres:
            lignes.append(f"    {f}tcp dport {{ {ports} }} reject with tcp reset")
            lignes.append(f"    {f}meta l4proto tcp ct original proto-dst {{ {ports} }} reject with tcp reset")
        return (f"table inet {TABLE_NFT} {{\n"
                f"  chain entree {{\n"
                f"    type filter hook input priority -50; policy accept;\n"
                f"    iif \"lo\" accept\n" + "\n".join(lignes) + "\n"
                f"  }}\n}}\n")

    def appliquer(self) -> dict:
        """Root (au démarrage, à chaque écriture de l'état, après une relance de nftables) : règle nftables et unités
        selon l'état effectif vu par root."""
        s = self.synchroniser()
        res = {"coupee": s["coupee"], "nft": None, "unites": []}
        erreur = None
        if self.ports:
            texte = f"table inet {TABLE_NFT}\ndelete table inet {TABLE_NFT}\n"
            if s["coupee"]:
                texte += self.regles_nft()
            code, sortie = self.executer(["nft", "-f", "-"], texte)
            res["nft"] = code
            if code != 0:
                erreur = ErreurCoupure("coupure.nft", e=cve.sans_controle(sortie, 200))
        for u in self.unites:            # unités arrêtées même si la règle réseau n'a pas pu être posée
            code, _ = self.executer(["systemctl", "stop" if s["coupee"] else "start", "--no-block", u], None)
            res["unites"].append({"unite": u, "code": code})
        if erreur:
            raise erreur
        return res


GABARITS = ("coupure.service", "coupure-maj.service", "coupure.path", "coupure.timer")


def unites_systemd(appli: str, ctl: str, etat: str, racine: str, env: str = "", service: str = "") -> dict[str, str]:
    """Unités systemd de l'appliance (gabarits ksocle/systeme/*.in) : {nom de fichier: texte}. À écrire dans l'image
    (/usr/lib/systemd/system/) et à activer : <appli>-coupure.service, .path et .timer.

    `etat` = <données>/securite/coupure.json, `racine` = dossier root de la console, `env` = fichier root (0644, dans
    l'image) des réglages lus par `<appli>-ctl coupure` (défaut /etc/<appli>/coupure.env), `service` = unité de
    l'interface d'administration (défaut <appli>.service), démarrée APRÈS la coupure."""
    chemin = r"/[A-Za-z0-9/._-]{1,300}"
    env = env or f"/etc/{appli}/coupure.env"
    service = service or f"{appli}.service"
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", appli or "") or not re.fullmatch(chemin, ctl or "") \
            or not re.fullmatch(chemin, etat or "") or not re.fullmatch(chemin, racine or "") \
            or not re.fullmatch(chemin, env) or not _UNITE.match(service) or ".." in f"{ctl}{etat}{racine}{env}":
        raise ErreurCoupure("coupure.gabarit")
    donnees = str(Path(etat).parent.parent)
    out = {}
    for g in GABARITS:
        t = (Path(__file__).parent / "systeme" / f"{g}.in").read_text(encoding="utf-8")
        out[g.replace("coupure", f"{appli}-coupure", 1)] = t.replace("@APPLI@", appli).replace("@CTL@", ctl) \
            .replace("@ETAT@", etat).replace("@ENV@", env).replace("@SERVICE@", service) \
            .replace("@MONTAGES@", f"{donnees} {racine}")
    return out


def _executer(argv: list[str], entree: str | None) -> tuple[int, str]:
    chemin = shutil.which(argv[0], path="/usr/sbin:/sbin:/usr/bin:/bin")
    if not chemin:
        return 127, f"{argv[0]} absent"
    try:
        p = subprocess.run([chemin, *argv[1:]], input=entree, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 124, type(e).__name__
    return p.returncode, (p.stderr or p.stdout or "")[:500]


# ====================================================================== ASGI
PAGE_REPLI = ("<!DOCTYPE html><html lang=\"fr\"><meta charset=\"utf-8\"><title>503</title>"
              "<p>Interface d'administration coupée par mesure de sécurité. Les services de l'appareil continuent. "
              "Remise en service depuis la console de la machine.</p>"
              "<p lang=\"en\">Administration interface shut off as a security measure. The appliance services keep "
              "running. Turn it back on from the machine console.</p></html>")


def page_coupure() -> bytes:
    p = Path(__file__).parent / "web" / "socle" / "coupure.html"
    try:
        return p.read_bytes()
    except OSError:
        return PAGE_REPLI.encode("utf-8")


def garder_valide(g) -> bool:
    """Préfixe de canal machine acceptable : absolu, sans « .. » ni « // », au moins un segment après /api/v1/, et
    ne couvrant aucune route de connexion, d'accès, de sécurité, de configuration, d'assistant, de sauvegarde ni de
    mise à jour (« / », « /api/ », « /auth/ »… refusés)."""
    if not isinstance(g, str) or not re.fullmatch(r"/[A-Za-z0-9/._-]{1,200}", g) or "//" in g:
        return False
    if any(s in ("..", ".") for s in g.split("/")):
        return False
    segs = [x for x in g.split("/") if x]
    if len(segs) < 1 or g.rstrip("/") in ("", "/api", "/api/v1"):
        return False
    base = g.rstrip("/")
    for s in SENSIBLES:
        if s == base or s.startswith(base + "/") or base.startswith(s + "/") or (not g.endswith("/") and
                                                                               s.startswith(g)):
            return False
    return True


def valider_garder(garder) -> tuple:
    """Liste des canaux machine ; ErreurCoupure au premier préfixe refusé (l'appli ne démarre pas mal réglée)."""
    out = []
    for g in garder or ():
        if not garder_valide(g):
            raise ErreurCoupure("coupure.garder", g=str(g)[:80])
        out.append(g)
    return tuple(out)


def chemin_garde(chemin: str, garder) -> bool:
    """Préfixe d'un canal machine gardé ? Préfixe exact (finissant par « / ») ou chemin exact ; tout chemin avec
    « .. », « // », « \\ » ou un caractère de contrôle est refusé (jamais de sortie du préfixe par le routeur)."""
    if not chemin.startswith("/") or "//" in chemin or "\\" in chemin or any(ord(c) < 32 for c in chemin):
        return False
    if any(s in ("..", ".") for s in chemin.split("/")):
        return False
    for g in garder or ():
        if g.endswith("/") and chemin.startswith(g):
            return True
        if not g.endswith("/") and chemin == g:
            return True
    return False


class MiddlewareCoupure:
    """Enveloppe ASGI : interface coupée = 503 pour tout (HTTP et WebSocket) sauf les canaux machine gardés, avant
    toute identification (aucun jeton, cookie ni corps lu). Réponse neutre : ni CVE, ni module, ni version."""

    def __init__(self, app, coupure: Coupure, garder=(), cle: str = "securite.coupure"):
        self.app, self.coupure, self.cle = app, coupure, cle
        self._garder = garder                 # liste relue à chaque requête (l'appli peut la compléter après)
        self._page = page_coupure()

    @property
    def garder(self) -> tuple:
        return tuple(g for g in self._garder or () if garder_valide(g))

    async def __call__(self, scope, receive, send):
        if scope.get("type") not in ("http", "websocket") or not self.coupure.coupee() \
                or chemin_garde(scope.get("path") or "", self.garder):
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1013})
            return
        chemin = scope.get("path") or ""
        if chemin.startswith("/api/") or chemin.startswith("/auth/"):
            corps = json.dumps({"detail": "Interface d'administration coupée : remise en service depuis la console. "
                                          "/ Administration interface shut off: turn it back on from the console.",
                                "key": self.cle}, ensure_ascii=False).encode()
            type_ = b"application/json"
        else:
            corps, type_ = self._page, b"text/html; charset=utf-8"
        await send({"type": "http.response.start", "status": 503, "headers": [
            (b"content-type", type_), (b"content-length", str(len(corps)).encode()),
            (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"), (b"referrer-policy", b"no-referrer"),
            (b"content-security-policy", b"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")]})
        await send({"type": "http.response.body", "body": corps if scope.get("method") != "HEAD" else b""})


# ====================================================================== e-mails (texte maîtrisé)
def _ligne_decl(d: dict) -> str:
    sev = {"critique": ("critique", "critical"), "haute": ("haute", "high")}.get(d["severite"], (d["severite"],) * 2)
    corr = d.get("corrigee") or ""
    return (f"- {d['id']} : {d['module']} {d['version']} — gravité {sev[0]}"
            f"{f', corrigée en {corr}' if corr else ', pas encore de correctif'} — {d['lien']}",
            f"- {d['id']}: {d['module']} {d['version']} — {sev[1]} severity"
            f"{f', fixed in {corr}' if corr else ', no fix yet'} — {d['lien']}")


def _machine(appli: str, hote: str) -> str:
    h = re.sub(r"[^A-Za-z0-9.-]", "", str(hote or ""))[:63]
    a = re.sub(r"[^a-z0-9-]", "", str(appli or "").lower())[:40] or "appli"
    return f"{a} ({h})" if h else a


def email_coupure(decl: list[dict], appli: str, hote: str, ports=(), garder: bool = False,
                  reseau: bool = True) -> tuple[str, str]:
    """(sujet, texte) bilingue : CVE, module, version, ce qui est coupé (exactement : port réseau ou couche web de
    l'appli seule), comment rétablir. Seuls des champs validés y entrent (identifiants, nom de module, versions PEP
    440) : aucun texte libre venu de la base, ni adresse IP, ni chemin."""
    m = _machine(appli, hote)
    decl = _decl_propres(decl)
    ids = ", ".join(sorted({d["id"] for d in decl})[:5])
    fr, en = zip(*(_ligne_decl(d) for d in decl)) if decl else ((), ())
    if ports and reseau:
        p = ", ".join(str(x) for x in ports)
        quoi_fr, quoi_en = f"(port {p}, refusé par le pare-feu)", f"(port {p}, refused by the firewall)"
    else:
        quoi_fr = "(réponses refusées par l'appli ; pas de règle de pare-feu sur cette installation)"
        quoi_en = "(requests refused by the app; no firewall rule on this installation)"
    sujet = f"Interface d'administration coupée / Administration interface shut off : {ids}"
    texte = "\n".join([
        f"{m} : CVE ouverte sur un module de connexion, interface d'administration coupée.", "",
        "Faille(s) qui couvrent la version embarquée :", *fr, "",
        f"Coupé : l'interface web d'administration et son API {quoi_fr}.",
        "Tout le reste continue de fonctionner (service rendu, sauvegardes, journaux"
        + (", canaux machine déclarés par l'appli" if garder else "") + ").", "",
        "Pour rétablir : se connecter à la console de la machine (console de la VM, iDRAC, iLO ; en conteneur : "
        "docker exec sur l'hôte). À chaque connexion, tant que l'interface est coupée, la question « Remettre "
        "l'interface d'administration en service ? (o/N) » est posée. Avant de répondre « o », mettre l'appli à jour "
        "vers une version qui corrige la faille, ou accepter le risque en connaissance de cause.", "",
        "—", "",
        f"{m}: CVE open on a login module, administration interface shut off.", "",
        "Vulnerabilities covering the embedded version:", *en, "",
        f"Shut off: the administration web interface and its API {quoi_en}.",
        "Everything else keeps running (the service itself, backups, logs"
        + (", machine channels declared by the app" if garder else "") + ").", "",
        "To restore: log in on the machine console (VM console, iDRAC, iLO; in a container: docker exec on the "
        "host). At each login, while the interface is shut off, the question \"Turn the administration interface "
        "back on? (y/N)\" is asked. Before answering \"y\", update the app to a version that fixes the "
        "vulnerability, or accept the risk knowingly.", ""])
    return cve.sans_controle(sujet, 200), texte


def email_retablissement(decl: list[dict], appli: str, hote: str, qui: str) -> tuple[str, str]:
    m = _machine(appli, hote)
    q = re.sub(r"[^\w@.() -]", "_", str(qui))[:120]
    ids = ", ".join(sorted({d["id"] for d in _decl_propres(decl)})[:5]) or "-"
    sujet = "Interface d'administration remise en service / Administration interface back on"
    texte = "\n".join([
        f"{m} : interface d'administration remise en service depuis la console par {q}.",
        f"CVE acquittée(s) pour la version embarquée : {ids}. Une nouvelle CVE la recoupera.", "", "—", "",
        f"{m}: administration interface turned back on from the console by {q}.",
        f"CVE(s) acknowledged for the embedded version: {ids}. A new CVE will shut it off again.", ""])
    return sujet, texte


def email_reglages(appli: str, hote: str, qui: str, quoi: str) -> tuple[str, str]:
    """Aux ANCIENNES adresses : coupure automatique désactivée (`quoi`=« desactivee ») ou adresses changées."""
    m = _machine(appli, hote)
    q = re.sub(r"[^\w@.() -]", "_", str(qui))[:120]
    if quoi == "desactivee":
        fr, en = "coupure automatique DÉSACTIVÉE", "automatic shut-off DISABLED"
    else:
        fr, en = "adresses de la coupure automatique remplacées", "automatic shut-off addresses replaced"
    return (f"Sécurité : {fr} / Security: {en}",
            f"{m} : {fr} par {q}. Cette adresse ne sera plus prévenue. Si ce changement n'est pas voulu, vérifier "
            f"les sessions ouvertes et le journal d'audit de l'appli.\n\n"
            f"{m}: {en} by {q}. This address will no longer be told. If this change is unexpected, check the open "
            f"sessions and the app audit log.\n")


def email_essai(appli: str, hote: str, qui: str) -> tuple[str, str]:
    m = _machine(appli, hote)
    q = re.sub(r"[^\w@.() -]", "_", str(qui))[:120]
    return ("E-mail d'essai : coupure sur CVE / Test e-mail: shut-off on CVE",
            f"{m} : e-mail d'essai de la coupure automatique de l'interface d'administration, envoyé par {q}. "
            f"Cette adresse sera prévenue si une CVE d'un module de connexion coupe l'interface.\n\n"
            f"{m}: test e-mail of the automatic administration interface shut-off, sent by {q}. This address will be "
            f"told if a CVE in a login module shuts the interface off.\n")


# ====================================================================== console
def _tty_controle() -> int | None:
    """Terminal de contrôle du processus (champ tty_nr de /proc/self/stat), hérité de la session de connexion : un
    crochet lancé par la console tty1 garde tty1 même si son entrée est un tube ; une session SSH a un pts."""
    try:
        champs = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()
        return int(champs[4])
    except (OSError, IndexError, ValueError):
        return None


def tty_est_console(tty_nr: int | None) -> bool:
    if not tty_nr:
        return False
    majeur = (tty_nr >> 8) & 0xFFF
    mineur = (tty_nr & 0xFF) | ((tty_nr >> 12) & 0xFFF00)
    return (majeur == 4 and mineur < 256) or (majeur == 5 and mineur == 1) or majeur in (204, 229)


def console_locale(env=None, tty_nr: int | None = -1, conteneur: bool | None = None) -> bool:
    """Vraie console (tty1…, port série, console de l'hyperviseur : terminal de contrôle de la session) ou
    conteneur (docker exec : l'accès à l'hôte fait foi) ; jamais une session SSH (variables SSH_* ou pts)."""
    env = os.environ if env is None else env
    if env.get("SSH_CONNECTION") or env.get("SSH_CLIENT") or env.get("SSH_TTY"):
        return False
    if tty_nr == -1:
        tty_nr = _tty_controle()
    if tty_est_console(tty_nr):
        return True
    return _en_conteneur() if conteneur is None else conteneur


def _en_conteneur() -> bool:
    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
        return True
    try:                                # jamais une variable d'environnement (« sudo env container=1 … » en SSH)
        return "kubepods" in Path("/proc/1/cgroup").read_text()
    except OSError:
        return False


TEXTES_CONSOLE = {
    "fr": {"coupee": "INTERFACE D'ADMINISTRATION COUPÉE depuis le {d} (CVE d'un module de connexion) :",
           "question": "Remettre l'interface d'administration en service ? (o/N) : ",
           "retablie": "Interface d'administration remise en service. CVE acquittées : {ids}.",
           "maintenue": "Interface laissée coupée.", "en_service": "Interface d'administration en service.",
           "pas_console": "Refusé : seulement depuis la console de la machine (pas en SSH)."},
    "en": {"coupee": "ADMINISTRATION INTERFACE SHUT OFF since {d} (CVE in a login module):",
           "question": "Turn the administration interface back on? (y/N): ",
           "retablie": "Administration interface back on. Acknowledged CVEs: {ids}.",
           "maintenue": "Interface left shut off.", "en_service": "Administration interface on.",
           "pas_console": "Refused: only from the machine console (not over SSH)."},
}


def resume_console(etat: dict) -> dict:
    """État pour la console (crochet « etat » du socle immuable) : JSON court."""
    return {"coupee": etat.get("coupee", False), "depuis": etat.get("depuis"),
            "declencheurs": [{k: d[k] for k in ("id", "module", "version", "severite", "corrigee")}
                             for d in _decl_propres(etat.get("declencheurs", []))][:20]}


def main(argv=None, coupure: Coupure | None = None, apres_retablissement=None, entree=None, sortie=None) -> int:
    """`… coupure etat | retablir --qui QUI | appliquer | question [--langue fr|en]` (root).

    - etat : JSON {coupee, depuis, declencheurs} (lu par la console du socle immuable) ;
    - retablir : remise en service (la console du socle a posé la question) ; refusé hors console locale ;
    - appliquer : règle nftables / unités selon l'état (service systemd au démarrage et à chaque changement) ;
    - question : pour une console sans socle immuable (docker exec, login Debian) : état puis question o/N."""
    import argparse
    ap = argparse.ArgumentParser(prog="coupure")
    ap.add_argument("action", choices=("etat", "retablir", "appliquer", "question"))
    ap.add_argument("--qui", default="")
    ap.add_argument("--langue", default="fr", choices=("fr", "en"))
    ap.add_argument("--donnees")
    ap.add_argument("--racine")
    ap.add_argument("--ports", default="")
    a = ap.parse_args(argv)
    sortie = sortie or sys.stdout
    entree = entree or sys.stdin
    if coupure is None:
        if not a.donnees:
            print("--donnees requis", file=sys.stderr)
            return 2
        coupure = Coupure(a.donnees, a.racine, [p for p in a.ports.split(",") if p])
    T = TEXTES_CONSOLE[a.langue]
    if a.action == "etat":
        try:
            s = coupure.synchroniser()
        except ErreurCoupure as x:
            print(f"{x.cle} {x.params}", file=sys.stderr)
            return 1
        e = coupure.etat()
        print(json.dumps(resume_console({**s, "depuis": e.get("coupee_le")}), ensure_ascii=False), file=sortie)
        return 0
    if a.action == "appliquer":
        try:
            r = coupure.appliquer()
        except ErreurCoupure as x:
            print(f"{x.cle} {x.params}", file=sys.stderr)
            return 1
        print(json.dumps(r), file=sortie)
        return 0
    if not console_locale():
        print(T["pas_console"], file=sys.stderr)
        return 3
    try:
        coupure.synchroniser()
    except ErreurCoupure as x:              # racine root mal réglée : jamais de remise en service
        print(f"{x.cle} {x.params}", file=sys.stderr)
        return 1
    if a.action == "question":
        s = coupure.synchroniser()
        if not s["coupee"]:
            print(T["en_service"], file=sortie)
            return 0
        d = coupure.etat().get("coupee_le")
        print(T["coupee"].format(d=time.strftime("%Y-%m-%d %H:%M", time.localtime(d)) if d else "?"), file=sortie)
        for x in s["declencheurs"]:
            print(f"  {x['id']}  {x['module']} {x['version']}  ({x['severite']})", file=sortie)
        print(T["question"], end="", file=sortie, flush=True)
        rep = (entree.readline() or "").strip().lower()
        if rep not in ("o", "oui", "y", "yes"):
            print(T["maintenue"], file=sortie)
            return 1
        a.qui = a.qui or f"console ({os.environ.get('SUDO_USER') or os.environ.get('USER') or 'root'})"
    r = coupure.retablir(a.qui or "console")
    if r.get("retablie"):
        try:
            coupure.appliquer()
        except ErreurCoupure as x:
            print(f"{x.cle} {x.params}", file=sys.stderr)
        if apres_retablissement:
            apres_retablissement(r)
        print(T["retablie"].format(ids=", ".join(sorted({d["id"] for d in r["declencheurs"]})) or "-"), file=sortie)
    else:
        print(T["en_service"], file=sortie)
    return 0


if __name__ == "__main__":       # python3 -m ksocle.coupure … (appli sans ksocle.admin)
    sys.exit(main())
