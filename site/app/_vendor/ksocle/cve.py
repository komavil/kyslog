# SPDX-License-Identifier: AGPL-3.0-or-later
"""CVE des paquets embarqués : inventaire, bases publiques, comparaison locale, VEX, rapport.

Utilisé par la page Administration › Sécurité (`ksocle.admin.securite`) et par l'outil de construction
`tools/scan-cve-sbom.py`. Aucune dépendance hors de la bibliothèque standard (`packaging` est utilisé s'il est là).

Inventaire :
- paquets Debian du système (`dpkg-query`, paquet source et version source) ;
- dépendances Python de l'interpréteur (`importlib.metadata`) ;
- SBOM CycloneDX JSON fourni par l'appli (purl `pkg:deb`, `pkg:pypi`, `pkg:cargo`, `pkg:npm`, …).

Bases :
- Debian Security Tracker, JSON complet <https://security-tracker.debian.org/tracker/data/json> :
  `{paquet source: {CVE: {"description", "releases": {<nom de code>: {"status": resolved|open|undetermined,
  "fixed_version", "urgency", "nodsa", "nodsa_reason", "repositories"}}}}}` ; téléchargé (ou importé) tel quel, la
  comparaison avec les versions installées est faite ici (`comparer_debian`, algorithme de dpkg) ;
- OSV.dev <https://google.github.io/osv.dev/api/> : `POST /v1/querybatch` (seuls l'écosystème, le nom et la version de
  chaque paquet sont envoyés), puis `GET /v1/vulns/<id>` pour le détail ; ou un export OSV importé à la main (fichier
  JSON d'une ou plusieurs fiches, ou archive `all.zip` d'un écosystème), comparé ici (`osv_concerne`).
- scores CVSS des CVE Debian (le tracker n'en porte pas) : OSV, écosystème `Debian:<n>` (fiches `DEBIAN-CVE-…`),
  nom et version source des paquets Debian seulement (`scores_debian`) ; CVSS v3.x calculé ici, v4.0 par
  `ksocle.cvss4`.

VEX (« non concerné », avec justification) : CycloneDX (`vulnerabilities[].analysis`) ou OpenVEX (`statements[]`).
"""
from __future__ import annotations

import gzip
import io
import json
import math
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

DEBIAN_URL = "https://security-tracker.debian.org/tracker/data/json"
OSV_URL = "https://api.osv.dev"
FICHE_DEBIAN = "https://security-tracker.debian.org/tracker/{id}"
FICHE_OSV = "https://osv.dev/vulnerability/{id}"

SEVERITES = ("critique", "haute", "moyenne", "basse", "inconnue")
RANG = {"critique": 4, "haute": 3, "moyenne": 2, "basse": 1, "inconnue": 0}
STATUTS = ("correctif_publie", "sans_correctif", "non_concerne")

# nom de code Debian à partir du numéro de version (os-release VERSION_ID, purl « distro=debian-13.8 »)
DEBIAN_NOMS = {"9": "stretch", "10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky",
               "15": "duke"}
# écosystèmes OSV par type de purl (https://ossf.github.io/osv-schema/#affectedpackage-field)
ECOSYSTEMES = {"pypi": "PyPI", "cargo": "crates.io", "npm": "npm", "golang": "Go", "maven": "Maven",
               "gem": "RubyGems", "nuget": "NuGet", "composer": "Packagist", "hex": "Hex", "pub": "Pub"}
# dépendances Python installées par des paquets Debian (python3-*) : suivies par le tracker Debian (correctifs
# rétroportés dans la même version), jamais comparées à OSV/PyPI (faux positifs garantis)
SYSTEMES_NON_COUVERTS = {"rpm", "apk", "alpm", "ebuild", "qpkg", "alpine", "opkg"}
PYTHON_DEBIAN = ("/usr/lib/python3/dist-packages/", "/usr/lib/python3.")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$")
# contrôles C0 et C1 (dont U+009B, introducteur de séquence terminal), séparateurs de ligne, formats invisibles et
# contrôles bidirectionnels (U+200B-U+200F, U+202A-U+202E, U+2060-U+2069, U+FEFF : texte inversé à l'affichage)
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")


def sans_controle(t, n: int = 300) -> str:
    """Texte venu d'une base externe : caractères de contrôle remplacés par une espace, longueur bornée."""
    return _CTRL.sub(" ", str(t if t is not None else ""))[:n]
_CODENOM = re.compile(r"^[a-z]{3,20}$")

MAX_DEBIAN_GZ = 64 << 20          # base Debian compressée (≈ 18 Mio en 2026)
MAX_DEBIAN_JSON = 640 << 20       # base Debian décompressée (≈ 105 Mio en 2026)
MAX_OSV_REPONSE = 32 << 20
MAX_OSV_FICHE = 4 << 20
MAX_OSV_IDS = 20000              # fiches OSV d'un contrôle (paquets Debian compris, pour leur score)
MAX_OBJET_DEBIAN = 256 << 20      # un paquet du tracker (« linux » ≈ 40 Mio en 2026)
MAX_OSV_JSON = 64 << 20           # export OSV en un seul fichier JSON
DUREE_DEBIAN = 600                # téléchargement complet de la base Debian, secondes
DUREE_JSON = 120                  # une réponse OSV, secondes
MAX_ZIP_ENTREES = 500_000
MAX_ZIP_TOTAL = 512 << 20
LOT_OSV = 500


class ErreurCve(Exception):
    """Erreur lisible : `cle` (texte FR/EN dans ksocle.admin.messages) et paramètres."""

    def __init__(self, cle: str, **params):
        super().__init__(f"{cle} {params}" if params else cle)
        self.cle, self.params = cle, params


# ====================================================================== versions
_CHIFFRES = frozenset("0123456789")


def _ch(c: str) -> bool:
    return c in _CHIFFRES


def _ordre_dpkg(c: str) -> int:
    if not c:
        return 0
    if _ch(c):
        return 0
    if c.isalpha() and c.isascii():
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    """Comparaison d'une partie amont ou révision, comme `verrevcmp` de dpkg (lib/dpkg/version.c)."""
    i = j = 0
    while i < len(a) or j < len(b):
        premier = 0
        while (i < len(a) and not _ch(a[i])) or (j < len(b) and not _ch(b[j])):
            ac = _ordre_dpkg(a[i]) if i < len(a) else 0
            bc = _ordre_dpkg(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and _ch(a[i]) and j < len(b) and _ch(b[j]):
            if not premier:
                premier = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and _ch(a[i]):
            return 1
        if j < len(b) and _ch(b[j]):
            return -1
        if premier:
            return premier
    return 0


def _decouper_debian(v: str) -> tuple[int, str, str]:
    v = str(v or "").strip()[:200]
    epoque = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoque = int(e) if e and len(e) < 10 and all(_ch(x) for x in e) else 0
    amont, rev = (v.rsplit("-", 1) if "-" in v else (v, ""))
    return epoque, amont, rev


def comparer_debian(a: str, b: str) -> int:
    """< 0, 0, > 0 comme `dpkg --compare-versions a lt|eq|gt b` (époque, version amont, révision Debian)."""
    ea, aa, ra = _decouper_debian(a)
    eb, ab, rb = _decouper_debian(b)
    if ea != eb:
        return -1 if ea < eb else 1
    r = _verrevcmp(aa, ab)
    if r:
        return -1 if r < 0 else 1
    r = _verrevcmp(ra, rb)
    return (r > 0) - (r < 0)


def _nombre(x: str) -> int | None:
    return int(x) if x and len(x) <= 200 and all(_ch(c) for c in x) else None


def _cle_semver(v: str):
    v = str(v or "").strip()[:200].lstrip("vV").split("+", 1)[0]
    principal, _, pre = v.partition("-")
    nums = tuple(_nombre(x) or 0 for x in re.split(r"[.]", principal) if x != "")[:10]
    # 1.2 == 1.2.0
    nums = nums + (0,) * (4 - len(nums)) if len(nums) < 4 else nums
    ids = []
    for x in pre.split(".") if pre else ():
        ids.append((0, _nombre(x), "") if _nombre(x) is not None else (1, 0, x))
    return nums, pre == "", tuple(ids)


def comparer_generique(a: str, b: str) -> int:
    """Versions « semver » (crates.io, npm, Go) et repli pour les autres : nombres comparés en nombres, une
    pré-version (`1.0.0-rc.1`) avant la version (`1.0.0`), métadonnées de construction (`+…`) ignorées."""
    ka, kb = _cle_semver(a), _cle_semver(b)
    return (ka > kb) - (ka < kb)


try:                                     # PEP 440 exacte si `packaging` est installé
    from packaging.version import InvalidVersion as _InvalidVersion
    from packaging.version import Version as _Version
except ImportError:                      # pragma: no cover - dépend de l'environnement
    _Version = None


def comparer_pypi(a: str, b: str) -> int:
    a, b = str(a)[:200], str(b)[:200]
    if _Version is not None:
        try:
            va, vb = _Version(a), _Version(b)
            return (va > vb) - (va < vb)
        except _InvalidVersion:
            pass
    return comparer_generique(a, b)


def comparateur(ecosysteme: str):
    if ecosysteme.startswith("Debian") or ecosysteme == "debian":
        return comparer_debian
    if ecosysteme == "PyPI":
        return comparer_pypi
    return comparer_generique


def nom_normalise(ecosysteme: str, nom: str) -> str:
    if ecosysteme == "PyPI":
        return re.sub(r"[-_.]+", "-", nom).lower()
    if ecosysteme in ("crates.io",):
        return nom.lower().replace("_", "-")
    if ecosysteme == "npm":
        return nom.lower()
    return nom


# ====================================================================== inventaire
def paquet(ecosysteme: str, nom: str, version: str, source: str = "", version_source: str = "",
           origine: str = "") -> dict:
    return {"ecosysteme": ecosysteme, "nom": nom, "version": version, "source": source or nom,
            "version_source": version_source or version, "origine": origine}


def debian_release(texte: str) -> str:
    """« 13 », « 13.8 », « debian-13.8 », « trixie » -> « trixie » ; vide si inconnu."""
    t = (texte or "").strip().lower()
    t = t[len("debian-"):] if t.startswith("debian-") else t
    if _CODENOM.match(t) and t in DEBIAN_NOMS.values():
        return t
    return DEBIAN_NOMS.get(t.split(".", 1)[0], "")


def release_systeme(os_release: str = "/etc/os-release") -> str:
    try:
        lignes = Path(os_release).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    v = {}
    for ligne in lignes:
        k, _, x = ligne.partition("=")
        v[k.strip()] = x.strip().strip('"')
    if v.get("ID") != "debian" and "debian" not in v.get("ID_LIKE", "").split():
        return ""
    return debian_release(v.get("VERSION_CODENAME", "")) or debian_release(v.get("VERSION_ID", ""))


def inventaire_dpkg(executer=None) -> list[dict]:
    """Paquets Debian installés (état « ii ») : nom, version, paquet source et version source."""
    fmt = "${Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n"
    try:
        if executer:
            sortie = executer(["dpkg-query", "-W", "-f", fmt])
        else:
            sortie = subprocess.run(["dpkg-query", "-W", "-f", fmt], capture_output=True, text=True, timeout=60,
                                    check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    out = []
    for ligne in sortie.splitlines():
        champs = ligne.split("\t")
        if len(champs) < 5 or not champs[4].startswith("ii"):
            continue
        out.append(paquet("debian", champs[0], champs[1], champs[2], champs[3], "dpkg"))
    return out


ETAT_DPKG = Path("/var/lib/dpkg/status")
LISTES_IMAGE = Path("/usr/lib/socle-immuable/couches")


def inventaire_image(dossier: Path | None = None) -> list[dict]:
    """Paquets Debian de l'image de l'appli, sur une appliance à deux images (socle, appli) : la base dpkg en service
    est celle du socle, l'image de l'appli livre la liste des siens dans `<appli>.paquets` (« nom, source, version,
    version du source » par ligne, écrite à la construction). Ailleurs, le dossier n'existe pas : liste vide."""
    out = []
    try:
        fichiers = sorted((dossier or LISTES_IMAGE).glob("*.paquets"))
        for f in fichiers:
            for ligne in f.read_text(encoding="utf-8").splitlines():
                c = ligne.split()
                if len(c) == 4:
                    out.append(paquet("debian", c[0], c[2], c[1], c[3], "dpkg"))
    except (OSError, UnicodeDecodeError):
        return out
    return out


def _python_debian(chemin: str) -> bool:
    return any(chemin.startswith(x) for x in PYTHON_DEBIAN) and "/site-packages" not in chemin \
        and "/_v" not in chemin.replace("/_vendor", "/_v")


def inventaire_python(distributions=None) -> list[dict]:
    """Distributions Python visibles par l'interpréteur (celles de l'appli), sans celles des paquets Debian
    (`/usr/lib/python3/dist-packages`) : elles sont dans l'inventaire dpkg."""
    import importlib.metadata as md
    vus, out = set(), []
    for d in distributions if distributions is not None else md.distributions():
        try:
            nom, version = d.metadata["Name"], d.version
            lieu = str(d.locate_file("")) if hasattr(d, "locate_file") else ""
        except Exception:      # métadonnées illisibles : ignorées
            continue
        if lieu and _python_debian(lieu.rstrip("/") + "/"):
            continue
        if not nom or not version:
            continue
        cle = (nom_normalise("PyPI", nom), version)
        if cle not in vus:
            vus.add(cle)
            out.append(paquet("PyPI", nom, version, origine="python"))
    return out


def lire_purl(purl: str) -> dict | None:
    """`pkg:type/namespace/name@version?qualifiers` (spécification purl) -> champs décodés."""
    if not isinstance(purl, str) or not purl.startswith("pkg:") or len(purl) > 2000:
        return None
    reste = purl[4:].split("#", 1)[0]
    reste, _, qs = reste.partition("?")
    chemin, _, version = reste.rpartition("@") if "@" in reste.split("/", 1)[-1] else (reste, "", "")
    morceaux = [urllib.parse.unquote(x) for x in chemin.strip("/").split("/") if x]
    if len(morceaux) < 2:
        return None
    typ = morceaux[0].lower()
    qualifs = {k: v for k, v in urllib.parse.parse_qsl(qs)}
    return {"type": typ, "namespace": "/".join(morceaux[1:-1]), "name": morceaux[-1],
            "version": urllib.parse.unquote(version), "qualifiers": qualifs}


def _composants(bom: dict):
    pile = list(bom.get("components") or [])
    while pile:
        c = pile.pop(0)
        if isinstance(c, dict):
            yield c
            pile.extend(c.get("components") or [])


def lire_sbom(bom: dict) -> tuple[list[dict], dict]:
    """SBOM CycloneDX JSON -> (paquets, infos {release, non_identifies, composants, python_debian,
    systeme_non_couvert}). `systeme_non_couvert` : paquets d'un système non comparé ici (deb d'une autre
    distribution que Debian, rpm, apk…), {type: nombre}."""
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise ErreurCve("securite.sbom_format")
    out, vus, sans, release, n, debian_py = [], set(), 0, "", 0, 0
    systeme: dict[str, int] = {}
    for c in _composants(bom):
        n += 1
        p = lire_purl(c.get("purl") or "")
        if p and p["type"] == "pypi" and any(
                isinstance(x, dict) and str(x.get("name", "")).startswith("syft:location:")
                and str(x.get("name", "")).endswith(":path") and _python_debian(str(x.get("value", "")))
                for x in c.get("properties") or []):
            debian_py += 1          # python3-* de Debian : déjà dans les paquets deb
            continue
        if not p or not p["version"]:
            if c.get("type") in ("library", "framework", "application", "operating-system") and c.get("purl"):
                sans += 1
            continue
        if p["type"] in SYSTEMES_NON_COUVERTS or (p["type"] == "deb" and p["namespace"] not in ("debian", "")):
            t = f"{p['type']}/{p['namespace']}" if p["namespace"] else p["type"]
            systeme[t[:40]] = systeme.get(t[:40], 0) + 1
            sans += 1
            continue
        if p["type"] == "deb":
            src, _, vsrc = (p["qualifiers"].get("upstream") or "").partition("@")
            release = release or debian_release(p["qualifiers"].get("distro", ""))
            x = paquet("debian", p["name"], p["version"], src or p["name"], vsrc or _sans_binnmu(p["version"]),
                       "sbom")
        elif p["type"] in ECOSYSTEMES:
            eco = ECOSYSTEMES[p["type"]]
            nom = p["name"]
            if p["namespace"]:
                nom = f"{p['namespace']}:{nom}" if eco == "Maven" else f"{p['namespace']}/{nom}"
            x = paquet(eco, nom, p["version"], origine="sbom")
        else:
            sans += 1
            continue
        cle = (x["ecosysteme"], x["nom"], x["version"])
        if cle not in vus:
            vus.add(cle)
            out.append(x)
    return out, {"release": release, "non_identifies": sans, "composants": n, "python_debian": debian_py,
                 "systeme_non_couvert": dict(sorted(systeme.items())[:20])}


def _sans_binnmu(v: str) -> str:
    """Version binaire « 2.3.2-2+b1 » (reconstruction binNMU) -> version source « 2.3.2-2 »."""
    return re.sub(r"\+b\d+$", "", v or "")


def fusionner(*listes: list[dict]) -> list[dict]:
    vus, out = set(), []
    for liste in listes:
        for p in liste:
            cle = (p["ecosysteme"], nom_normalise(p["ecosysteme"], p["nom"]), p["version"])
            if cle not in vus:
                vus.add(cle)
                out.append(p)
    return out


# ====================================================================== accès réseau (lecture seule)
class _SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def contexte_tls():
    """Contexte TLS explicite : certificat vérifié par les autorités du système, nom d'hôte contrôlé, TLS 1.2 au
    moins (jamais de contexte « non vérifié », même si l'environnement le demande)."""
    import ssl
    p = ssl.get_default_verify_paths()     # autorités compilées du système, pas SSL_CERT_FILE / SSL_CERT_DIR
    if (p.openssl_cafile and os.path.isfile(p.openssl_cafile)) or (p.openssl_capath and os.path.isdir(p.openssl_capath)):
        ctx = ssl.create_default_context(
            cafile=p.openssl_cafile if p.openssl_cafile and os.path.isfile(p.openssl_cafile) else None,
            capath=p.openssl_capath if p.openssl_capath and os.path.isdir(p.openssl_capath) else None)
    else:                                  # pragma: no cover - système sans magasin d'autorités à l'emplacement prévu
        ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _ouvrir(req: urllib.request.Request, delai: float):
    return urllib.request.build_opener(_SansRedirection,
                                       urllib.request.HTTPSHandler(context=contexte_tls())).open(req, timeout=delai)


def _lire_borne(reponse, maximum: int, echeance: float | None = None) -> bytes:
    morceaux, n = [], 0
    while True:
        if echeance is not None and time.monotonic() > echeance:
            raise ErreurCve("securite.trop_long")
        m = reponse.read(1 << 20)
        if not m:
            break
        n += len(m)
        if n > maximum:
            raise ErreurCve("securite.trop_gros", n=maximum >> 20)
        morceaux.append(m)
    return b"".join(morceaux)


class Client:
    """Requêtes HTTP(S) sans redirection, durée totale et taille bornées. Remplaçable dans les tests (aucun réseau).
    User-Agent neutre : ni le nom ni la version de l'appli ne partent."""

    def __init__(self, agent: str = "ksocle", delai: float = 60):
        self.agent, self.delai = agent, delai

    def telecharger(self, url: str, destination: Path) -> dict:
        """GET de la base Debian -> fichier gzip `destination`, remplacé seulement si le fichier reçu est complet et
        lisible (une coupure garde la base précédente) ; rend {"date": Last-Modified}."""
        req = urllib.request.Request(url, headers={"User-Agent": self.agent, "Accept-Encoding": "gzip"})
        tmp = destination.with_name(f"{destination.name}.{os.urandom(6).hex()}.part")
        echeance = time.monotonic() + DUREE_DEBIAN
        try:
            with _ouvrir(req, self.delai) as r:
                gz = (r.headers.get("Content-Encoding") or "").lower() == "gzip"
                date = r.headers.get("Last-Modified")
                attendu = r.headers.get("Content-Length")
                maximum = MAX_DEBIAN_GZ if gz else MAX_DEBIAN_JSON
                with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                    sortie = f if gz else gzip.GzipFile(fileobj=f, mode="wb", mtime=0)
                    n = 0
                    while True:
                        if time.monotonic() > echeance:
                            raise ErreurCve("securite.trop_long")
                        m = r.read(1 << 20)
                        if not m:
                            break
                        n += len(m)
                        if n > maximum:
                            raise ErreurCve("securite.trop_gros", n=maximum >> 20)
                        sortie.write(m)
                    if not gz:
                        sortie.close()
                if attendu and attendu.isdecimal() and int(attendu) != n:
                    raise ErreurCve("securite.incomplet", url=_url_affichee(url))
            verifier_base_debian(tmp)                       # gzip complet, structure du tracker
            os.replace(tmp, destination)
            return {"date": sans_controle(date, 64) if date else None}
        except urllib.error.HTTPError as e:
            raise ErreurCve("securite.http", url=_url_affichee(url), code=e.code) from None
        except (urllib.error.URLError, OSError, TimeoutError, EOFError) as e:
            raise ErreurCve("securite.injoignable", url=_url_affichee(url),
                            e=sans_controle(getattr(e, "reason", e), 200)) from None
        finally:
            tmp.unlink(missing_ok=True)

    def json(self, url: str, corps: dict | None = None, maximum: int = MAX_OSV_REPONSE):
        donnees = json.dumps(corps).encode() if corps is not None else None
        req = urllib.request.Request(url, data=donnees, method="POST" if donnees else "GET",
                                     headers={"User-Agent": self.agent, "Accept": "application/json",
                                              **({"Content-Type": "application/json"} if donnees else {})})
        try:
            with _ouvrir(req, self.delai) as r:
                return json.loads(_lire_borne(r, maximum, time.monotonic() + DUREE_JSON))
        except urllib.error.HTTPError as e:
            raise ErreurCve("securite.http", url=_url_affichee(url), code=e.code) from None
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            raise ErreurCve("securite.injoignable", url=_url_affichee(url),
                            e=sans_controle(getattr(e, "reason", e), 200)) from None
        except (ValueError, RecursionError):
            raise ErreurCve("securite.reponse", url=_url_affichee(url)) from None


def _url_affichee(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    return f"{p.scheme}://{p.hostname or ''}{p.path}"[:200]


def valider_url(url, champ: str, resoudre: bool = True) -> str:
    """URL d'une base : https seulement (les bases ne sont pas signées : TLS est leur seule protection), hôte
    présent, sans identifiants, requête ni fragment, 300 caractères au plus ; refusée si l'hôte est (ou se résout en)
    une adresse de boucle locale, lien-local, non spécifiée ou multicast."""
    import ipaddress
    import socket
    if not isinstance(url, str) or not url.strip() or len(url) > 300 or any(ord(c) < 33 for c in url.strip()):
        raise ErreurCve("securite.url", champ=champ)
    u = url.strip()
    p = urllib.parse.urlsplit(u)
    if p.scheme != "https" or not p.hostname or p.username or p.password or p.query or p.fragment:
        raise ErreurCve("securite.url", champ=champ)
    try:
        p.port
    except ValueError:
        raise ErreurCve("securite.url", champ=champ) from None

    def interdite(a: str) -> bool:
        try:
            ip = ipaddress.ip_address(a.split("%", 1)[0])
        except ValueError:
            return False
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast

    if interdite(p.hostname) or p.hostname.lower() in ("localhost", "localhost.localdomain"):
        raise ErreurCve("securite.url", champ=champ)
    if resoudre:
        try:
            adresses = {x[4][0] for x in socket.getaddrinfo(p.hostname, p.port or 443, type=socket.SOCK_STREAM)}
        except (OSError, UnicodeError):
            adresses = set()          # nom inconnu maintenant : l'erreur viendra au contrôle
        if any(interdite(a) for a in adresses):
            raise ErreurCve("securite.url", champ=champ)
    return u


# ====================================================================== base Debian
def _flux_objet(texte, garder=None):
    """Lecture en flux du JSON du tracker : rend (paquet source, objet) un par un, sans charger les ≈ 100 Mio d'un
    coup ; un paquet absent de `garder` (ensemble) est lu puis jeté. Fichier coupé, gzip abîmé, texte non UTF-8 ou
    imbrication excessive -> ErreurCve (jamais une autre exception)."""
    import zlib
    try:
        yield from _flux_brut(texte, garder)
    except (UnicodeDecodeError, EOFError, zlib.error, RecursionError, OSError):
        raise ErreurCve("securite.base_format", base="Debian") from None


def _flux_brut(texte, garder=None):
    dec = json.JSONDecoder()
    buf, pos, fin, lu = "", 0, False, 0
    base = 1 << 22
    taille = base

    def lire():
        nonlocal buf, pos, fin, lu
        if len(buf) - pos > MAX_OBJET_DEBIAN:
            raise ErreurCve("securite.trop_gros", n=MAX_OBJET_DEBIAN >> 20)
        m = texte.read(taille)
        if not m:
            fin = True
            return
        lu += len(m)
        if lu > MAX_DEBIAN_JSON:
            raise ErreurCve("securite.trop_gros", n=MAX_DEBIAN_JSON >> 20)
        buf = buf[pos:] + m
        pos = 0

    def espaces():
        nonlocal pos
        while True:
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos < len(buf) or fin:
                return
            lire()

    espaces()
    if pos >= len(buf) or buf[pos] != "{":
        raise ErreurCve("securite.base_format", base="Debian")
    pos += 1
    while True:
        espaces()
        if pos >= len(buf):
            raise ErreurCve("securite.base_format", base="Debian")
        if buf[pos] == "}":
            return
        while True:
            try:
                cle, p2 = dec.raw_decode(buf, pos)
                while p2 < len(buf) and buf[p2] in " \t\r\n":
                    p2 += 1
                if p2 >= len(buf):
                    raise ValueError("coupé")
                if buf[p2] != ":":
                    raise ErreurCve("securite.base_format", base="Debian")
                p2 += 1
                while p2 < len(buf) and buf[p2] in " \t\r\n":
                    p2 += 1
                valeur, p3 = dec.raw_decode(buf, p2)
                break
            except ValueError:
                if fin:
                    raise ErreurCve("securite.base_format", base="Debian") from None
                lire()
                taille = min(taille * 2, 1 << 28)   # gros paquet : lectures doublées, coût linéaire
        taille = base
        pos = p3
        if not isinstance(cle, str) or not isinstance(valeur, dict):
            raise ErreurCve("securite.base_format", base="Debian")
        if garder is None or cle in garder:
            yield cle, valeur


def ouvrir_base_debian(chemin: Path):
    """Fichier de la base : gzip ou JSON brut -> flux texte."""
    f = open(chemin, "rb")
    tete = f.read(2)
    f.seek(0)
    if tete == b"\x1f\x8b":
        return io.TextIOWrapper(gzip.GzipFile(fileobj=f), encoding="utf-8")
    return io.TextIOWrapper(f, encoding="utf-8")


class _ouvrir_sur:
    def __init__(self, chemin):
        self.chemin = chemin

    def __enter__(self):
        try:
            self.t = ouvrir_base_debian(self.chemin)
        except OSError:
            raise ErreurCve("securite.base_format", base="Debian") from None
        return self.t

    def __exit__(self, *a):
        try:
            self.t.close()
        except Exception:
            pass
        return False


def verifier_base_debian(chemin: Path) -> dict:
    """Contrôle d'un fichier importé : structure du tracker, nombre de paquets, noms de code présents."""
    n, releases = 0, set()
    with _ouvrir_sur(chemin) as t:
        for _, cves in _flux_objet(t):
            n += 1
            for cv, info in list(cves.items())[:3]:
                if not isinstance(info, dict) or not isinstance(info.get("releases", {}), dict):
                    raise ErreurCve("securite.base_format", base="Debian")
                releases.update(info.get("releases", {}).keys())
    if not n or not releases:
        raise ErreurCve("securite.base_format", base="Debian")
    return {"paquets": n, "releases": sorted(r for r in releases if isinstance(r, str))[:30]}


_URGENCE = {"high": "haute", "medium": "moyenne", "low": "basse", "unimportant": "basse"}


def analyser_debian(paquets: list[dict], chemin: Path, release: str) -> list[dict]:
    """Constats Debian : un par (CVE, paquet source) dont la version source installée est concernée dans `release`."""
    sources: dict[str, dict] = {}
    for p in paquets:
        if p["ecosysteme"] != "debian":
            continue
        s = sources.setdefault(p["source"], {"version": p["version_source"], "binaires": []})
        if comparer_debian(p["version_source"], s["version"]) < 0:
            s["version"] = p["version_source"]          # la plus ancienne version installée compte
        if p["nom"] not in s["binaires"]:
            s["binaires"].append(p["nom"])
    if not sources or not release:
        return []
    out, vu_release, vu_paquet = [], False, False
    with _ouvrir_sur(chemin) as t:
        for src, cves in _flux_objet(t, set(sources)):
            vu_paquet = True
            inst = sources[src]
            for cid, info in cves.items():
                if not isinstance(info, dict) or not isinstance(cid, str) or not _ID.match(cid):
                    continue                                    # identifiant hors format : ignoré, jamais recopié
                rels = info.get("releases")
                r = rels.get(release) if isinstance(rels, dict) else None
                if not isinstance(r, dict):
                    continue
                vu_release = True
                statut, corrige = r.get("status"), sans_controle(r.get("fixed_version") or "", 100)
                urgence = sans_controle(r.get("urgency") or "", 40).rstrip("*").strip()
                if statut == "resolved":
                    if not corrige or corrige == "0" or comparer_debian(inst["version"], corrige) >= 0:
                        continue
                    etat = "correctif_publie"
                elif statut in ("open", "undetermined"):
                    etat, corrige = "sans_correctif", ""
                else:
                    continue
                detail = []
                if r.get("nodsa"):
                    detail.append({"cle": "nodsa", "texte": sans_controle(r.get("nodsa"), 200),
                                   "raison": sans_controle(r.get("nodsa_reason") or "", 100)})
                if urgence == "unimportant":
                    detail.append({"cle": "sans_importance"})
                if urgence == "end-of-life":
                    detail.append({"cle": "fin_de_support"})
                out.append({"id": cid, "alias": [], "origine": "debian", "ecosysteme": "debian",
                            "paquet": src, "binaires": sorted(inst["binaires"])[:50], "version": inst["version"],
                            "corrigee": corrige, "severite": _URGENCE.get(urgence, "inconnue"), "score": None,
                            "urgence": urgence or None, "statut": etat, "detail": detail,
                            "titre": sans_controle(info.get("description") or "", 300),
                            "lien": FICHE_DEBIAN.format(id=urllib.parse.quote(cid))})
    if vu_paquet and not vu_release:
        raise ErreurCve("securite.release_absente", release=release)
    return out


# ====================================================================== OSV
def _poids_cvss3(vecteur: str) -> float | None:
    """Score de base CVSS v3.0 / v3.1 (spécification FIRST, § 7.1) à partir du vecteur."""
    m = dict(x.split(":", 1) for x in vecteur.split("/")[1:] if ":" in x)
    try:
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        s = m["S"]
        pr = {"N": 0.85, "L": 0.68 if s == "C" else 0.62, "H": 0.5 if s == "C" else 0.27}[m["PR"]]
        c, i, a = ({"H": 0.56, "L": 0.22, "N": 0}[m[k]] for k in ("C", "I", "A"))
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 6.42 * iss if s == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    expl = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    brut = min(impact + expl, 10) if s == "U" else min(1.08 * (impact + expl), 10)
    entier = round(brut * 100000)
    return entier / 100000.0 if entier % 10000 == 0 else (math.floor(entier / 10000) + 1) / 10.0


def severite_score(score: float | None) -> str:
    if score is None:
        return "inconnue"
    return "critique" if score >= 9 else "haute" if score >= 7 else "moyenne" if score >= 4 else \
        "basse" if score > 0 else "inconnue"


_LIBELLES_OSV = {"CRITICAL": "critique", "HIGH": "haute", "MODERATE": "moyenne", "MEDIUM": "moyenne",
                 "LOW": "basse"}


def severite_osv(fiche: dict) -> tuple[str, float | None]:
    """(sévérité, score) d'une fiche OSV : libellé de la base (GHSA…) s'il existe, sinon score CVSS v3.x, à défaut
    CVSS v4.0 (ksocle.cvss4, calcul de référence FIRST)."""
    from . import cvss4
    score = None
    entrees = [x for x in fiche.get("severity") or [] if isinstance(x, dict) and isinstance(x.get("score"), str)]
    for x in entrees:
        if str(x.get("type", "")).startswith("CVSS_V3"):
            score = _poids_cvss3(x["score"])
            if score is not None:
                break
    if score is None:
        for x in entrees:
            if x.get("type") == "CVSS_V4":
                score = cvss4.score(x["score"])
                if score is not None:
                    break
    lib = str((fiche.get("database_specific") or {}).get("severity") or "").upper()
    if lib not in _LIBELLES_OSV:
        for a in fiche.get("affected") or []:
            x = str(((a or {}).get("ecosystem_specific") or {}).get("severity") or "").upper()
            if x in _LIBELLES_OSV:
                lib = x
                break
    if lib in _LIBELLES_OSV:
        return _LIBELLES_OSV[lib], score
    return severite_score(score), score


def _evenements_concernent(evenements: list, v: str, cmp) -> bool:
    def cle(e):
        x = next(iter(e.values()), "0")
        return (0, "") if x == "0" else (1, x)

    import functools

    def ordre(e1, e2):
        a, b = cle(e1), cle(e2)
        if a[0] != b[0]:
            return a[0] - b[0]
        return cmp(a[1], b[1]) if a[0] else 0

    concerne = False
    for e in sorted([e for e in evenements if isinstance(e, dict) and e], key=functools.cmp_to_key(ordre)):
        if "introduced" in e:
            if e["introduced"] == "0" or cmp(v, str(e["introduced"])) >= 0:
                concerne = True
        elif "fixed" in e:
            if cmp(v, str(e["fixed"])) >= 0:
                concerne = False
        elif "last_affected" in e:
            if cmp(v, str(e["last_affected"])) > 0:
                concerne = False
        elif "limit" in e:
            if cmp(v, str(e["limit"])) >= 0:
                concerne = False
    return concerne


def osv_concerne(fiche: dict, ecosysteme: str, nom: str, version: str) -> tuple[bool, str]:
    """La fiche OSV concerne-t-elle ce paquet à cette version ? -> (oui/non, plus petite version corrigée)."""
    cmp = comparateur(ecosysteme)
    n = nom_normalise(ecosysteme, nom)
    concerne, corriges = False, []
    for a in fiche.get("affected") or []:
        pk = (a or {}).get("package") or {}
        if pk.get("ecosystem") != ecosysteme or nom_normalise(ecosysteme, str(pk.get("name", ""))) != n:
            continue
        if version in (a.get("versions") or []):
            concerne = True
        for r in a.get("ranges") or []:
            if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            ev = r.get("events") or []
            if _evenements_concernent(ev, version, cmp):
                concerne = True
            corriges += [str(e["fixed"]) for e in ev if isinstance(e, dict) and "fixed" in e]
    import functools
    apres = sorted((f for f in corriges if cmp(f, version) > 0), key=functools.cmp_to_key(cmp))
    return concerne, (apres[0] if apres else "")


def _constat_osv(fiche: dict, p: dict, corrigee: str) -> dict:
    sev, score = severite_osv(fiche)
    ids = [x for x in [fiche["id"], *fiche.get("aliases", [])] if _ID.match(x)]
    cve = next((x for x in ids if x.startswith("CVE-")), ids[0])
    detail = []
    if fiche.get("withdrawn"):
        detail.append({"cle": "retiree"})
    return {"id": cve, "alias": sorted({x for x in ids if x != cve})[:20], "origine": "osv",
            "ecosysteme": p["ecosysteme"], "paquet": p["nom"], "binaires": [], "version": p["version"],
            "corrigee": sans_controle(corrigee, 100), "severite": sev, "score": score,
            "statut": "correctif_publie" if corrigee else "sans_correctif", "detail": detail,
            "titre": sans_controle(fiche.get("summary") or fiche.get("details") or "", 300),
            "lien": FICHE_OSV.format(id=urllib.parse.quote(fiche["id"]))}


def _fusionner_alias(constats: list[dict]) -> list[dict]:
    """Même faille publiée sous plusieurs identifiants (GHSA, PYSEC, CVE) pour un paquet : un seul constat."""
    out: list[dict] = []
    index: dict[tuple, list[dict]] = {}
    for c in constats:
        ids = {c["id"], *c["alias"]}
        groupe = index.setdefault((c["paquet"], c["ecosysteme"], c["version"]), [])
        pareil = next((o for o in groupe if ids & {o["id"], *o["alias"]}), None)
        if not pareil:
            out.append(c)
            groupe.append(c)
            continue
        tous = {pareil["id"], *pareil["alias"], *ids}
        if RANG[c["severite"]] > RANG[pareil["severite"]]:
            pareil["severite"], pareil["score"] = c["severite"], c["score"]
        pareil["corrigee"] = pareil["corrigee"] or c["corrigee"]
        pareil["statut"] = "correctif_publie" if pareil["corrigee"] else pareil["statut"]
        pareil["id"] = next((x for x in sorted(tous) if x.startswith("CVE-")), pareil["id"])
        pareil["alias"] = sorted(tous - {pareil["id"]})[:20]
        pareil["titre"] = pareil["titre"] or c["titre"]
    return out


def requete_osv(paquets: list[dict]) -> list[dict]:
    """Corps envoyé à OSV : écosystème, nom et version de chaque paquet, rien d'autre."""
    return [{"package": {"ecosystem": p["ecosysteme"], "name": p["nom"]}, "version": p["version"]} for p in paquets]


def _querybatch(requetes: list[dict], client: Client, base: str) -> list[tuple[int, str, str]]:
    """POST /v1/querybatch par lots de LOT_OSV, pages suivies -> [(indice de la requête, id, modified)]."""
    out: list[tuple[int, str, str]] = []
    vus: set = set()
    for i in range(0, len(requetes), LOT_OSV):
        lot = list(range(i, min(i + LOT_OSV, len(requetes))))
        en_cours, jetons = lot, {}
        for _ in range(50):                                 # pages (next_page_token), bornées
            corps = {"queries": [dict(requetes[k], **({"page_token": jetons[k]} if k in jetons else {}))
                                 for k in en_cours]}
            r = client.json(f"{base}/v1/querybatch", corps)
            res = r.get("results") if isinstance(r, dict) else None
            if not isinstance(res, list) or len(res) != len(en_cours):
                raise ErreurCve("securite.reponse", url=_url_affichee(base))
            suivants = []
            for k, e in zip(en_cours, res):
                e = e if isinstance(e, dict) else {}
                vulns = e.get("vulns") if isinstance(e.get("vulns"), list) else []
                for v in vulns[:5000]:
                    if isinstance(v, dict) and isinstance(v.get("id"), str) and _ID.match(v["id"]) \
                            and (k, v["id"]) not in vus:
                        vus.add((k, v["id"]))
                        out.append((k, v["id"], sans_controle(v.get("modified") or "", 40)))
                if len(out) > 5 * MAX_OSV_IDS:
                    raise ErreurCve("securite.trop_de_failles", n=MAX_OSV_IDS)
                jt = e.get("next_page_token")
                if isinstance(jt, str) and jt:
                    jetons[k] = jt[:2000]
                    suivants.append(k)
            if len({t[1] for t in out}) > MAX_OSV_IDS:
                raise ErreurCve("securite.trop_de_failles", n=MAX_OSV_IDS)
            if not suivants:
                break
            en_cours = suivants
    return out


def _lire_fiches(ids: set, client: Client, base: str, cache: dict) -> None:
    def lire(vid):
        try:
            return vid, client.json(f"{base}/v1/vulns/{urllib.parse.quote(vid, safe='')}", maximum=MAX_OSV_FICHE)
        except ErreurCve as e:
            if e.cle == "securite.http" and e.params.get("code") == 404:
                return vid, None                            # fiche retirée entre-temps
            raise

    with ThreadPoolExecutor(8) as ex:
        for vid, fiche in ex.map(lire, sorted(ids)):
            if isinstance(fiche, dict) and fiche.get("id") == vid:
                r = reduire_fiche(fiche)
                if r:
                    cache[vid] = r


def analyser_osv(paquets: list[dict], client: Client, url: str, cache: dict | None = None) -> tuple[list[dict], dict]:
    """En ligne : querybatch par lots, puis fiches (gardées dans `cache` par id + date de modification)."""
    cibles = [p for p in paquets if p["ecosysteme"] != "debian"]
    cache = cache if cache is not None else {}
    base = url.rstrip("/")
    trouves = [(cibles[k], vid, mod) for k, vid, mod in _querybatch(requete_osv(cibles), client, base)]
    _lire_fiches({vid for _, vid, mod in trouves
                  if vid not in cache or (mod and (cache[vid].get("modified") or "") != mod)}, client, base, cache)
    constats = []
    for p, vid, _ in trouves:
        f = cache.get(vid)
        if not f:
            continue
        _, corr = osv_concerne(f, p["ecosysteme"], p["nom"], p["version"])
        # OSV a déjà fait la correspondance ; la nôtre ne sert qu'à trouver la version corrigée
        constats.append(_constat_osv(f, p, corr))
    return _fusionner_alias(constats), cache


DEBIAN_NUMEROS = {v: k for k, v in DEBIAN_NOMS.items()}


def scores_debian(constats: list[dict], paquets: list[dict], client: Client, url: str, release: str,
                  cache: dict | None = None) -> dict:
    """Score CVSS des constats Debian : le JSON du tracker n'en porte pas. OSV publie chaque CVE Debian
    (écosystème « Debian:<n> », fiches DEBIAN-CVE-…) avec le vecteur CVSS : requête par lots (nom et version source
    de chaque paquet Debian, rien d'autre), fiches lues pour les seuls constats trouvés ; la sévérité CVSS remplace
    celle de l'urgence Debian quand elle existe. Rend le cache (id -> {id, modified, aliases, severity})."""
    cache = cache if cache is not None else {}
    num = DEBIAN_NUMEROS.get(release)
    deb = [c for c in constats if c["origine"] == "debian"]
    if not num or not deb:
        return cache
    sources = {}
    for p in paquets:
        if p["ecosysteme"] == "debian":
            sources.setdefault(p["source"], p["version_source"])
    noms = sorted(sources)
    req = [{"package": {"ecosystem": f"Debian:{num}", "name": n}, "version": sources[n]} for n in noms]
    base = url.rstrip("/")
    voulus = {c["id"] for c in deb}
    trouves = [(vid, mod) for _, vid, mod in _querybatch(req, client, base)
               if vid.startswith("DEBIAN-") and vid[len("DEBIAN-"):] in voulus]
    _lire_fiches({vid for vid, mod in trouves if vid not in cache or (mod and cache[vid].get("modified") != mod)},
                 client, base, cache)
    par_cve = {}
    for vid, _ in trouves:
        f = cache.get(vid)
        if f:
            par_cve[vid[len("DEBIAN-"):]] = f
    for c in deb:
        f = par_cve.get(c["id"])
        if not f:
            continue
        sev, score = severite_osv({"severity": f.get("severity") or []})
        if score is not None:
            c["score"], c["severite"] = score, sev
    return cache


def _texte(v, n: int) -> str:
    return sans_controle(v, n) if isinstance(v, (str, int, float)) and not isinstance(v, bool) else ""


def reduire_fiche(f: dict, noms: set | None = None) -> dict | None:
    """Champs utiles d'une fiche OSV, types normalisés et tailles bornées (une fiche piégée ne fait jamais lever
    plus loin) ; si `noms` est donné, seulement les paquets de l'inventaire. None si la fiche est inutilisable."""
    if not isinstance(f, dict) or not isinstance(f.get("id"), str) or not _ID.match(f["id"]):
        return None
    aff = []
    for a in (f.get("affected") if isinstance(f.get("affected"), list) else [])[:200]:
        if not isinstance(a, dict):
            continue
        pk = a.get("package") if isinstance(a.get("package"), dict) else {}
        eco, nom = _texte(pk.get("ecosystem"), 60), _texte(pk.get("name"), 200)
        if not eco or not nom:
            continue
        if noms is not None and (eco, nom_normalise(eco, nom)) not in noms:
            continue
        plages = []
        for r in (a.get("ranges") if isinstance(a.get("ranges"), list) else [])[:50]:
            if not isinstance(r, dict) or r.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            ev = []
            for e in (r.get("events") if isinstance(r.get("events"), list) else [])[:200]:
                if isinstance(e, dict) and len(e) == 1:
                    k, v = next(iter(e.items()))
                    if k in ("introduced", "fixed", "last_affected", "limit") and _texte(v, 100):
                        ev.append({k: _texte(v, 100)})
            if ev:
                plages.append({"type": r["type"], "events": ev})
        versions = [_texte(v, 100) for v in (a.get("versions") if isinstance(a.get("versions"), list) else [])[:5000]]
        es = a.get("ecosystem_specific") if isinstance(a.get("ecosystem_specific"), dict) else {}
        x = {"package": {"ecosystem": eco, "name": nom}, "ranges": plages, "versions": [v for v in versions if v]}
        if _texte(es.get("severity"), 20):
            x["ecosystem_specific"] = {"severity": _texte(es.get("severity"), 20)}
        aff.append(x)
    ds = f.get("database_specific") if isinstance(f.get("database_specific"), dict) else {}
    sev = [{"type": _texte(s.get("type"), 20), "score": _texte(s.get("score"), 200)}
           for s in (f.get("severity") if isinstance(f.get("severity"), list) else [])[:5] if isinstance(s, dict)]
    return {"id": f["id"], "modified": _texte(f.get("modified"), 40),
            "aliases": [x for x in (f.get("aliases") if isinstance(f.get("aliases"), list) else [])[:50]
                        if isinstance(x, str) and _ID.match(x)],
            "summary": _texte(f.get("summary"), 500), "details": _texte(f.get("details"), 500),
            "severity": sev, "database_specific": {"severity": _texte(ds.get("severity"), 20)} if _texte(
                ds.get("severity"), 20) else {},
            "withdrawn": _texte(f.get("withdrawn"), 40) or None, "affected": aff}


def analyser_osv_local(paquets: list[dict], fiches: list[dict]) -> list[dict]:
    """Hors ligne : fiches d'un export OSV importé, comparées ici à chaque paquet de l'inventaire."""
    index: dict[tuple[str, str], list[dict]] = {}
    for f in fiches:
        f = reduire_fiche(f)                    # fichier relu du disque : normalisé à nouveau
        if not f:
            continue
        for a in f["affected"]:
            pk = a["package"]
            cle = (pk["ecosystem"], nom_normalise(pk["ecosystem"], pk["name"]))
            if f not in index.setdefault(cle, []):
                index[cle].append(f)
    constats = []
    for p in paquets:
        if p["ecosysteme"] == "debian":
            continue
        for f in index.get((p["ecosysteme"], nom_normalise(p["ecosysteme"], p["nom"])), []):
            if f.get("withdrawn"):
                continue
            concerne, corr = osv_concerne(f, p["ecosysteme"], p["nom"], p["version"])
            if concerne:
                constats.append(_constat_osv(f, p, corr))
    return _fusionner_alias(constats)


def lire_export_osv(chemin: Path, noms: set | None = None, ecosystemes: set | None = None) -> list[dict]:
    """Export OSV : archive zip (`all.zip` d'un écosystème, une fiche JSON par fichier) ou fichier JSON (une fiche,
    une liste, ou {"vulns": [...]}). Rien n'est extrait sur le disque ; tailles bornées. `ecosystemes` (ensemble
    fourni par l'appelant) reçoit les écosystèmes présents dans l'export, avant le filtre `noms`."""
    import zlib
    fiches, valides = [], [0]
    vus = ecosystemes if ecosystemes is not None else set()

    def ajouter(obj):
        if isinstance(obj, list):
            liste = obj
        elif isinstance(obj, dict) and isinstance(obj.get("vulns"), list):
            liste = obj["vulns"]
        else:
            liste = [obj]
        for f in liste[:MAX_ZIP_ENTREES]:
            if isinstance(f, dict) and isinstance(f.get("id"), str) and _ID.match(f["id"]) \
                    and isinstance(f.get("affected"), list):
                valides[0] += 1
                for a in f["affected"][:200]:
                    if isinstance(a, dict) and isinstance(a.get("package"), dict):
                        e = _texte(a["package"].get("ecosystem"), 60)
                        if e:
                            vus.add(e.split(":", 1)[0])
                r = reduire_fiche(f, noms)
                if r and r["affected"]:
                    fiches.append(r)

    try:
        if zipfile.is_zipfile(chemin):
            with zipfile.ZipFile(chemin) as z:
                infos = z.infolist()
                if len(infos) > MAX_ZIP_ENTREES:
                    raise ErreurCve("securite.trop_gros", n=MAX_ZIP_TOTAL >> 20)
                total = 0
                for i in infos:
                    if i.is_dir() or not i.filename.endswith(".json") or i.file_size > MAX_OSV_FICHE:
                        continue
                    total += i.file_size
                    if total > MAX_ZIP_TOTAL:
                        raise ErreurCve("securite.trop_gros", n=MAX_ZIP_TOTAL >> 20)
                    with z.open(i) as f:
                        brut = f.read(MAX_OSV_FICHE + 1)
                    if len(brut) > MAX_OSV_FICHE:
                        continue
                    try:
                        ajouter(json.loads(brut))
                    except (ValueError, RecursionError):
                        continue
        else:
            with open(chemin, "rb") as f:
                tete = f.read(2)
                f.seek(0)
                brut = gzip.GzipFile(fileobj=f).read(MAX_OSV_JSON + 1) if tete == b"\x1f\x8b" else \
                    f.read(MAX_OSV_JSON + 1)
            if len(brut) > MAX_OSV_JSON:
                raise ErreurCve("securite.trop_gros", n=MAX_OSV_JSON >> 20)
            obj = json.loads(brut)
            if not isinstance(obj, (dict, list)):
                raise ErreurCve("securite.base_format", base="OSV")
            ajouter(obj)
    except ErreurCve:
        raise
    except (ValueError, RecursionError, OSError, EOFError, zlib.error, zipfile.BadZipFile, RuntimeError,
            NotImplementedError):
        raise ErreurCve("securite.base_format", base="OSV") from None
    if not valides[0]:
        raise ErreurCve("securite.base_format", base="OSV")
    return fiches


def nature_fichier(chemin: Path) -> str:
    """« debian » (JSON du tracker, brut ou gzip), « osv » (zip ou JSON de fiches OSV), sinon ErreurCve."""
    if zipfile.is_zipfile(chemin):
        return "osv"
    try:
        with ouvrir_base_debian(chemin) as t:
            debut = t.read(4096)
    except (OSError, EOFError, UnicodeDecodeError):
        raise ErreurCve("securite.base_format", base="?") from None
    s = debut.lstrip()
    if s.startswith("["):
        return "osv"
    if s.startswith("{"):
        if re.match(r'\{\s*"(id|vulns|schema_version|modified)"\s*:', s):
            return "osv"
        return "debian"
    raise ErreurCve("securite.base_format", base="?")


# ====================================================================== VEX
_VEX_EXCLUS = {"not_affected", "false_positive", "resolved", "resolved_with_pedigree", "fixed"}
JUSTIFICATIONS = {
    # CycloneDX 1.6 impactAnalysisJustification
    "code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency", "requires_environment",
    "protected_by_compiler", "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control",
    # OpenVEX 0.2
    "component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"}


def refs_sbom(bom) -> dict:
    """bom-ref -> purl des composants d'un SBOM CycloneDX (cibles d'un VEX livré à part)."""
    if not isinstance(bom, dict):
        return {}
    return {c["bom-ref"]: c["purl"] for c in _composants(bom)
            if isinstance(c.get("bom-ref"), str) and isinstance(c.get("purl"), str)}


def _produit(ref: str, refs: dict) -> dict | None:
    """Référence d'un produit visé -> {ecosysteme, nom, version} : bom-ref du même document ou du SBOM, BOM-Link
    (`urn:cdx:<série>/<version>#<bom-ref>`) ou purl. None si elle ne désigne aucun paquet connu."""
    if ref.startswith("urn:cdx:") and "#" in ref:
        ref = urllib.parse.unquote(ref.split("#", 1)[1])
    purl = refs.get(ref, ref)
    p = lire_purl(purl)
    if not p:
        return None
    if p["type"] == "deb":
        return {"ecosysteme": "debian", "nom": p["name"], "version": p["version"]}
    eco = ECOSYSTEMES.get(p["type"])
    if not eco:
        return None
    nom = p["name"] if not p["namespace"] else (f"{p['namespace']}:{p['name']}" if eco == "Maven"
                                                 else f"{p['namespace']}/{p['name']}")
    return {"ecosysteme": eco, "nom": nom, "version": p["version"]}


def lire_vex(doc: dict, refs: dict | None = None, ignorees: list | None = None) -> list[dict]:
    """CycloneDX (bomFormat + vulnerabilities[]) ou OpenVEX (@context openvex + statements[]) -> déclarations
    {id, produits: [{ecosysteme, nom, version}], etat, justification, detail}. `refs` : bom-ref -> purl du SBOM de
    l'appli. Une déclaration dont aucune cible ne désigne un paquet, ou un « not_affected » sans justification ni
    explication, est écartée (jamais « tous les paquets ») et comptée dans `ignorees`."""
    out = []
    ign = ignorees if ignorees is not None else []
    if not isinstance(doc, dict):
        raise ErreurCve("securite.vex_format")
    if doc.get("bomFormat") == "CycloneDX":
        r = {**(refs or {}), **refs_sbom(doc)}
        for v in doc.get("vulnerabilities") if isinstance(doc.get("vulnerabilities"), list) else []:
            if not isinstance(v, dict) or not isinstance(v.get("id"), str) or not _ID.match(v["id"]):
                ign.append(str(v.get("id") if isinstance(v, dict) else "")[:100])
                continue
            a = v.get("analysis") if isinstance(v.get("analysis"), dict) else {}
            cibles = v.get("affects") if isinstance(v.get("affects"), list) else []
            prods = [x for x in (_produit(str(f.get("ref", "")), r) for f in cibles if isinstance(f, dict)) if x]
            out.append({"id": v["id"], "produits": prods, "etat": _texte(a.get("state"), 40),
                        "justification": _texte(a.get("justification"), 60),
                        "detail": _texte(a.get("detail"), 1000)})
    elif "openvex" in str(doc.get("@context", "")):
        for st in doc.get("statements") if isinstance(doc.get("statements"), list) else []:
            if not isinstance(st, dict):
                continue
            vul = st.get("vulnerability")
            vid = vul.get("name") if isinstance(vul, dict) else vul
            if not isinstance(vid, str) or not _ID.match(vid):
                ign.append(str(vid or "")[:100])
                continue
            prods = []
            for pr in st.get("products") if isinstance(st.get("products"), list) else []:
                subs = pr.get("subcomponents") if isinstance(pr, dict) and isinstance(pr.get("subcomponents"),
                                                                                     list) else []
                for x in subs or [pr]:
                    ref = x.get("@id") if isinstance(x, dict) else x
                    y = _produit(str(ref or ""), refs or {})
                    if y:
                        prods.append(y)
            out.append({"id": vid, "produits": prods, "etat": _texte(st.get("status"), 40),
                        "justification": _texte(st.get("justification"), 60),
                        "detail": _texte(st.get("impact_statement") or st.get("status_notes"), 1000)})
    else:
        raise ErreurCve("securite.vex_format")
    garde = []
    for d in out:
        if d["justification"] not in JUSTIFICATIONS:
            d["justification"] = ""
        if not d["produits"] or (d["etat"] == "not_affected" and not d["justification"] and not d["detail"].strip()):
            ign.append(d["id"])
            continue
        garde.append(d)
    return garde


def _vex_vise(d: dict, c: dict) -> bool:
    for p in d["produits"]:
        noms = {c["paquet"], *c.get("binaires", [])}
        if p["ecosysteme"] == c["ecosysteme"] and any(nom_normalise(p["ecosysteme"], p["nom"]) ==
                                                        nom_normalise(p["ecosysteme"], n) for n in noms):
            if not p["version"] or p["version"] == c["version"]:
                return True
    return False


def appliquer_vex(constats: list[dict], declarations: list[dict]) -> list[dict]:
    for c in constats:
        ids = {c["id"], *c["alias"]}
        for d in declarations:
            if d["id"] in ids and _vex_vise(d, c):
                c["vex"] = {"etat": d["etat"], "justification": d["justification"], "detail": d["detail"]}
                if d["etat"] in _VEX_EXCLUS:
                    c["statut"] = "non_concerne"
                break
        else:
            c.setdefault("vex", None)
    return constats


# ====================================================================== rapport
def trier(constats: list[dict]) -> list[dict]:
    ordre_statut = {"correctif_publie": 0, "sans_correctif": 1, "non_concerne": 2}
    return sorted(constats, key=lambda c: (c["statut"] == "non_concerne", -RANG[c["severite"]],
                                           ordre_statut[c["statut"]], -(c["score"] or 0), c["id"], c["paquet"]))


def resume(constats: list[dict]) -> dict:
    r = {s: 0 for s in SEVERITES} | {s: 0 for s in STATUTS} | {"total": len(constats)}
    for c in constats:
        r[c["statut"]] += 1
        if c["statut"] != "non_concerne":
            r[c["severite"]] += 1
    r["a_traiter"] = r["total"] - r["non_concerne"]
    return r


def bloquants(constats: list[dict], seuil: str, inconnue: bool = True, sans_correctif: bool = True) -> list[dict]:
    """Constats qui font échouer la chaîne de construction : sévérité >= seuil, hors « non concerné » (VEX) ; si
    `inconnue`, aussi toute faille de sévérité non évaluée dont le correctif est publié (une image construite doit
    embarquer les correctifs publiés : la sévérité absente ne la laisse jamais passer) ; si `sans_correctif` est faux,
    les failles sans correctif publié ne bloquent pas (elles restent dans le rapport)."""
    if seuil == "aucun":
        return []
    return [c for c in constats if c["statut"] != "non_concerne"
            and (sans_correctif or c["statut"] != "sans_correctif") and (
                RANG[c["severite"]] >= RANG[seuil]
                or (inconnue and c["severite"] == "inconnue" and c["statut"] == "correctif_publie"))]


def horodatage(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts if ts is not None else time.time()))
