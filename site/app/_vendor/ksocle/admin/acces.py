# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès commun : qui entre, avec quel rôle (docs/socle-administration-applis.md § 2 et § 3, socle appliances § 2).

Rôles : `reader` (Lecture) ⊂ `operator` (Opérateur) ⊂ `admin` (Administrateur). Façons d'entrer :
- comptes locaux : mot de passe scrypt, double authentification (TOTP) **facultative** ; le premier compte
  administrateur est créé par l'assistant de premier démarrage (code de premier accès `XXXX-XXXX-XXXX-XXXX` écrit dans
  le journal du conteneur et dans <données>/secrets/enroll-code) ou par <APPLI>_ADMIN_PASSWORD_FILE (une seule fois) ;
- OIDC standard (Keycloak, Entra ID, authentik, Authelia, Pocket ID, Zitadel, Okta, Google, Dex ou autre) :
  « authorization code » + PKCE S256 + state + nonce, client confidentiel (secret) ou public (PKCE seul), id_token
  vérifié (JWKS, alg asymétrique, émetteur, audience, horloge), rôle selon les groupes / rôles lus dans les claims
  (chemin imbriqué), bouton « Tester la connexion » (claims reçus, masqués) ; détail dans .oidc ;
- Active Directory : LDAPS (ou StartTLS), compte de liaison, groupes imbriqués (LDAP_MATCHING_RULE_IN_CHAIN), reconnus par leur
  SID, leur DN ou leur sAMAccountName, relus toutes les 15 min ;
- jetons d'API : `Authorization: Bearer <appli>_…`, empreinte SHA-256 seule gardée, rôle et expiration ;
- passerelle : en-tête secret `X-<Appli>-Cle` posé par un reverse-proxy SSO -> admin.

Session : cookie signé HMAC-SHA256 (HttpOnly, SameSite=Strict, Secure en https), 8 h d'inactivité / 24 h au plus (OIDC : 4 h) ;
rôle recalculé à chaque requête ; `reset-admin` ferme toutes les sessions (génération de session). Session OIDC :
l'id_token reçu et vérifié est gardé en mémoire du serveur seulement (le cookie n'en porte qu'une référence
aléatoire), oublié à la déconnexion, à la fermeture des sessions ou après 24 h, et envoyé en `id_token_hint` à
l'end_session_endpoint (OpenID Connect RP-Initiated Logout 1.0 § 2 : pas de confirmation chez le fournisseur). Secrets (client
Keycloak, liaison AD, SMTP…) : fichiers 0600 de <données>/secrets, jamais renvoyés par l'API.
"""
from __future__ import annotations

import base64
import contextlib
import errno
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import ssl
import stat
import threading
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

from .. import acces as _a
from .. import paresse
from . import lecture as _lecture
from . import oidc as _o
from ..confiance import SCRYPT, verifier_mdp  # noqa: F401 - aussi lu ici par les applis
from ..sceau import SceauErreur, cle_volatile
from ..setup import HASH_RE
from .frein import ESSAIS_FENETRE, ESSAIS_MAX, Essai, Frein
from .messages import Refus
from .scelles import CHAMPS_JETON, ENROLEMENT, exiger

log = logging.getLogger("socle.acces")
httpx, jwt = paresse.module("httpx"), paresse.module("jwt")          # OIDC seulement

INACTIVITE = 8 * 3600
TOTP_A_FAIRE = ("pending", "choix")        # exigé par un administrateur ; assistant quitté avant le choix (facultatif)
FERMEES_MAX = 5000                        # sessions fermées gardées avant leur expiration
DUREE_MAX = 24 * 3600
ROLES = ("reader", "operator", "admin")
NIVEAU = {r: i for i, r in enumerate(ROLES)}
METHODES = ("local", "oidc", "ad", "jeton", "passerelle", "dev")
NOM_LOCAL = re.compile(r"^[a-z][a-z0-9_-]{2,31}$")
_GROUPE = re.compile(r"^[^\x00-\x1f]{1,256}$")
_SID = re.compile(r"^S-1-\d+(-\d+)+$", re.I)
_CODE = re.compile(r"^[0-9A-F]{16}$")
_GROUPES = (("admin", "groupes_admin"), ("operator", "groupes_operateur"), ("reader", "groupes_lecture"))
# fonctions de la page Accès & sécurité, dans l'ordre de ses onglets ; l'appli choisit celles qu'elle propose
# (Appli.acces) : comptes locaux et sessions toujours là (secours, cookie de session)
FONCTIONS = ("comptes", "totp", "oidc", "ad", "jetons", "sessions")
FONCTIONS_OBLIGATOIRES = ("comptes", "sessions")
MDP_MIN, MDP_MAX = 12, 1024
SESSION_OIDC = 4 * 3600       # rôle lu dans le jeton à la connexion seulement : session plus courte
AD_RELIRE = 15 * 60           # groupes et état du compte AD relus par le compte de liaison
AD_GRACE = 3600               # annuaire injoignable : dernière lecture gardée au plus
CONNU_DUREE = 180 * 86400     # cookie du navigateur déjà connecté (frein.py)


def fonctions_acces(choix=None) -> tuple[str, ...]:
    """Fonctions proposées, dans l'ordre canonique ; None = toutes. Nom inconnu = ValueError."""
    if choix is None:
        return FONCTIONS
    if isinstance(choix, str) or not all(isinstance(x, str) for x in choix):
        raise ValueError("fonctions d'accès : liste de noms attendue")
    inconnues = sorted(set(choix) - set(FONCTIONS))
    if inconnues:
        raise ValueError(f"fonctions d'accès inconnues : {', '.join(inconnues)} (connues : {', '.join(FONCTIONS)})")
    voulu = set(choix) | set(FONCTIONS_OBLIGATOIRES)
    return tuple(f for f in FONCTIONS if f in voulu)


def oidc_defaut(nom: str) -> dict:
    return {"actif": False, "fournisseur": "autre", "nom_affiche": "", "emetteur": "", "client_id": nom,
            "type_client": "confidentiel", "auth_client": "auto", "portees": "openid profile email",
            "claim_groupes": "groups", "claim_utilisateur": "preferred_username",
            "groupes_admin": [], "groupes_operateur": [], "groupes_lecture": [], "libelles": {}, "url_publique": "", "ca_pem": ""}


def oidc_migrer(stocke: dict | None) -> dict:
    """Réglage d'avant ksocle 0.5 (Keycloak seul : ni « fournisseur » ni « type_client ») relu sans perte : fournisseur
    Keycloak, client confidentiel, tous les autres champs gardés tels quels."""
    c = dict(stocke or {})
    if c and "fournisseur" not in c:
        c["fournisseur"] = "keycloak"
        c.setdefault("type_client", "confidentiel")
    return c


AD_DEFAUT = {"actif": False, "serveurs": [], "starttls": False, "verifier_tls": True, "ca_pem": "", "base_dn": "",
             "compte_liaison": "", "attribut_utilisateur": "sAMAccountName", "groupes_admin": [],
             "groupes_operateur": [], "groupes_lecture": []}


@dataclass
class Identite:
    utilisateur: str
    role: str
    methode: str
    groupes: list[str] = field(default_factory=list)
    jeton: str | None = None
    session: str | None = None      # OIDC : référence de l'id_token gardé côté serveur (jamais renvoyée par dict())
    repris: bool = False            # double authentification choisie à la connexion, l'assistant ayant été quitté avant

    def au_moins(self, role: str) -> bool:
        return NIVEAU.get(self.role, -1) >= NIVEAU[role]

    def dict(self) -> dict:
        return {"utilisateur": self.utilisateur, "role": self.role, "methode": self.methode,
                # compatibilité 1.x (une version) : « source » = méthode
                "source": self.methode}


# --------------------------------------------------------------------------------------------- mots de passe / TOTP
def hacher(mdp: str) -> str:
    sel = secrets.token_bytes(16)
    n, r, p = SCRYPT
    h = hashlib.scrypt(mdp.encode(), salt=sel, n=2 ** n, r=r, p=p, maxmem=64 << 20, dklen=32)
    return f"scrypt${n}${r}${p}${base64.b64encode(sel).decode()}${base64.b64encode(h).decode()}"


def _meme(a, b) -> bool:
    """Comparaison à durée constante ; octets : hmac.compare_digest refuse un texte qui n'est pas en ASCII."""
    return hmac.compare_digest(str(a).encode("utf-8", "surrogatepass"), str(b).encode("utf-8", "surrogatepass"))


def mdp_factice(mdp: str) -> None:
    """Compte inconnu : même calcul que pour un compte local, le temps de réponse ne dit pas lequel existe."""
    verifier_mdp(mdp, "scrypt${}${}${}$".format(*SCRYPT) + "A" * 22 + "==$" + "A" * 43 + "=")


def totp_nouveau() -> str:
    return _a.totp_secret()


def totp_a(secret: str, t: int) -> str:
    return _a.totp_code(secret, t)


def qr_svg(donnee: str) -> str:
    """QR code SVG côté serveur (ksocle.acces : python qrcode, SvgPathImage, box_size 8, border 2)."""
    return _a.qr_svg(donnee)


def code_enrolement_nouveau() -> str:
    return _a.code_nouveau()


def _groupes_norm(lst, libelles: dict | None = None) -> list[str]:
    """Liste de groupes : texte (« dl-x », GUID Entra, rôle) ou {"id": …, "libelle": …} (libellé facultatif, rangé
    dans `libelles`, seulement pour l'affichage)."""
    if not isinstance(lst, list) or len(lst) > 50:
        raise Refus(422, "acces.groupes_liste")
    sortie = []
    for g in lst:
        lib = None
        if isinstance(g, dict):
            g, lib = g.get("id"), g.get("libelle")
        if not isinstance(g, str) or not _GROUPE.match(g.strip()):
            raise Refus(422, "acces.groupe_invalide", g=repr(g))
        if lib is not None:
            if not isinstance(lib, str) or len(lib) > 100 or any(ord(x) < 32 for x in lib):
                raise Refus(422, "acces.groupe_libelle", g=repr(g))
            if libelles is not None:
                if lib.strip():
                    libelles[g.strip()] = lib.strip()
                else:
                    libelles.pop(g.strip(), None)
        sortie.append(g.strip())
    return sortie


def _norme(g) -> str:
    return unicodedata.normalize("NFKC", str(g)).strip().casefold()


def role_des_groupes(groupes: list[str], cfg: dict, segments: bool = True) -> str | None:
    """Groupes -> rôle le plus haut ; sans casse (NFKC + casefold des deux côtés), « / » de tête ignoré.
    segments=True (AD, Keycloak) : le dernier segment d'un chemin compte aussi (« /parent/dl-x » = « dl-x ») — noms
    de groupes tenus par l'administrateur. segments=False (autres fournisseurs OIDC, où un utilisateur peut nommer
    ses propres groupes) : comparaison du chemin complet seulement."""
    vus = set()
    for g in groupes:
        g = _norme(g)
        vus.add(g[1:] if g.startswith("/") and not g.startswith("//") else g)
        if segments:
            vus.add(g.rsplit("/", 1)[-1])
    for role, cle in _GROUPES:
        if any((x[1:] if x.startswith("/") else x) in vus for x in (_norme(y) for y in cfg.get(cle, []))):
            return role
    return None


def role_ad(groupes: list[str], cfg: dict) -> str | None:
    """`groupes` : entrées du réglage reconnues dans l'annuaire (Acces.ad_authentifier), comparées telles quelles."""
    vus = {_norme(g) for g in groupes}
    return next((role for role, cle in _GROUPES if any(_norme(g) in vus for g in cfg.get(cle, []))), None)


def sid_texte(b: bytes) -> str:
    """SID binaire de l'annuaire (MS-DTYP 2.4.2.2) -> « S-1-5-21-… » ; "" s'il est mal formé."""
    if not isinstance(b, bytes) or len(b) < 8 or len(b) != 8 + 4 * b[1]:
        return ""
    return "-".join(["S", str(b[0]), str(int.from_bytes(b[2:8], "big")),
                     *(str(int.from_bytes(b[i:i + 4], "little")) for i in range(8, len(b), 4))])


def _dn(v) -> str:
    return re.sub(r"\s*([,=])\s*", r"\1", _norme(v))


def role_oidc(groupes: list[str], cfg: dict) -> str | None:
    return role_des_groupes(groupes, cfg, segments=cfg.get("fournisseur") == "keycloak")


def groupes_utiles(groupes: list[str], cfg: dict) -> list[str]:
    """Groupes reçus qui donnent un rôle (gardés dans le cookie de session, borné) : un utilisateur Entra à
    150 groupes ne fait plus grossir le cookie au-delà de ce que les navigateurs acceptent."""
    seg = cfg.get("fournisseur") == "keycloak"
    return [g for g in groupes if role_des_groupes([g], cfg, seg)][:50]


def _texte(corps: dict, k: str, lim: int = 500) -> str:
    v = corps[k]
    if not isinstance(v, str) or len(v) > lim or (lim <= 500 and any(ord(x) < 32 for x in v)):
        raise Refus(422, "champ.texte", champ=k, n=lim)
    return v.strip()


def contexte_ca(pem: str) -> ssl.SSLContext:
    """Contexte TLS qui ne reconnaît que les autorités de `pem` ; chaîne et nom du serveur toujours vérifiés."""
    try:
        if "PRIVATE KEY" in pem:
            raise ValueError("clé privée")
        ctx = ssl.create_default_context(cadata=pem)
        if not ctx.cert_store_stats()["x509"]:
            raise ValueError("aucun certificat")
    except (ssl.SSLError, ValueError, TypeError):
        raise Refus(422, "acces.oidc_pem") from None
    return ctx


class Acces:
    def __init__(self, appli, stock, audit, garde=None):
        self.appli = appli
        self.nom = appli.nom
        self.stock = stock
        self.audit = audit
        self.garde = garde                      # accès scellés (scelles.py) ; None hors appliance
        self.fonctions = fonctions_acces(getattr(appli, "acces", None))
        self.compte_unique = bool(getattr(appli, "compte_unique", False))
        self.dossier = Path(appli.donnees) / "secrets"
        self.dossier.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dossier, 0o700)
        self.cle_session = hashlib.sha256(self._cle_des_sessions()).digest()
        self._etats: dict[str, dict] = {}
        self._essais: dict[str, dict] = {}
        self._reauths: dict[str, dict] = {}     # session -> preuve de ré-authentification OIDC (usage unique, 5 min)
        self._fins: dict[str, dict] = {}        # référence de session -> id_token OIDC (id_token_hint), mémoire seule
        self.transport_oidc = None          # httpx.BaseTransport ; tests : fournisseur simulé (httpx.MockTransport)
        self._tickets: dict[str, dict] = {}
        self._setup: dict[str, dict] = {}
        self._totp_attente: dict[str, tuple[float, str]] = {}
        self._codes_utilises: dict[str, float] = {}
        self._frein = Frein()
        self._retours: dict[str, tuple] = {}    # référence -> motif d'un retour OIDC refusé (5 min, une lecture)
        self._ad_lus: dict[str, dict] = {}      # compte AD -> dernière lecture de l'annuaire
        self._verrou = threading.Lock()
        self._fournis: frozenset = frozenset()
        self._meta: dict = {}
        self.ecouteurs_mdp: list = []       # f(utilisateur, mot de passe, rôle) après création du compte ou changement
        self._vus: dict[str, float] = {}
        self.effacer_secret("code-installation")          # code 1.x (10 caractères) : remplacé par enroll-code
        if garde is None:
            self.initialiser()
        else:
            garde.apres = self.initialiser      # jamais avant que les accès de la base soient vérifiés

    def _cle_des_sessions(self) -> bytes:
        ram = os.environ.get(f"{self.nom.upper()}_CLE_SESSION", "").strip()
        if self.garde is None or not ram:
            return self._secret_ou_cree("session.key")
        self.effacer_secret("session.key")      # sur le disque de données, elle permettrait de fabriquer une session
        return cle_volatile(ram).encode()

    def initialiser(self) -> None:
        self._compte_depuis_fichier()
        if self.besoin_enrolement():
            code = self.code_enrolement()
            log.warning("Code de premier accès / First access code : %s (assistant sur la page d'accueil de %s / wizard on "
                        "the %s home page)", code, self.nom, self.nom)

    # ----------------------------------------------------------------------------------------- secrets (fichiers 0600)
    @contextlib.contextmanager
    def secrets_fournis(self, noms):
        """Secrets écrits juste avant pour ces réglages (import de configuration) : gardés même si la cible change."""
        avant, self._fournis = self._fournis, frozenset(noms)
        try:
            yield
        finally:
            self._fournis = avant

    def lire_secret(self, nom: str) -> str:
        lien = os.O_NOFOLLOW if os.geteuid() == 0 else 0        # root ne suit jamais un lien posé par le service
        try:
            fd = os.open(self.dossier / nom, os.O_RDONLY | lien | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as e:
            if e.errno in (errno.ENOENT, errno.ELOOP):
                return ""
            raise
        with os.fdopen(fd, "rb") as h:
            return h.read(1 << 20).decode().strip() if stat.S_ISREG(os.fstat(fd).st_mode) else ""

    def ecrire_secret(self, nom: str, valeur: str) -> None:
        f = self.dossier / nom
        tmp = f.with_name(f.name + ".tmp")
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as h:
            h.write(valeur)
        os.replace(tmp, f)
        self._secret_ecrit(nom)

    def _secret_ecrit(self, nom: str) -> None:
        if self.garde is not None and nom in ENROLEMENT.values():
            self.garde.marquer()

    def effacer_secret(self, nom: str) -> None:
        (self.dossier / nom).unlink(missing_ok=True)
        self._secret_ecrit(nom)

    def _secret_ou_cree(self, nom: str) -> bytes:
        v = self.lire_secret(nom)
        if not v:
            v = secrets.token_urlsafe(48)
            self.ecrire_secret(nom, v)
        return v.encode()

    # ----------------------------------------------------------------------------------------- enrôlement
    def admins_locaux(self) -> list[str]:
        return [r[0] for r in self.stock.lire("SELECT utilisateur FROM socle_comptes WHERE role='admin'")]

    def besoin_enrolement(self) -> bool:
        return not self.admins_locaux()

    def noter_retour(self, cle: str, params: dict | None = None) -> str:
        """Motif d'un retour OIDC refusé : la page reçoit une référence, jamais le texte (un lien forgé n'affiche rien)."""
        ref, t = secrets.token_urlsafe(12), time.time()
        with self._verrou:
            self._retours = {k: v for k, v in self._retours.items() if t - v[0] < 300}
            while len(self._retours) >= 200:
                self._retours.pop(next(iter(self._retours)))
            self._retours[ref] = (t, cle, params or {})
        return ref

    def lire_retour(self, ref: str) -> tuple[str, dict] | None:
        with self._verrou:
            v = self._retours.pop(ref, None)
        return v[1:] if v and time.time() - v[0] < 300 else None

    def code_enrolement(self, nouveau: bool = False) -> str:
        code = self.lire_secret("enroll-code")
        if nouveau or not _CODE.match(code.replace("-", "")):
            code = code_enrolement_nouveau()
            self.ecrire_secret("enroll-code", code)
        return code

    def _compte_depuis_fichier(self) -> None:
        """<APPLI>_ADMIN_PASSWORD_FILE : compte administrateur créé au premier démarrage, une seule fois. Le fichier contient le
        mot de passe, ou son empreinte au format de hacher() (fichier de setup : le mot de passe n'y est jamais en clair)."""
        f = self.appli.admin_password_file
        if not f or self.lire_secret("admin-fichier.fait") or not self.besoin_enrolement():
            return
        try:
            mdp = Path(f).read_text().strip("\r\n")
        except FileNotFoundError:
            if not self.appli.appliance:                     # appliance : fichier en RAM, présent au seul premier démarrage
                log.warning("Fichier %s absent / file %s missing", f, f)
            return
        except OSError as e:
            log.warning("console.ovf_refuse : fichier %s illisible (%s)", f, e)
            return
        u = self.appli.admin_user
        raison = None if NOM_LOCAL.match(u) else "identifiant"
        empreinte = mdp if HASH_RE.fullmatch(mdp) else ""
        if not raison and not empreinte and len(mdp) < 12:
            raison = "12 caractères minimum / at least 12 characters"
        self.ecrire_secret("admin-fichier.fait", time.strftime("%FT%T"))
        if raison:
            log.warning("Mot de passe du fichier refusé (%s) : code de premier accès affiché ci-dessous. / File password "
                        "rejected (%s): first access code shown below.", raison, raison)
            return
        self._inserer(u, mdp, "admin", "pending" if self.appli.admin_totp else "off", "fichier", empreinte)
        self.audit.ecrire("systeme", "systeme", "account.create", u, {"origine": "fichier", "totp": self.appli.admin_totp})
        log.info("compte administrateur « %s » créé depuis %s", u, f)

    def _prouver(self, cible: str, preuve: dict | None):
        """`with` autour de l'écriture : preuve transmise au moteur root avec ce changement (ksocle.confiance) ; sans effet hors
        de l'appliance."""
        return self.garde.prouver(cible, preuve) if self.garde is not None else contextlib.nullcontext()

    def exiger_approuve(self, u: str) -> None:
        """Avant de demander une action au moteur root : refus clair si ce compte n'y est pas approuvé (root revérifie)."""
        if self.garde is not None and self.garde.etat == "inactive":
            raise Refus(503, "compte.sans_partition")
        if self.preuve_root_exigee() and u in self.garde.relire_attente():
            raise Refus(403, "compte.non_approuve", u=u)

    def _garder_un_approuve(self, u: str) -> None:
        if self.preuve_root_exigee() and u not in self.garde.relire_attente() \
                and not set(self.admins_locaux()) - {u} - set(self.garde.en_attente):
            raise Refus(409, "compte.dernier_approuve")

    def preuve_root_exigee(self) -> bool:
        """L'appli confirme ses actions root avec ses comptes : un mot de passe est demandé, pas un code."""
        return bool(getattr(self.appli, "confiance", False)) and self.garde is not None and self.garde.etat != "inactive"

    def approuver_local(self, u: str, preuve: dict | None) -> None:
        """Administrateur que root ne connaît pas encore, approuvé par un administrateur déjà approuvé."""
        r = self.stock.lire("SELECT role FROM socle_comptes WHERE utilisateur=?", (u,))
        if not r:
            raise Refus(404, "compte.inconnu")
        if not self.preuve_root_exigee() or r[0]["role"] != "admin":
            raise Refus(409, "compte.approuve_inutile")
        try:
            if preuve and self.garde.approuver(f"comptes {u}", preuve):
                return
        except Exception as e:      # noqa: BLE001 - moteur root en panne, ou trop d'essais
            log.error("approbation : %s", e)
            raise Refus(503, "compte.approuve_echec") from e
        raise Refus(403, "compte.approuve_refus")

    def sceller_maintenant(self) -> None:
        """Avant de répondre l'état des comptes. Un échec est rendu par la barrière (503) : rien à dire ici."""
        if self.garde is not None:
            with contextlib.suppress(SceauErreur):
                self.garde.valider()

    def _inserer(self, u: str, mdp: str, role: str, totp_etat: str, origine: str, empreinte: str = "") -> None:
        self.stock.ecrire("INSERT INTO socle_comptes (utilisateur, hash, role, totp_secret, totp_etat, cree, origine) "
                          "VALUES (?,?,?,?,?,?,?)", (u, empreinte or hacher(mdp), role, None, totp_etat, time.time(), origine))
        if not empreinte:                                    # empreinte seule : aucun mot de passe à transmettre
            self._mdp_change(u, mdp, role)

    def _mdp_change(self, u: str, mdp: str, role: str) -> None:
        for f in self.ecouteurs_mdp:
            try:
                f(u, mdp, role)
            except Exception:                                    # noqa: BLE001 : le compte est écrit
                log.exception("suite du changement de mot de passe de %s", u)

    def otpauth(self, secret: str, utilisateur: str) -> str:
        hote = self.appli.hote or self.nom
        libelle = urllib.parse.quote(f"{self.nom} ({hote}):{utilisateur}")
        return f"otpauth://totp/{libelle}?secret={secret}&issuer={self.nom}&algorithm=SHA1&digits=6&period=30"

    def _bloc_totp(self, secret: str, u: str) -> dict:
        uri = self.otpauth(secret, u)
        return {"qr_svg": qr_svg(uri), "totp_secret": secret, "otpauth": uri}

    # ----------------------------------------------------------------------------------------- configuration
    def propose(self, fonction: str) -> bool:
        return fonction in self.fonctions

    def exiger(self, fonction: str) -> None:
        """Fonction que l'appli ne propose pas : refus 404 (route présente, fonction absente de cette appli)."""
        if not self.propose(fonction):
            raise Refus(404, "acces.fonction_absente", f=fonction)

    def oidc_cfg(self) -> dict:
        c = oidc_defaut(self.nom)
        c.update(oidc_migrer(self.stock.reglage("oidc", {})))
        if not self.propose("oidc"):
            c["actif"] = False                  # réglage d'avant gardé, jamais utilisé
        return c

    def ad_cfg(self) -> dict:
        c = dict(AD_DEFAUT)
        c.update(self.stock.reglage("ad", {}) or {})
        if not self.propose("ad"):
            c["actif"] = False
        return c

    def regles(self) -> dict:
        """Règles de session et de mot de passe en vigueur (onglet « Sessions et mots de passe », lecture seule)."""
        return {"inactivite": INACTIVITE, "duree_max": DUREE_MAX, "ad_relire": AD_RELIRE, "mdp_min": MDP_MIN, "mdp_max": MDP_MAX,
                "duree_oidc": SESSION_OIDC, "hachage": "scrypt (N=2^{}, r={}, p={})".format(*SCRYPT), "essais_max": ESSAIS_MAX, "essais_fenetre": ESSAIS_FENETRE,
                "identifiant": NOM_LOCAL.pattern}

    def fermer_sessions(self) -> int:
        """Toutes les sessions ouvertes (cookies) deviennent invalides : génération de session + 1."""
        gen = self.generation() + 1
        self.stock.ecrire("INSERT INTO socle_reglages (cle, valeur) VALUES ('session_gen', ?) ON CONFLICT(cle) "
                          "DO UPDATE SET valeur=excluded.valeur", (str(gen),))
        with self._verrou:
            self._fins.clear()              # sessions fermées : leurs id_token sont oubliés
        return gen

    def oidc_nom(self, cfg: dict | None = None) -> str:
        """Nom montré sur le bouton de connexion : nom choisi, sinon celui du fournisseur."""
        c = cfg or self.oidc_cfg()
        return c.get("nom_affiche") or _o.FOURNISSEURS.get(c.get("fournisseur"), _o.FOURNISSEURS["autre"])["nom"]

    def methodes(self) -> dict:
        o, a = self.oidc_cfg(), self.ad_cfg()
        locaux = bool(self.stock.lire("SELECT 1 FROM socle_comptes LIMIT 1"))
        actif = bool(o["actif"] and o["emetteur"])
        return {"local": locaux, "oidc": actif, "ad": bool(a["actif"] and a["serveurs"]),
                "oidc_nom": self.oidc_nom(o) if actif else "", "oidc_fournisseur": o["fournisseur"] if actif else "",
                "passerelle": bool(self.appli.cle_passerelle), "needs_enrollment": self.besoin_enrolement()}

    def config_publique(self) -> dict:
        o, a = self.oidc_cfg(), self.ad_cfg()
        return {"methodes": self.methodes(),
                "oidc": {**o, "secret_defini": bool(self.lire_secret("oidc-client-secret"))},
                "oidc_fournisseurs": _o.fournisseurs_publics(),
                "ad": {**a, "mot_de_passe_defini": bool(self.lire_secret("ad-liaison"))},
                "locaux": self.lister_locaux(), "jetons": self.lister_jetons() if self.propose("jetons") else [],
                "passerelle": bool(self.appli.cle_passerelle), "fonctions": list(self.fonctions),
                "compte_unique": self.compte_unique,
                "regles": self.regles()}

    def poser_oidc(self, corps: dict, preuve: dict | None = None) -> None:
        """Réglage OIDC (champs absents = inchangés) ; tout est validé ici, jamais seulement dans la page."""
        self.exiger("oidc")
        c = self.oidc_cfg()
        ancien_emetteur, ancienne_ca = c["emetteur"], c["ca_pem"]
        for k in ("emetteur", "client_id", "portees", "claim_groupes", "claim_utilisateur", "url_publique",
                  "nom_affiche"):
            if k in corps:
                c[k] = _texte(corps, k)
        for k, choix in (("fournisseur", tuple(_o.FOURNISSEURS)), ("type_client", _o.TYPES_CLIENT),
                         ("auth_client", _o.AUTH_CLIENT)):
            if k in corps:
                if corps[k] not in choix:
                    raise Refus(422, "champ.choix", champ=k, choix=", ".join(choix))
                c[k] = corps[k]
        if "ca_pem" in corps:
            c["ca_pem"] = _texte(corps, "ca_pem", 20000).replace("\r\n", "\n")
            if c["ca_pem"]:
                contexte_ca(c["ca_pem"])
        libelles = dict(c.get("libelles") or {})
        if "libelles" in corps:
            if not isinstance(corps["libelles"], dict) or len(corps["libelles"]) > 150:
                raise Refus(422, "acces.groupe_libelle", g="libelles")
            libelles = {}
            for g, lib in corps["libelles"].items():
                _groupes_norm([{"id": g, "libelle": lib}], libelles)
        for _, k in _GROUPES:
            if k in corps:
                c[k] = _groupes_norm(corps[k], libelles)
        tous = {g for _, k in _GROUPES for g in c[k]}
        c["libelles"] = {g: v for g, v in libelles.items() if g in tous}
        if "actif" in corps:
            if not isinstance(corps["actif"], bool):
                raise Refus(422, "champ.booleen", champ="actif")
            c["actif"] = corps["actif"]
        for k in ("emetteur", "url_publique"):
            if c[k] and not re.match(r"^https?://[^\s/]+", c[k]):
                raise Refus(422, "champ.url", champ=k)
        if "{" in c["emetteur"] or "}" in c["emetteur"]:
            raise Refus(422, "acces.oidc_modele")
        if c["emetteur"] != ancien_emetteur and c["emetteur"] and not _https_ou_local(c["emetteur"]):
            raise Refus(422, "acces.oidc_https")
        if c["client_id"] and (len(c["client_id"]) > 255 or not re.match(r"^[\x21-\x7e]+$", c["client_id"])):
            raise Refus(422, "acces.oidc_client")
        if "openid" not in c["portees"].split() or not re.match(r"^[\x21-\x7e]+( [\x21-\x7e]+)*$", c["portees"]):
            raise Refus(422, "acces.oidc_portees")
        if not _o.chemins_valides(c["claim_groupes"]):
            raise Refus(422, "acces.oidc_claim", champ="claim_groupes")
        if not _o.chemins_valides(c["claim_utilisateur"], requis=True) or "," in c["claim_utilisateur"]:
            raise Refus(422, "acces.oidc_claim", champ="claim_utilisateur")
        if len(c["nom_affiche"]) > 60:
            raise Refus(422, "champ.texte", champ="nom_affiche", n=60)
        if c["actif"]:
            if not c["emetteur"] or not c["client_id"]:
                raise Refus(422, "acces.oidc_requis")
            if not any(c[k] for _, k in _GROUPES):
                raise Refus(422, "acces.un_groupe")
            # redirect URI jamais tirée des en-têtes Host / X-Forwarded-Host d'une requête (vol de code)
            if not c["url_publique"] and (corps.get("actif") is True or "url_publique" in corps):
                raise Refus(422, "acces.oidc_url_publique")
        sec = None                                   # None = secret inchangé ; "" = à effacer
        if "secret" in corps:
            sec = corps["secret"]
            if not isinstance(sec, str) or len(sec) > 500 or any(ord(x) < 32 for x in sec):
                raise Refus(422, "champ.texte", champ="secret", n=500)
            if sec != sec.strip():
                raise Refus(422, "acces.oidc_secret_espaces")
        if c["type_client"] == "public":
            sec = ""                                 # client public : aucun secret gardé
        if sec is None and "oidc-client-secret" not in self._fournis and (
                c["emetteur"] != ancien_emetteur or c["ca_pem"] != ancienne_ca):
            # autre fournisseur, ou autre autorité qui peut en désigner un autre : le secret enregistré ne lui est jamais envoyé
            if c["actif"] and self.lire_secret("oidc-client-secret"):
                raise Refus(422, "acces.oidc_secret_cible")
            sec = ""
        defini = bool(sec) if sec is not None else bool(self.lire_secret("oidc-client-secret"))
        if c["actif"] and c["type_client"] == "confidentiel" and not defini:
            raise Refus(422, "acces.oidc_secret")
        # tout est validé : rien n'est écrit avant (un refus ne laisse jamais un secret effacé à moitié)
        if sec:
            self.ecrire_secret("oidc-client-secret", sec)
        elif sec == "":
            self.effacer_secret("oidc-client-secret")
        with self._prouver("connexions oidc", preuve):
            self.stock.poser("oidc", c)
        self._meta.clear()

    @staticmethod
    def _ad_autre_cible(avant: dict, c: dict) -> bool:
        return not set(c["serveurs"]) <= set(avant["serveurs"]) or any(avant[k] and not c[k] for k in ("starttls", "verifier_tls")) \
            or bool(avant["ca_pem"] and c["ca_pem"] != avant["ca_pem"])

    def poser_ad(self, corps: dict, preuve: dict | None = None) -> None:
        self.exiger("ad")
        c = self.ad_cfg()
        if "serveurs" in corps:
            s = corps["serveurs"]
            if not isinstance(s, list) or len(s) > 10:
                raise Refus(422, "acces.ad_serveurs")
            sv = []
            for u in s:
                if not isinstance(u, str) or not re.match(r"^ldaps?://[A-Za-z0-9.\-\[\]:]+(:\d{1,5})?/?$", u.strip()):
                    raise Refus(422, "acces.ad_serveur", s=repr(u))
                sv.append(u.strip().rstrip("/"))
            c["serveurs"] = sv
        for k in ("base_dn", "compte_liaison", "attribut_utilisateur"):
            if k in corps:
                c[k] = _texte(corps, k)
        if "ca_pem" in corps:
            c["ca_pem"] = _texte(corps, "ca_pem", 20000)
        if c["attribut_utilisateur"] not in ("sAMAccountName", "userPrincipalName", "uid", "mail"):
            raise Refus(422, "acces.ad_attribut")
        if c["ca_pem"] and "-----BEGIN CERTIFICATE-----" not in c["ca_pem"]:
            raise Refus(422, "acces.ad_pem")
        for k in ("actif", "starttls", "verifier_tls"):
            if k in corps:
                if not isinstance(corps[k], bool):
                    raise Refus(422, "champ.booleen", champ=k)
                c[k] = corps[k]
        for _, k in _GROUPES:
            if k in corps:
                c[k] = _groupes_norm(corps[k])
        if "mot_de_passe" in corps:
            m = corps["mot_de_passe"]
            if not isinstance(m, str) or len(m) > 500:
                raise Refus(422, "champ.texte", champ="mot_de_passe", n=500)
            if m:
                self.ecrire_secret("ad-liaison", m)
            else:
                self.effacer_secret("ad-liaison")
        elif "ad-liaison" not in self._fournis and self._ad_autre_cible(self.ad_cfg(), c):     # le mot de passe enregistré ne part jamais vers un autre annuaire
            if c["actif"] and self.lire_secret("ad-liaison"):
                raise Refus(422, "acces.ad_mdp_cible")
            self.effacer_secret("ad-liaison")
        if c["actif"]:
            if not c["serveurs"] or not c["base_dn"] or not c["compte_liaison"]:
                raise Refus(422, "acces.ad_requis")
            if not self.lire_secret("ad-liaison"):
                raise Refus(422, "acces.ad_mdp")
            if not any(c[k] for _, k in _GROUPES):
                raise Refus(422, "acces.un_groupe")
        with self._prouver("connexions ad", preuve):
            self.stock.poser("ad", c)
        if preuve and getattr(self.appli, "confiance_ad", False) and self.preuve_root_exigee():
            self.garde.approuver("connexions ad", preuve)        # même réglage enregistré de nouveau pour l'approuver

    # ----------------------------------------------------------------------------------------- anti-force brute
    @contextlib.contextmanager
    def essai(self, ip: str, compte: str = "", **k):
        """`with acc.essai(ip, compte) as e:` autour de la vérification d'un secret : compté avant le calcul, rendu à la sortie
        sauf après `acc.echec(…, essai=e)`. `session=True` : geste d'une personne déjà entrée. Trop d'échecs : 429."""
        e = self._frein.reserver(ip, compte, **k)
        try:
            yield e
        finally:
            if not e.rate:
                self._frein.rendre(e)

    def freiner(self, ip: str) -> None:
        """429 si cette adresse a déjà trop d'échecs. Préférer `essai` : ici l'essai en cours n'est pas encore compté."""
        self._frein.rendre(self._frein.reserver(ip))

    def echec(self, ip: str, qui: str = "", methode: str = "local", motif: str = "", essai: Essai | None = None) -> None:
        (essai or self._frein.reserver_force(ip)).rate = True
        self.audit.ecrire(qui or "?", methode, "auth.refus", qui, {"motif": motif} if motif else None, "echec", ip)

    def connu_cookie(self, utilisateur: str) -> str:
        """Valeur du cookie « navigateur déjà connecté à ce compte » ; elle ne dit pas lequel."""
        n = secrets.token_urlsafe(12)
        return f"{n}.{self._connu_sceau(n, utilisateur)}"

    def _connu_sceau(self, n: str, utilisateur: str) -> str:
        return hmac.new(self.cle_session, f"connu:{n}:{utilisateur.casefold()}".encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()

    def connu(self, valeur: str | None, utilisateur: str) -> str:
        n, _, sceau = (valeur or "").partition(".")
        return n if n and len(n) <= 64 and _meme(sceau, self._connu_sceau(n, utilisateur)) else ""

    # ----------------------------------------------------------------------------------------- session
    def generation(self) -> int:
        try:                            # valeur abîmée machine éteinte : jamais une interface en erreur
            return int(self.stock.reglage("session_gen", 0) or 0)
        except (ValueError, TypeError, OverflowError):
            return 0

    def _fermees(self) -> dict:
        d = self.stock.reglage("sessions_fermees", {})
        return {k: v for k, v in d.items() if isinstance(v, (int, float))} if isinstance(d, dict) else {}

    def _signer(self, charge: dict) -> str:
        brut = base64.urlsafe_b64encode(json.dumps(charge, separators=(",", ":")).encode()).decode().rstrip("=")
        return brut + "." + hmac.new(self.cle_session, brut.encode(), hashlib.sha256).hexdigest()

    def _lire_jeton(self, jeton: str | None) -> dict | None:
        if not jeton or "." not in jeton:
            return None
        brut, sig = jeton.rsplit(".", 1)
        if not _meme(sig, hmac.new(self.cle_session, brut.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()):
            return None
        try:
            return json.loads(base64.urlsafe_b64decode(brut + "=" * (-len(brut) % 4)))
        except ValueError:
            return None

    def cookie_session(self, ident: Identite) -> str:
        now = int(time.time())
        charge = {"u": ident.utilisateur, "m": ident.methode, "g": ident.groupes[:100], "iat": now,
                  "vu": now, "gen": self.generation()}
        charge["n"] = secrets.token_urlsafe(9)      # deux sessions du même compte ne se confondent jamais
        if ident.methode == "local":
            charge["h"] = self._marque_mdp(ident.utilisateur)
        if ident.session:
            charge["sid"] = ident.session   # référence aléatoire, jamais l'id_token lui-même
        return self._signer(charge)

    def _marque_mdp(self, u: str) -> str | None:
        """Marque du mot de passe et de la clé TOTP d'un compte local dans sa session : l'un des deux changé (page, import,
        restauration, reset-admin), sessions d'avant fermées. HMAC sous la clé des sessions : rien n'en sort."""
        r = self.stock.lire("SELECT hash, totp_secret FROM socle_comptes WHERE utilisateur=?", (u,))
        return hmac.new(self.cle_session, f'mdp:{r[0]["hash"]}:{r[0]["totp_secret"] or ""}'.encode(),
                        hashlib.sha256).hexdigest()[:24] if r else None

    def fermer_session(self, cookies) -> None:
        """Déconnexion : cette session est refusée ensuite, même par un cookie recopié (gardé jusqu'à sa durée maximale)."""
        p = self._lire_jeton(cookies.get(self.appli.cookie)) if cookies is not None else None
        cle = self.session_cle(cookies) if isinstance(p, dict) else None
        if not cle:
            return
        now = time.time()
        with self._verrou:
            d = {k: v for k, v in self._fermees().items() if v > now}
            d[cle] = int(p["iat"]) + DUREE_MAX
            plein = len(d) > FERMEES_MAX
            if not plein:
                self.stock.poser("sessions_fermees", d)
        if plein:                       # jamais une session fermée rouverte faute de place : toutes les sessions sont fermées
            self.fermer_sessions()
            self.stock.poser("sessions_fermees", {})

    # id_token des sessions OIDC (id_token_hint de la déconnexion) : en mémoire du serveur seulement, borné en taille
    # et en nombre, oublié à la déconnexion, à la fermeture des sessions (génération) ou après DUREE_MAX. Redémarrage
    # = oubli : la déconnexion repart sans hint (le fournisseur demande alors confirmation).
    def _garder_fin(self, idt) -> str | None:
        if not isinstance(idt, str) or not idt or len(idt) > _IDT_MAX:
            return None
        sid = secrets.token_urlsafe(18)
        with self._verrou:
            now = time.time()
            for k, v in list(self._fins.items()):
                if v["t"] + DUREE_MAX < now:
                    self._fins.pop(k, None)
            while len(self._fins) >= _FINS_MAX:
                self._fins.pop(next(iter(self._fins)))
            self._fins[sid] = {"idt": idt, "t": now}
        return sid

    def prendre_fin(self, cookies) -> str | None:
        """id_token de la session du cookie, retiré de la mémoire (déconnexion) ; None sans session OIDC gardée."""
        p = self._lire_jeton(cookies.get(self.appli.cookie)) if cookies is not None else None
        sid = p.get("sid") if isinstance(p, dict) else None
        if not isinstance(sid, str) or not sid:
            return None
        with self._verrou:
            v = self._fins.pop(sid, None)
        if not v or v["t"] + DUREE_MAX < time.time() or p.get("gen", 0) != self.generation():
            return None
        return v["idt"]

    def identifier(self, entetes, cookies) -> tuple[Identite | None, str | None]:
        """-> (identité, cookie à reposer pour prolonger la session ou None)."""
        if self.appli.sans_cle:
            return Identite("dev", "admin", "dev"), None
        auth = entetes.get("authorization") or ""
        if auth[:7].lower() == "bearer ":
            return self._par_jeton(auth[7:].strip()), None
        cle = self.appli.cle_passerelle
        if cle and _meme(entetes.get(f"x-{self.nom}-cle", ""), cle):
            qui = entetes.get("remote-user") or entetes.get("remote-email") or "passerelle"
            return Identite(qui, "admin", "passerelle"), None
        p = self._lire_jeton(cookies.get(self.appli.cookie))
        now = int(time.time())
        if not p or now - p.get("vu", 0) > INACTIVITE or now - p.get("iat", 0) > DUREE_MAX \
                or p.get("gen", 0) != self.generation() \
                or self.session_cle(cookies) in self._fermees():
            return None, None
        m = p.get("m") or p.get("s")
        role = None
        if m == "local":
            r = self.stock.lire("SELECT role, totp_etat FROM socle_comptes WHERE utilisateur=?", (p["u"],))
            role = r[0]["role"] if r and r[0]["totp_etat"] not in TOTP_A_FAIRE else None
            if role and not hmac.compare_digest(str(p.get("h") or ""), self._marque_mdp(p["u"]) or "-"):
                role = None
        elif m == "oidc":
            cfg = self.oidc_cfg()
            role = role_oidc(p.get("g", []), cfg) if cfg["actif"] and now - p.get("iat", 0) <= SESSION_OIDC else None
        elif m == "ad":
            cfg = self.ad_cfg()
            if cfg["actif"]:
                p["g"] = self._ad_groupes_a_jour(cfg, p["u"], p.get("g", []), p.get("iat", 0))
                role = role_ad(p["g"], cfg)
        if not role:
            return None, None
        nouveau = None
        if now - p.get("vu", 0) > 60:
            p["vu"] = now
            nouveau = self._signer(p)
        return Identite(p["u"], role, m, p.get("g", [])), nouveau

    # ----------------------------------------------------------------------------------------- jetons d'API
    def _par_jeton(self, valeur: str) -> Identite | None:
        ancien = None if valeur.startswith(self.nom + "_") else \
            next((f for p, f in (getattr(self.appli, "jetons_anciens", None) or {}).items() if valeur.startswith(p + "_")), "")
        if not self.propose("jetons") or ancien == "" or len(valeur) > 200:
            return None
        jid, brut = None, valeur
        if ancien == "id_secret":                # « ks_<id>_<secret> » : seul le secret est haché, l'id désigne la ligne
            p = valeur.split("_", 2)
            if len(p) != 3 or not p[1] or not p[2]:
                return None
            jid, brut = p[1], p[2]
        emp = hashlib.sha256(brut.encode()).hexdigest()
        r = self.stock.lire("SELECT id, nom, role, empreinte, cree, cree_par, expire FROM socle_jetons WHERE empreinte=?", (emp,))
        if jid is not None and (not r or not hmac.compare_digest(r[0]["id"].encode(), jid.encode())):
            return None
        if not r or (r[0]["expire"] and r[0]["expire"] < time.time()):
            return None
        j = r[0]
        if self.garde is not None and not self.garde.conforme("jetons", j["id"], {k: j[k] for k in CHAMPS_JETON}):
            return None
        now = time.time()
        if now - self._vus.get(j["id"], 0) > getattr(self.appli, "jeton_vu_pas", 60):
            self._vus[j["id"]] = now
            self.stock.ecrire("UPDATE socle_jetons SET dernier=? WHERE id=?", (now, j["id"]))
        return Identite(f"jeton:{j['nom']}", j["role"], "jeton", jeton=j["id"])

    def lister_jetons(self) -> list[dict]:
        return [dict(r) for r in self.stock.lire(
            "SELECT id, nom, role, cree, cree_par, expire, dernier FROM socle_jetons ORDER BY cree")]

    def creer_jeton(self, par: Identite, nom, role, jours) -> dict:
        self.exiger("jetons")
        if not isinstance(nom, str) or not 1 <= len(nom.strip()) <= 64 or any(ord(x) < 32 for x in nom):
            raise Refus(422, "jeton.nom")
        if role not in ROLES or not par.au_moins(role):
            raise Refus(422, "compte.role")
        if jours in (None, "", 0):
            expire = None
        elif isinstance(jours, int) and not isinstance(jours, bool) and 1 <= jours <= 3650:
            expire = time.time() + jours * 86400
        else:
            raise Refus(422, "jeton.expire")
        if len(self.lister_jetons()) >= 100:
            raise Refus(409, "jeton.trop")
        jid = secrets.token_hex(4)
        valeur = f"{self.nom}_{secrets.token_urlsafe(32)}"
        self.stock.ecrire("INSERT INTO socle_jetons (id, nom, role, empreinte, cree, cree_par, expire) "
                          "VALUES (?,?,?,?,?,?,?)", (jid, nom.strip(), role, hashlib.sha256(valeur.encode()).hexdigest(),
                                                     time.time(), par.utilisateur, expire))
        return {"id": jid, "nom": nom.strip(), "role": role, "expire": expire, "valeur": valeur}

    def revoquer_jeton(self, jid: str) -> None:
        if not self.stock.ecrire("DELETE FROM socle_jetons WHERE id=?", (jid,)):
            raise Refus(404, "jeton.inconnu")

    # ----------------------------------------------------------------------------------------- comptes locaux
    def lister_locaux(self) -> list[dict]:
        attente = self.garde.relire_attente() if self.preuve_root_exigee() else ()
        return [{"utilisateur": r["utilisateur"], "role": r["role"], "totp": r["totp_etat"] == "on",
                 "totp_etat": r["totp_etat"], "cree": r["cree"], "derniere_connexion": r["derniere"],
                 "origine": r["origine"], "a_approuver": r["utilisateur"] in attente}
                for r in self.stock.lire("SELECT * FROM socle_comptes ORDER BY utilisateur")]

    def _valider(self, u, mdp, confirmation=None) -> None:
        if not isinstance(u, str) or not NOM_LOCAL.match(u):
            raise Refus(422, "compte.identifiant")
        if not isinstance(mdp, str) or len(mdp) < MDP_MIN or len(mdp) > MDP_MAX:
            raise Refus(422, "compte.mdp_court")
        if confirmation is not None and confirmation != mdp:
            raise Refus(422, "compte.mdp_differents")

    def creer_local(self, u, mdp, role, totp: bool, confirmation=None, preuve: dict | None = None) -> None:
        if totp:
            self.exiger("totp")
        self._valider(u, mdp, confirmation)
        if role not in ROLES:
            raise Refus(422, "compte.role")
        if self.stock.lire("SELECT 1 FROM socle_comptes WHERE utilisateur=?", (u,)):
            raise Refus(409, "compte.existe")
        if self.compte_unique and self.stock.lire("SELECT 1 FROM socle_comptes LIMIT 1"):
            raise Refus(409, "compte.unique")
        with self._prouver(f"comptes {u}", preuve):
            self._inserer(u, mdp, role, "pending" if totp else "off", "web")

    def modifier_local(self, u: str, role, preuve: dict | None = None) -> None:
        if role not in ROLES:
            raise Refus(422, "compte.role")
        if not self.stock.lire("SELECT 1 FROM socle_comptes WHERE utilisateur=?", (u,)):
            raise Refus(404, "compte.inconnu")
        if role != "admin" and self.admins_locaux() == [u]:
            raise Refus(409, "compte.dernier_admin")
        if role != "admin":
            self._garder_un_approuve(u)
        with self._prouver(f"comptes {u}", preuve):
            self.stock.ecrire("UPDATE socle_comptes SET role=? WHERE utilisateur=?", (role, u))

    def reinit_totp(self, u: str) -> None:
        """Le compte réenregistre son application à la prochaine connexion (QR code)."""
        self.exiger("totp")
        if not self.stock.ecrire("UPDATE socle_comptes SET totp_secret=NULL, totp_etat='pending' WHERE utilisateur=?", (u,)):
            raise Refus(404, "compte.inconnu")

    def supprimer_local(self, u: str, jetons: bool = False) -> list[dict]:
        """`jetons` : révoque aussi les jetons d'API que ce compte a créés. Rend ceux qui étaient à lui."""
        if not self.stock.lire("SELECT 1 FROM socle_comptes WHERE utilisateur=?", (u,)):
            raise Refus(404, "compte.inconnu")
        if self.admins_locaux() == [u]:
            raise Refus(409, "compte.dernier_admin")
        self._garder_un_approuve(u)
        siens = [j for j in self.lister_jetons() if j["cree_par"] == u]
        self.stock.transaction([("DELETE FROM socle_comptes WHERE utilisateur=?", (u,))]
                               + [("DELETE FROM socle_jetons WHERE id=?", (j["id"],)) for j in siens if jetons])
        return siens

    def _totp_ok(self, secret: str | None, code: str, cle: str) -> bool:
        code = (code or "").strip().replace(" ", "")
        if not secret or not re.fullmatch(r"[0-9]{6}", code):      # chiffres ASCII seuls (« ٣ » : isdigit vrai)
            return False
        now = int(time.time())
        for d in (-30, 0, 30):
            if hmac.compare_digest(totp_a(secret, now + d), code):
                k = f"{cle}:{(now + d) // 30}"
                with self._verrou:
                    if k in self._codes_utilises:
                        return False                    # rejeu
                    self._codes_utilises[k] = now
                    for kk, v in list(self._codes_utilises.items()):
                        if now - v > 120:
                            self._codes_utilises.pop(kk, None)
                return True
        return False

    # ----------------------------------------------------------------------------------------- connexion
    def _ticket(self, **d) -> str:
        t = secrets.token_urlsafe(24)
        with self._verrou:
            now = time.time()
            for k, v in list(self._tickets.items()):
                if v["exp"] < now:
                    self._tickets.pop(k, None)
            self._tickets[t] = {**d, "exp": now + 300}
        return t

    def _ouvrir_local(self, u: str, ip: str) -> Identite:
        self.stock.ecrire("UPDATE socle_comptes SET derniere=? WHERE utilisateur=?", (time.time(), u))
        r = self.stock.lire("SELECT role FROM socle_comptes WHERE utilisateur=?", (u,))
        self.audit.ecrire(u, "local", "auth.login", u, None, "ok", ip)
        return Identite(u, r[0]["role"], "local")

    def connexion(self, utilisateur: str, mdp: str, code_totp: str, ip: str, connu: str | None = None) -> Identite | dict:
        """Compte local si le nom en est un, sinon Active Directory (si activé). `connu` : cookie du navigateur (connu_cookie).
        -> Identite (session ouverte) ou {"etape": "totp" | "totp_enrolement", "ticket", …} (deuxième écran)."""
        utilisateur = (utilisateur or "").strip()
        with self.essai(ip, utilisateur, connu=self.connu(connu, utilisateur)) as e:
            return self._connexion(utilisateur, mdp, code_totp, ip, e)

    def _connexion(self, utilisateur: str, mdp: str, code_totp: str, ip: str, e: Essai) -> Identite | dict:
        if not utilisateur or not mdp or len(utilisateur) > 256 or len(mdp) > 1024:
            self.echec(ip, utilisateur, motif="vide", essai=e)
            raise Refus(401, "auth.refus")
        r = self.stock.lire("SELECT hash, totp_secret, totp_etat FROM socle_comptes WHERE utilisateur=?", (utilisateur,))
        if r:
            c = r[0]
            if not verifier_mdp(mdp, c["hash"]):
                self.echec(ip, utilisateur, motif="mot de passe", essai=e)
                raise Refus(401, "auth.refus")
            exiger(self.garde, "comptes", utilisateur)
            self._rehacher(utilisateur, mdp, c["hash"])
            if c["totp_etat"] == "on":
                if not code_totp:
                    return {"etape": "totp", "ticket": self._ticket(u=utilisateur, ip=ip, mode="code")}
                self._frein.compter_code(e, utilisateur)
                if not self._totp_ok(c["totp_secret"], code_totp, utilisateur):
                    self.echec(ip, utilisateur, motif="totp", essai=e)
                    raise Refus(401, "auth.totp_faux")
            elif c["totp_etat"] in TOTP_A_FAIRE:
                sec, libre = totp_nouveau(), c["totp_etat"] == "choix"
                return {"etape": "totp_enrolement", "facultatif": libre,
                        "ticket": self._ticket(u=utilisateur, ip=ip, mode="enrolement", secret=sec, libre=libre),
                        **self._bloc_totp(sec, utilisateur)}
            return self._ouvrir_local(utilisateur, ip)
        cfg = self.ad_cfg()
        if not (cfg["actif"] and cfg["serveurs"]):
            mdp_factice(mdp)
            self.echec(ip, utilisateur, motif="inconnu", essai=e)
            raise Refus(401, "auth.refus")
        exiger(self.garde, "connexions", "ad")
        try:
            nom, groupes = self.ad_authentifier(cfg, utilisateur, mdp)
        except Refus as x:
            if x.code == 401:
                self.echec(ip, utilisateur, "ad", x.cle, essai=e)
            raise
        role = role_ad(groupes, cfg)
        if not role:
            self.audit.ecrire(nom, "ad", "auth.refus", nom, {"motif": "groupe"}, "echec", ip)
            raise Refus(403, "auth.ad_groupe", nom=self.nom,
                        groupes=", ".join(cfg["groupes_admin"] + cfg["groupes_operateur"] + cfg["groupes_lecture"]))
        self._ad_noter(cfg, nom, groupes)
        self.audit.ecrire(nom, "ad", "auth.login", nom, {"role": role}, "ok", ip)
        return Identite(nom, role, "ad", groupes)

    def _rehacher(self, u: str, mdp: str, ancien: str) -> None:
        """Empreinte d'un coût d'avant : refaite au coût actuel, le mot de passe venant d'être vérifié."""
        if ancien.startswith("scrypt${}${}${}$".format(*SCRYPT)):
            return
        try:
            with self._prouver(f"comptes {u}", {"utilisateur": u, "secret": mdp}):
                self.stock.ecrire("UPDATE socle_comptes SET hash=? WHERE utilisateur=? AND hash=?", (hacher(mdp), u, ancien))
        except Exception:                                       # noqa: BLE001 : jamais une connexion refusée pour cela
            log.exception("empreinte du mot de passe de %s non refaite", u)

    def connexion_totp(self, ticket: str, code: str, ip: str, sans: bool = False, connu: str | None = None) -> Identite:
        """`sans` : « continuer sans », seulement quand l'assistant a été quitté avant ce choix (état « choix »)."""
        with self._verrou:
            t = self._tickets.get(ticket or "")
        if not t or t["exp"] < time.time():
            self.freiner(ip)
            raise Refus(401, "auth.ticket")
        with self.essai(ip, t["u"], connu=self.connu(connu, t["u"])) as e:
            self._frein.compter_code(e, t["u"])
            return self._connexion_totp(ticket, t, code, ip, sans, e)

    def _connexion_totp(self, ticket: str, t: dict, code: str, ip: str, sans: bool, e: Essai) -> Identite:
        u = t["u"]
        exiger(self.garde, "comptes", u)
        if sans:
            if not t.get("libre"):
                raise Refus(403, "auth.totp_requis")
            if not self.stock.ecrire("UPDATE socle_comptes SET totp_etat='off' WHERE utilisateur=? AND totp_etat='choix'", (u,)):
                raise Refus(401, "auth.ticket")
            self.audit.ecrire(u, "local", "account.totp_sans", u, None, "ok", ip)
        elif t["mode"] == "enrolement":
            if not self._totp_ok(t["secret"], code, u + ":enrolement"):
                self.echec(ip, u, motif="totp", essai=e)
                raise Refus(401, "auth.totp_faux")
            # un seul enrôlement gagne : un ticket ouvert avant ne remplace pas la clé que l'utilisateur vient de poser
            if not self.stock.ecrire("UPDATE socle_comptes SET totp_secret=?, totp_etat='on' WHERE utilisateur=? "
                                     "AND totp_etat=?", (t["secret"], u, "choix" if t.get("libre") else "pending")):
                raise Refus(401, "auth.ticket")
            self.audit.ecrire(u, "local", "account.totp_enable", u, None, "ok", ip)
        else:
            r = self.stock.lire("SELECT totp_secret FROM socle_comptes WHERE utilisateur=? AND totp_etat='on'", (u,))
            if not r or not self._totp_ok(r[0]["totp_secret"], code, u):
                self.echec(ip, u, motif="totp", essai=e)
                raise Refus(401, "auth.totp_faux")
        with self._verrou:
            self._tickets.pop(ticket, None)
        ident = self._ouvrir_local(u, ip)
        ident.repris = bool(t.get("libre"))
        return ident

    # ----------------------------------------------------------------------------------------- mon compte
    def moi(self, ident: Identite) -> dict:
        d = ident.dict()
        if ident.methode == "local":
            r = self.stock.lire("SELECT totp_etat, origine, cree FROM socle_comptes WHERE utilisateur=?", (ident.utilisateur,))
            if r:
                d.update(totp=r[0]["totp_etat"] == "on", doit_changer_mdp=r[0]["origine"] == "fichier")
            d["totp_propose"] = self.propose("totp")
        return d

    def _local(self, ident: Identite):
        if ident.methode != "local":
            raise Refus(400, "compte.local_seul")
        r = self.stock.lire("SELECT * FROM socle_comptes WHERE utilisateur=?", (ident.utilisateur,))
        if not r:
            raise Refus(404, "compte.inconnu")
        return r[0]

    @contextlib.contextmanager
    def _mdp_redemande(self, ident: Identite, mdp, ip: str):
        """`with … as (compte, essai)` : mot de passe du compte local redemandé ; une session ouverte ne suffit pas."""
        with self.essai(ip, ident.utilisateur, session=True) as e:
            c = self._local(ident)
            if not isinstance(mdp, str) or not 0 < len(mdp) <= MDP_MAX or not verifier_mdp(mdp, c["hash"]):
                self.echec(ip, ident.utilisateur, motif="mot de passe actuel", essai=e)
                raise Refus(401, "compte.mdp_actuel")
            yield c, e

    def changer_mdp(self, ident: Identite, actuel, nouveau, confirmation, ip: str) -> None:
        with self._mdp_redemande(ident, actuel, ip) as (c, _):
            self._valider(ident.utilisateur, nouveau, confirmation)
            with self._prouver(f"comptes {ident.utilisateur}", {"utilisateur": ident.utilisateur, "secret": actuel}):
                self.stock.ecrire("UPDATE socle_comptes SET hash=?, origine='web' WHERE utilisateur=?",
                                  (hacher(nouveau), ident.utilisateur))
        self._mdp_change(ident.utilisateur, nouveau, c["role"])

    def totp_debut(self, ident: Identite, mdp, ip: str) -> dict:
        self.exiger("totp")
        if self._local(ident)["totp_etat"] == "on":
            raise Refus(409, "totp.deja")
        with self._mdp_redemande(ident, mdp, ip):
            sec = totp_nouveau()
            with self._verrou:
                self._totp_attente[ident.utilisateur] = (time.time() + 900, sec)
        return self._bloc_totp(sec, ident.utilisateur)

    def totp_activer(self, ident: Identite, code: str, mdp, ip: str) -> None:
        """Les sessions ouvertes du compte sont fermées (marque de la session) : la route repose le cookie de celle-ci."""
        with self._mdp_redemande(ident, mdp, ip) as (_, e):
            with self._verrou:
                a = self._totp_attente.get(ident.utilisateur)
            if not a or a[0] < time.time():
                raise Refus(400, "enrol.expire")
            if not self._totp_ok(a[1], code, ident.utilisateur + ":activation"):
                self.echec(ip, ident.utilisateur, motif="totp", essai=e)
                raise Refus(401, "auth.totp_faux")
            self.stock.ecrire("UPDATE socle_comptes SET totp_secret=?, totp_etat='on' WHERE utilisateur=?",
                              (a[1], ident.utilisateur))
            with self._verrou:
                self._totp_attente.pop(ident.utilisateur, None)

    def totp_desactiver(self, ident: Identite, code: str, mdp, ip: str) -> None:
        if self._local(ident)["totp_etat"] != "on":
            raise Refus(409, "totp.absente")
        with self._mdp_redemande(ident, mdp, ip) as (c, e):
            if not self._totp_ok(c["totp_secret"], code, ident.utilisateur):
                self.echec(ip, ident.utilisateur, motif="totp", essai=e)
                raise Refus(401, "auth.totp_faux")
            self.stock.ecrire("UPDATE socle_comptes SET totp_secret=NULL, totp_etat='off' WHERE utilisateur=?",
                              (ident.utilisateur,))

    # ----------------------------------------------------------------------------------------- assistant
    def setup_status(self) -> dict:
        centralise = [f for f in ("oidc", "ad") if self.propose(f)]
        sauvegarde = getattr(self.appli, "page", lambda p: True)("appbackup")
        etapes = ((["code"] if self.besoin_enrolement() else []) + ["account"]
                  + (["totp"] if self.propose("totp") else []) + list(getattr(self.appli, "etapes_installation", ()))
                  + (["access"] if centralise else []) + (["backup"] if sauvegarde else []) + ["done"])
        return {"needs_enrollment": self.besoin_enrolement(), "hostname": self.appli.hote or self.nom,
                "admin_user": self.appli.admin_user, "totp_default": self.propose("totp"), "local": True,
                "steps": etapes, "restore": self.besoin_enrolement(), "appliance": bool(getattr(self.appli, "appliance", False)),
                "enrolment_hint": self.appli.ou_code,
                "access_methods": centralise,
                "oidc_fournisseurs": _o.fournisseurs_publics() if "oidc" in centralise else []}

    def _session_setup(self, s: str) -> dict:
        with self._verrou:
            d = self._setup.get(s or "")
        if not d or d["exp"] < time.time():
            raise Refus(400, "enrol.expire")
        return d

    def setup_start(self, code: str, ip: str) -> dict:
        with self.essai(ip) as e:
            if not self.besoin_enrolement():
                raise Refus(409, "enrol.deja_fait")
            exiger(self.garde, "enrolement", "code")
            attendu = self.code_enrolement().replace("-", "")
            recu = re.sub(r"[\s-]", "", code or "").upper()
            if not _meme(attendu, recu):
                self.echec(ip, "", "setup", "code de premier accès", essai=e)
                raise Refus(401, "enrol.code_faux", ou=self.appli.ou_code)
        s = secrets.token_urlsafe(24)
        with self._verrou:
            now = time.time()
            for k, v in list(self._setup.items()):
                if v["exp"] < now:
                    self._setup.pop(k, None)
            self._setup[s] = {"exp": now + 900, "u": None, "ip": ip}
        return {"session": s}

    def setup_account(self, s: str, u, mdp, totp: bool, confirmation, ip: str) -> dict:
        d = self._session_setup(s)
        if d["u"]:
            raise Refus(409, "enrol.deja_fait")
        if not self.besoin_enrolement():
            raise Refus(409, "enrol.deja_fait")
        self._valider(u, mdp, confirmation)
        totp = bool(totp) and self.propose("totp")
        self._inserer(u, mdp, "admin", "choix" if totp else "off", "setup")    # assistant quitté ici : choix redemandé à la connexion
        self.effacer_secret("enroll-code")
        d["u"], d["preuve"] = u, {"utilisateur": u, "secret": mdp}       # réglages de connexion posés dans la suite de l'assistant
        self.audit.ecrire(u, "setup", "account.create", u, {"role": "admin", "totp": totp}, "ok", ip)
        log.info("compte administrateur « %s » créé par l'assistant", u)
        if not totp:
            return {}
        sec = totp_nouveau()
        d["secret"] = sec
        return self._bloc_totp(sec, u)

    def setup_totp(self, s: str, code: str, ip: str, sans: bool = False) -> None:
        d = self._session_setup(s)
        if not d.get("u") or not d.get("secret"):
            raise Refus(400, "enrol.expire")
        if sans:
            self.stock.ecrire("UPDATE socle_comptes SET totp_etat='off' WHERE utilisateur=? AND totp_etat='choix'", (d["u"],))
            d["secret"] = None
            self.audit.ecrire(d["u"], "setup", "account.totp_sans", d["u"], None, "ok", ip)
            return
        with self.essai(ip) as e:
            if not self._totp_ok(d["secret"], code, d["u"] + ":setup"):
                self.echec(ip, d["u"], "setup", "totp", essai=e)
                raise Refus(401, "auth.totp_faux")
        self.stock.ecrire("UPDATE socle_comptes SET totp_secret=?, totp_etat='on' WHERE utilisateur=?", (d["secret"], d["u"]))
        d["secret"] = None
        self.audit.ecrire(d["u"], "setup", "account.totp_enable", d["u"], None, "ok", ip)

    def setup_preuve(self, s: str) -> dict | None:
        return self._session_setup(s).get("preuve")

    def setup_identite(self, s: str) -> Identite:
        d = self._session_setup(s)
        if not d.get("u"):
            raise Refus(400, "enrol.expire")
        if d.get("secret"):
            raise Refus(401, "auth.totp_requis")
        return Identite(d["u"], "admin", "local")

    def setup_finish(self, s: str, ip: str) -> Identite:
        ident = self.setup_identite(s)
        with self._verrou:
            self._setup.pop(s, None)
        return self._ouvrir_local(ident.utilisateur, ip)

    # ----------------------------------------------------------------------------------------- console (secours)
    def reset_admin(self) -> str:
        admins = self.admins_locaux()
        self.stock.transaction([("DELETE FROM socle_comptes WHERE role='admin'", ()),
                                ("INSERT INTO socle_reglages (cle, valeur) VALUES ('session_gen', ?) ON CONFLICT(cle) "
                                 "DO UPDATE SET valeur=excluded.valeur", (str(self.generation() + 1),))])
        code = self.code_enrolement(nouveau=True)
        self.audit.ecrire("console", "console", "admin.reset", ",".join(admins), {"comptes": admins})
        return code

    # ----------------------------------------------------------------------------------------- Active Directory
    def _ad_serveurs(self, cfg: dict):
        from ldap3 import FIRST, Server, ServerPool, Tls
        tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_data=cfg["ca_pem"] or None) if cfg["verifier_tls"] \
            else Tls(validate=ssl.CERT_NONE)
        serveurs = [Server(u, use_ssl=u.startswith("ldaps://"), tls=tls, connect_timeout=5) for u in cfg["serveurs"]]
        return ServerPool(serveurs, FIRST, active=1, exhaust=60)

    def _ad_lier(self, cfg: dict, pool, qui: str, mdp: str):
        from ldap3 import AUTO_BIND_NO_TLS, AUTO_BIND_TLS_BEFORE_BIND, Connection
        from ldap3.core.exceptions import LDAPBindError, LDAPException
        mode = AUTO_BIND_TLS_BEFORE_BIND if cfg["starttls"] else AUTO_BIND_NO_TLS
        try:
            return Connection(pool, user=qui, password=mdp, auto_bind=mode, receive_timeout=10, read_only=True)
        except LDAPBindError:
            return None
        except LDAPException as e:
            raise Refus(503, "acces.ad_injoignable", e=str(e))

    def _ad_service(self, cfg: dict):
        """(serveurs, connexion du compte de liaison) ; 503 s'il est refusé."""
        liaison = self.lire_secret("ad-liaison")
        if not liaison:
            raise Refus(503, "acces.ad_mdp")
        pool = self._ad_serveurs(cfg)
        svc = self._ad_lier(cfg, pool, cfg["compte_liaison"], liaison)
        if svc is None:
            raise Refus(503, "acces.ad_liaison")
        return pool, svc

    @staticmethod
    def _ad_compte(svc, cfg: dict, attr: str, nom: str) -> tuple[str, str] | None:
        """(DN, sAMAccountName) du seul compte actif et non expiré de ce nom."""
        from ldap3 import SUBTREE
        from ldap3.utils.conv import escape_filter_chars
        maintenant = int((time.time() + 11644473600) * 10 ** 7)           # date de Windows : 100 ns depuis 1601
        svc.search(cfg["base_dn"], f"(&(objectClass=user)(objectCategory=person)({attr}={escape_filter_chars(nom)})"
                                   f"(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
                                   f"(|(!(accountExpires=*))(accountExpires=0)(accountExpires>={maintenant})))",
                   SUBTREE, attributes=["sAMAccountName", "distinguishedName"], size_limit=2)
        t = [e for e in svc.entries if e.entry_dn]
        return (t[0].entry_dn, str((t[0].entry_attributes_as_dict.get("sAMAccountName") or [nom])[0])) if len(t) == 1 else None

    @staticmethod
    def _ad_groupes(svc, cfg: dict, dn: str) -> tuple[list[str], list[str]]:
        """Groupes du compte, imbriqués compris -> (entrées du réglage reconnues, noms à afficher). Le `cn` ne compte jamais : il
        n'est unique que dans son unité d'organisation. Un réglage est un SID, un DN, ou un nom de groupe (sAMAccountName) qui
        désigne un seul SID de l'annuaire."""
        from ldap3 import SUBTREE
        from ldap3.utils.conv import escape_filter_chars

        def lire(filtre: str) -> list[tuple[str, str, str]]:
            svc.search(cfg["base_dn"], filtre, SUBTREE, attributes=["objectSid", "sAMAccountName"])
            return [(sid_texte((e.entry_raw_attributes.get("objectSid") or [b""])[0]), e.entry_dn,
                     str((e.entry_attributes_as_dict.get("sAMAccountName") or [""])[0])) for e in svc.entries if e.entry_dn]
        siens = lire(f"(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={escape_filter_chars(dn)}))")
        sids, dns = {s for s, _, _ in siens if s}, {_dn(d) for _, d, _ in siens}
        noms = {_norme(n) for _, _, n in siens if n}
        reconnus = []
        for g in dict.fromkeys(x for _, k in _GROUPES for x in cfg.get(k, [])):
            if _SID.match(g):
                ok = g.upper() in sids
            elif "=" in g:
                ok = _dn(g) in dns
            else:
                ok = False
                if _norme(g) in noms:
                    designes = {s for s, _, _ in lire(f"(&(objectClass=group)(sAMAccountName={escape_filter_chars(g)}))")}
                    ok = len(designes) == 1 and designes <= sids
                    if not ok:
                        log.warning("groupe AD %r : %s groupes de ce nom dans l'annuaire, non reconnu (saisir son SID)", g, len(designes))
            if ok:
                reconnus.append(g)
        return reconnus, sorted(n for _, _, n in siens if n)

    def _ad_verifier(self, cfg: dict, utilisateur: str, mdp: str) -> tuple[str, list[str], list[str]]:
        """-> (compte, entrées du réglage reconnues, noms de tous ses groupes) ; 401 si refusé."""
        if not mdp:
            raise Refus(401, "auth.refus")       # une liaison sans mot de passe « réussit » (anonyme)
        pool, svc = self._ad_service(cfg)
        try:
            nom = utilisateur.split("\\", 1)[-1]
            attr = "userPrincipalName" if "@" in nom and cfg["attribut_utilisateur"] == "sAMAccountName" \
                else cfg["attribut_utilisateur"]
            compte = self._ad_compte(svc, cfg, attr, nom)
            if compte is None:
                raise Refus(401, "auth.refus")
            moi = self._ad_lier(cfg, pool, compte[0], mdp)
            if moi is None:
                raise Refus(401, "auth.refus")
            moi.unbind()
            return compte[1].lower(), *self._ad_groupes(svc, cfg, compte[0])
        finally:
            svc.unbind()

    def ad_authentifier(self, cfg: dict, utilisateur: str, mdp: str) -> tuple[str, list[str]]:
        """-> (compte, groupes du réglage auxquels il appartient)."""
        nom, reconnus, _ = self._ad_verifier(cfg, utilisateur, mdp)
        return nom, reconnus

    def ad_relire(self, cfg: dict, nom: str) -> list[str] | None:
        """Groupes actuels d'un compte déjà entré, sans son mot de passe ; None : supprimé, désactivé ou expiré."""
        _, svc = self._ad_service(cfg)
        try:
            compte = self._ad_compte(svc, cfg, "sAMAccountName", nom)
            return self._ad_groupes(svc, cfg, compte[0])[0] if compte else None
        finally:
            svc.unbind()

    @staticmethod
    def _ad_reglage(cfg: dict) -> str:
        return hashlib.sha256(json.dumps(cfg, sort_keys=True, default=str).encode()).hexdigest()

    def _ad_noter(self, cfg: dict, nom: str, groupes: list[str] | None) -> None:
        with self._verrou:
            t = time.time()
            if len(self._ad_lus) > 1000:
                self._ad_lus = {k: v for k, v in self._ad_lus.items() if t - v["lu"] < AD_GRACE}
            self._ad_lus[nom] = {"lu": t, "essai": t, "groupes": groupes, "reglage": self._ad_reglage(cfg)}

    def _ad_groupes_a_jour(self, cfg: dict, nom: str, session: list[str], ouverte: float) -> list[str]:
        """Groupes d'une session AD : annuaire relu toutes les AD_RELIRE secondes, et dès que le réglage change. Annuaire
        injoignable : dernière lecture gardée AD_GRACE secondes, puis session fermée."""
        t, reglage = time.time(), self._ad_reglage(cfg)
        with self._verrou:
            v = self._ad_lus.setdefault(nom, {"lu": ouverte, "essai": 0, "groupes": session, "reglage": ""})
            du = t - v["lu"] >= AD_RELIRE or v["reglage"] != reglage
            if du and t - v["essai"] >= 60 or v["reglage"] != reglage and v.get("essaye") != reglage:
                v["essai"], v["essaye"] = t, reglage       # une seule requête relit, les autres gardent l'ancienne lecture
            else:
                du = False
        if du:
            try:
                self._ad_noter(cfg, nom, self.ad_relire(cfg, nom))
            except Exception as e:                            # noqa: BLE001 : annuaire injoignable, liaison refusée
                log.warning("groupes AD de %s non relus : %s", nom, e)
        with self._verrou:
            v = self._ad_lus.get(nom) or v
            return list(v["groupes"] or []) if t - v["lu"] < AD_GRACE else []

    def ad_tester(self, utilisateur: str | None, mdp: str | None) -> dict:
        self.exiger("ad")
        cfg = self.ad_cfg()
        if not cfg["serveurs"] or not cfg["base_dn"] or not cfg["compte_liaison"]:
            raise Refus(422, "acces.ad_renseigner")
        liaison = self.lire_secret("ad-liaison")
        if not liaison:
            raise Refus(422, "acces.ad_mdp")
        t0 = time.time()
        pool = self._ad_serveurs(cfg)
        svc = self._ad_lier(cfg, pool, cfg["compte_liaison"], liaison)
        if svc is None:
            raise Refus(400, "acces.ad_liaison")
        serveur = str(svc.server.host) if svc.server else None
        svc.unbind()
        sortie = {"ok": True, "serveur": serveur, "liaison": cfg["compte_liaison"], "ms": round((time.time() - t0) * 1000)}
        if utilisateur:
            nom, reconnus, groupes = self._ad_verifier(cfg, utilisateur, mdp or "")
            sortie.update({"utilisateur": nom, "groupes": groupes, "reconnus": reconnus, "role": role_ad(reconnus, cfg)})
        return sortie

    # ----------------------------------------------------------------------------------------- OIDC standard
    def _http(self, timeout: float = 10) -> httpx.Client:
        ca = self.oidc_cfg()["ca_pem"]
        return httpx.Client(timeout=timeout, transport=self.transport_oidc, follow_redirects=False,
                            headers=_lecture.ENTETES, verify=contexte_ca(ca) if ca else True)

    def _requete(self, methode: str, url: str, duree: float = 10, **k) -> tuple[int, bytes]:
        """Requête vers le fournisseur : aucune compression demandée ni décodée, octets reçus comptés en flux, coupés
        au-delà de 1 Mio, durée totale bornée (un fournisseur lent ou malveillant ne garde ni la mémoire ni un fil de
        l'appli ; KF-SYS-03 : une réponse gzip / zstd n'est plus décompressée avant le contrôle de taille)."""
        fin = time.monotonic() + duree
        with self._http(min(duree, 10)) as c, c.stream(methode, url, **k) as r:
            return r.status_code, _lecture.lire(r, _REPONSE_MAX, fin)

    def _get_json(self, url: str, jeton: str | None = None) -> dict:
        h = {"Accept": "application/json"}
        if jeton:
            h["Authorization"] = f"Bearer {jeton}"
        code, corps = self._requete("GET", url, headers=h)
        if code != 200:
            raise ValueError(f"HTTP {code}")
        d = _lecture.json_de(corps)
        if not isinstance(d, dict):
            raise ValueError("objet JSON attendu")
        return d

    def _decouverte(self, cfg: dict) -> dict:
        em = cfg["emetteur"].rstrip("/")
        if not _https_ou_local(em):                  # réglage d'avant cette version : revérifié à chaque usage
            raise Refus(503, "acces.oidc_https")
        m = self._meta.get(em)
        if m and m.get("_echec") and time.time() - m["_ts"] < 60:
            raise Refus(503, "acces.oidc_injoignable", e=m["_echec"])   # échec gardé 60 s : pas d'appel par requête
        if m and not m.get("_echec") and time.time() - m["_ts"] < 3600:
            return m
        try:
            try:
                m = self._get_json(em + "/.well-known/openid-configuration")
            except (httpx.HTTPError, ValueError) as e:
                raise Refus(503, "acces.oidc_injoignable", e=_court(e))
            if not isinstance(m.get("issuer"), str) or m["issuer"].rstrip("/") != em:
                raise Refus(503, "acces.oidc_annonce", e=_court(m.get("issuer")))
            for k in ("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint",
                      "end_session_endpoint"):
                v = m.get(k)
                if v is None and k in ("userinfo_endpoint", "end_session_endpoint"):
                    continue
                if not isinstance(v, str) or not re.match(r"^https?://[^\s/]+", v) or not _https_ou_local(v):
                    raise Refus(503, "acces.oidc_annonce_point", k=k)
        except Refus as x:
            self._meta[em] = {"_echec": _court(x.message), "_ts": time.time()}
            raise
        m["_ts"] = time.time()
        m["_jwks"] = None
        m["_jwks_ts"] = 0.0
        self._meta[em] = m
        return m

    def _cles(self, m: dict, forcer: bool = False):
        """JWKS de l'émetteur (gardé 1 h ; relu si une clé inconnue arrive, au plus une fois par minute)."""
        if m["_jwks"] is not None and not (forcer and time.time() - m["_jwks_ts"] > 60) \
                and time.time() - m["_jwks_ts"] < 3600:
            return m["_jwks"]
        try:
            d = self._get_json(m["jwks_uri"])
            # clés de signature seulement (use « enc » écartée), objets seulement (JWKS mal formé = 503, jamais 500)
            cles = [k for k in d.get("keys") or [] if isinstance(k, dict) and k.get("use", "sig") == "sig"]
            m["_jwks"] = jwt.PyJWKSet.from_dict({"keys": cles})
        except (httpx.HTTPError, ValueError, TypeError, AttributeError, jwt.PyJWKError, jwt.PyJWKSetError) as e:
            raise Refus(503, "acces.oidc_injoignable", e=_court(e))
        m["_jwks_ts"] = time.time()
        return m["_jwks"]

    @staticmethod
    def base_publique(cfg: dict, entetes, url_requete: str) -> str:
        if cfg.get("url_publique"):
            return cfg["url_publique"].rstrip("/")
        proto = entetes.get("x-forwarded-proto") or url_requete.split(":", 1)[0]
        hote = entetes.get("x-forwarded-host") or entetes.get("host") or "localhost"
        return f"{proto}://{hote}"

    def oidc_tester(self) -> dict:
        """Découverte seule (sans aller-retour) : émetteur, points d'entrée, ce que le fournisseur accepte."""
        self.exiger("oidc")
        cfg = self.oidc_cfg()
        if not cfg["emetteur"]:
            raise Refus(422, "acces.oidc_emetteur")
        self._meta.pop(cfg["emetteur"].rstrip("/"), None)
        m = self._decouverte(cfg)
        self._cles(m)
        return {"ok": True, "emetteur": m["issuer"], "autorisation": m["authorization_endpoint"],
                "fin_session": bool(m.get("end_session_endpoint")), "pkce": "S256" in (m.get(
                    "code_challenge_methods_supported") or ["S256"]),
                "algorithmes": [a for a in _o.ALGOS if a in (m.get("id_token_signing_alg_values_supported") or ["RS256"])],
                "auth_client": self._auth_client(cfg, m) if cfg["type_client"] == "confidentiel" else "none",
                "type_client": cfg["type_client"],
                "secret_defini": bool(self.lire_secret("oidc-client-secret"))}

    @staticmethod
    def _auth_client(cfg: dict, m: dict) -> str:
        """client_secret_post si annoncé (comportement d'avant), sinon client_secret_basic (défaut de la norme)."""
        if cfg.get("auth_client") in ("client_secret_basic", "client_secret_post"):
            return cfg["auth_client"]
        annonces = m.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
        return "client_secret_post" if "client_secret_post" in annonces else "client_secret_basic"

    def oidc_url(self, base: str, suivant: str, essai: str | None = None, liaison: str = "", ip: str = "",
                 reauth: dict | None = None) -> str:
        """URL d'autorisation. essai = propriétaire du test (« Tester la connexion ») : le réglage peut être inactif et le
        retour n'ouvre aucune session. reauth = ré-authentification d'une session ouverte (utilisateur, session,
        début) : connexion exigée chez le fournisseur (prompt=login, max_age=0), aucune session ouverte au retour."""
        cfg = self.oidc_cfg()
        if essai is None and (not cfg["actif"] or not cfg["emetteur"]):
            raise Refus(400, "auth.oidc_inactif")
        if essai is not None:
            self.exiger("oidc")
            if not cfg["emetteur"] or not cfg["client_id"]:
                raise Refus(422, "acces.oidc_emetteur")
        m = self._decouverte(cfg)
        etat = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        verif = secrets.token_urlsafe(48)
        defi = base64.urlsafe_b64encode(hashlib.sha256(verif.encode()).digest()).decode().rstrip("=")
        if not suivant.startswith("/") or suivant.startswith("//") or "\\" in suivant:
            suivant = "/"
        redirection = base + "/auth/callback"
        if not _LIAISON.match(liaison or ""):
            raise Refus(400, "auth.oidc_retour")
        with self._verrou:
            now = time.time()
            for k, v in list(self._etats.items()):
                if v["exp"] < now:
                    self._etats.pop(k, None)
            # au plus 20 connexions en cours par adresse, 1000 en tout : la plus ancienne cède sa place (un client
            # anonyme ne bloque plus les connexions de tout le monde)
            miens = [k for k, v in self._etats.items() if v["ip"] == ip]
            if len(miens) >= _ETATS_IP:
                self._etats.pop(miens[0], None)
            while len(self._etats) >= _ETATS_MAX:
                self._etats.pop(next(iter(self._etats)))
            self._etats[etat] = {"exp": now + 600, "suivant": suivant, "verif": verif, "nonce": nonce,
                                 "redirection": redirection, "essai": essai, "emetteur": m["issuer"], "ip": ip,
                                 "reauth": reauth,
                                 "liaison": hashlib.sha256(liaison.encode()).hexdigest()}
        p = {"response_type": "code", "client_id": cfg["client_id"], "redirect_uri": redirection,
             "scope": cfg["portees"], "state": etat, "nonce": nonce, "code_challenge": defi,
             "code_challenge_method": "S256"}
        if essai is not None or reauth is not None:
            p["prompt"] = "login"          # test : vrai écran de connexion, même si une session est ouverte chez lui
        if reauth is not None:
            p["max_age"] = "0"             # OIDC Core § 3.1.2.1 : auth_time obligatoire dans l'id_token
        sep = "&" if "?" in m["authorization_endpoint"] else "?"
        return f"{m['authorization_endpoint']}{sep}{urllib.parse.urlencode(p)}"

    def _echanger(self, cfg: dict, m: dict, code: str, e: dict, avec_jeton: bool = False):
        """Code -> id_token vérifié -> claims ; avec_jeton : (claims, id_token brut vérifié), que seule l'ouverture de
        session garde (côté serveur, pour l'id_token_hint de la déconnexion) ; test et ré-authentification : rien."""
        data = {"grant_type": "authorization_code", "code": code, "redirect_uri": e["redirection"],
                "client_id": cfg["client_id"], "code_verifier": e["verif"]}
        auth = None
        if cfg["type_client"] == "confidentiel":
            sec = self.lire_secret("oidc-client-secret")
            if not sec:
                raise Refus(503, "acces.oidc_secret")
            if self._auth_client(cfg, m) == "client_secret_post":
                data["client_secret"] = sec
            else:                           # RFC 6749 § 2.3.1 : identifiant et secret encodés avant Basic
                auth = (urllib.parse.quote(cfg["client_id"], safe=""), urllib.parse.quote(sec, safe=""))
        try:
            code_http, corps = self._requete("POST", m["token_endpoint"], 15, data=data, auth=auth,
                                             headers={"Accept": "application/json"})
        except (httpx.HTTPError, ValueError) as x:
            raise Refus(503, "acces.oidc_injoignable", e=_court(x))
        if code_http != 200:
            raise Refus(401, "auth.oidc_echange", http=code_http)
        try:
            rep = _lecture.json_de(corps)
        except ValueError:
            rep = {}
        rep = rep if isinstance(rep, dict) else {}
        idt = rep.get("id_token")
        try:
            try:
                claims = _o.verifier_id_token(idt, self._cles(m), m, cfg["client_id"], e["nonce"])
            except jwt.PyJWKError:                      # rotation des clés chez le fournisseur : JWKS relu une fois
                claims = _o.verifier_id_token(idt, self._cles(m, forcer=True), m, cfg["client_id"], e["nonce"])
        except jwt.PyJWTError as x:
            raise Refus(401, "auth.oidc_jeton", e=_court(x))
        claims = self._userinfo(cfg, m, claims, rep.get("access_token"))
        return (claims, idt) if avec_jeton else claims

    def _userinfo(self, cfg: dict, m: dict, claims: dict, acces: str | None) -> dict:
        """Groupes ou nom absents de l'id_token (Authelia par défaut) : UserInfo lu une fois avec le jeton d'accès,
        qui n'est ensuite gardé nulle part. Échec = claims de l'id_token seuls (la connexion reste possible)."""
        pts = _o.chemins(cfg["claim_groupes"], cfg["client_id"]) + [cfg["claim_utilisateur"]]
        manque = [c for c in pts if _o.lire_chemin(claims, c) is None]
        point = m.get("userinfo_endpoint")
        if not manque or not isinstance(acces, str) or not acces or not isinstance(point, str) \
                or not re.match(r"^https?://[^\s/]+", point):
            return claims
        try:
            info = self._get_json(point, acces)
        except (httpx.HTTPError, ValueError):
            return claims
        return _o.completer_userinfo(claims, info)

    def _prendre_etat(self, etat: str, liaison: str) -> dict | None:
        """State à usage unique, lié au navigateur qui a commencé la connexion (cookie de liaison, RFC 6749
        § 10.12) : un lien de retour forgé par un autre navigateur (« login CSRF ») est refusé."""
        h = hashlib.sha256((liaison or "").encode()).hexdigest()
        with self._verrou:
            e = self._etats.get(etat or "")
            if not e or not liaison or not hmac.compare_digest(e["liaison"], h):
                return None
            return self._etats.pop(etat, None)

    def oidc_retour(self, base: str, code: str, etat: str, ip: str, iss: str = "",
                    liaison: str = "") -> tuple[Identite | None, str]:
        """Retour du fournisseur. -> (identité, adresse suivante) ; test : (None, id du résultat)."""
        cfg = self.oidc_cfg()
        e = self._prendre_etat(etat, liaison)
        if not e or e["exp"] < time.time() or not code or len(code) > 4096:
            raise Refus(400, "auth.oidc_retour")
        meta = self._meta.get(cfg["emetteur"].rstrip("/")) or {}
        if iss and iss != e["emetteur"]:                 # RFC 9207 : réponse d'un autre émetteur (mix-up)
            raise Refus(400, "auth.oidc_retour")
        if not iss and meta.get("authorization_response_iss_parameter_supported") is True:
            raise Refus(400, "auth.oidc_retour")
        if e["essai"] is not None:
            try:
                return None, self._essai_retour(cfg, code, e, ip)
            except Refus as x:
                return None, self._garder(e["essai"], {"ok": False, "key": x.cle, "params": x.params})
        if e.get("reauth"):
            try:
                self._reauth_retour(cfg, code, e, ip)
            except Refus as x:
                self._noter_reauth(e["reauth"]["session"], {"echec": x.cle, "params": x.params})
            return None, "reauth"
        if not cfg["actif"]:
            raise Refus(400, "auth.oidc_inactif")
        exiger(self.garde, "connexions", "oidc")
        m = self._decouverte(cfg)
        if m["issuer"] != e["emetteur"]:                 # réglage changé pendant la connexion
            raise Refus(400, "auth.oidc_retour")
        claims, idt = self._echanger(cfg, m, code, e, avec_jeton=True)
        groupes, presents = _o.groupes_des_claims(claims, cfg)
        qui = _o.nom_utilisateur(claims, cfg) or "?"
        role = role_oidc(groupes, cfg)
        if not role:
            self.audit.ecrire(qui, "oidc", "auth.refus", qui, {"motif": "groupe"}, "echec", ip)
            if _o.depassement_groupes(claims):
                raise Refus(403, "auth.oidc_depassement", nom=self.nom)
            raise Refus(403, "auth.oidc_groupe", nom=self.nom,
                        groupes=", ".join(cfg["groupes_admin"] + cfg["groupes_operateur"] + cfg["groupes_lecture"]))
        self.audit.ecrire(qui, "oidc", "auth.login", qui, {"role": role}, "ok", ip)
        return Identite(qui, role, "oidc", groupes_utiles(groupes, cfg), session=self._garder_fin(idt)), e["suivant"]

    # « Tester la connexion » : vrai aller-retour, résultat gardé 10 min pour son seul demandeur, aucune session ouverte
    def _essai_retour(self, cfg: dict, code: str, e: dict, ip: str) -> str:
        m = self._decouverte(cfg)
        if m["issuer"] != e["emetteur"]:
            raise Refus(400, "auth.oidc_retour")
        claims = self._echanger(cfg, m, code, e)
        groupes, presents = _o.groupes_des_claims(claims, cfg)
        qui = _o.nom_utilisateur(claims, cfg) or "?"
        role = role_oidc(groupes, cfg)
        avert = []
        if not presents:
            avert.append("aucun_claim")
        if _o.depassement_groupes(claims):
            avert.append("depassement")
        if not role:
            avert.append("aucun_role")
        self.audit.ecrire(e["essai"].split(":", 1)[-1], "oidc", "access.oidc_test", qui, {"role": role}, "ok", ip)
        return self._garder(e["essai"], {
            "ok": True, "emetteur": m["issuer"], "utilisateur": qui, "claim_utilisateur": cfg["claim_utilisateur"],
            "groupes": groupes[:200], "claims_groupes": presents, "role": role, "avertissements": avert,
            "claims": _o.claims_masques(claims)})

    def _garder(self, proprio: str, res: dict) -> str:
        rid = secrets.token_urlsafe(18)
        with self._verrou:
            now = time.time()
            for k, v in list(self._essais.items()):
                if v["exp"] < now or v["proprio"] == proprio:
                    self._essais.pop(k, None)
            while len(self._essais) >= 50:
                self._essais.pop(next(iter(self._essais)))
            self._essais[rid] = {"exp": now + 600, "proprio": proprio, "resultat": {**res, "quand": now}}
        return rid

    def oidc_essai_debut(self, base: str, proprio: str, liaison: str, ip: str = "") -> dict:
        return {"url": self.oidc_url(base, "/", essai=proprio, liaison=liaison, ip=ip)}

    def oidc_essai_erreur(self, etat: str, erreur: str, liaison: str = "") -> bool | str:
        """Retour « error=… » (connexion annulée, client inconnu…) d'un test ou d'une ré-authentification : noté pour
        la page ; « reauth » pour une ré-authentification ; False si ce n'est ni l'un ni l'autre."""
        with self._verrou:
            e = self._etats.get(etat or "")
            if not e or (e["essai"] is None and not e.get("reauth")):
                return False
        e = self._prendre_etat(etat, liaison)
        if not e:
            return False
        if e.get("reauth"):
            self._noter_reauth(e["reauth"]["session"], {"echec": "auth.oidc_erreur",
                                                        "params": {"e": code_erreur(erreur)}})
            return "reauth"
        self._garder(e["essai"], {"ok": False, "key": "auth.oidc_erreur", "params": {"e": code_erreur(erreur)}})
        return True

    def oidc_essai_resultat(self, proprio: str) -> dict:
        """Résultat du dernier test de ce demandeur (une seule lecture) ; {"attente": True} tant que le retour n'est
        pas arrivé ; 404 sinon."""
        with self._verrou:
            now = time.time()
            for k, v in list(self._essais.items()):
                if v["proprio"] == proprio and v["exp"] >= now:
                    self._essais.pop(k, None)
                    return v["resultat"]
            attente = any(e["essai"] == proprio and e["exp"] >= now for e in self._etats.values())
        if attente:
            return {"attente": True}
        raise Refus(404, "acces.oidc_essai")

    # Ré-authentification OIDC d'une session ouverte (geste sensible d'une appli, revue konfora 0.1.0 KF-APP-04) :
    # nouvelle connexion exigée chez le fournisseur, même compte, auth_time postérieur à la demande ; preuve gardée
    # 5 min pour CETTE session seulement, consommée par le geste.
    REAUTH_DUREE = 300
    REAUTH_DECALAGE = 120          # horloges du fournisseur et de l'appli, secondes

    def session_cle(self, cookies) -> str | None:
        """Clé stable de la session du cookie (utilisateur, méthode, date d'ouverture) : le cookie est re-signé chaque
        minute, sa valeur change, la session non."""
        p = self._lire_jeton(cookies.get(self.appli.cookie))
        if not p or not p.get("iat"):
            return None
        return hashlib.sha256(f'{p.get("u")}|{p.get("m") or p.get("s")}|{p.get("iat")}|{p.get("n", "")}'.encode()).hexdigest()

    def _noter_reauth(self, session: str, res: dict) -> None:
        with self._verrou:
            now = time.time()
            for k, v in list(self._reauths.items()):
                if v["t"] + self.REAUTH_DUREE < now:
                    self._reauths.pop(k, None)
            while len(self._reauths) >= 1000:
                self._reauths.pop(next(iter(self._reauths)))
            self._reauths[session] = {**res, "t": now}

    def oidc_reauth_debut(self, base: str, ident: Identite, cookies, liaison: str, ip: str = "") -> dict:
        """URL de la ré-authentification d'une session OIDC ouverte (fenêtre à part ; rien n'est ouvert au retour)."""
        cfg = self.oidc_cfg()
        session = self.session_cle(cookies)
        if ident.methode != "oidc" or not session:
            raise Refus(400, "auth.reauth_oidc_inutile")
        if not cfg["actif"] or not cfg["emetteur"]:
            raise Refus(400, "auth.oidc_inactif")
        with self._verrou:
            self._reauths.pop(session, None)
        r = {"utilisateur": ident.utilisateur, "session": session, "debut": time.time()}
        return {"url": self.oidc_url(base, "/", liaison=liaison, ip=ip, reauth=r)}

    def _reauth_retour(self, cfg: dict, code: str, e: dict, ip: str) -> None:
        r = e["reauth"]
        if not cfg["actif"]:
            raise Refus(400, "auth.oidc_inactif")
        exiger(self.garde, "connexions", "oidc")
        m = self._decouverte(cfg)
        if m["issuer"] != e["emetteur"]:
            raise Refus(400, "auth.oidc_retour")
        claims = self._echanger(cfg, m, code, e)
        qui = _o.nom_utilisateur(claims, cfg) or "?"
        if qui != r["utilisateur"]:
            self.audit.ecrire(r["utilisateur"], "oidc", "auth.reauth", qui, {"motif": "autre_compte"}, "echec", ip)
            raise Refus(403, "auth.reauth_oidc_autre")
        quand = claims.get("auth_time")
        if isinstance(quand, bool) or not isinstance(quand, (int, float)) \
                or quand < r["debut"] - self.REAUTH_DECALAGE or quand > time.time() + self.REAUTH_DECALAGE:
            self.audit.ecrire(qui, "oidc", "auth.reauth", qui, {"motif": "auth_time"}, "echec", ip)
            raise Refus(401, "auth.reauth_oidc_ancienne")
        self.audit.ecrire(qui, "oidc", "auth.reauth", qui, None, "ok", ip)
        self._noter_reauth(r["session"], {"ok": True, "utilisateur": qui})

    def oidc_reauth_etat(self, ident: Identite, cookies) -> dict:
        """État de la ré-authentification de cette session (sans la consommer) : {confirme, attente, echec}."""
        session = self.session_cle(cookies)
        with self._verrou:
            v = self._reauths.get(session or "")
            attente = any((e.get("reauth") or {}).get("session") == session and e["exp"] >= time.time()
                          for e in self._etats.values()) if session else False
        if v and v["t"] + self.REAUTH_DUREE >= time.time():
            if v.get("ok") and v.get("utilisateur") == ident.utilisateur:
                return {"confirme": True, "attente": False, "echec": None}
            if v.get("echec"):
                return {"confirme": False, "attente": False, "echec": v["echec"], "params": v.get("params") or {}}
        return {"confirme": False, "attente": attente, "echec": None}

    def oidc_reauth_consommer(self, ident: Identite, cookies) -> bool:
        """Preuve de ré-authentification de cette session (même compte, moins de 5 min), consommée : un geste."""
        session = self.session_cle(cookies)
        if ident.methode != "oidc" or not session:
            return False
        with self._verrou:
            v = self._reauths.pop(session, None)
        return bool(v and v.get("ok") and v.get("utilisateur") == ident.utilisateur
                    and v["t"] + self.REAUTH_DUREE >= time.time())

    # ----------------------------------------------------------------------------------------- ré-authentification
    def reauth(self, ident: Identite, valeur, cookies=None, ip: str = "", mdp_exige: bool = False) -> dict | None:
        """Preuve d'identité redemandée avant un geste sensible (socle § 3.4), pour chaque façon de se connecter :
        jeton d'API refusé (403 auth.humain_requis : une personne exigée) ; OIDC par nouvelle connexion chez le
        fournisseur (preuve à usage unique de CETTE session, `oidc_reauth_consommer`, sinon 401 auth.reauth_oidc) ;
        compte local par mot de passe ou code TOTP ; compte AD par liaison LDAP avec son mot de passe ; passerelle
        refusée (403 auth.reauth_passerelle : elle ne sait pas redonner de preuve) sauf `<APPLI>_REAUTH_PASSERELLE=1` ;
        mode développement (`<APPLI>_SANS_CLE=1`) permis. Essais freinés par adresse et comptés (audit auth.refus).
        -> preuve à donner au moteur root avec le changement (ksocle.confiance), None s'il n'y en a pas : un code TOTP n'en est pas
        une. `mdp_exige` : le code d'un compte local est refusé (401 auth.reauth_mdp)."""
        m = ident.methode
        if m == "jeton":
            raise Refus(403, "auth.humain_requis")
        if m == "dev":
            return
        if m == "passerelle":
            if self.appli.reauth_passerelle:
                return
            raise Refus(403, "auth.reauth_passerelle", nom=self.nom.upper())
        if m == "oidc":
            if self.oidc_reauth_consommer(ident, cookies or {}):
                return None                # attestée par le service seul : ne prouve rien au moteur root
            raise Refus(401, "auth.reauth_oidc")
        if m not in ("local", "ad"):
            raise Refus(403, "auth.humain_requis")
        with self.essai(ip, ident.utilisateur, session=True) as e:
            return self._reauth_secret(ident, valeur, ip, mdp_exige, e)

    def _reauth_secret(self, ident: Identite, valeur, ip: str, mdp_exige: bool, e: Essai) -> dict | None:
        m = ident.methode
        v = valeur if isinstance(valeur, str) and len(valeur) <= 1024 else ""
        if v:
            exiger(self.garde, *(("comptes", ident.utilisateur) if m == "local" else ("connexions", "ad")))
        if v and m == "local":
            r = self.stock.lire("SELECT hash, totp_secret, totp_etat FROM socle_comptes WHERE utilisateur=?",
                                (ident.utilisateur,))
            if r and verifier_mdp(v, r[0]["hash"]):
                return {"utilisateur": ident.utilisateur, "secret": v}
            if r and not mdp_exige and r[0]["totp_etat"] == "on" and self._totp_ok(r[0]["totp_secret"], v, ident.utilisateur):
                return None
        elif v:
            try:
                nom, _ = self.ad_authentifier(self.ad_cfg(), ident.utilisateur, v)
                if nom == ident.utilisateur.lower():
                    return {"utilisateur": ident.utilisateur, "secret": v, "source": "ad"}
            except Refus as x:
                if x.code != 401:
                    raise
        if v:
            self.echec(ip, ident.utilisateur, m, "reauth", essai=e)
        raise Refus(401, "auth.reauth_mdp" if mdp_exige and m == "local" else "auth.reauth")

    def oidc_deconnexion(self, base: str, id_token: str | None = None) -> str:
        """URL de fin de session chez le fournisseur (RP-Initiated Logout 1.0 § 2) : id_token_hint (id_token de la
        session, s'il a été gardé), post_logout_redirect_uri et client_id ; sans fin de session : base + "/"."""
        cfg = self.oidc_cfg()
        if not cfg["actif"] or not cfg["emetteur"]:
            return base + "/"
        try:
            fin = self._decouverte(cfg).get("end_session_endpoint")
        except Refus:
            return base + "/"
        if not isinstance(fin, str) or not re.match(r"^https?://[^\s/]+", fin):
            return base + "/"
        p = {"client_id": cfg["client_id"], "post_logout_redirect_uri": base + "/"}
        if isinstance(id_token, str) and id_token and len(id_token) <= _IDT_MAX:
            p = {"id_token_hint": id_token, **p}
        sep = "&" if "?" in fin else "?"
        return f"{fin}{sep}{urllib.parse.urlencode(p)}"


_REPONSE_MAX = 1 << 20
_ETATS_MAX, _ETATS_IP = 1000, 20
# id_token gardé pour la déconnexion : au-delà de 8 Kio il n'est pas gardé (URL de déconnexion trop longue pour les
# tampons d'en-tête usuels des reverse-proxys, 8 Kio) ; 1000 sessions OIDC au plus, la plus ancienne cède sa place
_IDT_MAX, _FINS_MAX = 8192, 1000
_LIAISON = re.compile(r"^[A-Za-z0-9_-]{32,64}$")
# codes d'erreur du retour (RFC 6749 § 4.1.2.1, OIDC Core § 3.1.2.6) : seuls eux sont montrés, jamais un texte libre
_ERREURS = frozenset({"invalid_request", "unauthorized_client", "access_denied", "unsupported_response_type",
                      "invalid_scope", "server_error", "temporarily_unavailable", "interaction_required",
                      "login_required", "account_selection_required", "consent_required", "invalid_request_uri",
                      "invalid_request_object", "request_not_supported", "request_uri_not_supported",
                      "registration_not_supported"})


def code_erreur(erreur: str) -> str:
    return erreur if erreur in _ERREURS else "erreur inconnue / unknown error"


def nouvelle_liaison() -> str:
    return secrets.token_urlsafe(32)


def liaison_valide(v: str | None) -> bool:
    return bool(v) and bool(_LIAISON.match(v))


def _court(e, n: int = 200) -> str:
    """Motif d'erreur pour l'utilisateur : une ligne, bornée (jamais de corps de réponse ni de jeton)."""
    return re.sub(r"\s+", " ", str(e))[:n]


def _https_ou_local(url: str) -> bool:
    """https, ou http vers la machine elle-même seulement (essais) : un secret de client ne passe jamais en clair."""
    if url.startswith("https://"):
        return True
    hote = urllib.parse.urlsplit(url).hostname or ""
    return url.startswith("http://") and hote in ("localhost", "127.0.0.1", "::1")
