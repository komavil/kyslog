# SPDX-License-Identifier: AGPL-3.0-or-later
"""Socle commun d'administration des applis locales (docs/socle-administration-applis.md) : accès (comptes locaux
+ TOTP facultatif, OIDC standard — Keycloak, Entra ID, Pocket ID… —, Active Directory, jetons d'API, passerelle
SSO), assistant de premier démarrage, journal d'audit chaîné, configuration (export / import / révisions), alertes e-mail, système, mises à jour, À propos.

Profil « local » de ksocle (applis web en conteneur : kyslog, kisk, automation). Né dans kyslog 1.5, repris tel quel
par kisk et automation, déplacé dans ksocle 0.1.0 : le paquet `ksocle.admin` (Python) et `ksocle/web/socle/`
(interface) ne contiennent rien de propre à une appli. Mode d'emploi : docs/admin.md de ksocle.

    from ksocle.admin import Appli, Socle
    appli = Appli.depuis_env("kyslog", VERSION, base=DONNEES / "kyslog.sqlite")
    socle = Socle(appli)
    socle.installer(app)                 # middleware (CSRF, session, rôles, langue, en-têtes) + routes /api/v1/*
    socle.config.section("settings", lire, ecrire, schema)   # réglages propres à l'appli

Sauvegarde de l'application (.kbak, socle/sauvegarde.py) : `restauration_au_demarrage(<données>, exclure, extras)`
avant d'ouvrir les bases, puis `socle.sauvegarde.exclure / extras / elaguer / options_schema / decrire` et
`socle.sauvegarde.boucle()` dans le lifespan.

Page Sécurité (CVE des paquets embarqués, durcissement ; socle/securite.py) : `Appli.sbom`, `Appli.vex`,
`socle.securite.durcissement = f`, et `socle.securite.boucle()` dans le lifespan.

Coupure automatique de l'interface d'administration sur CVE des modules de connexion (socle/coupure.py,
ksocle/coupure.py) : `Appli.coupure_ports / coupure_unites / coupure_racine / coupure_garder`,
`socle.coupure.modules_en_plus`, et `socle.coupure.boucle()` dans le lifespan ; console : `<appli>-ctl coupure …`.

Menu d'aide de la barre du haut (ksocle.aide) : `Appli.aide_base` (<APPLI>_AIDE_BASE), `Appli.aide` (surcharges par
entrée, None = masquée ; <APPLI>_AIDE_MASQUER), adresses dans `socle.aide` et sous la clé `aide` de
GET /api/v1/auth/methods et GET /api/v1/about.

Assistant de configuration (bouton « Setup » après le premier login, ksocle.assistant) : `socle.assistant` porte par
défaut les étapes Accès et TOTP, Sauvegarde de l'appli, Alertes e-mail, Mises à jour ; l'appli les remplace par
`socle.etapes_assistant([...])` (réseau, heure, DNS, syslog, étapes propres). API : GET / PUT /api/v1/setup/progress.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..aide import liens_aide_langues, masquer
from .. import demarrage
from ..assistant import Assistant, Etape
from ..corps import CORPS_MAX
from . import reprise as _reprise
from . import scelles
from .acces import ROLES, TOTP_A_FAIRE, Acces, Identite
from .oidc import FOURNISSEURS
from .alertes import Alertes
from .audit import Audit
from .config import Config
from .coupure import CoupureAdmin
from .journaux import Journaux
from .maj import Maj
from .messages import Refus
from .sauvegarde import Sauvegarde, restauration_au_demarrage
from .scelles import assainir_au_demarrage
from .securite import Securite
from .stockage import Stockage

# pages d'administration ; « logs » (serveur syslog distant, paquet de support) ne vient que si l'appli la demande
PAGES = ("access", "setup", "system", "updates", "security", "config", "appbackup", "alerts", "logs", "audit", "about", "ports")
PAGES_DEFAUT = tuple(p for p in PAGES if p != "logs")
PAGES_OBLIGATOIRES = ("access",)

__all__ = ["Appli", "Socle", "Refus", "Identite", "ROLES", "restauration_au_demarrage", "assainir_au_demarrage"]


@dataclass
class Appli:
    nom: str                       # nom court, minuscules (« kyslog ») : préfixe des cookies, en-têtes, jetons
    version: str
    donnees: Path                  # dossier des données (secrets/ y est créé, 0700)
    base: Path                     # base SQLite des tables du socle (celle de l'appli convient)
    hote: str = ""                 # <APPLI>_ADRESSE_ANNONCEE : nom affiché, libellé du QR code
    cle_passerelle: str = ""       # <APPLI>_CLE_PASSERELLE : en-tête secret X-<Appli>-Cle d'un reverse-proxy SSO
    sans_cle: bool = False         # <APPLI>_SANS_CLE=1 : développement local seulement (tout le monde admin)
    reauth_passerelle: bool = False  # <APPLI>_REAUTH_PASSERELLE=1 : geste sensible permis à la passerelle sans
    #                                  nouvelle preuve d'identité (elle ne sait pas en redonner) ; défaut : refusé
    admin_user: str = ""           # <APPLI>_ADMIN_USER (défaut <appli>-admin)
    admin_password_file: str = ""  # <APPLI>_ADMIN_PASSWORD_FILE (secret Docker) ; vide = code de premier accès
    admin_totp: bool = False       # <APPLI>_ADMIN_TOTP : QR code à la première connexion du compte du fichier
    depot_maj: str = ""            # <APPLI>_DEPOT_MAJ : <propriétaire>/<dépôt> GitHub des releases
    langue_defaut: str = "en"      # langue des réponses quand le navigateur n'en donne aucune
    acces: tuple[str, ...] | None = None   # fonctions d'accès proposées (acces.FONCTIONS) ; None = toutes
    sbom: str = ""                 # <APPLI>_SBOM : SBOM CycloneDX JSON livré avec l'appli (page Sécurité)
    vex: str = ""                  # <APPLI>_VEX : fichier(s) VEX CycloneDX / OpenVEX, séparés par « : »
    aide_base: str = ""            # <APPLI>_AIDE_BASE : site des pages d'aide (défaut ksocle.aide.BASE_DEFAUT), https
    aide: dict | None = None       # surcharges du menu d'aide par entrée (ksocle.aide) ; None / "" = entrée masquée
                                   # (<APPLI>_AIDE_MASQUER=kb,prerequis)
    # coupure automatique sur CVE des modules de connexion (ksocle.coupure, socle.coupure) :
    coupure_ports: tuple[int, ...] = ()    # <APPLI>_COUPURE_PORTS=8443 : ports TCP où l'interface ÉCOUTE (après
    #                                        une redirection 443 -> 8443 : 8443 ; le port d'origine est aussi rejeté)
    coupure_adresses: tuple[str, ...] = ()  # <APPLI>_COUPURE_ADRESSES : IP de l'interface (vide = toutes)
    coupure_unites: tuple[str, ...] = ()   # <APPLI>_COUPURE_UNITES : unités systemd arrêtées pendant la coupure
    coupure_racine: str = ""               # <APPLI>_COUPURE_RACINE : dossier root 0700 hors des données (exigé par
    #                                        root ; défaut <données>/securite = conteneur, coupure applicative seule)
    appliance: bool = False                # <APPLI>_APPLIANCE=1 : code de premier accès affiché sur la console de la
    #                                        machine (pas de « docker logs » à proposer)
    # profil et reprise (docs/admin.md, « Appli qui a déjà son administration ») :
    pages: tuple[str, ...] | None = None   # pages du socle (PAGES) ; une page absente n'a ni route ni entrée de menu :
    #                                        l'appli garde la sienne, ou n'en a pas. None = toutes sauf « logs »
    compte_unique: bool = False            # profil léger : un seul compte, l'administrateur
    etapes_installation: tuple[str, ...] = ()      # étapes propres de l'assistant de premier démarrage (« machine »)
    jetons_anciens: dict | None = None     # préfixes d'avant encore acceptés : {"kst": "entier", "ks": "id_secret"}
    jeton_vu_pas: int = 60                 # secondes entre deux écritures de « dernière utilisation » d'un jeton
    genres: dict | None = None             # accès propres scellés avec ceux du socle : {nom: (lire, remettre)}
    confirmer_acces: bool = True           # preuve d'identité redemandée aussi pour ce qui ouvre un accès : OIDC, AD,
    #                                        compte créé ou promu, double authentification réinitialisée, jeton admin
    corps_max: int = CORPS_MAX             # taille maximale du corps d'une requête (413), routes de Socle.envois à part
    hsts: bool = False                     # <APPLI>_HSTS=1 : HTTPS seul, retenu un an par le navigateur ; seulement avec un
    #                                        certificat reconnu par tous les postes (autosigné : plus d'accès possible)
    confiance: bool = False                # le moteur root confirme ses actions avec les comptes de l'appli : un changement
    #                                        d'administrateur lui est prouvé par un mot de passe (ksocle.confiance)
    confiance_ad: bool = False             # ce moteur accepte aussi une session Active Directory, dont il vérifie lui-même le
    #                                        mot de passe : le réglage AD est approuvé comme un administrateur
    reglages_scelles: tuple[str, ...] = ()  # clés de socle_reglages scellées aussi (« alertes », « syslog ») : l'appli
    #                                        les gardait dans sa configuration signée
    reprise: Callable[[], dict | None] | None = None       # ancienne administration de l'appli (reprise.py)
    reprise_copie: Callable[[dict], dict] | None = None    # copie scellée d'avant -> même dict que reprise
    alias_1x: bool | None = None           # anciens chemins /api/acces/*, /api/moi, /api/a-propos, /api/maj ; None = servis
    #                                        sauf pour une appli qui avait sa propre administration (`reprise`)
    coupure_garder: tuple[str, ...] = ()   # préfixes des canaux machine non coupés (« /api/v1/ha/ »)

    def sert_alias_1x(self) -> bool:
        """Lu à l'usage : une appli pose souvent `reprise` après avoir créé l'Appli."""
        return self.reprise is None if self.alias_1x is None else self.alias_1x

    def __post_init__(self):
        inconnues = sorted(set(self.pages or ()) - set(PAGES))
        if inconnues:
            raise ValueError(f"pages d'administration inconnues : {', '.join(inconnues)} (connues : {', '.join(PAGES)})")

    @property
    def pages_offertes(self) -> tuple[str, ...]:
        voulu = set(PAGES_DEFAUT if self.pages is None else self.pages) | set(PAGES_OBLIGATOIRES)
        return tuple(p for p in PAGES if p in voulu)

    def page(self, nom: str) -> bool:
        return nom in self.pages_offertes

    @property
    def cookie(self) -> str:
        return f"{self.nom}_session"

    @property
    def ou_code(self) -> str:
        return "console" if self.appliance else f"docker logs {self.nom}"

    @classmethod
    def depuis_env(cls, nom: str, version: str, base: Path | None = None) -> "Appli":
        demarrage.surveiller()                           # erreur qui empêche de démarrer : déclarée au système
        e = lambda k, d="": os.environ.get(f"{nom.upper()}_{k}", d)  # noqa: E731
        donnees = Path(e("DONNEES", "/data"))
        hote = e("ADRESSE_ANNONCEE")
        return cls(nom=nom, version=version, donnees=donnees, base=base or donnees / f"{nom}.sqlite",
                   hote=hote.split("://", 1)[-1].split("/", 1)[0] if hote else "",
                   cle_passerelle=e("CLE_PASSERELLE").strip(), sans_cle=e("SANS_CLE") == "1",
                   hsts=e("HSTS").lower() in ("1", "true", "yes", "oui"),
                   reauth_passerelle=e("REAUTH_PASSERELLE").lower() in ("1", "true", "yes", "oui"),
                   admin_user=e("ADMIN_USER") or f"{nom}-admin", admin_password_file=e("ADMIN_PASSWORD_FILE"),
                   admin_totp=e("ADMIN_TOTP").lower() in ("1", "true", "yes", "oui"),
                   depot_maj=e("DEPOT_MAJ", ""), sbom=e("SBOM"), vex=e("VEX"), aide_base=e("AIDE_BASE").strip(),
                   aide=masquer(e("AIDE_MASQUER")) or None,
                   coupure_ports=tuple(int(x) for x in e("COUPURE_PORTS").split(",") if x.strip().isdigit()),
                   coupure_unites=tuple(x for x in e("COUPURE_UNITES").split(",") if x.strip()),
                   coupure_racine=e("COUPURE_RACINE").strip(), appliance=e("APPLIANCE") == "1",
                   coupure_adresses=tuple(x.strip() for x in e("COUPURE_ADRESSES").split(",") if x.strip()),
                   coupure_garder=tuple(x.strip() for x in e("COUPURE_GARDER").split(",") if x.strip()), langue_defaut=e("LANGUE", "en") if e("LANGUE", "en") in ("fr", "en") else "en")


class Socle:
    def __init__(self, appli: Appli, titres_alertes: dict | None = None):
        try:
            self._construire(appli, titres_alertes)
        except Exception as e:
            demarrage.declarer(e)                        # construit pendant le « lifespan » : uvicorn rattrape l'exception
            raise

    def _construire(self, appli: Appli, titres_alertes: dict | None) -> None:
        self.appli = appli
        # menu d'aide (Site web, Prérequis, Documentation, Base de connaissances) : adresses validées au démarrage
        # (ErreurAide sinon), exposées sous « aide » par /api/v1/auth/methods et /api/v1/about
        self.aide = liens_aide_langues(appli.nom, appli.aide_base, appli.aide)
        self.stock = Stockage(appli.base)
        self.migration = self.stock.migrer_v1()
        # administration d'avant `ksocle.admin` : une fois, avant que les accès soient comparés à leur copie
        self.audit = Audit(self.stock)
        try:
            self.reprise = _reprise.executer(self.stock, Path(appli.donnees) / "secrets", appli.reprise, appli.version)
        except _reprise.RepriseErreur as e:
            # première reprise : la version n'est pas prête, l'ancienne revient. Machine déjà passée au socle (sa copie
            # scellée, hors du disque de données, le dit) : ancien stockage abîmé après coup, l'administration s'ouvre avec
            # les accès de la copie
            if not scelles.deja_repris(appli.nom):
                raise
            self.reprise = None
            _reprise.abandonner(self.stock, e)
            self.audit.ecrire("systeme", "systeme", "admin.reprise", appli.version, {"message": str(e)[:300]}, "echec")
        self.garde = scelles.creer(appli, self.stock, self.audit)      # accès scellés de l'appliance ; None ailleurs
        self.acces = Acces(appli, self.stock, self.audit, self.garde)
        if self.garde is not None:
            try:
                self.garde.demarrer()
            except scelles.sceau.SceauErreur as e:
                scelles.log.error("%s", e)        # connexions refusées, essai repris à chaque requête
        self.maj = Maj(appli.version, appli.depot_maj, appli.nom, self.stock)
        self.alertes = Alertes(appli.nom, self.stock, self.acces, self.audit, titres_alertes)
        self.config = Config(appli.nom, appli.version, self.stock, self.audit, self.acces)
        self.sauvegarde = Sauvegarde(appli, self.stock, self.acces, self.audit, self.alertes) \
            if appli.page("appbackup") else None                 # l'appli garde sa propre sauvegarde
        self.journaux = Journaux(appli, self.stock, self.audit)
        self.securite = Securite(appli, self.stock, self.audit, self.alertes, self.maj)
        self.coupure = CoupureAdmin(appli, self.stock, self.audit, self.alertes, self.securite)
        self.demarre = None
        self.regles: list[tuple[tuple[str, ...] | None, str, str]] = []
        self.publiques: set[str] = set()
        # routes qui reçoivent un fichier, « {nom} » admis : {chemin: octets, ou None si la route compte elle-même ce qu'elle écrit}
        self.envois: dict[str, int | None] = dict.fromkeys(
            ("/api/v1/security/import", "/api/v1/appbackup/restore/upload", "/api/v1/setup/restore/upload"))
        # gestes réservés à une personne (jeton d'API refusé, 403 auth.humain_requis) : ceux de l'appli en plus de
        # HUMAINS_SOCLE, mêmes triplets (méthodes ou None, préfixe, exact)
        self.humains: list[tuple[tuple[str, ...] | None, str, bool]] = []
        # routes de l'appli sous un préfixe de HUMAINS_SOCLE qu'un jeton d'API appelait déjà (mêmes triplets)
        self.jetons_permis: list[tuple[tuple[str, ...] | None, str, bool]] = []
        self.alias_1x: set[str] = set()     # chemins 1.x propres à l'appli (en-tête Deprecation)
        self.methodes_supplement = None      # () -> dict : clés de l'appli ajoutées à /api/v1/auth/methods (publiques)
        self.ports = None             # () -> dict : données de la page Ports (facultatif)
        etapes = ("acces",) + (("oidc",) if self.acces.propose("oidc") else ()) + tuple(
            e for e, p in (("sauvegarde", "appbackup"), ("alertes", "alerts"), ("maj", "updates")) if appli.page(p))
        self.assistant = Assistant(Assistant.communes(
            *etapes,
            routes={"acces": "#/access", "oidc": "#/access?onglet=oidc", "sauvegarde": "#/appbackup",
                    "alertes": "#/alerts", "maj": "#/updates"},
            verifier={"acces": self._acces_regle, "oidc": lambda: bool(self.acces.methodes()["oidc"]),
                      "sauvegarde": lambda: bool(self.sauvegarde and self.sauvegarde.cfg()["planif"]["actif"]),
                      "alertes": lambda: bool(self.alertes.cfg().get("actif"))}), ReglageEtat(self.stock))
        self._sections_communes()

    def etapes_assistant(self, etapes: list[Etape]) -> Assistant:
        """Remplace les étapes de l'assistant de configuration (progression gardée pour les étapes de même id)."""
        for e in etapes:
            if e.id == "acces" and e.verifier is None:
                e.verifier = self._acces_regle
        self.assistant = Assistant(etapes, self.assistant.stockage)
        return self.assistant

    def _acces_regle(self) -> bool:
        """Un administrateur local, et aucun dont la double authentification reste à enregistrer ou à choisir : compte venu de l'OVF ou
        d'une restauration compris, qui ne passe pas par l'assistant de premier démarrage."""
        etats = [r["totp_etat"] for r in self.stock.lire("SELECT totp_etat FROM socle_comptes WHERE role='admin' AND hash!='desactive'")]
        return bool(etats) and not set(etats) & set(TOTP_A_FAIRE)

    def premier_demarrage_fini(self, acces_vu: bool = True) -> None:
        """Ce que l'assistant de premier démarrage a déjà demandé compte dans l'assistant de configuration : le compte, et
        la connexion centralisée passée (`acces_vu`), qui reste rouvrable."""
        faits = {e["id"]: e for e in self.assistant.etat()["etapes"]}
        for id_, statut, vu in (("acces", "fait", True), ("oidc", "ecarte", acces_vu)):
            e = faits.get(id_)
            if e and vu and not e["fait"] and (statut == "fait" or e["facultative"]):
                self.assistant.marquer(id_, statut)

    def _sections_communes(self) -> None:
        a = self.acces
        cles_oidc = ("actif", "fournisseur", "nom_affiche", "emetteur", "client_id", "type_client", "auth_client",
                     "portees", "claim_groupes", "claim_utilisateur", "groupes_admin", "groupes_operateur",
                     "groupes_lecture", "libelles", "url_publique", "ca_pem")
        cles_ad = ("actif", "serveurs", "starttls", "verifier_tls", "ca_pem", "base_dn", "compte_liaison",
                   "attribut_utilisateur", "groupes_admin", "groupes_operateur", "groupes_lecture")

        def lire_acces():
            o, d = a.oidc_cfg(), a.ad_cfg()
            return {"oidc": {k: o[k] for k in cles_oidc}, "ad": {k: d[k] for k in cles_ad}}

        def ecrire_acces(v):
            # secrets importés écrits avant (Config.appliquer) : l'activation trouve le secret du client / de liaison
            a.poser_oidc({k: x for k, x in (v.get("oidc") or {}).items() if k in cles_oidc})
            a.poser_ad({k: x for k, x in (v.get("ad") or {}).items() if k in cles_ad})

        groupes = {"type": "liste", "element": "texte"}
        self.config.section("access", lire_acces, ecrire_acces, {
            "oidc": {"actif": "booléen", "fournisseur": "|".join(FOURNISSEURS), "nom_affiche": "texte",
                     "emetteur": "url", "client_id": "texte", "type_client": "confidentiel|public",
                     "auth_client": "auto|client_secret_basic|client_secret_post", "portees": "texte",
                     "claim_groupes": "texte", "claim_utilisateur": "texte", "groupes_admin": groupes,
                     "groupes_operateur": groupes, "groupes_lecture": groupes,
                     "libelles": {"type": "objet", "element": "texte"}, "url_publique": "url", "ca_pem": "PEM"},
            "ad": {"actif": "booléen", "serveurs": {"type": "liste", "element": "ldaps://hôte:636"},
                   "starttls": "booléen", "verifier_tls": "booléen", "ca_pem": "PEM", "base_dn": "texte",
                   "compte_liaison": "texte", "attribut_utilisateur": "sAMAccountName|userPrincipalName|uid|mail",
                   "groupes_admin": groupes, "groupes_operateur": groupes, "groupes_lecture": groupes}},
            ("oidc-client-secret", "ad-liaison"))
        self.config.section("alerts", lambda: {k: v for k, v in self.alertes.cfg().items()},
                            lambda v: self.alertes.poser(v), {
                                "actif": "booléen", "fournisseur": "relais|gmail|microsoft365|outlook",
                                "serveur": "hôte", "port": "1-65535", "securite": "starttls|tls|aucune",
                                "auth": "aucune|login|xoauth2", "utilisateur": "texte", "expediteur": "e-mail",
                                "destinataires": {"type": "liste", "element": "e-mail"}, "langue": "fr|en",
                                "verifier_tls": "booléen", "oauth_tenant": "texte", "oauth_client_id": "texte",
                                "rapport": {"actif": "booléen", "frequence": "jour|semaine", "heure": "HH:MM"}},
                            ("smtp-password", "oauth-refresh-token"))
        self.config.section("updates", self.maj.source, self.maj.poser_source,
                            {"type": "github|gitlab|http|aucune", "depot": "propriétaire/dépôt", "url": "url",
                             "projet": "groupe/projet"})
        self.config.section("security", *self.securite.section_config())
        if self.appli.page("logs"):
            self.config.section("syslog", self.journaux.cfg, self.journaux.poser,
                                {"enabled": "booléen", "host": "hôte", "port": "1-65535", "protocol": "udp|tcp|tls",
                                 "ca_pem": "PEM"})

    def role_requis(self, methode: str, chemin: str) -> str:
        """Rôle minimum d'une route /api/ : règles de l'appli puis du socle, première qui correspond ; défaut :
        lecture pour GET/HEAD, administrateur pour une écriture."""
        for meths, prefixe, role in self.regles + REGLES_SOCLE:
            # « /api/v1/me » ne couvre pas « /api/v1/messages » ; « /x/ » ne couvre que ce qui est sous /x
            if (meths is None or methode in meths) and (chemin == prefixe or chemin.startswith(prefixe.rstrip("/") + "/")):
                return role
        return "reader" if methode in ("GET", "HEAD") else "admin"

    def humain_requis(self, methode: str, chemin: str) -> bool:
        """Route réservée à une personne : un jeton d'API (Authorization: Bearer) y est refusé (403
        auth.humain_requis) — comptes, rôles, jetons, OIDC / AD, sauvegarde de l'application, import et export avec
        secrets de la configuration, réglages de sécurité, source et lancement des mises à jour, réglages des
        alertes. Sans cela un jeton administrateur se fabriquait un compte local ou emportait une sauvegarde .kbak
        avec les secrets (revue kuvago 0.1.0, KV-ATK-01 / KV-ATK-06)."""
        nu = chemin.rstrip("/") or "/"

        def dans(regles) -> bool:
            return any((meths is None or methode in meths) and
                       ((nu == prefixe.rstrip("/")) if exact else (chemin.startswith(prefixe) or nu == prefixe.rstrip("/")))
                       for meths, prefixe, exact in regles)
        return dans(self.humains) or (dans(HUMAINS_SOCLE) and not dans(self.jetons_permis))

    def installer(self, app) -> None:
        from .routes import installer
        installer(app, self)


class ReglageEtat:
    """Progression de l'assistant de configuration dans la table socle_reglages (clé « assistant »)."""

    def __init__(self, stock: Stockage, cle: str = "assistant"):
        self.stock, self.cle = stock, cle

    def lire(self) -> dict:
        v = self.stock.reglage(self.cle, {})
        return v if isinstance(v, dict) else {}

    def ecrire(self, v: dict) -> None:
        self.stock.poser(self.cle, v)


ECR = ("POST", "PUT", "PATCH", "DELETE")
REGLES_SOCLE: list[tuple[tuple[str, ...] | None, str, str]] = [
    (None, "/api/v1/setup/progress", "admin"),
    (None, "/api/v1/me", "reader"), (None, "/api/moi", "reader"),
    (None, "/api/v1/auth/reauth/oidc", "reader"),
    (ECR, "/api/v1/updates/check", "operator"), (ECR, "/api/maj/verifier", "operator"),
    (("GET", "HEAD"), "/api/v1/updates/service", "operator"),
    (ECR, "/api/v1/alerts/problems", "operator"),
    (None, "/api/v1/access", "admin"), (None, "/api/acces/", "admin"),
    (None, "/api/v1/config", "admin"), (None, "/api/v1/alerts", "admin"), (None, "/api/v1/logs", "admin"),
    (("GET",), "/api/v1/appbackup/status", "reader"), (None, "/api/v1/appbackup", "admin"),
    (ECR, "/api/v1/security/check", "operator"), (ECR, "/api/v1/security/cutoff/check", "operator"), (("GET", "HEAD"), "/api/v1/security", "operator"),
    (None, "/api/v1/security", "admin"),
]
# Gestes réservés à une personne (Socle.humain_requis) : (méthodes ou None = toutes, préfixe, exact). Lecture comprise
# pour l'accès et la sauvegarde (liste des comptes, des jetons, téléchargement d'un .kbak) ; écriture seulement
# ailleurs (export avec secrets, réglages). L'acquittement d'un problème d'alerte et la vérification des mises à jour
# restent permis aux jetons.
HUMAINS_SOCLE: list[tuple[tuple[str, ...] | None, str, bool]] = [
    (None, "/api/v1/access", False), (None, "/api/acces/", False),
    (None, "/api/v1/appbackup", False), (None, "/api/v1/setup", False),
    (ECR, "/api/v1/me", False), (ECR, "/api/moi", False),
    (ECR, "/api/v1/config/export", False), (ECR, "/api/v1/config/preview", False),
    (ECR, "/api/v1/config/apply", False), (ECR, "/api/v1/config/revisions", False),
    (ECR, "/api/v1/updates/source", False), (ECR, "/api/v1/updates/apply", False),
    (ECR, "/api/v1/security/settings", False), (ECR, "/api/v1/security/import", False),
    (ECR, "/api/v1/security/cutoff", True),
    (ECR, "/api/v1/logs", False), (("GET", "HEAD"), "/api/v1/logs/bundle", False),
    (ECR, "/api/v1/alerts", True), (ECR, "/api/v1/alerts/secret", False), (ECR, "/api/v1/alerts/oauth", False),
]
