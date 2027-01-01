# SPDX-License-Identifier: AGPL-3.0-or-later
"""<appli>-ctl : commandes de secours lancées dans le conteneur (socle appliances § 3.2, socle applis § 2.2).

    docker exec <appli> <appli>-ctl enroll-code [--new]   affiche (ou renouvelle) le code de premier accès
    docker exec <appli> <appli>-ctl reset-admin           efface les comptes administrateurs locaux, ferme les
                                                          sessions, écrit un nouveau code de premier accès
    docker exec <appli> <appli>-ctl version
    <appli>-ctl coupure etat                              état de la coupure automatique (JSON, console du socle)
    <appli>-ctl coupure appliquer                         règle nftables / unités selon l'état (root, systemd)
    <appli>-ctl coupure retablir --qui "console (x)"      remise en service (console de la machine seulement)
    docker exec -it <appli> <appli>-ctl coupure question  état puis question « remettre en service ? (o/N) »
"""
from __future__ import annotations

import os
import re
import sys

from .messages import texte


SANS_ENROLEMENT = 3              # enroll-code : un administrateur existe déjà (pas une panne)
SANS_DESTINATION = 69            # config-destination : aucune destination distante réglée
REPONSE = "ksocle-reponse "     # dernière ligne de la sortie d'erreur, lue par ksocle.appliance.moteur.reponse
REGLAGES_ILLISIBLES = 65         # config-destination : réglages de l'appli illisibles (pas une destination injoignable)
TRANSFERTS = {"envoyer": 1, "lister": 0, "recuperer": 2, "supprimer": 1}
TAILLE_CONFIG = 32 << 20         # une configuration exportée ; très au-delà : refusée


def attendu(code: int) -> int:
    """Code d'une réponse normale (pas une panne). Demandé par le moteur root (KSOCLE_REPONSE=1) : écrit sur la sortie d'erreur et 0
    rendu, sinon systemd noterait l'unité éphémère en échec au journal. Ailleurs (console, Docker) : le code lui-même."""
    if os.environ.get("KSOCLE_REPONSE") != "1":
        return code
    print(f"{REPONSE}{code}", file=sys.stderr)
    return 0


def secours(nom: str, module: str, base: str = "socle.sqlite", donnees: str = "", argv: list[str] | None = None,
            version: str = "", ouvrir=None) -> int:
    """`python -m app.ctl …` sans charger l'appli : ni ses bases, ni ses migrations, ni une restauration en attente. Ces commandes sont
    lancées avec un délai court, parfois avant le service ; importer l'appli y ferait commencer une migration, tuée en route.
    `module` : app/main.py, d'où la version est lue (ou `version`) ; `base` : base du socle dans le dossier de données ; `ouvrir` : destination de
    l'appli qui a sa propre sauvegarde (config_destination)."""
    from pathlib import Path

    from . import Appli

    argv = list(sys.argv[1:] if argv is None else argv)
    os.environ.pop("INVOCATION_ID", None)       # l'échec d'une commande n'est pas une erreur de démarrage (ksocle.demarrage)
    dossier = Path(donnees or os.environ.get(f"{nom.upper()}_DONNEES") or "/data")
    os.environ[f"{nom.upper()}_DONNEES"] = str(dossier)
    v = None if version else re.search(r'^VERSION = "([^"]+)"', Path(module).read_text(encoding="utf-8"), re.M)
    if argv[:1] == ["config-destination"]:
        try:
            (dossier / base).stat()                  # is_file() : « absent » ou une exception selon la version de Python
        except (FileNotFoundError, NotADirectoryError):
            return attendu(SANS_DESTINATION)
        except OSError as e:
            return reglages_illisibles(e)
    if argv[:1] in (["enroll-code"], ["reset-admin"], ["acces-lire"], ["coupure-suite"]) and not (dossier / base).is_file():
        # jamais créée ici : c'est au service de le faire, avec ses propres réglages
        print(f"{nom} n'a pas encore démarré : aucune base dans {dossier} / {nom} has not started yet: no database in {dossier}",
              file=sys.stderr)
        return attendu(1)
    appli = Appli.depuis_env(nom, version or (v[1] if v else "?"), base=dossier / base)
    appli.confirmer_acces = True
    return main(appli, argv, ouvrir)


def main(appli, argv: list[str] | None = None, ouvrir=None) -> int:
    from .acces import Acces
    from .audit import Audit
    from .stockage import Stockage

    a = list(sys.argv[1:] if argv is None else argv)
    cmd = a[0] if a else ""
    if cmd == "version":
        print(f"{appli.nom} {appli.version}")
        return 0
    if cmd == "coupure":
        return coupure(appli, a[1:])
    if cmd == "config-destination":
        return config_destination(appli, a[1:], ouvrir)
    if cmd == "coupure-suite":
        return coupure_suite(appli)
    if cmd == "reglages-effacer":
        return reglages_effacer(appli, a[1:])
    if cmd not in ("enroll-code", "reset-admin", "acces-lire"):
        print(__doc__.replace("<appli>", appli.nom))
        return 2
    stock = Stockage(appli.base)
    stock.migrer_v1()
    from .reprise import RepriseErreur, abandonner, executer
    try:
        executer(stock, appli.donnees / "secrets", getattr(appli, "reprise", None), appli.version)
    except RepriseErreur as e:
        if cmd != "reset-admin":
            print(e, file=sys.stderr)
            return 1
        abandonner(stock, e)            # dernier recours de la console : ancien stockage illisible, administration neuve
    acces = Acces(appli, stock, Audit(stock))
    if cmd == "acces-lire":                 # moteur root de l'appliance (scelles.imprimer)
        from .scelles import imprimer
        imprimer(acces)
        return 0
    if cmd == "enroll-code":
        if not acces.besoin_enrolement():
            print(f"{texte('enrol.deja_fait', 'fr')} / {texte('enrol.deja_fait', 'en')}", file=sys.stderr)
            return attendu(SANS_ENROLEMENT)
        code = acces.code_enrolement(nouveau="--new" in a)
        print(f"Code de premier accès / First access code : {code}")
        return 0
    code = acces.reset_admin()
    print(texte("console.reset", "fr", code=code))
    print(texte("console.reset", "en", code=code))
    return 0


def reglages_effacer(appli, tables: list[str]) -> int:
    """Réinitialisation des réglages de l'appliance : tables du socle (comptes, jetons, réglages, alertes) vidées, journal d'audit
    gardé, puis les tables de réglages déclarées par l'appli (« fichier.sqlite:table »). Service arrêté ; une table ou un
    fichier absent n'est pas une erreur. Les données de l'appli et la clé du coffre (`secrets/`) restent."""
    import sqlite3
    from pathlib import Path
    vises: dict = {Path(appli.base): []}
    for x in tables:
        f, _, t = x.partition(":")
        if not t or Path(f).name != f:
            print(f"« fichier.sqlite:table » attendu : {x[:80]}", file=sys.stderr)
            return 2
        vises.setdefault(Path(appli.donnees) / f, []).append(t)
    for f, voulues in vises.items():
        if not f.is_file():
            continue
        try:
            c = sqlite3.connect(f, timeout=30, isolation_level=None)
            try:
                presentes = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]
                c.execute("BEGIN IMMEDIATE")
                for t in presentes:
                    if t in voulues or (f == Path(appli.base) and t.startswith("socle_") and t != "socle_audit"):
                        c.execute('DELETE FROM "' + t.replace('"', '""') + '"')
                c.execute("COMMIT")
            finally:
                c.close()
        except sqlite3.Error as e:
            print(f"{f.name} : {e}", file=sys.stderr)
            return 1
    return 0


def reglages_illisibles(e: Exception) -> int:
    """Code de config-destination quand les réglages ne se lisent pas. Base occupée, ou réseau : passager, 1 comme une destination
    injoignable (REGLAGES_ILLISIBLES permet au socle d'effacer sans sauvegarde)."""
    import sqlite3
    occupee = isinstance(e, sqlite3.Error) and ((getattr(e, "sqlite_errorcode", None) or 0) & 0xFF) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
    if occupee or isinstance(e, (ConnectionError, TimeoutError)):
        print(f"destination de sauvegarde : {type(e).__name__} {e}"[:300], file=sys.stderr)
        return 1
    print(f"réglages de l'application illisibles : {type(e).__name__} {e}"[:300], file=sys.stderr)
    return REGLAGES_ILLISIBLES


def config_destination(appli, a: list[str], ouvrir=None) -> int:
    """Configurations signées de l'appliance sur la destination de la sauvegarde (crochet SOCLE_CONFIG_DESTINATION) : lancée
    sous le compte du service, qui détient les réglages et le mot de passe de la destination. Contenu par les entrées et
    sorties standard, déjà chiffré par la machine : `envoyer NOM` (entrée), `recuperer NOM TAILLE_MAX` (sortie), `lister`,
    `supprimer NOM`. Destination locale : la copie resterait sur la machine, SANS_DESTINATION.
    Réglages de l'appli illisibles : REGLAGES_ILLISIBLES ; toute autre panne : 1.
    `ouvrir()`, qui ne se connecte pas : destination (envoyer, lister, recuperer, supprimer) d'une appli qui a sa propre sauvegarde, None si aucune
    n'est réglée."""
    import sqlite3
    import tempfile
    from pathlib import Path

    from ..appbackup import ErreurSauvegarde
    from .messages import Refus

    if not a or TRANSFERTS.get(a[0]) != len(a) - 1:
        print("config-destination envoyer NOM | lister | recuperer NOM TAILLE_MAX | supprimer NOM", file=sys.stderr)
        return 2
    try:
        try:
            o = (ouvrir or (lambda: _destination_reglee(appli)))()
        except (OSError, sqlite3.Error, ValueError) as e:
            return reglages_illisibles(e)
        if o is None:
            print("aucune destination distante réglée", file=sys.stderr)
            return attendu(SANS_DESTINATION)
        with tempfile.TemporaryDirectory(prefix="config-") as t:
            f = Path(t) / "configuration"
            if a[0] == "envoyer":
                octets = sys.stdin.buffer.read(TAILLE_CONFIG + 1)
                if not octets or len(octets) > TAILLE_CONFIG:
                    raise ValueError("configuration vide ou trop grande")
                f.write_bytes(octets)
                o.envoyer(f, a[1])
            elif a[0] == "lister":
                for x in o.lister():
                    print(x["nom"])
            elif a[0] == "supprimer":
                o.supprimer(a[1])
            else:
                borne = min(int(a[2]), TAILLE_CONFIG)
                x = next((x for x in o.lister() if x["nom"] == a[1]), None)
                if x is None or not 0 < x["taille"] <= borne:
                    raise ValueError("fichier absent, vide ou trop grand")
                o.recuperer(a[1], f)
                if not 0 < f.stat().st_size <= borne:
                    raise ValueError("fichier vide ou trop grand")
                sys.stdout.buffer.write(f.read_bytes())
                sys.stdout.buffer.flush()
    except Refus as e:
        print(f"destination de sauvegarde : {e.message}"[:300], file=sys.stderr)
        return 1
    except ErreurSauvegarde as e:
        print(f"destination de sauvegarde : {e.message('fr')}"[:300], file=sys.stderr)
        return 1
    except (ValueError, OSError) as e:
        print(f"destination de sauvegarde : {type(e).__name__} {e}"[:300], file=sys.stderr)
        return 1
    return 0


def _destination_reglee(appli):
    from . import destinations as dest
    from .acces import Acces
    from .alertes import Alertes
    from .audit import Audit
    from .sauvegarde import Sauvegarde
    from .stockage import Stockage

    stock = Stockage(appli.base)
    audit = Audit(stock)
    acces = Acces(appli, stock, audit)
    s = Sauvegarde(appli, stock, acces, audit, Alertes(appli.nom, stock, acces, audit), lecture=True)
    return None if s.cfg()["destination"]["type"] == "local" else s.destination_de(dest.CONFIGURATION)


def coupure_suite(appli) -> int:
    """Après une remise en service à la console : journal d'audit et e-mail, sous le compte du service. Entrée : JSON
    {par, declencheurs}, écrit par root."""
    import json
    r = json.loads(sys.stdin.read(1 << 20))
    _coupure_noter(appli, {"par": str(r["par"])[:200], "declencheurs": [d for d in r["declencheurs"] if isinstance(d, dict)]})
    return 0


def approuver(socle, utilisateur: str = "", alerter=None) -> int:
    """`<appli>-ctl approuver [compte]`, root, console de l'appliance : administrateur ajouté sans preuve, approuvé pour les actions
    du système (ksocle.confiance). Le mot de passe de ce compte est demandé. Sans compte : liste gardée par
    root. `--ad` : le réglage Active Directory, montré puis confirmé. `alerter(code, niveau, fr, en)` : les alertes
    suivent le geste, et la liste montrée lève celle des accès approuvés."""
    from ..confiance import approuver as _approuver
    from ..confiance import lire, liste, signaler_attente, vus
    if not utilisateur:
        for u, ok in liste(socle):
            print(f"{u} : " + ("approuvé / approved" if ok else "à approuver / to approve"))
        if alerter is not None:
            vus(socle, alerter)
        return 0
    if utilisateur == "--ad":
        from ..confiance import reglage_ad
        try:
            lu = reglage_ad(socle)
        except ValueError:
            print("Réglage Active Directory trop long pour être montré en entier : pas approuvé. / Active Directory settings too long to be "
                  "shown in full: not approved.", file=sys.stderr)
            return 1
        if lu is None:
            print("Aucun réglage Active Directory gardé par la machine. / No Active Directory settings kept by the machine.", file=sys.stderr)
            return 1
        for nom, valeur in lu[0]:
            print(f"  {nom} : {valeur}")
        if input("Approuver ce réglage ? « oui » / approve these settings? \"yes\" : ").strip().lower() not in ("oui", "yes"):
            print("Non approuvé. / Not approved.", file=sys.stderr)
            return 1
        ok, utilisateur = _approuver(socle, "ad", genre="connexions", empreinte=lu[1]), "Active Directory"
    else:
        import getpass
        ok = _approuver(socle, utilisateur, getpass.getpass(f"Mot de passe de / password of « {utilisateur} » : "))
    if ok and alerter is not None:
        signaler_attente((lire(socle) or {}).get("en_attente") or [], alerter)
    print(f"« {utilisateur} » approuvé pour les actions du système. / \"{utilisateur}\" approved for system actions." if ok else
          f"« {utilisateur} » non approuvé : mot de passe faux, ou pas un administrateur gardé par la machine. / "
          f"\"{utilisateur}\" not approved: wrong password, or not an administrator kept by the machine.", file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


def sous_le_compte(dossier, f) -> bool:
    """f() sous le compte qui possède le dossier de données, dans un processus à part : root n'ouvre jamais un fichier que
    le service peut avoir remplacé par un lien. Appelé par un autre compte que root, ou données à root (conteneur) : f()
    directement. Vrai si f a réussi."""
    s = os.stat(dossier)
    if os.geteuid() != 0 or s.st_uid == 0:
        f()
        return True
    sys.stdout.flush()
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            os.setgroups([])
            os.setresgid(s.st_gid, s.st_gid, s.st_gid)
            os.setresuid(s.st_uid, s.st_uid, s.st_uid)
            f()
            code = 0
        except BaseException as e:      # noqa: BLE001 - rien ne remonte dans la suite du programme root
            print(f"{type(e).__name__} : {e}", file=sys.stderr)
        finally:
            try:
                sys.stdout.flush()
            finally:
                os._exit(code)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0


def _coupure_noter(appli, r: dict) -> None:
    """Remise en service faite : journal d'audit de l'appli et e-mail aux deux adresses."""
    from .. import coupure as _c
    from .acces import Acces
    from .alertes import Alertes
    from .audit import Audit
    from .coupure import CoupureAdmin
    from .stockage import Stockage

    stock = Stockage(appli.base)
    audit = Audit(stock)
    ids = ", ".join(sorted({d["id"] for d in r["declencheurs"]}))[:500]
    audit.ecrire(r["par"], "console", "security.cutoff_restored", ids, None)
    acces = Acces(appli, stock, audit)
    alertes = Alertes(appli.nom, stock, acces, audit)
    c = (stock.reglage("coupure", {}) or {}).get("emails") or []
    envoi = CoupureAdmin.__new__(CoupureAdmin)     # envoi seulement (ni page Sécurité ni boucle)
    envoi.alertes = alertes
    sujet, texte = _c.email_retablissement(r["declencheurs"], appli.nom, appli.hote, r["par"])
    e = envoi._envoyer([x for x in c if isinstance(x, str)][:2], sujet, texte) if c else {"envoye": False}
    audit.ecrire(r["par"], "console", "security.cutoff_restored_email", "", {"envoye": e.get("envoye")})
    print(("E-mail de remise en service envoyé." if e.get("envoye") else
           "E-mail de remise en service NON envoyé.") + " / " +
          ("Restore e-mail sent." if e.get("envoye") else "Restore e-mail NOT sent."))


def coupure(appli, argv: list[str]) -> int:
    """Commandes console de la coupure automatique (ksocle.coupure.main) ; après une remise en service : journal
    d'audit de l'appli (`security.cutoff_restored`) et e-mail aux deux adresses."""
    from .. import coupure as _c

    moteur = _c.Coupure(appli.donnees, getattr(appli, "coupure_racine", "") or None,
                        getattr(appli, "coupure_ports", ()) or (), getattr(appli, "coupure_unites", ()) or (),
                        appli=appli.nom, adresses=getattr(appli, "coupure_adresses", ()) or ())

    def apres(r: dict) -> None:
        if not sous_le_compte(appli.donnees, lambda: _coupure_noter(appli, r)):
            print("Journal et e-mail de remise en service non écrits. / Restore log entry and e-mail not written.")

    return _c.main(argv, coupure=moteur, apres_retablissement=apres)
