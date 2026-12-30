# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Administration › Sécurité, onglet « Coupure automatique » : réglages, surveillance des modules de connexion,
e-mails, coupure (moteur : ksocle/coupure.py).

- Réglages (`socle_reglages`, clé « coupure ») : `actif` (faux par défaut), `emails` (deux adresses distinctes :
  deux administrateurs, pour les congés), `seuil` (« haute » = haute et critique, ou « critique »). Activer suppose
  un serveur d'envoi réglé dans Alertes ; tout changement est réservé à l'administrateur, mot de passe redemandé pour
  un compte local, et noté au journal d'audit. Hors de l'export de configuration (comme l'accord des bases).
- Activer vaut accord pour interroger OSV sur les SEULS modules de connexion (écosystème, nom, version).
- Contrôle au démarrage puis toutes les 6 h, « Vérifier maintenant » (une fois par 5 min) ; une détection passe
  « en attente » et n'est confirmée (coupure) qu'au contrôle fait au moins 30 min plus tard, sur la même CVE. Une
  attente n'est levée qu'après deux contrôles réussis consécutifs sans la CVE.
- Base interrogée : toujours la base OSV publique (`cve.OSV_URL`), jamais l'adresse réglable de la page Sécurité
  (qu'une session volée ou un import de configuration pourrait changer pour provoquer ou empêcher une coupure).
- Pendant une attente, les réglages sont figés (409) : une session volée par la faille ne peut ni désactiver la
  fonction ni changer les adresses ; désactiver ou changer les adresses prévient par e-mail les anciennes adresses.
- Lecture : l'opérateur ne voit que l'état ; adresses, auteur de l'activation et CVE en attente : administrateur.
- Base injoignable : état « surveillance impossible » affiché (date du dernier contrôle réussi) et problème d'alerte
  au bout de 24 h, jamais de silence.
- À la coupure : e-mail aux deux adresses par le serveur d'envoi des alertes, PUIS coupure (même si l'e-mail ne part
  pas : l'échec est noté et montré à la console) ; audit `security.cutoff`.
"""
from __future__ import annotations

import asyncio
import logging
import re
import threading
import time

from .. import coupure as _c
from .. import cve
from .alertes import _EMAIL
from .messages import Refus

log = logging.getLogger("socle.coupure")

DEFAUT = {"actif": False, "emails": [], "seuil": "haute", "active_par": None, "active_le": None}
INTERVALLE_MANUEL = 300
INTERVALLE_ESSAI = 60
TITRES = {
    "securite.coupure_attente": ("Sécurité : {ids} sur un module de connexion, l'interface d'administration sera "
                                 "coupée au prochain contrôle s'il la confirme",
                                 "Security: {ids} on a login module, the administration interface will be shut off "
                                 "at the next check if it confirms it"),
    "securite.coupure": ("Sécurité : interface d'administration coupée ({ids}), remise en service depuis la console",
                         "Security: administration interface shut off ({ids}), turn it back on from the console"),
    "securite.coupure_hors_ligne": ("Sécurité : surveillance des modules de connexion impossible depuis {h} h ({e})",
                                    "Security: login modules not monitored for {h} h ({e})"),
}


class CoupureAdmin:
    def __init__(self, appli, stock, audit, alertes, securite):
        self.appli, self.stock, self.audit, self.alertes, self.securite = appli, stock, audit, alertes, securite
        self.modules_en_plus: list[str] = []      # modules de connexion propres à l'appli (noms PyPI)
        # canaux machine (préfixes) : un préfixe qui couvrirait la connexion ou l'administration est refusé
        self.garder: list[str] = list(_c.valider_garder(getattr(appli, "coupure_garder", ()) or ()))
        self.moteur = _c.Coupure(appli.donnees, getattr(appli, "coupure_racine", "") or None,
                                 getattr(appli, "coupure_ports", ()) or (), getattr(appli, "coupure_unites", ()) or (),
                                 appli=appli.nom, adresses=getattr(appli, "coupure_adresses", ()) or (), root=False)
        self.lire_version = None                  # (nom) -> version : remplaçable dans les tests
        self._verrou = threading.Lock()
        self._dernier_manuel = 0.0
        self._dernier_essai = 0.0
        self.en_cours = False
        alertes.sources.append(self.problemes)
        for k, v in TITRES.items():
            alertes.titres.setdefault(k, v)

    # ------------------------------------------------------------------ réglages
    def modules(self) -> list[str]:
        return list(dict.fromkeys([*_c.MODULES_CONNEXION, *self.modules_en_plus]))

    def cfg(self) -> dict:
        c = dict(DEFAUT)
        v = self.stock.reglage("coupure", {}) or {}
        for k in DEFAUT:
            if k in v:
                c[k] = v[k]
        c["emails"] = [e for e in c["emails"] if isinstance(e, str)][:2] if isinstance(c["emails"], list) else []
        c["seuil"] = c["seuil"] if c["seuil"] in _c.SEUILS else "haute"
        c["actif"] = c["actif"] is True
        return c

    def poser(self, corps: dict, ident=None) -> dict:
        if not isinstance(corps, dict):
            raise Refus(400, "corps.json")
        c = self.cfg()
        avant = dict(c)
        if self.moteur.etat()["etat"] != "en_service" and any(k in corps for k in ("actif", "emails", "seuil")):
            raise Refus(409, "coupure.verrou")       # attente : réglages figés jusqu'à la coupure ou à son annulation
        if "emails" in corps:
            e = corps["emails"]
            if not isinstance(e, list) or len(e) > 2:
                raise Refus(422, "coupure.emails")
            propres = []
            for a in e:
                if not isinstance(a, str) or len(a) > 254 or not _EMAIL.match(a.strip()):
                    raise Refus(422, "champ.email", champ="emails", v=repr(a)[:80])
                propres.append(a.strip())
            c["emails"] = propres
        if "seuil" in corps:
            if corps["seuil"] not in _c.SEUILS:
                raise Refus(422, "champ.choix", champ="seuil", choix=", ".join(_c.SEUILS))
            c["seuil"] = corps["seuil"]
        if "actif" in corps:
            if not isinstance(corps["actif"], bool):
                raise Refus(422, "champ.booleen", champ="actif")
            if corps["actif"] and not c["actif"]:
                c["active_par"], c["active_le"] = (ident.utilisateur if ident else "?"), time.time()
            if not corps["actif"]:
                c["active_par"] = c["active_le"] = None
            c["actif"] = corps["actif"]
        if c["actif"]:
            if len(c["emails"]) != 2 or c["emails"][0].lower() == c["emails"][1].lower():
                raise Refus(422, "coupure.emails")
            if not self.alertes.cfg().get("serveur"):
                raise Refus(422, "coupure.smtp")
        self.stock.poser("coupure", c)
        if c["actif"] != avant["actif"]:
            self.moteur.annuler_attente()            # activer / désactiver : on repart de zéro
        return c

    # ------------------------------------------------------------------ surveillance
    def _surv(self) -> dict:
        return self.stock.reglage("coupure_surveillance", {}) or {}

    def _surv_poser(self, **k) -> None:
        s = self._surv()
        s.update(k)
        self.stock.poser("coupure_surveillance", s)

    def verifier(self, declencheur: str = "planifie", ident=None) -> dict:
        """Un contrôle des modules de connexion ; rend l'état public. Rien si la fonction est désactivée."""
        if not self._verrou.acquire(blocking=False):
            raise Refus(409, "securite.en_cours")
        self.en_cours = True
        try:
            return self._verifier(declencheur, ident)
        finally:
            self.en_cours = False
            self._verrou.release()

    def _verifier(self, declencheur: str, ident=None) -> dict:
        c = self.cfg()
        if not c["actif"]:
            return self.publique()
        paquets, absents = _c.versions_embarquees(self.modules(), self.lire_version)
        maint = time.time()
        try:                                          # base publique, jamais l'adresse réglable de la page Sécurité
            trouves = _c.interroger(paquets, self.securite.client, cve.OSV_URL)
        except cve.ErreurCve as e:
            self._surv_poser(essai=maint, erreur={"cle": e.cle, "params": e.params}, declencheur=declencheur)
            log.warning("coupure : contrôle des modules de connexion impossible : %s %s", e.cle, e.params)
            return self.publique()
        decl_vex, _ = self.securite._vex()
        decl = _c.declencheurs(trouves, c["seuil"], decl_vex, self.moteur.etat()["acquittes"])
        self._surv_poser(essai=maint, ok=maint, erreur=None, declencheur=declencheur, absents=absents,
                         modules=[{"nom": p["nom"], "version": p["version"]} for p in paquets],
                         trouvees=len({vid["id"] for _, vid in trouves if isinstance(vid, dict)}))
        etat = self.moteur.etat()
        qui = (ident.utilisateur, ident.methode) if ident else ("systeme", "planif")
        if etat["etat"] == "coupee":
            return self.publique()
        if not decl:
            if etat["etat"] == "en_attente" and self.moteur.negatif():
                self.audit.ecrire(*qui, "security.cutoff_cancelled", "", {"motif": "plus_detectee",
                                                                            "controles": _c.NEGATIFS})
            return self.publique()
        if etat["etat"] == "en_service":
            self.moteur.noter_attente(decl)
            ids = ", ".join(d["id"] for d in decl)[:500]
            self.audit.ecrire(*qui, "security.cutoff_pending", ids, {"modules": sorted({d["module"] for d in decl})})
            log.warning("coupure : %s détectée(s) sur un module de connexion, en attente de confirmation", ids)
            return self.publique()
        confirmes = self.moteur.confirmee(decl, maint)
        if not confirmes:
            self.moteur.noter_attente(decl)           # attente gardée (date d'origine), liste mise à jour
            return self.publique()
        self.couper(confirmes, qui)
        return self.publique()

    def couper(self, decl: list[dict], qui=("systeme", "planif")) -> dict:
        """E-mail aux deux adresses, puis coupure ; l'échec de l'e-mail n'empêche jamais la coupure."""
        c = self.cfg()
        sujet, texte = _c.email_coupure(decl, self.appli.nom, self.appli.hote, self.moteur.ports, bool(self.garder),
                                        self.moteur.racine_declaree)
        email = self._envoyer(c["emails"], sujet, texte)
        e = self.moteur.couper(decl, email)
        ids = ", ".join(d["id"] for d in decl)[:500]
        self.audit.ecrire(*qui, "security.cutoff", ids, {"email": email.get("envoye"),
                                                         "modules": sorted({d["module"] for d in decl})})
        log.critical("coupure : interface d'administration coupée (%s), e-mail %s", ids,
                     "envoyé" if email.get("envoye") else "NON envoyé")
        try:
            self.securite._syslog(len(decl), "admin interface shut off (details in the local audit log)")
        except Exception:
            log.exception("syslog de la coupure")
        return e

    def _envoyer(self, adresses: list[str], sujet: str, texte: str) -> dict:
        a = self.alertes.cfg()
        a = dict(a, destinataires=[x for x in adresses if _EMAIL.match(x)][:2])
        try:
            self.alertes.envoyer(sujet, texte, a)
            return {"envoye": True, "a": len(a["destinataires"]), "ts": time.time()}
        except Refus as e:
            return {"envoye": False, "erreur": re.sub(r"\s+", " ", e.cle)[:100], "ts": time.time()}
        except Exception as e:                     # jamais d'envoi raté qui empêche la coupure
            return {"envoye": False, "erreur": type(e).__name__[:60], "ts": time.time()}

    def prevenir(self, anciennes: list[str], quoi: str, ident) -> dict:
        """Désactivation ou changement d'adresses : les ANCIENNES adresses sont prévenues (une session volée qui
        remplace les adresses ne passe pas inaperçue)."""
        if not anciennes:
            return {"envoye": False}
        sujet, texte = _c.email_reglages(self.appli.nom, self.appli.hote, ident.utilisateur if ident else "?", quoi)
        return self._envoyer(anciennes, sujet, texte)

    def essai(self, ident) -> dict:
        c = self.cfg()
        if len(c["emails"]) != 2:
            raise Refus(422, "coupure.emails")
        reste = INTERVALLE_ESSAI - (time.monotonic() - self._dernier_essai)
        if self._dernier_essai and reste > 0:
            raise Refus(429, "securite.trop_tot", s=int(reste) + 1)
        self._dernier_essai = time.monotonic()
        sujet, texte = _c.email_essai(self.appli.nom, self.appli.hote, ident.utilisateur)
        r = self._envoyer(c["emails"], sujet, texte)
        if not r["envoye"]:
            raise Refus(502, "alertes.envoi", e=r.get("erreur") or "?")
        return {"ok": True, "destinataires": c["emails"]}

    async def lancer(self, declencheur: str = "manuel", ident=None) -> bool:
        """Contrôle en tâche de fond (la page relit l'état tant que `en_cours`) ; manuel : une fois par 5 min."""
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
                await asyncio.to_thread(self.verifier, declencheur, ident)
            except Exception:
                log.exception("contrôle de la coupure en échec")
            finally:
                self.en_cours = self._verrou.locked()
        asyncio.get_running_loop().create_task(tache())
        return True

    def prochain(self, maint: float | None = None) -> float:
        """Secondes avant le prochain contrôle : confirmation d'une attente, sinon période (après un échec : 1 h)."""
        maint = maint or time.time()
        e = self.moteur.etat()
        s = self._surv()
        if e["etat"] == "en_attente":
            essai = float(s.get("essai") or 0)
            echeances = [t + _c.CONFIRMATION + 5 for t in (e.get("vus") or {}).values()]
            a_venir = [t for t in echeances if t > essai]
            if a_venir:
                return max(60.0, min(a_venir) - maint)
        if s.get("erreur"):
            return 3600.0
        return max(60.0, float(s.get("ok") or 0) + _c.PERIODE - maint)

    async def boucle(self) -> None:
        while True:
            try:
                if self.cfg()["actif"] and self.prochain() <= 60:
                    await asyncio.to_thread(self.verifier, "planifie")
            except Refus:
                pass
            except Exception:
                log.exception("contrôle de la coupure en échec")
            await asyncio.sleep(60)

    # ------------------------------------------------------------------ page, alertes
    def problemes(self) -> list[dict]:
        out = []
        c = self.cfg()
        e = self.moteur.etat()
        ids = ", ".join(d["id"] for d in e["declencheurs"][:5])
        if e["etat"] == "en_attente":
            out.append({"cle": f"securite.coupure_attente:{int(e.get('depuis') or 0)}", "niveau": "crit",
                        "code": "securite.coupure_attente", "params": {"ids": ids}})
        elif e["etat"] == "coupee":
            out.append({"cle": f"securite.coupure:{e.get('id', '')[:16]}", "niveau": "crit",
                        "code": "securite.coupure", "params": {"ids": ids}})
        s = self._surv()
        if c["actif"] and s.get("erreur"):
            depuis = float(s.get("ok") or c.get("active_le") or 0)
            h = int((time.time() - depuis) // 3600) if depuis else 0
            if not depuis or time.time() - depuis >= _c.HORS_LIGNE:
                out.append({"cle": f"securite.coupure_hors_ligne:{int(depuis)}", "niveau": "warn",
                            "code": "securite.coupure_hors_ligne",
                            "params": {"h": h, "e": str((s.get("erreur") or {}).get("cle", ""))[:60]}})
        return out

    def publique(self, admin: bool = True) -> dict:
        """État pour la page ; `admin` faux (opérateur) : état seul, sans adresses, auteur ni CVE en attente."""
        c = self.cfg()
        e = self.moteur.etat()
        s = self._surv()
        maint = time.time()
        if not c["actif"]:
            surveillance = "inactive"
        elif s.get("erreur"):
            surveillance = "hors_ligne"
        elif not s.get("ok"):
            surveillance = "jamais"
        else:
            surveillance = "ok"
        r = {"reglages": {k: c[k] for k in ("actif", "emails", "seuil", "active_par", "active_le")},
             "smtp": bool(self.alertes.cfg().get("serveur")),
             "etat": {k: e[k] for k in ("etat", "declencheurs", "depuis", "coupee_le", "email", "retablie")
                      if k in e},
             "confirmation_s": _c.CONFIRMATION, "periode_s": _c.PERIODE,
             "confirmation_le": (min((e.get("vus") or {"": e.get("depuis") or maint}).values())
                                 + _c.CONFIRMATION) if e["etat"] == "en_attente" else None,
             "surveillance": {"etat": surveillance, "ok": s.get("ok"), "essai": s.get("essai"),
                              "erreur": s.get("erreur"), "modules": s.get("modules") or [
                                  {"nom": p["nom"], "version": p["version"]}
                                  for p in _c.versions_embarquees(self.modules(), self.lire_version)[0]],
                              "absents": s.get("absents") or [], "trouvees": s.get("trouvees"),
                              "prochain": maint + self.prochain(maint) if c["actif"] else None},
             "modules_surveilles": self.modules(), "en_cours": self.en_cours,
             "coupure": {"ports": list(self.moteur.ports), "garder": list(self.garder),
                         "unites": list(self.moteur.unites),
                         "protection": "reseau" if self.moteur.ports and self.moteur.racine_declaree
                         else "applicative"}}
        if not admin:
            r["reglages"] = {"actif": c["actif"], "seuil": c["seuil"], "emails": [masquer(x) for x in c["emails"]],
                             "active_par": None, "active_le": c["active_le"]}
            r["etat"] = {k: r["etat"][k] for k in ("etat", "coupee_le") if k in r["etat"]}
            r["surveillance"] = {k: r["surveillance"][k] for k in ("etat", "ok", "essai", "prochain")}
        return r


def masquer(adresse: str) -> str:
    """a***@domaine (journal d'audit, lecture par l'opérateur)."""
    if not isinstance(adresse, str) or "@" not in adresse:
        return "***"
    u, d = adresse.rsplit("@", 1)
    return f"{u[:1]}***@{d}"
