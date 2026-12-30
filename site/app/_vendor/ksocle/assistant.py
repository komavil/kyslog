# SPDX-License-Identifier: AGPL-3.0-or-later
"""Assistant de configuration de l'appliance, ouvert par le bouton « Setup » de la barre du haut après le premier
login (pulsation douce tant que ce n'est pas fini, pastille « 3/7 », reprise
là où on l'a laissé, relance depuis Paramètres).

Ce module tient seulement la progression (pur Python, sans FastAPI : profils « local » et « client »). L'interface
est `web/socle/setup.js` (bouton + cadre `.wiz` de l'assistant de premier démarrage, le même pour toutes les applis).

    from ksocle.assistant import Assistant, Etape, FichierEtat
    a = Assistant([*Assistant.communes("reseau", "heure", "dns", "acces", "sauvegarde", "syslog", "maj"),
                   Etape("pools", {"fr": "Pools de stockage", "en": "Storage pools"}, route="#/pools",
                         verifier=lambda: bool(lister_pools()))],
                  FichierEtat(DONNEES / "assistant.json"))
    a.etat()                      # → {"total": 8, "faits": 3, "courant": "dns", "termine": False, "etapes": [...]}
    a.marquer("dns", "fait")      # ou "ecarte" (étape facultative non voulue), ou None (à refaire)
    a.aller("syslog")             # reprise : l'étape ouverte est gardée

Une étape compte comme faite si elle est marquée « fait » ou « ecarte », ou si son `verifier()` répond vrai (état réel
de l'appli, ex. sauvegarde planifiée active). L'assistant est terminé quand toutes les étapes le sont : le bouton
disparaît de la barre du haut et l'entrée « Assistant de configuration » de Paramètres le rouvre.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

ID = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
# « #/page », éventuellement suivie de paramètres simples (« #/access?onglet=totp ») : l'onglet visé de la page
ROUTE = re.compile(r"^#/[A-Za-z0-9_/-]{0,64}(\?[a-z_]{1,32}=[A-Za-z0-9_-]{1,64}(&[a-z_]{1,32}=[A-Za-z0-9_-]{1,64}){0,3})?$")
STATUTS = ("fait", "ecarte")
FORMAT = 1

# étapes communes des appliances (note du 2026-12-26) : l'appli choisit celles qu'elle a et leur route
COMMUNES: dict[str, dict] = {
    "reseau": {"titre": {"fr": "Réseau", "en": "Network"},
               "aide": {"fr": "Adresse IP, passerelle et carte de management de l'appliance.",
                        "en": "IP address, gateway and management interface of the appliance."}},
    "heure": {"titre": {"fr": "Heure et NTP", "en": "Time and NTP"},
              "aide": {"fr": "Fuseau horaire et serveurs NTP : les codes TOTP et les journaux en dépendent.",
                       "en": "Time zone and NTP servers: TOTP codes and logs depend on them."}},
    "dns": {"titre": {"fr": "DNS", "en": "DNS"},
            "aide": {"fr": "Serveurs DNS et domaine de recherche.", "en": "DNS servers and search domain."}},
    "acces": {"titre": {"fr": "Accès et TOTP", "en": "Access and TOTP"},
              "aide": {"fr": "Comptes, double authentification (TOTP) et accès centralisé.",
                       "en": "Accounts, two-factor authentication (TOTP) and central sign-in."}},
    "oidc": {"titre": {"fr": "Connexion OIDC", "en": "OIDC sign-in"},
             "aide": {"fr": "Keycloak, Entra ID, Pocket ID… : bouton de connexion en haut, rôle selon les groupes.",
                      "en": "Keycloak, Entra ID, Pocket ID…: sign-in button at the top, role from the groups."},
             "facultative": True},
    "sauvegarde": {"titre": {"fr": "Sauvegarde de l'appli", "en": "Application backup"},
                   "aide": {"fr": "Sauvegarde .kbak chiffrée et planifiée vers un partage du réseau.",
                            "en": "Encrypted, scheduled .kbak backup to a network share."}},
    "syslog": {"titre": {"fr": "Syslog", "en": "Syslog"},
               "aide": {"fr": "Envoi des journaux vers un serveur syslog.", "en": "Log forwarding to a syslog server."},
               "facultative": True},
    "alertes": {"titre": {"fr": "Alertes e-mail", "en": "E-mail alerts"},
                "aide": {"fr": "Serveur d'envoi et destinataires des alertes.",
                         "en": "Mail server and recipients of the alerts."},
                "facultative": True},
    "maj": {"titre": {"fr": "Mises à jour", "en": "Updates"},
            "aide": {"fr": "Source des mises à jour et recherche d'une nouvelle version.",
                     "en": "Update source and check for a new version."}},
}


class ErreurAssistant(ValueError):
    """Demande refusée (étape inconnue, statut invalide) : `cle` = clé de message, `params` pour le texte."""

    def __init__(self, cle: str, **params):
        super().__init__(cle)
        self.cle = cle
        self.params = params


def _libelle(v, quoi: str) -> dict:
    if isinstance(v, str):
        v = {"fr": v, "en": v}
    if not isinstance(v, dict) or not all(isinstance(v.get(lg), str) and 0 < len(v[lg]) <= 120 for lg in ("fr", "en")):
        raise ValueError(f"{quoi} : texte français et anglais (1 à 120 caractères) attendu")
    return {"fr": v["fr"], "en": v["en"]}


@dataclass
class Etape:
    id: str
    titre: dict
    route: str = ""                                     # page qui configure l'étape (« #/network »), vide = aucune
    aide: dict | None = None                            # phrase d'introduction affichée dans l'assistant
    facultative: bool = False                           # peut être écartée (« Pas besoin »)
    verifier: Callable[[], bool] | None = field(default=None, repr=False)   # état réel : vrai = déjà configuré

    def __post_init__(self):
        if not isinstance(self.id, str) or not ID.match(self.id):
            raise ValueError(f"identifiant d'étape invalide : {self.id!r}")
        self.titre = _libelle(self.titre, f"titre de {self.id}")
        self.aide = _libelle(self.aide, f"aide de {self.id}") if self.aide is not None else None
        if self.route and not ROUTE.match(self.route):
            raise ValueError(f"route de {self.id} invalide : {self.route!r} (« #/page » ou « #/page?cle=valeur » attendu)")


class FichierEtat:
    """Progression dans un fichier JSON (écriture atomique, 0600) : appliances et applis sans base SQLite."""

    def __init__(self, chemin: Path | str):
        self.chemin = Path(chemin)

    def lire(self) -> dict:
        try:
            v = json.loads(self.chemin.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return v if isinstance(v, dict) else {}

    def ecrire(self, v: dict) -> None:
        self.chemin.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".assistant-", dir=self.chemin.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(v, f, ensure_ascii=False, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.chemin)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


class MemoireEtat:
    """Progression en mémoire (tests, démonstration)."""

    def __init__(self, v: dict | None = None):
        self.v = dict(v or {})

    def lire(self) -> dict:
        return json.loads(json.dumps(self.v))

    def ecrire(self, v: dict) -> None:
        self.v = json.loads(json.dumps(v))


class Assistant:
    def __init__(self, etapes: list[Etape], stockage, horloge: Callable[[], float] = time.time):
        ids = [e.id for e in etapes]
        if not etapes:
            raise ValueError("au moins une étape")
        if len(set(ids)) != len(ids):
            raise ValueError(f"étapes en double : {ids}")
        self.etapes = list(etapes)
        self.stockage = stockage
        self.horloge = horloge
        self._verrou = threading.Lock()

    @staticmethod
    def communes(*ids: str, routes: dict | None = None, verifier: dict | None = None) -> list[Etape]:
        """Étapes du catalogue commun (COMMUNES), dans l'ordre donné ; `routes` / `verifier` : {id: …}."""
        routes, verifier = routes or {}, verifier or {}
        hors = [i for i in ids if i not in COMMUNES]
        if hors:
            raise ValueError(f"étapes communes inconnues : {hors} (connues : {sorted(COMMUNES)})")
        return [Etape(i, COMMUNES[i]["titre"], route=routes.get(i, ""), aide=COMMUNES[i]["aide"],
                      facultative=COMMUNES[i].get("facultative", False), verifier=verifier.get(i)) for i in ids]

    # ------------------------------------------------------------------ lecture
    def _brut(self) -> dict:
        v = self.stockage.lire() or {}
        statuts = v.get("statuts") if isinstance(v.get("statuts"), dict) else {}
        connus = {e.id for e in self.etapes}
        return {"statuts": {k: s for k, s in statuts.items() if k in connus and s in STATUTS},
                "courant": v.get("courant") if v.get("courant") in connus else None,
                "termine_le": v.get("termine_le") if isinstance(v.get("termine_le"), (int, float)) else None}

    @staticmethod
    def _auto(e: Etape) -> bool:
        if e.verifier is None:
            return False
        try:
            return bool(e.verifier())
        except Exception:                                # état illisible : l'étape reste à faire, jamais d'erreur
            return False

    def etat(self, langue: str | None = None) -> dict:
        b = self._brut()
        lignes = []
        for e in self.etapes:
            s = b["statuts"].get(e.id)
            auto = s is None and self._auto(e)
            lignes.append({"id": e.id, "titre": e.titre[langue] if langue in ("fr", "en") else e.titre,
                           "aide": (e.aide[langue] if langue in ("fr", "en") else e.aide) if e.aide else None,
                           "route": e.route, "facultative": e.facultative,
                           "statut": s or ("fait" if auto else None), "auto": auto, "fait": bool(s or auto)})
        faits = sum(1 for x in lignes if x["fait"])
        restantes = [x["id"] for x in lignes if not x["fait"]]
        courant = b["courant"] if b["courant"] in restantes else (restantes[0] if restantes else None)
        termine = not restantes
        return {"format": FORMAT, "total": len(lignes), "faits": faits, "courant": courant,
                "termine": termine, "pulse": not termine, "termine_le": b["termine_le"] if termine else None,
                "etapes": lignes}

    # ------------------------------------------------------------------ écriture
    def _etape(self, id_: str) -> Etape:
        for e in self.etapes:
            if e.id == id_:
                return e
        raise ErreurAssistant("assistant.etape_inconnue", etape=str(id_)[:40])

    def _ecrire(self, b: dict) -> None:
        self.stockage.ecrire({"format": FORMAT, **b})

    def marquer(self, id_: str, statut: str | None, langue: str | None = None) -> dict:
        """Marque une étape « fait », « ecarte » (facultative seulement) ou None (à refaire) ; l'assistant passe à
        l'étape suivante non faite."""
        e = self._etape(id_)
        if statut is not None and statut not in STATUTS:
            raise ErreurAssistant("assistant.statut", statut=str(statut)[:20])
        if statut == "ecarte" and not e.facultative:
            raise ErreurAssistant("assistant.obligatoire", etape=e.id)
        with self._verrou:
            b = self._brut()
            if statut is None:
                b["statuts"].pop(e.id, None)
                b["courant"] = e.id
            else:
                b["statuts"][e.id] = statut
                ids = [x.id for x in self.etapes]
                suivantes = ids[ids.index(e.id) + 1:] + ids[:ids.index(e.id)]
                b["courant"] = next((i for i in suivantes if i not in b["statuts"]), None)
            self._ecrire(b)
            r = self.etat(langue)
            if r["termine"] and not b["termine_le"]:
                b["termine_le"] = self.horloge()
                self._ecrire(b)
                r["termine_le"] = b["termine_le"]
            elif not r["termine"] and b["termine_le"]:
                b["termine_le"] = None
                self._ecrire(b)
            return r

    def aller(self, id_: str, langue: str | None = None) -> dict:
        """Étape ouverte dans l'assistant (reprise à cet endroit au prochain clic sur « Setup »)."""
        e = self._etape(id_)
        with self._verrou:
            b = self._brut()
            b["courant"] = e.id
            self._ecrire(b)
        return {**self.etat(langue), "ouverte": e.id}

    def appliquer(self, corps: dict, langue: str | None = None) -> dict:
        """Corps d'un PUT de l'API : {"etape": id, "statut": "fait"|"ecarte"|null} ou {"aller": id}."""
        if not isinstance(corps, dict):
            raise ErreurAssistant("assistant.corps")
        if "aller" in corps and "etape" not in corps:
            return self.aller(str(corps["aller"]), langue)
        if "etape" not in corps:
            raise ErreurAssistant("assistant.corps")
        return self.marquer(str(corps["etape"]), corps.get("statut"), langue)


__all__ = ["Assistant", "Etape", "FichierEtat", "MemoireEtat", "ErreurAssistant", "COMMUNES", "STATUTS"]
