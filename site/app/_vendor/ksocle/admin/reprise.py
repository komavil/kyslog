# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reprise de l'administration d'avant : une appli qui avait ses propres comptes, jetons, réglages et journal passe sur
`ksocle.admin` sans rien perdre et sans geste de l'administrateur.

L'appli donne `Appli.reprise`, une fonction qui lit son ancien stockage et rend un dictionnaire neutre (clés absentes =
rien à reprendre), ou None s'il n'y a pas d'ancienne installation :

    {"version": "0.6.0",                                       # version qui a écrit l'ancien stockage, pour l'audit
     "comptes": [{"utilisateur", "hash", "role", "totp_secret", "totp_etat", "cree", "derniere", "origine"}],
     "jetons": [{"id", "nom", "role", "empreinte", "cree", "cree_par", "expire", "dernier"}],
     "reglages": {"oidc": {…}, "ad": {…}, "alertes": {…}, "syslog": {…}, …},      # clés de socle_reglages
     "secrets": {"oidc-client-secret": "…", "ad-liaison": "…", "smtp-password": "…", …},
     "audit": [{"ts", "acteur", "methode", "action", "objet", "detail", "resultat", "adresse"}],     # du plus ancien
     "audit_chaine": {"ok": True, "derniere": "…"}}                      # contrôle de l'ancienne chaîne, facultatif

Faite une seule fois, en une transaction, avant toute vérification des accès (marque `reprise` dans socle_reglages). Un
arrêt au milieu ne laisse rien : elle recommence au démarrage suivant. L'ancien stockage n'est jamais modifié : le retour
à la version d'avant (image A/B) retrouve ses comptes.

Accès scellés (scelles.py) : une copie scellée au format d'avant est convertie par `Appli.reprise_copie` (même
dictionnaire neutre, lu dans la copie au lieu de l'ancien stockage) et fait foi : un compte changé dans l'ancienne base, machine éteinte, est remis et signalé comme avant.

`oidc`, `ad`, `alertes`, `syslog` : traducteurs des réglages en anglais des anciennes applis (enabled, issuer, servers…)."""
from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import time
from pathlib import Path

from .audit import ZERO, _empreinte

log = logging.getLogger("ksocle.reprise")
CLE = "reprise"
ROLES = {"admin": "admin", "operator": "operator", "reader": "reader", "viewer": "reader", "readonly": "reader",
         "administrator": "admin"}
METHODES = {"token": "jeton", "api": "jeton", "system": "systeme", "système": "systeme", "keycloak": "oidc"}
SECRETS = re.compile(r"^[a-z][a-z0-9-]{1,40}(?:\.[a-z]{1,8})?$")
_HASH = re.compile(r"^scrypt\$\d{1,2}\$\d{1,2}\$\d{1,2}\$[A-Za-z0-9+/=]{16,64}\$[A-Za-z0-9+/=]{40,64}$")
_EMPREINTE = re.compile(r"^[0-9a-f]{64}$")


class RepriseErreur(RuntimeError):
    """Ancien stockage illisible ou incohérent : l'appli ne démarre pas sur une administration vide à la place."""

    cause_fatale = "migration"                           # ksocle/demarrage.py


# ---------------------------------------------------------------------------------------------- traducteurs
def _groupes(d: dict, role: str, fr: str) -> list[str]:
    v = d.get(f"groups_{role}")
    if v is None:
        for k in ("roles", "groups", "groupes"):
            if isinstance(d.get(k), dict):
                v = d[k].get(role)
                break
    if v is None:
        v = d.get(fr)
    return [str(x) for x in v] if isinstance(v, (list, tuple)) else []


def _tous(d: dict) -> dict:
    return {"groupes_admin": _groupes(d, "admin", "groupes_admin"),
            "groupes_operateur": _groupes(d, "operator", "groupes_operateur"),
            "groupes_lecture": _groupes(d, "reader", "groupes_lecture")}


def oidc(d: dict | None, defaut_client: str = "") -> dict:
    """Réglage OIDC en anglais -> `oidc` du socle. Fournisseur « keycloak » si l'émetteur est un realm (le dernier
    segment d'un groupe compte), sinon « autre » (chemin complet)."""
    d = d or {}
    iss = str(d.get("issuer") or "")
    return {"actif": bool(d.get("enabled")), "fournisseur": "keycloak" if "/realms/" in iss else "autre",
            "nom_affiche": str(d.get("display_name") or ""), "emetteur": iss,
            "client_id": str(d.get("client_id") or defaut_client), "type_client": "confidentiel", "auth_client": "auto",
            "portees": str(d.get("scopes") or "openid profile email"),
            "claim_groupes": str(d.get("groups_claim") or "groups"),
            "claim_utilisateur": str(d.get("username_claim") or "preferred_username"), **_tous(d), "libelles": {},
            "url_publique": str(d.get("public_url") or ""), "ca_pem": str(d.get("ca_pem") or "")}


def ad(d: dict | None) -> dict:
    d = d or {}
    return {"actif": bool(d.get("enabled")), "serveurs": [str(x) for x in d.get("servers") or []],
            "starttls": bool(d.get("starttls")), "verifier_tls": bool(d.get("verify_tls", True)),
            "ca_pem": str(d.get("ca_pem") or ""), "base_dn": str(d.get("base_dn") or ""),
            "compte_liaison": str(d.get("bind_user") or d.get("bind_dn") or ""),
            "attribut_utilisateur": str(d.get("user_attribute") or d.get("user_attr") or "sAMAccountName"), **_tous(d)}


def alertes(d: dict | None, oauth: bool = False) -> dict:
    d = d or {}
    f = {"relay": "relais", "gmail": "gmail", "m365": "microsoft365", "microsoft365": "microsoft365",
         "outlook": "outlook"}.get(str(d.get("provider") or "relay"), "relais")
    utilisateur = str(d.get("username") or "")
    rapport = str(d.get("report") or "off")
    heure = d.get("report_hour", 8)
    return {"actif": bool(d.get("enabled")), "fournisseur": f, "serveur": str(d.get("host") or ""),
            "port": int(d.get("port") or 25),
            "securite": {"none": "aucune"}.get(str(d.get("security")), str(d.get("security") or "starttls")),
            "auth": "xoauth2" if oauth else "login" if utilisateur else "aucune", "utilisateur": utilisateur,
            "expediteur": str(d.get("sender") or ""), "destinataires": [str(x) for x in d.get("recipients") or []],
            "langue": d.get("language") if d.get("language") in ("fr", "en") else "fr",
            "verifier_tls": bool(d.get("verify_tls", True)), "oauth_tenant": str(d.get("oauth_tenant") or ""),
            "oauth_client_id": str(d.get("oauth_client_id") or ""),
            "rapport": {"actif": rapport in ("daily", "weekly"), "frequence": "semaine" if rapport == "weekly" else "jour",
                        "heure": heure if isinstance(heure, str) else f"{int(heure):02d}:00"}}


def syslog(d: dict | None) -> dict:
    d = d or {}
    return {"enabled": bool(d.get("enabled")), "host": str(d.get("host") or ""), "port": int(d.get("port") or 514),
            "protocol": d.get("protocol") if d.get("protocol") in ("udp", "tcp", "tls") else "udp",
            "ca_pem": str(d.get("ca_pem") or "")}


def role(v) -> str:
    """Rôle d'avant ; un rôle inconnu donne le plus faible, jamais administrateur."""
    return ROLES.get(str(v or "").strip().lower(), "reader")


# ---------------------------------------------------------------------------------------------- reprise
CHAMPS_COMPTE = ("utilisateur", "hash", "role", "totp_secret", "totp_etat", "cree", "derniere", "origine")
CHAMPS_JETON = ("id", "nom", "role", "empreinte", "cree", "cree_par", "expire", "dernier")


def _reel(v) -> float | None:
    """Date telle que la base la rendra (colonne REAL) : un entier dans la copie scellée passerait pour un changement."""
    return None if v is None else float(v)


def _compte(c: dict) -> tuple:
    u, h = c.get("utilisateur"), c.get("hash")
    if not isinstance(u, str) or not 1 <= len(u) <= 256:
        raise RepriseErreur("compte sans identifiant")
    if not isinstance(h, str) or not (_HASH.match(h) or c.get("desactive")):
        raise RepriseErreur(f"empreinte du mot de passe de {u} illisible")
    secret = c.get("totp_secret") or None
    etat = c.get("totp_etat") or ("on" if secret else "off")
    if etat not in ("on", "off", "pending", "choix") or (etat == "on" and not secret):
        raise RepriseErreur(f"double authentification de {u} illisible")
    return (u, "desactive" if c.get("desactive") else h, role(c.get("role")), secret if etat == "on" else None, etat,
            float(c.get("cree") or time.time()), _reel(c.get("derniere")), c.get("origine") or "web")


def _jeton(j: dict) -> tuple:
    if not _EMPREINTE.match(str(j.get("empreinte") or "")) or not j.get("id"):
        raise RepriseErreur(f"jeton {j.get('nom') or j.get('id')} illisible")
    return (str(j["id"]), str(j.get("nom") or j["id"]), role(j.get("role")), j["empreinte"],
            float(j.get("cree") or time.time()), str(j.get("cree_par") or ""), _reel(j.get("expire")), _reel(j.get("dernier")))


def _entrees(audit: list[dict], prec: str) -> list[tuple]:
    """Anciennes entrées remises dans la chaîne du socle : textes gardés, empreintes recalculées."""
    out = []
    for e in audit:
        d = e.get("detail")
        if d and not isinstance(d, str):
            d = json.dumps(d, ensure_ascii=False)
        m = str(e.get("methode") or "")
        r = {"ts": float(e["ts"]), "acteur": str(e.get("acteur") or "?")[:200], "methode": METHODES.get(m.lower(), m)[:20],
             "action": str(e.get("action") or "")[:200], "objet": str(e.get("objet") or "")[:500], "detail": (d or "")[:4000],
             "resultat": str(e.get("resultat") or "ok")[:200], "adresse": str(e.get("adresse") or "")[:100]}
        h = _empreinte(prec, r)
        out.append((r["ts"], r["acteur"], r["methode"], r["action"], r["objet"], r["detail"], r["resultat"], r["adresse"],
                    prec, h))
        prec = h
    return out


def _poser_secrets(dossier: Path, secrets: dict) -> None:
    dossier.mkdir(parents=True, exist_ok=True)
    os.chmod(dossier, 0o700)
    for nom, valeur in secrets.items():
        if not SECRETS.match(nom):
            raise RepriseErreur(f"nom de secret {nom!r}")
        if not valeur:
            continue
        f = dossier / nom
        tmp = f.with_name(f.name + ".tmp")
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as h:
            h.write(str(valeur))
        os.replace(tmp, f)


def faite(stock) -> bool:
    return stock.reglage(CLE) is not None


def abandonner(stock, erreur) -> None:
    """Ancien stockage illisible, plus jamais relu."""
    stock.poser(CLE, {"ts": time.time(), "de": None, "erreur": str(erreur)[:300]})


def executer(stock, secrets: Path, lire, version: str) -> dict | None:
    """Reprend l'ancien stockage si ce n'est pas déjà fait. Rend le résumé, ou None. RepriseErreur : rien n'a été écrit."""
    try:
        return _executer(stock, secrets, lire, version)
    except RepriseErreur:
        raise
    except Exception as e:      # noqa: BLE001 - donnée abîmée quelle qu'elle soit : une seule erreur à traiter par l'appelant
        raise RepriseErreur(f"reprise impossible : {type(e).__name__}: {e}") from e


def _executer(stock, secrets: Path, lire, version: str) -> dict | None:
    if lire is None or faite(stock):
        return None
    try:
        d = lire()
    except RepriseErreur:
        raise
    except Exception as e:
        raise RepriseErreur(f"ancienne administration illisible : {type(e).__name__}: {e}") from e
    if d is None:
        stock.poser(CLE, {"ts": time.time(), "de": None})
        return None
    comptes, jetons = [_compte(c) for c in d.get("comptes") or []], [_jeton(j) for j in d.get("jetons") or []]
    _poser_secrets(Path(secrets), d.get("secrets") or {})          # idempotent : refait si la suite échoue
    chaine = d.get("audit_chaine") or {}
    resume = {"ts": time.time(), "de": d.get("version") or "?", "comptes": len(comptes), "jetons": len(jetons),
              "reglages": sorted(d.get("reglages") or {}), "secrets": sorted(k for k, v in (d.get("secrets") or {}).items() if v),
              "audit": len(d.get("audit") or []), **({"ancienne_chaine": chaine} if chaine else {})}
    with stock.verrou:
        c = stock._ecr
        c.execute("BEGIN IMMEDIATE")
        try:
            c.executemany("INSERT INTO socle_comptes (" + ", ".join(CHAMPS_COMPTE) + ") VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(utilisateur) DO NOTHING", comptes)
            c.executemany("INSERT INTO socle_jetons (" + ", ".join(CHAMPS_JETON) + ") VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", jetons)
            for k, v in (d.get("reglages") or {}).items():
                c.execute("INSERT INTO socle_reglages (cle, valeur) VALUES (?,?) ON CONFLICT(cle) DO NOTHING", (k, json.dumps(v)))
            der = c.execute("SELECT empreinte FROM socle_audit ORDER BY id DESC LIMIT 1").fetchone()
            entrees = _entrees([*(d.get("audit") or []),
                                {"ts": time.time(), "acteur": "systeme", "methode": "systeme", "action": "admin.reprise",
                                 "objet": version, "detail": {k: v for k, v in resume.items() if k != "ts"},
                                 "resultat": "ok" if chaine.get("ok", True) else "echec"}], der[0] if der else ZERO)
            c.executemany("INSERT INTO socle_audit (ts, acteur, methode, action, objet, detail, resultat, adresse, prec, "
                          "empreinte) VALUES (?,?,?,?,?,?,?,?,?,?)", entrees)
            c.execute("INSERT INTO socle_reglages (cle, valeur) VALUES (?,?)", (CLE, json.dumps(resume)))
            c.execute("COMMIT")
        except sqlite3.Error as e:
            c.execute("ROLLBACK")
            raise RepriseErreur(f"reprise impossible : {e}") from e
        except BaseException:
            c.execute("ROLLBACK")
            raise
    log.warning("administration de la version %s reprise : %d compte(s), %d jeton(s), %d entrée(s) d'audit", resume["de"],
                len(comptes), len(jetons), resume["audit"])
    return resume
