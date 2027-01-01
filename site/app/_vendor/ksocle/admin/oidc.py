# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connexion OIDC standard (OpenID Connect Core 1.0, flux « authorization code » + PKCE S256) : fournisseurs
préréglés, lecture des claims (chemin imbriqué, tableau, chaîne ou objet), vérification de l'id_token, résumé masqué
des claims pour le bouton « Tester la connexion ».

Les préréglages ne font que remplir le formulaire (modèle d'émetteur, portées, claims, consignes à déclarer chez le
fournisseur) : le flux est le même pour tous. Sources des préréglages : docs/admin.md § « Connexion OIDC ».

Sécurité (docs/admin.md) : state (usage unique, 10 min), nonce (comparé à l'id_token), PKCE S256, redirect URI
mémorisée avec le state (jamais recalculée au retour), paramètre `iss` du retour (RFC 9207) comparé à l'émetteur,
id_token : signature asymétrique seulement (jamais HS* ni none), algorithme annoncé par la découverte, `iss` exact,
`aud` = client_id (et `azp` si plusieurs audiences), `exp` / `iat` exigés, 60 s de tolérance d'horloge. Aucun jeton
n'est gardé, renvoyé au navigateur ni journalisé.
"""
from __future__ import annotations

import hmac
import re
import time

from .. import paresse

jwt = paresse.module("jwt")

# --------------------------------------------------------------------------------------------- fournisseurs préréglés
# emetteur : modèle ({…} = à remplacer ; refusé tel quel à l'enregistrement) ; claim_groupes : chemins séparés par
# des virgules ; declarer : clé de texte de l'interface (i18n.js « oidc.d_<id> ») ; type_client : celui conseillé.
FOURNISSEURS: dict[str, dict] = {
    "keycloak": {"nom": "Keycloak", "emetteur": "https://{hôte}/realms/{realm}",
                 "portees": "openid profile email", "claim_groupes": "groups",
                 "claim_utilisateur": "preferred_username", "type_client": "confidentiel", "end_session": True},
    "entra": {"nom": "Microsoft Entra ID", "emetteur": "https://login.microsoftonline.com/{tenant-id}/v2.0",
              "portees": "openid profile email", "claim_groupes": "groups, roles",
              "claim_utilisateur": "preferred_username", "type_client": "confidentiel", "end_session": True},
    "authentik": {"nom": "authentik", "emetteur": "https://{hôte}/application/o/{slug}/",
                  "portees": "openid profile email", "claim_groupes": "groups",
                  "claim_utilisateur": "preferred_username", "type_client": "confidentiel", "end_session": True},
    "authelia": {"nom": "Authelia", "emetteur": "https://{hôte}",
                 "portees": "openid profile email groups", "claim_groupes": "groups",
                 "claim_utilisateur": "preferred_username", "type_client": "confidentiel", "end_session": False},
    "pocketid": {"nom": "Pocket ID", "emetteur": "https://{hôte}",
                 "portees": "openid profile email groups", "claim_groupes": "groups",
                 "claim_utilisateur": "preferred_username", "type_client": "confidentiel", "end_session": True},
    "zitadel": {"nom": "Zitadel", "emetteur": "https://{instance}.zitadel.cloud",
                "portees": "openid profile email urn:zitadel:iam:org:projects:roles",
                "claim_groupes": "urn:zitadel:iam:org:project:roles",
                "claim_utilisateur": "preferred_username", "type_client": "confidentiel", "end_session": True},
    "okta": {"nom": "Okta", "emetteur": "https://{org}.okta.com/oauth2/default",
             "portees": "openid profile email groups", "claim_groupes": "groups",
             "claim_utilisateur": "preferred_username", "type_client": "confidentiel", "end_session": True},
    "google": {"nom": "Google", "emetteur": "https://accounts.google.com",
               "portees": "openid profile email", "claim_groupes": "email, hd",
               "claim_utilisateur": "email", "type_client": "confidentiel", "end_session": False},
    "dex": {"nom": "Dex", "emetteur": "https://{hôte}/dex",
            "portees": "openid profile email groups", "claim_groupes": "groups",
            "claim_utilisateur": "preferred_username", "type_client": "confidentiel", "end_session": False},
    "autre": {"nom": "OIDC", "emetteur": "", "portees": "openid profile email", "claim_groupes": "groups",
              "claim_utilisateur": "preferred_username", "type_client": "confidentiel", "end_session": True},
}
TYPES_CLIENT = ("confidentiel", "public")
AUTH_CLIENT = ("auto", "client_secret_basic", "client_secret_post")
# signatures admises pour l'id_token : asymétriques seulement (HS* = secret partagé, none = sans signature : refusés)
ALGOS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA")
HORLOGE = 60                     # tolérance d'horloge (s) sur exp / iat / nbf
CHEMINS_MAX = 5
_CHEMIN = re.compile(r"^[A-Za-z0-9_:\-/.{}]{1,200}$")
# claims jamais montrés en clair par « Tester la connexion » (liaison de session, anti-rejeu, empreintes de jetons)
MASQUES = frozenset({"nonce", "at_hash", "c_hash", "s_hash", "sid", "session_state", "jti", "_claim_sources",
                     "auth_time_hash", "uti", "rh", "aio", "xms_st"})


def fournisseurs_publics() -> list[dict]:
    """Liste pour l'interface (ordre d'affichage), sans rien de secret."""
    return [{"id": k, **v} for k, v in FOURNISSEURS.items()]


def chemins(texte: str, client_id: str = "") -> list[str]:
    """« groups, roles » -> ["groups", "roles"] ; {client_id} remplacé (resource_access.{client_id}.roles)."""
    sortie = []
    for morceau in (texte or "").split(","):
        m = morceau.strip()
        if m:
            sortie.append(m.replace("{client_id}", client_id))
    return sortie


def chemins_valides(texte: str, requis: bool = False) -> bool:
    lst = chemins(texte)
    if requis and not lst:
        return False
    return len(lst) <= CHEMINS_MAX and all(_CHEMIN.match(c) for c in lst)


def lire_chemin(claims: dict, chemin: str):
    """Valeur au bout d'un chemin à points (`realm_access.roles`, `resource_access.mon.client.roles`) : à chaque
    niveau, la clé la plus longue qui existe (un identifiant de client peut contenir des points) ; nom complet tenté
    d'abord (`urn:zitadel:iam:org:project:roles`). None si absent."""
    if chemin in claims:
        return claims[chemin]
    parts = chemin.split(".")

    def aller(noeud, i):
        if i == len(parts):
            return noeud
        if not isinstance(noeud, dict):
            return None
        for j in range(len(parts), i, -1):
            cle = ".".join(parts[i:j])
            if cle in noeud:
                r = aller(noeud[cle], j)
                if r is not None:
                    return r
        return None

    return aller(claims, 0)


def valeurs(v) -> list[str]:
    """Tableau -> ses éléments texte ; chaîne -> [chaîne] ; objet -> ses clés (rôles Zitadel) ; sinon []."""
    if isinstance(v, str):
        return [v] if v.strip() else []
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return [str(v)]
    if isinstance(v, dict):
        return [str(k) for k in v][:500]
    if isinstance(v, list):
        return [str(x) for x in v if isinstance(x, (str, int)) and not isinstance(x, bool)][:500]
    return []


def groupes_des_claims(claims: dict, cfg: dict) -> tuple[list[str], list[str]]:
    """-> (groupes / rôles trouvés, chemins présents). `email` n'est retenu que si `email_verified` vaut vrai (booléen)."""
    trouves, presents = [], []
    for c in chemins(cfg.get("claim_groupes", ""), cfg.get("client_id", "")):
        v = lire_chemin(claims, c)
        if v is None:
            continue
        if c == "email" and (claims.get("email_verified") is not True or not isinstance(v, str) or "@" not in v):
            continue                     # adresse non vérifiée (ou absente, ou chaîne « false ») : jamais un groupe
        presents.append(c)
        for x in valeurs(v):
            if x not in trouves:
                trouves.append(x)
    return trouves, presents


def nom_utilisateur(claims: dict, cfg: dict) -> str:
    """Claim du nom réglé, sinon email, sinon sub ; caractères de contrôle retirés, 256 au plus."""
    for c in (cfg.get("claim_utilisateur") or "preferred_username", "email", "sub"):
        v = lire_chemin(claims, c)
        if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip():
            return re.sub(r"[\x00-\x1f\x7f]", "", str(v).strip())[:256]
    return ""


def depassement_groupes(claims: dict) -> bool:
    """Entra ID : trop de groupes pour le jeton (« groups overage ») -> `_claim_names.groups` ou `hasgroups`."""
    noms = claims.get("_claim_names")
    return bool(claims.get("hasgroups")) or (isinstance(noms, dict) and "groups" in noms)


def _court(v, n: int = 200):
    if isinstance(v, str):
        return v if len(v) <= n else v[:n] + "…"
    if isinstance(v, list):
        return [_court(x, n) for x in v[:50]] + (["…"] if len(v) > 50 else [])
    if isinstance(v, dict):
        return {str(k)[:100]: _court(x, n) for k, x in list(v.items())[:50]}
    return v


def claims_masques(claims: dict) -> dict:
    """Claims à montrer à l'administrateur : valeurs de liaison / anti-rejeu masquées, longueurs bornées."""
    return {k: ("•••" if k in MASQUES else _court(v)) for k, v in list(claims.items())[:100]}


def emetteurs(issuer: str) -> list[str]:
    """Valeurs admises pour `iss` : celle de la découverte, à l'octet près ; Google signe aussi sans « https:// »
    (developers.google.com/identity/openid-connect/openid-connect, « Validating an ID token »)."""
    return [issuer, "accounts.google.com"] if issuer == "https://accounts.google.com" else [issuer]


def completer_userinfo(claims: dict, info: dict) -> dict:
    """Claims de l'id_token complétés par ceux de UserInfo (Authelia y met les groupes par défaut) : UserInfo n'est
    retenu que si son `sub` est celui de l'id_token (OIDC Core § 5.3.4) ; l'id_token garde la priorité."""
    if not isinstance(info, dict) or info.get("sub") != claims.get("sub"):
        return claims
    return {**{k: v for k, v in info.items() if k not in ("iss", "aud", "exp", "iat", "nbf", "nonce")}, **claims}


def verifier_id_token(idt: str, cles: "jwt.PyJWKSet", meta: dict, client_id: str, nonce: str) -> dict:
    """id_token -> claims vérifiés (signature, alg, iss, aud, azp, exp, iat, nbf, nonce) ; jwt.PyJWTError sinon."""
    if not isinstance(idt, str) or not idt or len(idt) > 64 * 1024:
        raise jwt.InvalidTokenError("id_token absent")
    entete = jwt.get_unverified_header(idt)
    alg = entete.get("alg")
    annonces = meta.get("id_token_signing_alg_values_supported") or ["RS256"]
    permis = [a for a in ALGOS if a in annonces]
    if isinstance(alg, str) and alg.upper().startswith("HS"):
        # authentik sans clé de signature choisie signe en HS256 avec le secret du client : refusé
        raise jwt.InvalidAlgorithmError(f"algorithme {alg} refusé (secret partagé) : choisir une clé de signature "
                                        f"asymétrique (RS256, ES256…) chez le fournisseur")
    if alg not in permis:
        raise jwt.InvalidAlgorithmError(f"algorithme {alg!r} non admis ({', '.join(permis) or 'aucun'})")
    kid = entete.get("kid")
    famille = {"RS": "RSA", "PS": "RSA", "ES": "EC", "Ed": "OKP"}.get(alg[:2])
    candidates = [k for k in cles.keys if (kid is None or k.key_id == kid) and getattr(k, "key_type", famille) == famille]
    if not candidates:
        raise jwt.PyJWKError(f"clé {kid!r} absente du JWKS")
    erreur: Exception | None = None
    claims = None
    for k in candidates:                 # sans « kid » : chaque clé du JWKS est essayée
        try:
            claims = jwt.decode(idt, k.key, algorithms=[alg], audience=client_id, issuer=emetteurs(meta["issuer"]),
                                leeway=HORLOGE, options={"require": ["exp", "iat", "iss", "aud", "sub"]})
            break
        except (jwt.InvalidSignatureError, jwt.InvalidKeyError, jwt.PyJWKError, TypeError, ValueError) as e:
            erreur = e
    if claims is None:
        raise erreur or jwt.InvalidSignatureError("signature invalide")
    aud = claims.get("aud")
    if ("azp" in claims or (isinstance(aud, list) and len(aud) > 1)) and claims.get("azp") != client_id:
        raise jwt.InvalidAudienceError("azp différent du client")         # OIDC Core § 3.1.3.7, points 4 et 5
    if not isinstance(claims.get("nonce"), str) or not nonce or not hmac.compare_digest(claims["nonce"], nonce):
        raise jwt.InvalidTokenError("nonce absent ou différent")
    if claims["iat"] > time.time() + HORLOGE:
        raise jwt.ImmatureSignatureError("iat dans le futur")
    return claims
