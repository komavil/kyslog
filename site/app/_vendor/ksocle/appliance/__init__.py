# SPDX-License-Identifier: AGPL-3.0-or-later
"""Moteur commun des appliances à deux images (docs/appliance.md). L'appli déclare ce qui lui est propre dans
`appliance/<appli>_socle/__init__.py`, par un seul appel à `declarer` ; tout le reste est ici, jamais recopié
(`ksocle.appliance.controle`). Bibliothèque standard seulement : root n'importe ni le code de l'appli ni ses paquets."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, NamedTuple


class ErreurDeclaration(RuntimeError):
    """Déclaration absente ou incohérente : rien ne démarre avec des valeurs devinées."""


class Travail(NamedTuple):
    """Travail annoncé par le service (ksocle.appliance.travaux). `duree`, en secondes : au-delà il est tenu pour bloqué et
    ne retient plus une mise à jour ; None = jamais."""
    fr: str
    en: str
    duree: int | None


# annoncé par ksocle (travaux.RESTAURATION) : connu de toute appli sans être déclaré, intouchable
RESTAURATION = 'restauration_ksocle'
COMMUNS = {RESTAURATION: Travail('restauration de la sauvegarde de l\'application en cours', 'application backup being restored', 2 * 3600)}


@dataclass(frozen=True)
class Declaration:
    nom: str
    uid: int                                            # uid = gid, fixes : propriétaire des fichiers du disque de données ; 0 = root
    depot: str
    paquet: str = 'app'                                 # paquet Python du service : <paquet>.main:app, <paquet>/_vendor
    port_https: int = 8443
    redirections: dict = field(default_factory=dict)    # {(protocole, port public): port du service}
    sante: str = '/api/v1/health'
    module_ctl: str = ''                                # défaut : <paquet>.ctl
    var_donnees: str = ''
    travaux: dict = field(default_factory=dict)
    intouchables: tuple = ()                            # noms de `travaux` que personne n'interrompt, même en forçant
    reports_max: int = 12
    env: Callable | None = None                         # (adresse, langue, secret) -> dict
    banniere: Callable | None = None                    # (adresse) -> {'fr': [[libellé, valeur]], 'en': …}
    actions: tuple = ()
    actions_intouchables: dict = field(default_factory=dict)     # {action: (fr, en)} : exécutée par root, jamais interrompue non plus
    actions_page: tuple = ()                            # celles de `actions` que la page peut demander (/immuable/propre/<action>)
    op: Callable | None = None                          # (action, args, confirmer) -> résultat, None = action commune
    ctl: Callable | None = None                         # (commande, args) -> code, None = commande inconnue
    occupe: Callable | None = None                      # (complet[, voie]) -> ([(fr, en)] en cours : jamais coupé, [(fr, en)] bloqués)
    pause: Callable | None = None                       # (voie, duree) : pause posée pour `duree` secondes, 0 = levée
    ecarts: dict = field(default_factory=dict)          # {voie jamais permise ou unité laissée en marche: raison}
    entree: str = 'main'                                # module du service dans le paquet : <paquet>.<entree>:app
    unite_propre: bool = False                          # service root : appliance/systemd/<appli>.service est celle de l'appli
    unites: tuple = ()                                  # autres unités exigées actives par le contrôle de santé
    sante_plus: Callable | None = None                  # () : contrôle de santé propre, lève si malade
    appelants: dict = field(default_factory=dict)       # {uid: actions} : autres comptes du moteur root, chacun sur son socket
    setup_plus: tuple = ()                              # réglages propres du fichier de setup : {'cle', 'motif', 'secret'}
    premier: Callable | None = None                     # (config, etat) : à chaque démarrage, dossiers prêts, avant les services
    deploiement: Callable | None = None                 # (propriétés, adresse) : une fois, à la première mise en service
    services: Callable | None = None                    # (config, relancer) -> bool : environnement des autres services
    assouplir: dict = field(default_factory=dict)       # {propriété systemd du service: (valeur, raison)}
    coupure_garder: tuple = ()
    tables_reglages: tuple = ()                         # « fichier.sqlite:table » ou « fichier.db:table » : réglages propres, effacés par une réinitialisation
    format: object = None


APPELANTS_COMMUNES = {'apropos'}                       # seule action commune ouverte aux autres comptes
_declaration: Declaration | None = None


def declarer(**k) -> Declaration:
    """Déclaration de l'appli, contrôlée. Une seule par processus."""
    global _declaration
    d = Declaration(**k)
    if not re.fullmatch(r'[a-z][a-z0-9-]{1,30}', d.nom or ''):
        raise ErreurDeclaration('nom : minuscules, chiffres et tirets')
    if not isinstance(d.uid, int) or isinstance(d.uid, bool) or not (d.uid == 0 or 100 <= d.uid <= 999):
        raise ErreurDeclaration('uid : compte système fixe, 100 à 999, ou 0 (service root)')
    if not re.fullmatch(r'[a-z][a-z0-9_]{0,30}', d.paquet or ''):
        raise ErreurDeclaration('paquet : nom de paquet Python')
    for k, v in d.assouplir.items():
        if not re.fullmatch(r'[A-Z][A-Za-z]+', k) or not isinstance(v, tuple) or len(v) != 2 or not str(v[1]).strip() \
                or any('\n' in str(x) for x in v):
            raise ErreurDeclaration(f'assouplir : (valeur, raison) attendu pour {k}')
    if not re.fullmatch(r'[A-Za-z0-9-]+/[A-Za-z0-9._-]+', d.depot or ''):
        raise ErreurDeclaration('depot : « organisation/depot »')
    if not (d.port_https == 443 or 1024 <= d.port_https <= 65535) or not 1 <= d.reports_max <= 36:      # 36 : borne du socle
        raise ErreurDeclaration('port_https ou reports_max hors bornes')
    for (proto, public), interne in d.redirections.items():
        if proto not in ('tcp', 'udp') or not 1 <= public <= 65535 or not 1024 <= interne <= 65535:
            raise ErreurDeclaration(f'redirection invalide : {proto} {public} -> {interne}')
    if not re.fullmatch(r'[a-z][a-z0-9_]{0,30}(\.[a-z][a-z0-9_]{0,30}){0,3}', d.entree or ''):
        raise ErreurDeclaration('entree : nom de module Python')
    if d.unite_propre and (d.uid != 0 or d.assouplir):
        raise ErreurDeclaration('unite_propre : service root (uid 0) seulement, sans « assouplir »')
    for u in d.unites:
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,80}\.(service|socket|timer|path)', u):
            raise ErreurDeclaration(f'unites : unité systemd attendue, {u!r}')
    for uid, permises in d.appelants.items():
        if not isinstance(uid, int) or isinstance(uid, bool) or not 100 <= uid <= 999 or uid == d.uid:
            raise ErreurDeclaration('appelants : compte système fixe, 100 à 999, autre que celui du service')
        refusees = set(permises) - set(d.actions) - APPELANTS_COMMUNES
        if isinstance(permises, str) or not permises or refusees:
            raise ErreurDeclaration(f'appelants : actions propres à l\'appli seulement ({", ".join(sorted(map(str, refusees)))[:100]})')
    for x in d.setup_plus:
        if not isinstance(x, dict) or not re.fullmatch(r'[a-z][a-z0-9_]{0,40}', str(x.get('cle') or '')) or not x.get('motif'):
            raise ErreurDeclaration('setup_plus : {cle, motif, secret} attendu')
    for n, t in d.travaux.items():
        if not re.fullmatch(r'[a-z_]{1,30}', n) or not isinstance(t, Travail) or not t.fr or not t.en \
                or not (t.duree is None or t.duree > 0):
            raise ErreurDeclaration(f'travail invalide : {n}')
    if set(d.travaux) & set(COMMUNS) or len({t.fr for t in (*d.travaux.values(), *COMMUNS.values())}) != len(d.travaux) + len(COMMUNS):
        raise ErreurDeclaration('deux travaux portent le même nom ou le même libellé')
    if isinstance(d.intouchables, str) or not set(d.intouchables) <= set(d.travaux):
        raise ErreurDeclaration('intouchables : noms de travaux déclarés')
    if isinstance(d.actions_page, str) or not set(d.actions_page) <= set(d.actions) - {x for a in d.appelants.values() for x in a}:
        raise ErreurDeclaration('actions_page : actions du service seulement')
    for k, v in d.ecarts.items():
        if not re.fullmatch(r'soft-reboot|[A-Za-z0-9_.-]{1,80}\.service', k) or not str(v).strip():
            raise ErreurDeclaration(f'ecarts : soft-reboot ou unité de service, avec sa raison ({k!r})')
    if not set(d.actions_intouchables) <= set(d.actions) or any(
            not isinstance(v, tuple) or len(v) != 2 or not all(isinstance(x, str) and x.strip() for x in v) for v in d.actions_intouchables.values()):
        raise ErreurDeclaration('actions_intouchables : {action déclarée: (fr, en)}')
    if d.actions and d.op is None:
        raise ErreurDeclaration('actions déclarées sans « op »')
    if d.sante in d.coupure_garder:
        raise ErreurDeclaration('coupure_garder : la route de santé est toujours gardée, ne pas la répéter')
    for x in d.tables_reglages:
        if not re.fullmatch(r'[a-z0-9_-]{1,40}\.(sqlite|db):[a-z_]{1,40}', x):
            raise ErreurDeclaration(f'tables_reglages : « fichier.sqlite:table » attendu, {x!r}')
    object.__setattr__(d, 'var_donnees', d.var_donnees or f'{d.nom.upper().replace("-", "_")}_DONNEES')
    object.__setattr__(d, 'module_ctl', d.module_ctl or f'{d.paquet}.ctl')
    if d.port_https != 443:
        object.__setattr__(d, 'redirections', d.redirections or {('tcp', 443): d.port_https})
    elif ('tcp', 443) in d.redirections:
        raise ErreurDeclaration('port_https 443 : servi en direct, sans redirection')
    _declaration = d
    return d


def declaration() -> Declaration:
    if _declaration is None:
        raise ErreurDeclaration('aucune appliance déclarée (ksocle.appliance.declarer)')
    return _declaration
