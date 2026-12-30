# SPDX-License-Identifier: AGPL-3.0-or-later
"""Vie de la configuration signée d'une appliance (docs/appliance.md, « Règles de la configuration »), quel que soit son
format (`moteur.FORMAT`). Le socle garde les versions, compare et alerte ; ici : ce qui est signé, ce qui est en service,
et les seuls chemins qui écrivent une version : une personne (`changer`, `retour`) ou la première mise en service
(`premiere`)."""
from __future__ import annotations

import contextlib
import json
import os
import tempfile
from typing import NamedTuple

from . import moteur as m

TAILLE_MAX = 4 << 20                       # même borne que le socle


class Signee(NamedTuple):
    etat: str                              # aucune | illisible | valable
    n: int | None
    config: dict | None
    refusees: list
    premiere: bool                         # première mise en service : seul cas où un démarrage enregistre
    raison: str                            # pourquoi « illisible »


def signee() -> Signee:
    """Dernière version valable, lue par le socle puis par le format de l'appli. Une version signée que le format refuse est
    écartée comme une signature fausse : la précédente est prise."""
    s = m.socle()
    c = s.config_courante()
    refusees = list(c.get('refusees') or [])
    etat = c.get('etat') or ('valable' if c.get('n') is not None else
                             'illisible' if refusees or c.get('cle_absente') or c.get('indisponible') else 'aucune')
    raison = ''
    if etat == 'valable':
        # la dernière version valable d'abord, puis les précédentes : signature vérifiée pour chacune
        for n in [c['n'], *(v['n'] for v in s.config_liste() if v['n'] < c['n'] and v.get('valide'))]:
            try:
                return Signee('valable', n, m.FORMAT.lire(s.config_lire(n)), refusees, False, raison)
            except Exception as e:  # noqa: BLE001 - version illisible : la précédente
                refusees.append(n)
                raison = raison or f'version {n} : {str(e)[:200]}'
        return Signee('illisible', None, None, refusees, False, raison)
    if etat == 'aucune':
        return Signee('aucune', None, None, [], True, '')
    # disque de données neuf : ni clé de signature, ni trace d'un premier démarrage. Un état présent = clé perdue ou retirée
    neuf = bool(c.get('cle_absente')) and not os.path.lexists(m.ETAT)
    raison = 'clé de signature absente du disque de données' if c.get('cle_absente') else \
        'disque de données absent ou refusé' if c.get('indisponible') else 'signatures fausses'
    return Signee('illisible', None, None, refusees, neuf, raison)


def courante() -> dict:
    """Configuration signée ; à défaut la dernière appliquée (copie de root), puis celle d'une machine neuve."""
    d = signee().config
    if d is not None:
        return d
    b = m.lire_sans_lien(m.SYSTEME, TAILLE_MAX)
    if b:
        with contextlib.suppress(ValueError):
            return m.FORMAT.lire(b)
    return m.FORMAT.defaut()


def _enregistrer(d: dict, motif: str, auteur: str) -> dict:
    os.makedirs(m.RUN, mode=0o750, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=m.RUN, prefix='config-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(m.FORMAT.texte(d))
        return m.socle().config_enregistrer(tmp, m._auteur(auteur), str(motif)[:200])
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


def reelle() -> str:
    """Réglages en service, au format exact d'une version signée (crochet SOCLE_CONFIG_REELLE). Lève si un réglage ne se
    lit pas : jamais un texte incomplet, que le socle prendrait pour un changement."""
    return m.FORMAT.texte(m.FORMAT.reels(signee().config))


def ecart() -> list[dict]:
    """Différences entre la version signée et les réglages en service, à l'instant ; [] sans version valable."""
    s = signee()
    return m.FORMAT.diff(m.FORMAT.reels(s.config), s.config) if s.config is not None else []


def _appliquer(r: dict, d: dict) -> dict:
    """Enregistrée puis appliquée, même « inchangée » si les réglages en service sont différents."""
    if r.get('inchange'):
        try:
            if not ecart():
                return {'n': r.get('n'), 'inchange': True}
        except Exception as e:  # noqa: BLE001 - réglages en service illisibles : appliquer les remet
            m.journal(f'réglages en service illisibles, version signée appliquée : {e}', 'user.warning')
    try:
        return {'n': r.get('n'), 'inchange': r.get('inchange'), **m.FORMAT.appliquer(d)}
    except Exception as e:  # noqa: BLE001 - la version est enregistrée : le dire, avec la suite
        raise m.Refus(f'configuration enregistrée en version {r.get("n")}, mais pas entièrement en service : {str(e)[:400]}') from e


def changer(d: dict, motif: str, auteur: str) -> dict:
    """Changement fait par une personne : validé, enregistré en version signée, appliqué."""
    d = m.FORMAT.valider(d)
    return _appliquer(_enregistrer(d, motif, auteur), d)


def revenir(cour: dict, ancienne: dict) -> dict:
    """Ce qu'un retour remet en service : jamais un accès, un groupe ou un secret d'avant (`Format.revenir`)."""
    return m.FORMAT.valider(m.FORMAT.revenir(cour, ancienne))


def retour(n: int, motif: str, auteur: str) -> dict:
    d = revenir(courante(), m.FORMAT.lire(m.socle().config_lire(n)))
    return {'depuis': n, **_appliquer(_enregistrer(d, motif, auteur), d)}


def revenir_fichier(actuelle: str, ancienne: str, sortie: str) -> None:
    """Crochet SOCLE_CONFIG_REVENIR : version choisie au menu de démarrage ou reprise de la destination de sauvegarde, avant que
    le socle la signe. `actuelle` : « - » sans version valable."""
    _ecrire_neuf(sortie, m.FORMAT.texte(revenir(courante() if actuelle == '-' else _fichier(actuelle), _fichier(ancienne))))


def premiere(d: dict, motif: str) -> dict:
    """Première mise en service. Refusée dès qu'une version existe, valable ou non : un démarrage n'écrase rien."""
    s = signee()
    if not s.premiere:
        raise m.Refus(f'configuration déjà enregistrée ({s.etat}) : un démarrage n\'en écrit pas')
    return _enregistrer(m.FORMAT.valider(d), motif, m.NOM)


def demarrage() -> dict:
    """``<appli>-ctl socle-config`` (avant le réseau et les services) : dernière version valable écrite dans le système.
    N'enregistre rien. Aucune valable : alerte, et la dernière copie appliquée garde la machine joignable."""
    s = m.socle()
    cc, sg = s.config_courante(), signee()
    nb, en_service = len(sg.refusees), f'version {sg.n} appliquée' if sg.n is not None else 'aucune version appliquée'
    if cc.get('cle_absente'):
        # disque de données neuf ou remplacé : rien n'est vérifiable, ce n'est pas une configuration modifiée
        s.alerte('socle-config-cle', 'danger',
                 'configuration : clé de signature absente du disque de données (disque neuf ou remplacé) ; '
                 f'{nb} version(s) présente(s) invérifiable(s), aucune appliquée — restaurer la sauvegarde '
                 'de l\'application ou reconfigurer la machine')
    elif cc.get('indisponible'):
        s.alerte('socle-config-indisponible', 'danger',
                 'configuration : disque de données absent ou refusé : la configuration signée ne peut pas être '
                 f'vérifiée ; {nb} version(s) présente(s), aucune appliquée — voir l\'état de liaison du '
                 'disque de données (page Système immuable)')
    elif cc.get('refusees'):
        s.alerte('socle-config-refusee', 'danger',
                 f'configuration : version(s) {", ".join(map(str, cc["refusees"]))} modifiée(s) hors de l\'interface '
                 f'(signature fausse) — refusée(s) ; {en_service}')
    if cc.get('n') is not None and sg.raison:
        s.alerte('socle-config-invalide', 'danger', f'configuration invalide : {sg.raison} ; {en_service}')
    if cc.get('retour_arriere'):
        s.alerte('socle-config-retour-arriere', 'danger',
                 f'configuration : la dernière version écrite par la machine ({cc.get("derniere_ecrite")}) a disparu '
                 f'de la partition de configuration ; {en_service}')
    rep = {'etat': sg.etat, 'n': sg.n, 'refusees': sg.refusees, 'cle_absente': bool(cc.get('cle_absente')),
           'indisponible': bool(cc.get('indisponible'))}
    d = sg.config
    if d is None:
        b = m.lire_sans_lien(m.SYSTEME, TAILLE_MAX)
        with contextlib.suppress(ValueError):
            d = m.FORMAT.lire(b) if b else None
    if d is not None:
        rep.update(m.FORMAT.ecrire(d))
    return rep


# ============================================================================================== crochets de la console et du socle
def _fichier(chemin: str) -> dict:
    return m.FORMAT.lire(m.lire_sans_lien(chemin, TAILLE_MAX) or b'')


def console_lire(chemin: str) -> dict:
    d = _fichier(chemin)
    return {**m.FORMAT.identite(d), 'langue': m.FORMAT.langue(d)}


def console_ecrire(config: str, identite: str, sortie: str) -> None:
    """Configuration donnée + nouvelle identité, validée, écrite dans SORTIE (fichier du socle, dossier root en RAM)."""
    ident = json.loads(m.lire_sans_lien(identite, 1 << 20) or b'null')
    if not isinstance(ident, dict):
        raise ValueError('identité : objet attendu')
    ident.pop('langue', None)
    _ecrire_neuf(sortie, m.FORMAT.texte(m.FORMAT.avec_identite(_fichier(config), ident)))


def _ecrire_neuf(sortie: str, t: str) -> None:
    fd = os.open(sortie, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(t)


def appliquer_fichier(chemin: str) -> dict:
    """Crochet SOCLE_CONFIG_APPLIQUER : version signée appliquée à chaud ; une exception fait redémarrer le socle."""
    return m.FORMAT.appliquer(_fichier(chemin))
