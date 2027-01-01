# SPDX-License-Identifier: AGPL-3.0-or-later
"""python3 -m ksocle.appliance.controle <dépôt de l'appli> : l'appli prend le moteur commun, elle ne le recopie pas.

Refus (code 1) : fichier du moteur recopié (même nom dans le paquet de déclaration, ou fonctions reprises du moteur), page,
page de setup, script ou unité communs présents dans le dépôt, essais communs absents ou modifiés, crochet du socle absent d'app.conf.
Joué par les essais communs et par build-appli.sh.

Autre arborescence : --appliance DOSSIER (défaut appliance), --declaration CHEMIN (dossier du paquet ou fichier .py ; défaut
<appliance>/<appli>_socle), --nom APPLI (défaut : nom de la déclaration), --essais DOSSIER (défaut <appliance>/tests/commun)."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
MOTEUR = ('moteur', 'premier', 'voie', 'agent', 'ctl', 'cycle', 'formats', 'unites', 'certificat')
CROCHETS = {'SOCLE_SAIN': 'socle-sain', 'SOCLE_ALERTE': 'socle-alerte', 'SOCLE_NETTOYAGE_PRET': 'socle-nettoyage-pret',
            'SOCLE_VOIE_PRETE': 'socle-voie-prete', 'SOCLE_INSTALLATION_QUESTIONS': 'socle-installation',
            'SOCLE_INSTALLATION_AUTO': 'socle-installation-auto', 'SOCLE_CONSOLE': 'socle-console',
            'SOCLE_CONFIG_APPLIQUER': 'socle-appliquer', 'SOCLE_CONFIG_REELLE': 'socle-config-reelle',
            'SOCLE_CONFIG_REVENIR': 'socle-config-revenir', 'SOCLE_CONFIG_DESTINATION': 'socle-config-destination', 'SOCLE_COUPURE': 'coupure',
            'SOCLE_REINITIALISER': 'socle-reinitialiser'}
IGNORES = {'_vendor', 'node_modules', '.git', 'dist', '__pycache__', 'socle-immuable', '.venv', 'commun'}
COMMUNES_MAX = 2                    # fonctions homonymes tolérées (main, valider…) avant de parler de copie


def _fonctions(p: Path) -> dict[str, str]:
    """{nom: corps normalisé} des fonctions de plus de trois instructions."""
    try:
        arbre = ast.parse(p.read_text(encoding='utf-8'))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return {}
    return {n.name: ast.dump(ast.Module(n.body[1:] if ast.get_docstring(n) else n.body, []))
            for n in ast.walk(arbre) if isinstance(n, ast.FunctionDef) and len(n.body) > 3}


def _unite_propre(declaration: Path) -> bool:
    """`unite_propre=True` dans l'appel à declarer, lu sans exécuter la déclaration."""
    p = declaration / '__init__.py' if declaration.is_dir() else declaration
    return any(isinstance(n, ast.keyword) and n.arg == 'unite_propre' and getattr(n.value, 'value', None) is True
               for n in ast.walk(ast.parse(p.read_text(encoding='utf-8')))) if p.is_file() else False


def _fichiers(racine: Path, motif: str):
    for p in racine.rglob(motif):
        if p.is_file() and not IGNORES & set(p.relative_to(racine).parts):
            yield p


def ecarts(depot: Path, appliance: str = 'appliance', declaration: str = '', nom: str = '', essais: str = '') -> list[str]:
    """Chemins relatifs au dépôt."""
    out = []
    app = depot / appliance
    if not app.is_dir():
        return [f'{appliance} : dossier absent']
    paquet = depot / declaration if declaration else \
        next((p for p in sorted(app.iterdir()) if p.is_dir() and p.name.endswith('_socle')), None)
    if paquet is None or not paquet.exists():
        return [f'{declaration or f"{appliance}/<appli>_socle"} absent']
    if not nom and not paquet.name.endswith('_socle'):
        return [f'{declaration} : nom de l\'appli à donner (--nom)']
    nom = nom or paquet.name.removesuffix('_socle').replace('_', '-')
    out += [f'{(paquet / f"{x}.py").relative_to(depot)} : fourni par ksocle.appliance' for x in MOTEUR if (paquet / f'{x}.py').exists()]
    communes = {}
    for p in ICI.glob('*.py'):
        communes |= _fonctions(p)
    for p in _fichiers(depot, '*.py'):
        if 'tests' in p.relative_to(depot).parts:
            continue
        f = _fonctions(p)
        pareils = sorted(n for n, corps in f.items() if communes.get(n) == corps)
        if len(pareils) > COMMUNES_MAX:
            out.append(f'{p.relative_to(depot)} : {len(pareils)} fonctions recopiées de ksocle.appliance ({", ".join(pareils[:4])}…)')
    out += [f'{p.relative_to(depot)} : servi depuis ksocle (/ksocle/appliance/immuable.js)' for p in _fichiers(depot, 'immuable.js')]
    out += [f'{p.relative_to(depot)} : page de setup recopiée, prise dans ksocle (ksocle/page_setup/generer.py)'
            for m in ('page.wasm.gz', 'setup.schema.json') for p in _fichiers(depot, m)]
    from .unites import COMMUNES, _nom
    d = app / 'systemd'
    out += [f'{appliance}/systemd/{_nom(nom, u)} : unité commune, fabriquée par « {nom}-ctl unites » (compléments : '
            f'{nom}.service.d/)' for u in COMMUNES[_unite_propre(paquet):] if (d / _nom(nom, u)).exists()]
    essais = essais or f'{appliance}/tests/commun'
    commun = depot / essais
    attendus = json.loads((ICI / 'essais.json').read_text(encoding='utf-8'))        # écrit par tools/construire-wheel.py
    presents = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in commun.glob('*.py')} if commun.is_dir() else {}
    out += [f'{essais}/{n} : {"absent" if n not in presents else "modifié"} (tools/integrer.py --essais)'
            for n, b in attendus.items() if presents.get(n) != b]
    out += [f'{essais}/{n} : n\'est pas un essai commun' for n in presents.keys() - attendus.keys()]
    conf = app / 'socle' / 'app.conf'
    t = conf.read_text(encoding='utf-8') if conf.is_file() else ''
    out += [f'app.conf : {k}="/usr/sbin/{nom}-ctl {c}" attendu' for k, c in CROCHETS.items()
            if not re.search(rf'^{k}="?/usr/sbin/{re.escape(nom)}-ctl {c}"?$', t, re.M)]
    if not re.search(r'^SOCLE_COULEUR="?#[0-9a-fA-F]{6}"?$', t, re.M):
        out.append('app.conf : SOCLE_COULEUR="#rrvvbb" attendu (écran de la machine)')
    # accès système : root seul ; plus de compte ni de mode maintenance
    for p in _fichiers(app, '*'):
        if 'tests' not in p.relative_to(depot).parts and p.suffix not in ('.png', '.gpg', '.raw') and p.stat().st_size < 1 << 20 \
                and re.search(rf'SOCLE_COMPTE_MAINTENANCE|\b{re.escape(nom)}-ops\b'.encode(), p.read_bytes()):
            out.append(f'{p.relative_to(depot)} : compte de maintenance, remplacé par l\'accès système (root)')
    return out


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog='python3 -m ksocle.appliance.controle')
    p.add_argument('depot')
    p.add_argument('--appliance', default='appliance')
    for o in ('--declaration', '--nom', '--essais'):
        p.add_argument(o, default='')
    a = p.parse_args(argv)
    e = ecarts(Path(a.depot).resolve(), a.appliance, a.declaration, a.nom, a.essais)
    for x in e:
        print(f'REFUS : {x}', file=sys.stderr)
    return 1 if e else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
