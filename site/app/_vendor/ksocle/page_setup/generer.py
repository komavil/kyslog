#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fabrique la page autonome <appli>-setup.html : tout dans un seul fichier (style, code, règles en WebAssembly, schéma,
logo), sans accès réseau (Content-Security-Policy par empreintes). Même entrée, même fichier.

Usage : generer.py <appli>/setup.json --version <v> --sortie <fichier.html>
        generer.py --coeur        recompile page.wasm.gz (Rust, cible wasm32-unknown-unknown) et note l'empreinte des sources

setup.json : appli, nom, label (étiquette du volume sans « -CFG »), logo (icône, clair, sombre ; chemins relatifs au fichier) ;
facultatif : plus (réglages propres au format « <appli>-setup » : cle, motif, secret, fr, en, aide_fr, aide_en, exemple) ;
pour un format « <appli>-config » : format, fichier, schema (chemin), sections, secrets, depart."""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
SOURCES = ('Cargo.toml', 'Cargo.lock', 'src/lib.rs', 'src/regles.rs', 'src/commun.rs', 'src/crypto.rs', 'src/en.rs', 'src/iso.rs')
COMMUNES = [
    ('system', 'Système', 'System', 'Tout est facultatif : un champ vide garde la valeur par défaut.', 'Everything is optional: an empty field keeps the default value.'),
    ('network', 'Réseau', 'Network', 'Première carte réseau de la machine.', 'First network card of the machine.'),
    ('admin', 'Compte administrateur', 'Administrator account',
     'Compte de l\'interface et mot de passe de l\'appliance. Laissé vide : un code de premier accès est affiché sur la console.',
     'Account of the interface and password of the appliance. Left empty: a first access code is shown on the console.'),
    ('install', 'Installation', 'Installation', 'Pour une installation depuis l\'ISO, sur un serveur ou une VM vide. Sans objet pour l\'OVA.',
     'For an installation from the ISO, on a server or an empty VM. Not used by the OVA.'),
]


def empreinte_sources() -> str:
    h = hashlib.sha256()
    for n in SOURCES:
        h.update(n.encode() + b'\0' + (ICI / n).read_bytes() + b'\0')
    return h.hexdigest()


def licences(env: dict) -> str:
    """Composants Rust compilés dans le module, avec le texte de leurs licences (chaque texte une seule fois)."""
    c = ['cargo', '--offline', '--locked', '--filter-platform', 'wasm32-unknown-unknown']
    m = json.loads(subprocess.run([c[0], 'metadata', '--format-version', '1', *c[1:]], cwd=ICI, env=env, check=True, capture_output=True).stdout)
    par = {p['id']: p for p in m['packages']}
    noeuds, vus, reste = {n['id']: n for n in m['resolve']['nodes']}, set(), [m['resolve']['root']]
    while reste:                                             # dépendances normales : ni tests ni construction
        i = reste.pop()
        if i not in vus:
            vus.add(i)
            reste += [d['pkg'] for d in noeuds[i]['deps'] if any(k['kind'] is None for k in d['dep_kinds'])]
    liste, textes = [], {}
    for p in sorted((par[i] for i in vus - {m['resolve']['root']}), key=lambda p: (p['name'], p['version'])):
        n = f'{p["name"]} {p["version"]}'
        liste.append(f'{n} : {p["license"]}')
        for f in sorted(Path(p['manifest_path']).parent.iterdir()):
            if re.match(r'(?i)(licen[sc]e|copying|notice|unlicense)', f.name) and f.is_file():
                textes.setdefault(f.read_text(encoding='utf-8', errors='replace').replace('\r\n', '\n').strip(), []).append(n)
    return 'Composants / components\n\n' + '\n'.join(liste) + '\n' + ''.join(f'\n{"=" * 80}\n{", ".join(dict.fromkeys(n))}\n{"-" * 80}\n{t}\n' for t, n in textes.items())


def coeur() -> None:
    cible = os.environ.get('CARGO_TARGET_DIR') or str(ICI / 'target')
    env = {**os.environ, 'RUSTFLAGS': f'--cfg getrandom_backend="custom" --remap-path-prefix={Path.home()}/.cargo=/cargo --remap-path-prefix={ICI}=/src'}
    subprocess.run(['cargo', 'build', '--release', '--locked', '--target', 'wasm32-unknown-unknown'], cwd=ICI, env=env, check=True)
    w = Path(cible, 'wasm32-unknown-unknown/release/page_setup.wasm').read_bytes()
    (ICI / 'page.wasm.gz').write_bytes(gzip.compress(w, 9, mtime=0))
    (ICI / 'page.wasm.sources').write_text(empreinte_sources() + '\n')
    (ICI / 'LICENCES-TIERS.txt').write_text(licences(env), encoding='utf-8')
    print(f'page.wasm.gz : {(ICI / "page.wasm.gz").stat().st_size} octets')


def _uri(p: Path) -> str:
    return 'data:image/svg+xml;base64,' + base64.b64encode(p.read_bytes()).decode()


# secret commun à toutes les appliances (ksocle.setup.SECRETS_COMMUNS : même motif) : chiffré, jamais une empreinte, le socle calcule la sienne
SECRETS_COMMUNS = [{
    'cle': 'root_password', 'motif': r'^[^\x00-\x1f\x7f]{12,256}$', 'secret': True,
    'fr': 'Mot de passe root de la machine', 'en': 'Root password of the machine',
    'aide_fr': 'Facultatif, 12 caractères au moins. Menu de la console, shell et SSH quand un administrateur ouvre l\'accès système.',
    'aide_en': 'Optional, at least 12 characters. Console menu, shell and SSH when an administrator opens system access.'}]


def configuration(fichier: Path) -> dict:
    c = json.loads(fichier.read_text(encoding='utf-8'))
    ici, app = fichier.parent, c['appli']
    r = {'appli': app, 'nom': c.get('nom', app), 'label': c['label'], 'format': c.get('format', f'{app}-setup'),
         'logo': [_uri(ici / c['logo'][1]), _uri(ici / c['logo'][2])], 'icone': _uri(ici / c['logo'][0])}
    r['fichier'] = c.get('fichier', r['format'])
    if r['format'].endswith('-setup'):
        s = json.loads((ICI / 'setup.schema.json').read_text(encoding='utf-8').replace('@APPLI@', app))
        plus = [*SECRETS_COMMUNS, *c.get('plus', [])]
        for p in plus:
            if not p.get('secret'):
                s['properties']['options']['properties'][p['cle']] = {
                    'type': 'string', **{f'x-{k.replace("_", "-")}': p[k] for k in ('fr', 'en', 'aide_fr', 'aide_en', 'exemple') if p.get(k)}}
        sec = [{'cle': p['cle'], 'nom': [p['fr'], p['en']], **({'aide': [p['aide_fr'], p['aide_en']]} if p.get('aide_fr') else {})}
               for p in plus if p.get('secret')]
        opt = c.get('options_nom', [r['nom'], r['nom']])
        r.update(schema=s, plus=[{k: p[k] for k in ('cle', 'motif', 'secret') if k in p} for p in plus], secrets=sec,
                 sections=[{'cle': k, 'nom': [f, e], 'aide': [af, ae]} for k, f, e, af, ae in COMMUNES]
                 + ([{'cle': 'options', 'nom': opt}] if s['properties']['options']['properties'] else []),
                 depart={'network': {'mode': 'dhcp'}, 'admin': {'username': f'{app}-admin'}})
    else:
        r.update(schema=json.loads((ici / c['schema']).read_text(encoding='utf-8')), sections=c['sections'], secrets=c.get('secrets', []),
                 depart=c.get('depart', {}))
    return r


def page(fichier: Path, version: str) -> str:
    if (ICI / 'page.wasm.sources').read_text().strip() != empreinte_sources():
        raise SystemExit('page.wasm.gz ne correspond pas aux sources : generer.py --coeur')
    c = configuration(fichier)
    js, th, css = ((ICI / n).read_text(encoding='utf-8') for n in ('page.js', 'theme.js', 'page.css'))
    h = lambda t: "'sha256-" + base64.b64encode(hashlib.sha256(t.encode()).digest()).decode() + "'"      # noqa: E731
    csp = f"default-src 'none'; script-src {h(th)} {h(js)} 'wasm-unsafe-eval'; style-src {h(css)}; img-src data:; base-uri 'none'; form-action 'none'"
    icone = c.pop('icone')
    val = {'CSP': csp, 'TITRE': f'{c["nom"]} setup', 'NOM': c['nom'], 'VERSION': version, 'ICONE': icone, 'SCRIPT_THEME': th, 'STYLE': css, 'SCRIPT': js,
           # « < » écrit en échappement JSON : le texte d'un schéma ne peut pas fermer la balise
           'CONFIG': json.dumps(c, ensure_ascii=False, separators=(',', ':')).replace('<', '\\u003c'),
           'LICENCES': base64.b64encode(gzip.compress((ICI / 'LICENCES-TIERS.txt').read_bytes(), 9, mtime=0)).decode(),
           'WASM': base64.b64encode((ICI / 'page.wasm.gz').read_bytes()).decode()}
    return re.sub(r'@@([A-Z_]+)@@', lambda m: val[m[1]], (ICI / 'page.html').read_text(encoding='utf-8'))


def main() -> int:
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('config', nargs='?')
    a.add_argument('--version')
    a.add_argument('--sortie')
    a.add_argument('--coeur', action='store_true')
    o = a.parse_args()
    if o.coeur:
        coeur()
    if o.config:
        if not o.version or not o.sortie:
            a.error('--version et --sortie requis')
        Path(o.sortie).write_text(page(Path(o.config).resolve(), o.version), encoding='utf-8', newline='\n')
        print(o.sortie)
    elif not o.coeur:
        a.error('setup.json ou --coeur attendu')
    return 0


if __name__ == '__main__':
    sys.exit(main())
