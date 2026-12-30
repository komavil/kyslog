# SPDX-License-Identifier: AGPL-3.0-or-later
"""Flux GitHub de l'appliance (.github/workflows/appliance.yml) : ce qui ne doit jamais changer sans être vu."""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

yaml = pytest.importorskip('yaml')
F = Path(__file__).resolve().parents[3] / '.github' / 'workflows' / 'appliance.yml'
T = F.read_text()
Y = yaml.safe_load(T)


def test_lance_a_la_main_seulement():
    assert set(Y[True]) == {'workflow_dispatch'}            # clé YAML « on » = True
    assert Y['permissions'] == {'contents': 'read'}


def test_actions_epinglees():
    for u in re.findall(r'uses: (\S+)', T):
        assert re.fullmatch(r'[\w./-]+@[0-9a-f]{40}', u), u


def test_secrets_seulement_dans_l_environnement_protege():
    for nom, t in Y['jobs'].items():
        if 'secrets.' in str(t):
            assert t['environment'] == 'publication' and '--privileged' not in str(t), nom
        else:
            assert 'environment' not in t, nom
    assert [n for n, t in Y['jobs'].items() if 'secrets.' in str(t)] == ['signer', 'brouillon']
    assert [n for n, t in Y['jobs'].items() if t.get('permissions')] == ['brouillon']


def test_publication_en_brouillon_et_rien_d_autre():
    lignes = [x for x in T.splitlines() if 'gh release create' in x]
    assert len(lignes) == 1 and '--draft' in lignes[0]
    assert 'release upload' not in T and 'git push' not in T and 'release edit' not in T


def test_scripts_du_flux_valides():
    for nom, t in Y['jobs'].items():
        for e in t['steps']:
            if 'run' in e:
                assert '${{' not in e['run'], f'{nom} : valeur du flux injectée dans un script (passer par env)'
                r = subprocess.run(['bash', '-n'], input=e['run'], text=True, capture_output=True)
                assert r.returncode == 0, r.stderr


# construction d'essai (clés jetables) et publication : deux chemins qui ne se croisent pas
APP = re.search(r'appliance/socle/([\w-]+)-publication\.gpg appli/', T.replace('" appli/', ' appli/')).group(1)
PUBLICATION = ['construire', 'signer', 'assembler', 'brouillon']


def _etape(travail, motif):
    return next(e['run'] for e in Y['jobs'][travail]['steps'] if motif in e.get('run', ''))


def test_construction_d_essai_separee_et_sans_secret():
    t = Y['jobs']['construction_essai']
    assert t['if'] == '${{ inputs.essai }}' and Y['jobs']['construire']['if'] == '${{ !inputs.essai }}'
    assert 'secrets.' not in str(t) and 'github.token' not in str(t) and 'gh release' not in str(t)
    assert '--cles-essai' in str(t)
    for n in PUBLICATION:                                    # la publication part toujours de « construire »
        assert '--cles-essai' not in str(Y['jobs'][n]) and 'construction_essai' not in str(Y['jobs'][n].get('needs', '')), n
        if n != 'construire':
            assert 'construire' in Y['jobs'][n]['needs'], n
    # rien d'autre que les livrables ne sort du travail : ni clé, ni trousseau
    depots = [e['with'] for e in t['steps'] if 'upload-artifact' in e.get('uses', '')]
    assert len(depots) == 1 and depots[0]['name'].startswith('essai-') and depots[0]['path'].startswith('dist/livrables-')
    assert 'K=/root/cles;' in str(t)


def _cle_jetable(d):
    d.mkdir(mode=0o700)
    g = ['gpg', '--homedir', str(d), '--batch', '--pinentry-mode', 'loopback', '--passphrase', 'essai']
    subprocess.run([*g, '--quick-gen-key', 'ESSAI', 'ed25519', 'sign', '1d'], check=True, capture_output=True)
    return g


@pytest.fixture
def poste(tmp_path, monkeypatch):
    if not shutil.which('gpg') or not shutil.which('gpgv'):
        pytest.skip('gpg ou gpgv absent')
    court = Path('/tmp') / f'fx{os.getpid()}'                # le chemin du socket de gpg-agent est limité à 108 octets
    shutil.rmtree(court, ignore_errors=True)
    court.mkdir(mode=0o700)
    g = _cle_jetable(court / 'k')
    travail = tmp_path / 'w'
    travail.mkdir()
    (travail / 'appliance').symlink_to(F.parents[2] / 'appliance')
    yield travail, court, g
    for d in ('k', 'trousseau'):
        subprocess.run(['gpgconf', '--homedir', str(court / d), '--kill', 'all'], capture_output=True)
    shutil.rmtree(court, ignore_errors=True)


def test_publication_refuse_un_socle_signe_par_une_cle_jetable(poste):
    w, court, g = poste
    s = court / 'publie'
    s.mkdir()
    (s / 'socle.env').write_text('VERSION=0.0.3\n')
    (s / 'SHA256SUMS').write_text(subprocess.run(['sha256sum', 'socle.env'], cwd=s, capture_output=True, text=True, check=True).stdout)
    subprocess.run([*g, '--detach-sign', '--output', str(s / 'SHA256SUMS.gpg'), str(s / 'SHA256SUMS')], check=True, capture_output=True)
    b = court / 'bin'
    b.mkdir()
    (b / 'gh').write_text(f'#!/bin/sh\nmkdir -p socle && cp {s}/* socle/\n')
    (b / 'gh').chmod(0o755)
    r = subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', _etape('signer', 'paires.py')], cwd=w, text=True, capture_output=True,
                       env={**os.environ, 'PATH': f'{b}:{os.environ["PATH"]}', 'SOCLE': '0.0.3', 'DEPOT_SOCLE': 'x/y', 'GITHUB_REPOSITORY': 'x/z'})
    assert (w / 'socle/SHA256SUMS.gpg').is_file() and r.returncode != 0, r.stdout + r.stderr
    assert not (w / 'appli').exists()                        # arrêté avant la liste des paires


def test_publication_refuse_une_appli_signee_par_une_cle_jetable(poste):
    w, court, g = poste
    (w / 'appli').mkdir()
    for n in (f'{APP}_1.0.0.manifeste', f'{APP}.paires'):
        (w / 'appli' / n).write_text('x\n')
    armure = subprocess.run([*g, '--armor', '--export-secret-keys'], capture_output=True, text=True, check=True).stdout
    r = subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', _etape('signer', '--import')], cwd=w, text=True, capture_output=True,
                       env={**os.environ, 'CLE': armure, 'PHRASE': 'essai', 'V': '1.0.0', 'RUNNER_TEMP': str(court)})
    assert r.returncode != 0 and (w / 'appli' / f'{APP}_1.0.0.manifeste.sig').is_file(), r.stdout + r.stderr
    assert not (w / 'appli' / f'{APP}.paires.sig').exists()


def test_publication_refuse_des_fichiers_d_essai(tmp_path):
    (tmp_path / 'livrables').mkdir()
    (tmp_path / 'appli').mkdir()
    (tmp_path / 'livrables' / f'{APP}-essai-1.0.0.ova').write_text('x')
    r = subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', _etape('brouillon', 'gh release create')], cwd=tmp_path, text=True, capture_output=True,
                       env={'PATH': os.environ['PATH'], 'RUNNER_TEMP': str(tmp_path), 'CLE': '', 'PHRASE': '', 'V': '1.0.0'})
    assert r.returncode != 0 and 'publication refusée' in r.stdout


def test_livrables_d_essai_nommes_essai():
    s = (F.parents[2] / 'appliance/build-appli.sh').read_text()
    assert f'$OUT/{APP}-essai-' in s and 'ESSAI.txt' in s
    # sans --cles-essai, les clés sont celles du dépôt
    assert f'CLE="$ICI/socle/{APP}-publication.gpg"' in s and 'CLE_SOCLE="$ICI/socle/socle-publication.gpg"' in s
    assert '[ -z "$ESSAI" ] || {' in s
