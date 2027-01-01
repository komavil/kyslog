# SPDX-License-Identifier: AGPL-3.0-or-later
"""<appli>-ctl (root, console de l'appliance) : crochets du socle immuable, premier démarrage, moteur root, secours.

  <appli>-ctl version | reset-admin | enroll-code [--new] | premier | socle-agent | banniere | unites DOSSIER
  <appli>-ctl socle-config | socle-config-reelle | socle-appliquer FICHIER
              | socle-config-revenir ACTUELLE|- ANCIENNE SORTIE | socle-console verifier|lire|ecrire|reset-admin ...
              | socle-config-destination envoyer FICHIER NOM | lister | recuperer NOM FICHIER TAILLE_MAX | supprimer NOM
  <appli>-ctl coupure etat | retablir --qui QUI | appliquer | question
  <appli>-ctl socle-sain | socle-alerte <code> <niveau> <message> | socle-nettoyage-pret [motif]
              | socle-voie-prete verifier|avant|apres <voie> [résultat]
              | socle-installation <langue> <montage> <mode> | socle-installation-auto
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

from . import cycle
from . import moteur as m


def console(a: list[str]) -> int:
    """Crochet SOCLE_CONSOLE (console tty1 du socle) : verifier (utilisateur et secret sur l'entrée standard, une ligne
    chacun), lire CONFIG, ecrire CONFIG IDENTITE NETPLAN SORTIE, reset-admin."""
    if not a:
        return 2
    try:
        if a[0] == 'verifier':
            lignes = sys.stdin.read(8192).split('\n')
            if len(lignes) < 2:
                return 1
            return 0 if m.verifier_console(lignes[0], lignes[1]) else 1
        if a[0] == 'lire' and len(a) == 2:
            print(json.dumps(cycle.console_lire(a[1]), ensure_ascii=False))
            return 0
        if a[0] == 'ecrire' and len(a) == 5:
            cycle.console_ecrire(a[1], a[2], a[4])
            return 0
        if a[0] == 'reset-admin':
            mdp, code = m.reset_admin()
            print(f'Mot de passe de l\'appliance / appliance password : {mdp}')
            if code:
                print(f'Code de premier accès / first access code : {code}')
            return 0 if code else 1
    except (ValueError, OSError) as e:
        print(str(e)[:300], file=sys.stderr)
        return 1
    return 2


def reelle() -> int:
    """SOCLE_CONFIG_REELLE : texte des réglages en service sur la sortie, ou un code d'échec et la raison, jamais un texte
    partiel."""
    try:
        t = cycle.reelle()
    except Exception as e:  # noqa: BLE001 - toute panne de lecture est un échec dit au socle
        print(f'réglages en service illisibles : {str(e)[:300] or type(e).__name__}', file=sys.stderr)
        return 1
    sys.stdout.write(t)
    sys.stdout.flush()
    return 0


SANS_DESTINATION = 69                    # aucune destination distante réglée (contrat du socle)
REGLAGES_ILLISIBLES = 65                 # réglages de l'appli illisibles (contrat du socle)
NOM_CONFIG = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.kconf')
CONFIG_MAX = 32 << 20
DELAI_TRANSFERT = 115                    # sous la borne du socle, qui tue ce processus à son propre délai


def destination(a: list[str]) -> int:
    """SOCLE_CONFIG_DESTINATION : transferts faits sous le compte du service, qui détient la destination et son mot de
    passe ; root ne lit et n'écrit que le fichier nommé par le socle."""
    attendu = {'envoyer': 3, 'lister': 1, 'recuperer': 4, 'supprimer': 2}
    if not a or attendu.get(a[0]) != len(a):
        print('envoyer FICHIER NOM | lister | recuperer NOM FICHIER TAILLE_MAX | supprimer NOM', file=sys.stderr)
        return 2
    nom = {'envoyer': a[-1], 'recuperer': a[1], 'supprimer': a[-1]}.get(a[0]) if len(a) > 1 else None
    if nom is not None and (not NOM_CONFIG.fullmatch(nom) or '..' in nom):
        print('nom de configuration refusé', file=sys.stderr)
        return 2
    entree, args = None, [a[0], *([nom] if nom else [])]
    if a[0] == 'envoyer':
        entree = m.lire_sans_lien(a[1], CONFIG_MAX)
        if not entree:
            print(f'{a[1]} : fichier absent, vide ou refusé', file=sys.stderr)
            return 1
    elif a[0] == 'recuperer':
        if not a[3].isdigit():
            print('taille maximale : nombre attendu', file=sys.stderr)
            return 2
        args.append(str(min(int(a[3]), CONFIG_MAX)))
    if not os.path.isdir(m.DONNEES_APP):
        return SANS_DESTINATION
    try:
        p = m.en_compte(['/usr/bin/python3', '-P', '-s', '-m', m.D.module_ctl, 'config-destination', *args],
                        DELAI_TRANSFERT, entree, m.env_ctl(), reseau=True, brut=True)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f'destination de sauvegarde : {type(e).__name__}', file=sys.stderr)
        return 1
    if p.returncode:
        print(f'destination de sauvegarde : {m.raison(p)}' if not p.stderr.strip() else m.raison(p), file=sys.stderr)
        return p.returncode if p.returncode in (SANS_DESTINATION, REGLAGES_ILLISIBLES) else 1
    if a[0] == 'lister':
        # noms venus de la destination : seuls ceux d'une configuration sont rendus
        print(''.join(f'{x}\n' for x in p.stdout.decode('utf-8', 'replace').splitlines()
                      if NOM_CONFIG.fullmatch(x) and '..' not in x), end='')
    elif a[0] == 'recuperer':
        if not 0 < len(p.stdout) <= int(args[-1]):
            print('fichier reçu vide ou trop grand', file=sys.stderr)
            return 1
        fd = os.open(a[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(p.stdout)
    return 0


def coupure(a: list[str]) -> int:
    """SOCLE_COUPURE et unités <appli>-coupure* : état tenu par root (ksocle.coupure, bibliothèque standard) ; le journal
    d'audit et l'e-mail de remise en service sont écrits sous le compte du service."""
    from .. import coupure as c
    env = m.coupure_env()
    ports = [int(x) for x in env[f'{m.N}_COUPURE_PORTS'].split(',') if x]

    def suite(r: dict) -> None:
        d = json.dumps({'par': r['par'], 'declencheurs': r['declencheurs']}, ensure_ascii=False, default=str)
        try:
            p = m.en_compte(['/usr/bin/python3', '-P', '-s', '-m', m.D.module_ctl, 'coupure-suite'], 60, d,
                            m.env_ctl(), reseau=True)
        except (OSError, subprocess.TimeoutExpired) as e:
            p = subprocess.CompletedProcess([], 1, '', type(e).__name__)
        print(p.stdout.strip() if p.returncode == 0 else
              'Journal et e-mail de remise en service non écrits. / Restore log entry and e-mail not written.')
    os.makedirs(m.COUPURE_DIR, mode=0o700, exist_ok=True)
    return c.main(a, coupure=c.Coupure(m.DONNEES_APP, m.COUPURE_DIR, ports, appli=m.NOM), apres_retablissement=suite)


def main(argv=None) -> int:
    a = list(sys.argv[1:] if argv is None else argv)
    if not a or a[0] in ('-h', '--help', 'aide'):
        print(__doc__.strip().replace('<appli>', m.NOM))
        return 0
    cmd, a = a[0], a[1:]
    if cmd == 'unites' and len(a) == 1:
        from . import unites
        return unites.ecrire(a[0])
    if os.geteuid() != 0 and cmd != 'version':
        print(f'{m.NOM}-ctl : root requis (sudo)', file=sys.stderr)
        return 1
    if cmd == 'version':
        print(m._version())
        return 0
    if cmd == 'premier':
        from . import premier
        return premier.main()
    if cmd == 'socle-agent':
        from . import agent
        agent.servir()
        return 0
    if cmd == 'banniere':
        m.banniere()
        return 0
    if cmd == 'reset-admin':
        return console(['reset-admin'])
    if cmd == 'enroll-code':
        p = m.en_compte(['/usr/bin/python3', '-P', '-s', '-m', m.D.module_ctl, 'enroll-code', *a[:1]], 60,
                        env=m.env_ctl())
        print((p.stdout or '').strip() or (p.stderr or '').strip())
        if p.returncode == 0:
            if '--new' in a[:1]:
                m.sceller_acces_console(False)
            m.banniere()
        return p.returncode
    if cmd == 'socle-config':
        if not m.actif():
            return 0
        try:
            print(json.dumps(cycle.demarrage(), ensure_ascii=False, default=str))
        except Exception as e:  # noqa: BLE001 - jamais bloquant pour le démarrage : alerte
            print(f'{m.NOM} socle-config : {e}', file=sys.stderr)
            try:
                m.alerte('socle-config-invalide', 'danger', f'configuration non réappliquée : {e}',
                         f'configuration not applied again: {m.erreur_en_anglais(e)}')
            except Exception:  # noqa: BLE001
                pass
        return 0
    if cmd == 'socle-appliquer':
        if len(a) != 1:
            return 2
        try:
            with m.verrou():
                print(json.dumps(cycle.appliquer_fichier(a[0]), ensure_ascii=False, default=str))
            return 0
        except Exception as e:  # noqa: BLE001 - le socle redémarre si l'application à chaud échoue
            print(f'configuration non appliquée : {e}', file=sys.stderr)
            return 1
    if cmd == 'socle-config-revenir':
        if len(a) != 3:
            return 2
        try:
            cycle.revenir_fichier(*a)
            return 0
        except Exception as e:  # noqa: BLE001 - le socle garde alors la version en service
            print(f'version non reprise : {str(e)[:300]}', file=sys.stderr)
            return 1
    if cmd == 'socle-config-reelle':
        return reelle()
    if cmd == 'socle-config-destination':
        return destination(a)
    if cmd == 'coupure':
        return coupure(a)
    if cmd == 'socle-console':
        return console(a)
    if cmd == 'socle-sain':
        return m.sain()
    if cmd == 'socle-alerte':
        if len(a) < 3:
            return 2
        return m.alerte(a[0], a[1], ' '.join(a[2:]))
    if cmd == 'socle-nettoyage-pret':
        return m.nettoyage_pret(a[0] if a else 'planifie', int(a[1]) if len(a) > 1 and a[1].isdigit() else 0)
    if cmd == 'socle-voie-prete':
        from . import voie
        return voie.crochet(a)
    if cmd == 'socle-reinitialiser':
        return m.reinitialisation(a)
    if cmd == 'socle-installation':
        if len(a) < 3:
            return 2
        return m.installation_questions(a[0], a[1], a[2])
    if cmd == 'socle-installation-auto':
        return m.installation_auto()
    r = m.D.ctl(cmd, a) if m.D.ctl else None
    if r is not None:
        return r
    print(f'{m.NOM}-ctl : commande inconnue : {cmd}', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main())
