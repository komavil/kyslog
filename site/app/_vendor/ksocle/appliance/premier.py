# SPDX-License-Identifier: AGPL-3.0-or-later
"""Démarrage de l'appliance (root, unité <appli>-premier, avant le service). À la première mise en service seulement : fichier
de setup d'une clé USB ou d'un CD (page <appli>-setup.html), sinon propriétés OVF ou réponses de l'installateur de l'ISO →
première version de la configuration signée. Ensuite la version signée fait foi et un démarrage n'en écrit aucune ; illisible,
elle n'est pas remplacée par les réglages de déploiement (cycle.signee). Puis : mot de passe de l'appliance, compte
administrateur initial de l'interface, dossiers du disque de données, certificat HTTPS, environnement du service, bannière.

Propriétés OVF (transport com.vmware.guestInfo, « vmware-rpctool info-get guestinfo.ovfEnv ») : <appli>.hostname,
<appli>.domain, <appli>.ntp, <appli>.syslog, <appli>.ip (adresse/préfixe, vide = DHCP), <appli>.gateway, <appli>.dns,
<appli>.language, <appli>.admin_user (défaut <appli>-admin), <appli>.admin_password (12 caractères au moins : mot de
passe du compte administrateur ET de l'appliance ; vide = code de premier accès de l'interface et mot de passe de
l'appliance générés, affichés sur la console), <appli>.admin_totp (double authentification exigée à la première
connexion), <appli>.root_password (12 caractères au moins, facultatif : mot de passe root de la machine). Elles ne servent qu'au premier démarrage.
"""
from __future__ import annotations

import contextlib
import os
import secrets
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

from . import cycle
from . import moteur as m
from . import voie

NS = '{http://schemas.dmtf.org/ovf/environment/1}'


def journal(t: str) -> None:
    print(f'{m.NOM}-premier: {t}', flush=True)


def proprietes_xml(xml: str) -> dict:
    if not xml.strip():
        return {}
    try:
        racine = ET.fromstring(xml)
    except ET.ParseError:
        return {}
    return {p.get(NS + 'key'): (p.get(NS + 'value') or '').strip() for p in racine.iter(NS + 'Property')
            if (p.get(NS + 'key') or '').startswith(f'{m.NOM}.')}


def proprietes() -> dict:
    try:
        xml = subprocess.run(['vmware-rpctool', 'info-get guestinfo.ovfEnv'], capture_output=True, text=True,
                             timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    return proprietes_xml(xml)


def ovf_modifiees(p: dict, etat: dict) -> None:
    """Propriétés OVF changées dans l'hyperviseur après la première mise en service : ignorées, et dites une fois."""
    voulu = m.FORMAT.depuis_proprietes(p)
    if voulu is None:
        return
    if 'proprietes_vues' in etat and voulu != etat['proprietes_vues']:
        journal('propriétés OVF modifiées depuis le premier démarrage : ignorées, configuration signée gardée')
        m.alerte('socle-proprietes-ignorees', 'info', 'propriétés OVF modifiées dans l\'hyperviseur : ignorées (elles '
                 'ne servent qu\'au premier démarrage) ; changer l\'identité depuis la console ou Système immuable',
                 'OVF properties changed in the hypervisor: ignored (they are only used at the first start); change the identity '
                 'from the console or from Immutable system')
    etat['proprietes_vues'] = voulu


def compte_admin(p: dict, etat: dict) -> None:
    """Identifiant et double authentification du compte initial, lus une seule fois, gardés dans l'état root."""
    if 'admin_user' in etat:
        return
    u = (p.get(f'{m.NOM}.admin_user') or '').strip()
    if u and not m.ADMIN_USER_RE.fullmatch(u):
        journal(f'identifiant administrateur de l\'OVF refusé (minuscules, 3 à 32 caractères) : {m.NOM}-admin')
        u = ''
    etat['admin_user'] = u or f'{m.NOM}-admin'
    etat['admin_totp'] = (p.get(f'{m.NOM}.admin_totp') or '').strip().lower() in ('true', '1', 'yes', 'oui')


def fichier_mdp_admin(pw: str) -> None:
    """Mot de passe du compte initial : fichier en RAM (root:<appli> 0440), lu une seule fois par ksocle au démarrage
    du service (<APPLI>_ADMIN_PASSWORD_FILE), effacé par le contrôle de santé dès que l'interface répond."""
    os.makedirs(m.RUN_INIT, mode=0o750, exist_ok=True)
    os.chown(m.RUN_INIT, 0, m.GID)
    os.chmod(m.RUN_INIT, 0o750)
    m.ecrire_sur(m.ADMIN_MDP_FICHIER, pw + '\n', 0o440, m.GID)


def mot_de_passe(p: dict, etat: dict) -> None:
    """Mot de passe de l'appliance (et du compte initial), fixé une seule fois : propriété OVF (12 à 256 caractères),
    sinon mot de passe de l'appliance généré et code de premier accès de l'interface, affichés sur la console."""
    if etat.get('mdp_fixe') or os.path.exists(m.CONFIRMATION):
        etat['mdp_fixe'] = True
        return
    etat['mdp_fixe'] = True
    empreinte = p.get(f'{m.NOM}.admin_hash', '')
    if empreinte:
        m.confirmation_definir('', 'fichier de setup', empreinte)
        fichier_mdp_admin(empreinte)
        journal('mot de passe de l\'appliance et du compte administrateur : empreinte du fichier de setup')
        return
    pw = p.get(f'{m.NOM}.admin_password', '')
    if pw and (len(pw) < m.MDP_MIN or len(pw) > m.MDP_MAX or any(c in pw for c in '\n\r\0')):
        journal('mot de passe de l\'OVF refusé (12 à 256 caractères) : mot de passe de l\'appliance généré et code '
                'de premier accès de l\'interface affichés sur la console')
        pw = ''
    if not pw:
        pw = secrets.token_urlsafe(15)
        m.ecrire_json(m.ADMIN_INITIAL, {'mdp': pw, 'ts': int(time.time()), 'origine': 'premier démarrage'})
        journal('mot de passe de l\'appliance généré : affiché sur la console jusqu\'à son changement')
    else:
        journal(f'mot de passe de l\'appliance et du compte administrateur : propriété OVF {m.NOM}.admin_password')
        fichier_mdp_admin(pw)
    m.confirmation_definir(pw, 'premier démarrage')


def mot_de_passe_root(p: dict) -> None:
    """Mot de passe root de la machine, donné au déploiement : gardé en empreinte par le socle. Facultatif : sans lui, l'accès
    système reste fermé jusqu'à ce qu'un administrateur en définisse un."""
    pw = p.get(f'{m.NOM}.root_password', '')
    if not pw:
        return
    s = m.socle()
    try:
        s._acces().root_mot_de_passe(pw, 'première mise en service', s.CONSOLE)
        journal('mot de passe root défini')
    except Exception as e:  # noqa: BLE001 - jamais bloquant au démarrage : alerte
        journal(f'mot de passe root non défini : {e}')
        m.alerte(f'{m.NOM}-root', 'warning', f'mot de passe root du déploiement refusé : {str(e)[:300]}',
                 f'root password of the deployment rejected: {m.erreur_en_anglais(e)[:300]}')


def sceau() -> None:
    """Mot de passe de l'appliance comparé à la copie scellée du disque système, avant tout usage : une copie changée
    machine éteinte est remise et signalée. Jamais bloquant : le moteur lit de toute façon la copie scellée."""
    try:
        r = m.socle().sceau_controler(m.SCEAU_MDP, m.CONFIRMATION, 'mot de passe de l\'appliance')
        journal(f'mot de passe de l\'appliance, copie scellée : {r}')
    except Exception as e:  # noqa: BLE001 - jamais bloquant au démarrage
        journal(f'mot de passe de l\'appliance, copie scellée non contrôlée : {e}')


def dossiers() -> None:
    """Dossiers du disque de données : propriétaires et droits remis à chaque démarrage (jamais en suivant un lien)."""
    for chemin, uid, gid, mode in ((m.VAR, 0, 0, 0o755), (m.DONNEES_APP, m.UID, m.GID, 0o700),
                                   (m.MAJ_DIR, m.UID, m.GID, 0o700)):
        if os.path.islink(chemin):
            raise RuntimeError(f'{chemin} est un lien symbolique : refusé')
        os.makedirs(chemin, mode=mode, exist_ok=True)
        st = os.lstat(chemin)
        if st.st_uid != uid or st.st_gid != gid:
            os.lchown(chemin, uid, gid)
        os.chmod(chemin, mode)


def deploiement(p: dict, adresse: str | None) -> None:
    """Geste propre à l'appli avec ses propriétés de déploiement, essayé une fois ; en échec : alerte, le démarrage continue."""
    try:
        m.D.deploiement(p, adresse)
        m.alerte(f'{m.NOM}-premier', 'ok', 'mise en service faite')
    except Exception as e:  # noqa: BLE001 - jamais bloquant au démarrage
        journal(f'mise en service incomplète : {type(e).__name__}')
        m.alerte(f'{m.NOM}-premier', 'warning', f'mise en service incomplète : {str(e)[:300]}',
                 f'first setup incomplete: {m.erreur_en_anglais(e)[:300]}')
    with m.serialise('etat'):
        etat = m.lire_json_sans_lien(m.ETAT) or {}
        etat.pop('deploiement', None)
        m.ecrire_json(m.ETAT, etat)


def essai() -> None:
    """Version pas encore confirmée : aucun travail planifié ou long avant le service."""
    try:
        voie.suspendre_essai()
    except OSError as e:                                       # jamais bloquant ; le moteur le refait à son démarrage
        journal(f'travaux non suspendus pendant l\'essai : {e}')


def main() -> int:
    essai()
    os.makedirs(m.ETC, mode=0o700, exist_ok=True)
    os.chmod(m.ETC, 0o700)
    etat = m.lire_json_sans_lien(m.ETAT) or {}
    p = proprietes()
    s = m.socle()
    donnees = bool((s.etat_initramfs() or {}).get('donnees')) and os.path.ismount(s.DONNEES)
    sg = cycle.signee()
    # fichier de setup : lu à la première mise en service seulement (reprise si elle a été coupée avant le mot de passe) ;
    # branché exprès, il passe avant les propriétés OVF
    depart = (m.fichier_setup() or p or m.proprietes_installation()) \
        if sg.premiere or (sg.etat == 'valable' and (not etat.get('mdp_fixe') or etat.get('deploiement'))) else p
    if sg.premiere:
        # système réinstallé, données gardées, aucune propriété : la dernière configuration appliquée
        cible = m.FORMAT.depuis_proprietes(depart) or cycle.courante()
    else:
        cible = sg.config or cycle.courante()
        if sg.config is None:
            journal(f'configuration signée illisible ({sg.raison}) : réglages de déploiement ignorés, rien d\'enregistré')
    ovf_modifiees(p, etat)
    try:
        journal(f'identité : {m.FORMAT.ecrire(cible)}')
    except (OSError, ValueError) as e:
        journal(f'identité non appliquée : {e}')
    m.ecrire_json(m.SYSTEME, cible)
    subprocess.run(['networkctl', 'reload'], check=False, timeout=30)
    subprocess.run(['systemctl', 'try-restart', 'systemd-timesyncd.service', 'rsyslog.service'], check=False,
                   timeout=60)
    if not donnees:
        # sans disque de données, /etc/<appli> et /var/lib/<appli> sont en RAM : ni base ni secrets ; environnement
        # absent : le service ne démarre pas (alerte et bannière)
        journal(f'disque de données absent ou non monté : {m.NOM} non démarré')
        m.alerte(f'{m.NOM}-donnees', 'danger', f'disque de données absent ou non monté : {m.NOM} n\'est pas démarré '
                 '(rattacher le disque de données de l\'appliance puis redémarrer)',
                 f'data disk missing or not mounted: {m.NOM} is not started (attach the data disk of the appliance, then restart)')
        if os.path.lexists(m.ENV_APP):
            os.unlink(m.ENV_APP)
        m.banniere()
        return 0
    m.alerte(f'{m.NOM}-donnees', 'ok', 'disque de données monté')
    if m.reinit_en_attente():
        # anciens comptes et mots de passe peut-être encore là : ni service, ni compte, ni configuration signée avant la fin
        journal(f'réinitialisation incomplète : {m.NOM} non démarré, nouvel essai au prochain démarrage')
        m.alerte(f'{m.NOM}-reinit', 'danger', f'réinitialisation incomplète : {m.NOM} n\'est pas démarré ; redémarrer la machine pour '
                 'recommencer', f'reset incomplete: {m.NOM} is not started; restart the machine to try again')
        m.ecrire_sur(m.REINIT_INACHEVEE, '', 0o600)
        if os.path.lexists(m.ENV_APP):
            os.unlink(m.ENV_APP)
        m.banniere()
        return 0
    m.alerte(f'{m.NOM}-reinit', 'ok', 'aucune réinitialisation en attente')
    if sg.premiere:
        try:
            r = cycle.premiere(cible, 'première mise en service')
            journal(f'configuration signée : version {r.get("n")} (première mise en service)')
        except Exception as e:  # noqa: BLE001 - jamais bloquant : alerte
            journal(f'configuration non signée : {e}')
            m.alerte('socle-config-invalide', 'warning', f'configuration non enregistrée : {str(e)[:300]}',
                     f'configuration not saved: {m.erreur_en_anglais(e)[:300]}')
    sceau()
    compte_admin(depart, etat)
    if m.D.deploiement and not etat.get('mdp_fixe'):
        etat['deploiement'] = True             # à faire ; une coupure avant la fin le laisse pour le démarrage suivant
    if not etat.get('mdp_fixe'):               # première mise en service seulement : la propriété OVF n'est plus relue ensuite
        mot_de_passe_root(depart)
    mot_de_passe(depart, etat)
    dossiers()
    if m.D.premier:
        m.D.premier(cible, etat)
    m.ecrire_json(m.ETAT, etat)
    adresse = m.adresse_noter(cible, 90)
    i = m.FORMAT.identite(cible)
    hn, dom = i['hostname'], i.get('domaine') or ''
    if m.certificat([x for x in (adresse, hn, f'{hn}.{dom}' if dom else '') if x]):
        journal('certificat HTTPS autosigné créé')
    m.ecrire_services(cible, relancer=False)
    if etat.get('deploiement'):
        deploiement(depart, adresse)
    with contextlib.suppress(FileNotFoundError):               # réponses de l'installateur : servies, dont l'empreinte du mot de passe
        os.unlink(os.path.join(m.ETC, m.INSTALLATION))
    m.banniere()
    return 0


if __name__ == '__main__':
    sys.exit(main())
