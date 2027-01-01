# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page « Système immuable » de l'appliance : routes /api/v1/immuable/*, réservées
aux administrateurs, qui relaient une liste fermée d'actions au moteur root de l'appliance (socket local
/run/<appli>-socle/socle.sock, ksocle.appliance.agent). Hors appliance (conteneur Docker, développement), <APPLI>_SOCLE_SOCK
n'est pas posée : GET /api/v1/immuable répond {"actif": false} et le reste 404 ; l'interface masque l'entrée de
menu. Sur l'appliance, moteur arrêté ou muet : 503 et alerte, jamais « hors appliance ».

Actions sensibles (mise à jour, mise en service, redémarrage complet, bascule, nettoyage, réinstallation, accès système, réinitialisation, retour ou modification de la
configuration, réglages qui affaiblissent un contrôle, mot de passe de l'appliance, actions propres à l'appli) :
confirmation = nom de la machine + mot de passe de l'appliance, revérifiés par le moteur root (jamais seulement ici)."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import socket
import time
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.responses import FileResponse

from ..admin import voies
from ..admin.routes import langue

log = logging.getLogger('socle.appliance')

ENVOI_MAX = 3 << 30                 # fichiers d'une mise à jour : 3 Gio au plus chacun
ENVOI_FICHIERS = 16                 # socle (5), appli (4), paires validées (2)
ENVOI_RESERVE = 1 << 30             # place gardée libre sur le disque de données
PEM_MAX = 100_001                   # un octet de plus que le moteur n'accepte : jamais un certificat tronqué en silence
DELAI = {'config_garder': 180, 'config_remettre': 180, 'distantes_lister': 300, 'distante_lire': 180, 'distante_reprendre': 300,
         'integrite': 960, 'attester': 960, 'maj_verifier': 600, 'reinstaller': 1800, 'basculer': 120,
         'config_ecrire': 180, 'config_retour': 180, 'voie_decision': 960, 'maj_activer': 960}


def refus(code: int, fr: str, en: str, **k) -> HTTPException:
    """Refus de cette API dans la langue de l'interface (Accept-Language de la requête)."""
    return HTTPException(code, en if langue() == 'en' else fr, **k)


class Moteur:
    """Client du socket du moteur root (une connexion par requête, ligne JSON). La langue de la requête est transmise :
    le moteur rend en anglais les messages du socle (raisons de refus) quand l'interface est en anglais."""

    def __init__(self, chemin: str):
        self.chemin = chemin

    def actif(self) -> bool:
        """Sur une appliance, que le moteur réponde ou non."""
        return bool(self.chemin)

    def appeler(self, action: str, _langue: str | None = None, **args):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(DELAI.get(action, 60))
        try:
            s.connect(self.chemin)
            s.sendall(json.dumps({'action': action, 'args': args, 'langue': _langue or langue()}, ensure_ascii=False).encode() + b'\n')
            b = b''
            while not b.endswith(b'\n') and len(b) < (16 << 20):
                x = s.recv(65536)
                if not x:
                    break
                b += x
        except OSError as e:
            raise refus(503, f'moteur du système immuable injoignable : {e}', f'immutable system engine unreachable: {e}', headers={'Retry-After': '10'}) from None
        finally:
            s.close()
        try:
            r = json.loads(b)
        except ValueError:
            raise refus(502, 'réponse illisible du moteur du système immuable', 'unreadable answer from the immutable system engine') from None
        if not r.get('ok'):
            raise HTTPException(409, str(r.get('error') or ('rejected' if langue() == 'en' else 'refusé'))[:2000])
        return r.get('result')


NIVEAUX = {'danger': 'crit', 'warning': 'warn'}          # « info » : page Système immuable seulement
TITRES_ALERTES = {'immuable': ('{titre} : {message}', '{titre_en}: {message_en}'),
                  'immuable.moteur': ('Moteur du système immuable muet : ses alertes ne sont plus à jour',
                                      'Immutable system engine not answering: its alerts are no longer up to date')}


def relais_alertes(moteur: Moteur):
    """Source de la page Alertes (et de l'e-mail) : alertes gardées par le moteur root. Une alerte répétée garde la même clé (un
    seul e-mail) ; plus grave, elle en change. Moteur muet une fois (il redémarre) : dernières alertes connues ; deux : signalé."""
    vues, echecs = [], 0

    def source() -> list[dict]:
        nonlocal vues, echecs
        if not moteur.actif():
            return []
        try:
            d = moteur.appeler('alertes', _langue='fr')      # chaque alerte porte les deux langues : texte d'origine gardé
            vues = [_probleme(c, a) for c, a in (d or {}).items() if a.get('niveau') in NIVEAUX]
            echecs = 0
        except (HTTPException, AttributeError, OSError) as e:
            log.warning('alertes du moteur illisibles : %s', getattr(e, 'detail', e))
            echecs += 1
        return vues + ([{'cle': 'immuable-moteur', 'niveau': 'crit', 'code': 'immuable.moteur', 'params': {}}] if echecs > 1 else [])
    return source


def _probleme(code: str, a: dict) -> dict:
    def ligne(k: str, defaut: str) -> str:
        return ' '.join(str(a.get(k) or defaut).split())[:500]
    titre, message = ligne('titre', code), ligne('message', '')
    return {'cle': f'immuable-{code}-{a["niveau"]}', 'niveau': NIVEAUX[a['niveau']], 'code': 'immuable',
            'params': {'titre': titre, 'titre_en': ligne('titre_en', titre), 'message': message, 'message_en': ligne('message_en', message)}}


def installer(app, socle, nom: str) -> Moteur:
    n = nom.upper().replace('-', '_')
    moteur = Moteur(os.environ.get(f'{n}_SOCLE_SOCK', ''))
    dossier_maj = Path(os.environ.get(f'{n}_SOCLE_MAJ', f'/var/lib/{nom}/maj'))
    # image du socle (SHA256SUMS signé), image de l'appli (manifeste signé), liste signée des paires validées
    nom_maj = re.compile(r'^(?:arm64_)?(SHA256SUMS(\.gpg)?|socle_\d+\.\d+\.\d+(_[0-9a-f-]{36}\.(root|verity)\.raw|\.efi)|' +
                         re.escape(nom) + r'(_\d+\.\d+\.\d+(?:-(?:alpha|beta|rc))?(_[0-9a-f-]{36}\.appli(-verity)?\.raw|\.manifeste(\.sig)?)|'
                         r'\.paires(\.sig)?))$')
    socle.regles.insert(0, (None, '/api/v1/immuable', 'admin'))

    js = Path(__file__).resolve().parents[1] / 'web' / 'appliance' / 'immuable.js'

    async def script():
        return FileResponse(js, media_type='text/javascript')
    app.add_api_route('/ksocle/appliance/immuable.js', script, methods=['GET'], include_in_schema=False)

    vu: dict = {}                   # ligne « Socle » de la page Sécurité : version en service, dernière publiée vue

    def ligne_socle() -> dict | None:
        """Version de l'image du socle (constante d'un démarrage à l'autre : lue une fois) et celle de la dernière
        paire validée trouvée par « Rechercher » ; rien hors appliance."""
        if not moteur.actif():
            return None
        if 'version' not in vu:
            try:
                images = ((moteur.appeler('etat') or {}).get('deux_images') or {}).get('images') or []
            except HTTPException:                            # moteur muet : dit par les alertes, la page Sécurité reste lisible
                return None
            vu['version'] = next((x.get('version') for x in images if x.get('couche') == 'socle'), None)
        if not vu['version']:
            return None
        return {'version': vu['version'], 'publiee': vu.get('publiee'), 'verifie': vu.get('verifie'),
                'datee': vu.get('datee')}

    socle.securite.socle = ligne_socle
    for k, v in TITRES_ALERTES.items():
        socle.alertes.titres.setdefault(k, v)
    socle.alertes.sources.append(relais_alertes(moteur))

    def ident(request: Request):
        return request.state.identite

    def ip(request: Request) -> str:
        return request.client.host if request.client else ''

    async def corps(request: Request) -> dict:
        try:
            c = await request.json()
        except ValueError:
            raise refus(400, 'corps JSON attendu', 'JSON body expected') from None
        if not isinstance(c, dict):
            raise refus(400, 'objet JSON attendu', 'JSON object expected')
        return c

    def confirmation(request: Request, c: dict) -> dict:
        return {'machine': str(c.get('machine') or '')[:253], 'utilisateur': ident(request).utilisateur,
                'secret': str(c.get('secret') or '')[:256]}

    def couche(c: dict) -> str | None:
        v = c.get('couche') or None
        if v not in (None, 'socle', 'appli'):
            raise refus(400, 'couche : socle ou appli', 'layer: socle or appli')
        return v

    async def appel(request: Request, action: str, audit: str | None = None, objet: str = '', **args):
        if not moteur.actif():
            raise refus(404, 'appliance immuable seulement', 'immutable appliance only')
        i = ident(request)
        try:
            r = await asyncio.to_thread(moteur.appeler, action, auteur=i.utilisateur, **args)
        except HTTPException as e:
            if audit:
                socle.audit.ecrire(i.utilisateur, i.methode, f'immuable.{audit}', objet, {'erreur': str(e.detail)[:300]},
                                   'echec', ip(request))
            raise
        if audit:
            socle.audit.ecrire(i.utilisateur, i.methode, f'immuable.{audit}', objet, None, 'ok', ip(request))
        return r

    def route(methode: str, chemin: str):
        def deco(f):
            app.add_api_route(chemin, f, methods=[methode])
            return f
        return deco

    @route('GET', '/api/v1/immuable')
    async def etat(request: Request):
        if not moteur.actif():
            return {'actif': False}
        return {'actif': True, **(await appel(request, 'etat') or {})}

    @route('GET', '/api/v1/immuable/config')
    async def config(request: Request):
        return {'versions': await appel(request, 'config_liste'), 'courante': await appel(request, 'config_courante')}

    @route('POST', '/api/v1/immuable/config/garder')
    async def config_garder(request: Request):
        """Réglages en service enregistrés en nouvelle version signée."""
        c = await corps(request)
        return await appel(request, 'config_garder', 'config.garder', confirmation=confirmation(request, c))

    @route('POST', '/api/v1/immuable/config/remettre')
    async def config_remettre(request: Request):
        c = await corps(request)
        return await appel(request, 'config_remettre', 'config.remettre', confirmation=confirmation(request, c))

    @route('GET', '/api/v1/immuable/config/distantes')
    async def distantes(request: Request):
        return await appel(request, 'distantes_lister')

    @route('GET', '/api/v1/immuable/config/distantes/{id}')
    async def distante(request: Request, id: str):
        return await appel(request, 'distante_lire', id=id)

    @route('POST', '/api/v1/immuable/config/distantes/{id}/reprendre')
    async def distante_reprendre(request: Request, id: str):
        c = await corps(request)
        return await appel(request, 'distante_reprendre', 'config.reprendre', id, id=id, confirmation=confirmation(request, c))

    @route('GET', '/api/v1/immuable/config/{n}')
    async def config_lire(request: Request, n: int):
        return await appel(request, 'config_lire', n=n)

    @route('POST', '/api/v1/immuable/config')
    async def config_ecrire(request: Request):
        c = await corps(request)
        return await appel(request, 'config_ecrire', 'config', modif=c.get('modif') or {},
                           motif=str(c.get('motif') or '')[:200], confirmation=confirmation(request, c))

    @route('POST', '/api/v1/immuable/config/{n}/retour')
    async def config_retour(request: Request, n: int):
        c = await corps(request)
        return await appel(request, 'config_retour', 'config.retour', str(n), n=n,
                           confirmation=confirmation(request, c))

    @route('POST', '/api/v1/immuable/integrite')
    async def integrite(request: Request):
        return await appel(request, 'integrite', 'integrite')

    @route('POST', '/api/v1/immuable/attester')
    async def attester(request: Request):
        c = await corps(request)
        return await appel(request, 'attester', 'attester', source=c.get('source') or None)

    @route('POST', '/api/v1/immuable/alertes/{code}/acquitter')
    async def alerte(request: Request, code: str):
        # une alerte « danger » ne s'acquitte qu'avec la confirmation, revérifiée par le moteur root (S1-04)
        try:
            c = await request.json()
        except ValueError:
            c = {}
        conf = confirmation(request, c) if isinstance(c, dict) and c.get('secret') else None
        return await appel(request, 'alerte_lever', 'alerte.acquitter', code, code=code,
                           **({'confirmation': conf} if conf else {}))

    @route('GET', '/api/v1/immuable/maj')
    async def maj_statut(request: Request):
        r = await appel(request, 'maj_statut')
        try:
            envoyes = sorted(p.name for p in dossier_maj.iterdir() if p.is_file() and nom_maj.fullmatch(p.name))
        except OSError:
            envoyes = []
        return {**(r or {}), 'envoyes': envoyes}

    @route('POST', '/api/v1/immuable/maj/verifier')
    async def maj_verifier(request: Request):
        c = await corps(request)
        r = await appel(request, 'maj_verifier', 'maj.verifier', source=c.get('source') or None)
        cible = str((r or {}).get('cible') or '').partition(':')[0]
        if cible and not (r or {}).get('erreur'):
            vu.update(publiee=cible, verifie=time.time(), datee=(r.get('publication') or {}).get('date'))
        return r

    @route('POST', '/api/v1/immuable/maj')
    async def maj_lancer(request: Request):
        c = await corps(request)
        q = couche(c)
        return await appel(request, 'maj_lancer', 'maj', ' '.join(x for x in (q, str(c.get('source') or 'GitHub')) if x),
                           source=c.get('source') or None, couche=q, confirmation=confirmation(request, c))

    socle.envois['/api/v1/immuable/maj/envoi/{fichier}'] = None

    @route('PUT', '/api/v1/immuable/maj/envoi/{fichier}')
    async def maj_envoi(request: Request, fichier: str):
        """Fichier d'une mise à jour envoyé depuis le navigateur (réseau sans accès à GitHub) : écrit par le service
        dans son dossier du disque de données ; le moteur root vérifie la signature avant toute écriture."""
        if not moteur.actif():
            raise refus(404, 'appliance immuable seulement', 'immutable appliance only')
        if not nom_maj.fullmatch(fichier):
            raise refus(400, 'nom de fichier inattendu pour une mise à jour', 'unexpected file name for an update')
        dossier_maj.mkdir(mode=0o700, exist_ok=True)
        deja = [p for p in dossier_maj.iterdir() if p.is_file()]
        if len(deja) >= ENVOI_FICHIERS and fichier not in {p.name for p in deja}:
            raise refus(409, f'{ENVOI_FICHIERS} fichiers au plus : vider les fichiers envoyés', f'{ENVOI_FICHIERS} files at most: clear the uploaded files')
        st = os.statvfs(dossier_maj)
        libre = st.f_bavail * st.f_frsize
        tmp = dossier_maj / f'.{fichier}.partiel'
        total = 0
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, 'wb') as f:
                async for morceau in request.stream():
                    total += len(morceau)
                    if total > ENVOI_MAX or total > libre - ENVOI_RESERVE:
                        raise refus(413, 'fichier trop grand ou disque de données plein', 'file too large, or data disk full')
                    await asyncio.to_thread(f.write, morceau)
            os.replace(tmp, dossier_maj / fichier)
        finally:
            if tmp.exists():
                tmp.unlink()
        i = ident(request)
        socle.audit.ecrire(i.utilisateur, i.methode, 'immuable.maj.envoi', fichier, {'octets': total}, 'ok', ip(request))
        return {'fichier': fichier, 'octets': total}

    @route('DELETE', '/api/v1/immuable/maj/envoi')
    async def maj_vider(request: Request):
        if not moteur.actif():
            raise refus(404, 'appliance immuable seulement', 'immutable appliance only')
        n = 0
        for p in dossier_maj.iterdir() if dossier_maj.is_dir() else []:
            if p.is_file() and not p.is_symlink():
                p.unlink()
                n += 1
        return {'supprimes': n}

    @route('POST', '/api/v1/immuable/basculer')
    async def basculer(request: Request):
        c = await corps(request)
        q = couche(c)
        if q is None:
            raise refus(400, 'couche : socle ou appli', 'layer: socle or appli')
        return await appel(request, 'basculer', 'basculer', f'{q} {c.get("version") or ""}'.strip(),
                           couche=q, version=str(c.get('version') or ''), confirmation=confirmation(request, c))

    @route('POST', '/api/v1/immuable/nettoyage')
    async def nettoyage(request: Request):
        c = await corps(request)
        return await appel(request, 'nettoyage', 'nettoyage', confirmation=confirmation(request, c))

    # mise en service d'une mise à jour et redémarrage complet : routes communes, confirmation vérifiée par le moteur root
    voies.installer(app, socle, moteur.appeler, actif=moteur.actif)

    @route('GET', '/api/v1/immuable/reglages')
    async def reglages(request: Request):
        return await appel(request, 'reglages_lire')

    @route('PUT', '/api/v1/immuable/reglages')
    async def reglages_ecrire(request: Request):
        c = await corps(request)
        return await appel(request, 'reglages_ecrire', 'reglages', reglages=c.get('reglages') or {},
                           confirmation=confirmation(request, c))

    @route('GET', '/api/v1/immuable/acces')
    async def acces_lire(request: Request):
        """Bandeau « accès système ouvert » de toutes les pages : relevé court."""
        if not moteur.actif():
            return {'actif': False}
        return {'actif': True, **(await appel(request, 'acces_systeme_lire') or {})}

    @route('POST', '/api/v1/immuable/acces')
    async def acces_ouvrir(request: Request):
        c = await corps(request)
        duree, ssh = str(c.get('duree') or '')[:20], c.get('ssh') is True
        return await appel(request, 'acces_systeme_ouvrir', 'acces.ouvrir', f'{duree}{" ssh" if ssh else ""}', duree=duree, ssh=ssh,
                           reseaux=c.get('reseaux') or [], confirmation=confirmation(request, c))

    @route('DELETE', '/api/v1/immuable/acces')
    async def acces_fermer(request: Request):
        return await appel(request, 'acces_systeme_fermer', 'acces.fermer')

    @route('POST', '/api/v1/immuable/acces/root')
    async def acces_root(request: Request):
        c = await corps(request)
        return await appel(request, 'root_mot_de_passe', 'acces.root', nouveau=str(c.get('nouveau') or '')[:300],
                           confirmation=confirmation(request, c))

    @route('POST', '/api/v1/immuable/acces/cles')
    async def acces_cles(request: Request):
        c = await corps(request)
        return await appel(request, 'cles_ssh', 'acces.cles', cles=c.get('cles') or [], confirmation=confirmation(request, c))

    @route('GET', '/api/v1/immuable/certificat')
    async def certificat(request: Request):
        return await appel(request, 'certificat_lire')

    @route('POST', '/api/v1/immuable/certificat')
    async def certificat_importer(request: Request):
        """Certificat et clé PEM, écrits par root ; le service est relancé pour le servir."""
        c = await corps(request)
        return await appel(request, 'certificat_importer', 'certificat.importer', certificat=str(c.get('certificat') or '')[:PEM_MAX],
                           cle=str(c.get('cle') or '')[:PEM_MAX], confirmation=confirmation(request, c))

    @route('POST', '/api/v1/immuable/certificat/autosigne')
    async def certificat_refaire(request: Request):
        c = await corps(request)
        return await appel(request, 'certificat_refaire', 'certificat.refaire', confirmation=confirmation(request, c))

    @route('POST', '/api/v1/immuable/eteindre')
    async def eteindre(request: Request):
        c = await corps(request)
        return await appel(request, 'eteindre', 'eteindre', forcer=c.get('forcer') is True, confirmation=confirmation(request, c))

    @route('POST', '/api/v1/immuable/reinitialiser')
    async def reinitialiser(request: Request):
        c = await corps(request)
        choix = str(c.get('choix') or '')[:20]
        return await appel(request, 'reinitialiser', 'reinitialiser', choix, choix=choix, confirmation=confirmation(request, c))

    @route('GET', '/api/v1/immuable/disques')
    async def disques(request: Request):
        return await appel(request, 'disques')

    @route('POST', '/api/v1/immuable/reinstaller')
    async def reinstaller(request: Request):
        c = await corps(request)
        return await appel(request, 'reinstaller', 'reinstaller', str(c.get('disk') or ''),
                           disk=str(c.get('disk') or ''), confirmation=confirmation(request, c))

    @route('POST', '/api/v1/immuable/mot-de-passe')
    async def mot_de_passe(request: Request):
        c = await corps(request)
        return await appel(request, 'confirmation_changer', 'mot-de-passe', nouveau=str(c.get('nouveau') or '')[:256],
                           confirmation=confirmation(request, c))

    @route('POST', '/api/v1/immuable/propre/{action}')
    async def propre(request: Request, action: str):
        """Action propre à l'appli, ouverte à la page par `actions_page` de sa déclaration, confirmée."""
        if not re.fullmatch(r'[a-z][a-z_]{0,39}', action):
            raise refus(400, 'action invalide', 'invalid action')
        # seulement `actions_page` : jamais un relais vers les autres actions du moteur ni vers celles que le service garde pour lui
        # (revue de sécurité S1-05)
        if not moteur.actif():
            raise refus(404, 'appliance immuable seulement', 'immutable appliance only')
        propres = ((await asyncio.to_thread(moteur.appeler, 'etat')) or {}).get('propres') or []
        if action not in propres:
            raise refus(404, 'action inconnue', 'unknown action')
        c = await corps(request)
        return await appel(request, action, action, confirmation=confirmation(request, c))

    return moteur
