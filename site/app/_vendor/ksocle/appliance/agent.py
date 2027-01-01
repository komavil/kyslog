# SPDX-License-Identifier: AGPL-3.0-or-later
"""<appli>-socle : moteur root du système immuable, sans port réseau.

Le service de l'appli tourne sous son compte (uid fixe, NoNewPrivileges, aucune capacité) ; les opérations du socle
commun (configuration signée, intégrité, attestation, mise à jour par image, bascule, nettoyage, réglages, mode
accès système, réinitialisation, réinstallation depuis l'ISO) exigent root : elles passent par ce moteur.

Socket Unix /run/<appli>-socle/socle.sock (0660 root:<appli>), appelant contrôlé par SO_PEERCRED (root ou le compte
du service). Un autre compte déclaré (`appelants`) a son propre socket,
/run/<appli>-socle-<uid>/socle.sock (root:<uid>), et ses seules actions : jamais le groupe du service, qui lit la clé TLS. Requête : une ligne JSON {"action": <action>, "args": {...}, "langue": "fr" | "en"} ; réponse {"ok": true, "result": ...} ou
{"ok": false, "error": "..."}. Liste fermée d'actions (moteur.op) ; les actions qui écrivent ou redémarrent passent
sous un verrou global, les longues (intégrité, attestation, vérification de mise à jour) une à la fois. Les actions
sensibles sont REVÉRIFIÉES ici (socle.VERIFICATEUR = moteur.verificateur : mot de passe de l'appliance, root).
"""
from __future__ import annotations

import contextlib
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time

from . import moteur as m
from . import voie

VERROU = threading.Lock()
VERROU_LONG = threading.Lock()
CONNEXIONS, CONNEXIONS_APPELANT = 16, 4          # connexions simultanées au plus, par socket : un appelant n'occupe pas les autres
REFUS_PAS = 60.0                                 # secondes entre deux lignes de journal du même refus
_refus: dict = {}


class ErreurAgent(Exception):
    pass


def noter_refus(uid: int, action: str) -> None:
    """Refus au journal du moteur, une ligne par minute et par motif : un compte compromis ne le noie pas."""
    quoi = action if m.CODE_ACTION_RE.fullmatch(action) else '(nom invalide)'
    if quoi not in m.actions_connues():
        quoi = 'action inconnue'
    t = time.monotonic()
    if t - _refus.get((uid, quoi), -REFUS_PAS) >= REFUS_PAS:
        if len(_refus) > 1000:
            _refus.clear()
        _refus[(uid, quoi)] = t
        print(f'{m.NOM}-socle : refus, compte {uid} : {quoi}', file=sys.stderr, flush=True)


def executer(action: str, args: dict):
    if action in m.ACTIONS_APPELANTS:
        return m.op(action, **args)
    if action in m.ACTIONS_LECTURE:
        return m.op(action, **args)
    if action in m.ACTIONS_LONGUES:
        if not VERROU_LONG.acquire(blocking=False):
            raise ErreurAgent('contrôle déjà en cours')
        try:
            return m.op(action, **args)
        finally:
            VERROU_LONG.release()
    if action in m.ACTIONS_VERROU:
        if not VERROU.acquire(timeout=30):
            raise ErreurAgent('autre action du système immuable en cours')
        try:
            return m.op(action, **args)
        finally:
            VERROU.release()
    raise ErreurAgent(f'action inconnue : {action}')


def traiter(uid: int, ligne: bytes) -> dict:
    """Une requête (ligne JSON) d'un appelant identifié par son uid → réponse (jamais d'exception), messages dans la
    langue demandée (« langue » : fr par défaut, en)."""
    try:
        req = json.loads(ligne)
    except ValueError as e:
        return {'ok': False, 'error': str(e)[:2000]}
    r = _traiter(uid, req)
    return m.traduire(r, str(req.get('action')), req.get('langue')) if isinstance(req, dict) else r


def _traiter(uid: int, req) -> dict:
    try:
        if not isinstance(req, dict):
            raise ErreurAgent('objet JSON attendu')
        args = req.get('args') or {}
        if not isinstance(args, dict):
            raise ErreurAgent('args : objet attendu')
        action = str(req.get('action'))
        if not m.permis(uid, action):
            noter_refus(uid, action)
            raise ErreurAgent('action refusée à cet appelant')
        return {'ok': True, 'result': executer(action, args)}
    except (ErreurAgent, ValueError, TypeError, KeyError, RuntimeError, OSError) as e:
        return {'ok': False, 'error': str(e)[:2000]}
    except Exception as e:  # noqa: BLE001 - journalisé, renvoyé sans trace
        if type(e).__name__ == 'SocleErreur':
            return {'ok': False, 'error': str(e)[:2000]}
        print(f'{m.NOM}-socle : erreur {type(e).__name__}: {e}', file=sys.stderr, flush=True)
        return {'ok': False, 'error': f'erreur interne : {type(e).__name__}'}


class Gestionnaire(socketserver.StreamRequestHandler):
    timeout = 30                                  # lecture de la requête : 30 s au plus

    def handle(self):
        if not self.server.connexions.acquire(blocking=False):
            self.wfile.write(b'{"ok": false, "error": "moteur occupe"}\n')
            return
        try:
            cred = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
            _pid, uid, _gid = struct.unpack('3i', cred)
            if uid not in self.server.uids:
                noter_refus(uid, '')
                self.wfile.write(b'{"ok": false, "error": "appelant refuse"}\n')
                return
            out = traiter(uid, self.rfile.readline(m.LIGNE_MAX))
            self.wfile.write(json.dumps(out, ensure_ascii=False, default=str).encode() + b'\n')
        finally:
            self.server.connexions.release()


class Serveur(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, sock: str, gestionnaire=Gestionnaire, uids: tuple | None = None, connexions: int = CONNEXIONS):
        self.uids = uids or (0, m.UID)
        self.connexions = threading.BoundedSemaphore(connexions)
        super().__init__(sock, gestionnaire)


def ouvrir(sock: str, gid: int, uids: tuple, connexions: int = CONNEXIONS) -> Serveur:
    """Socket root:<gid> 0660 dans son dossier root:<gid> 0750."""
    d = os.path.dirname(sock)
    os.makedirs(d, mode=0o750, exist_ok=True)
    os.chown(d, 0, gid)
    os.chmod(d, 0o750)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(sock)
    srv = Serveur(sock, Gestionnaire, uids, connexions)
    os.chown(sock, 0, gid)
    os.chmod(sock, 0o660)
    return srv


def servir():
    if os.geteuid() != 0:
        sys.exit(f'{m.NOM}-socle : root requis')
    m.socle().VERIFICATEUR = m.verificateur          # confirmation revérifiée par root (socle commun)
    for uid in m.D.appelants:
        autre = ouvrir(m.sock_appelant(uid), uid, (0, uid), CONNEXIONS_APPELANT)
        threading.Thread(target=autre.serve_forever, daemon=True, name=f'appelant-{uid}').start()
    srv = ouvrir(m.SOCK, m.GID, (0, m.UID))
    threading.Thread(target=voie.suivre_essai, daemon=True, name='essai').start()
    print(f'{m.NOM}-socle : prêt ({m.SOCK})', flush=True)
    srv.serve_forever()
