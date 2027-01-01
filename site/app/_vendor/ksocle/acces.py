# SPDX-License-Identifier: AGPL-3.0-or-later
"""Primitives de l'accès administrateur communes aux applis (docs/socle-appliances-acces-admin.md) : double
authentification TOTP (RFC 6238, SHA-1, 6 chiffres, 30 s), URI otpauth://, QR code SVG côté serveur, code
de premier accès ``XXXX-XXXX-XXXX-XXXX``, règles d'identifiant et de mot de passe.

Les comptes, sessions et hachages de mot de passe restent ceux de chaque appli (formats déjà stockés) ; le socle
complet des applis web locales (comptes multiples, Keycloak, Active Directory, jetons) est ``ksocle.admin``.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import os
import re
import secrets
import struct
import sys
import threading
import time
import urllib.parse

IDENTIFIANT_RE = re.compile(r'^[a-z][a-z0-9_-]{2,31}$')
MDP_MIN = 12
CODE_RE = re.compile(r'^[0-9A-F]{4}(-[0-9A-F]{4}){3}$')
FICHIER_CODE = 'enroll-code'


# ---------------------------------------------------------------------------------------------- TOTP
def totp_secret() -> str:
    """Secret base32 de 160 bits, sans « = »."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')


def totp_code(secret: str, t: float | None = None, pas: int = 30) -> str:
    cle = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8))
    c = int((time.time() if t is None else t) // pas)
    h = hmac.new(cle, struct.pack('>Q', c), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f'{(struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}'


class AntiRejeu:
    """Mémoire des codes déjà acceptés (clé de compte + pas de temps), gardée 2 minutes."""

    def __init__(self):
        self._vus: dict[str, float] = {}
        self._verrou = threading.Lock()

    def premier(self, cle: str, pas: int) -> bool:
        k, now = f'{cle}:{pas}', time.time()
        with self._verrou:
            for kk, v in list(self._vus.items()):
                if now - v > 120:
                    self._vus.pop(kk, None)
            if k in self._vus:
                return False
            self._vus[k] = now
            return True


def totp_verifier(secret: str | None, code: str, derive: int = 1, t: float | None = None,
                  rejeu: AntiRejeu | None = None, cle: str = '') -> bool:
    """Code à 6 chiffres accepté à ±`derive` pas de 30 s ; avec `rejeu`, un code n'est accepté qu'une fois."""
    code = (code or '').strip().replace(' ', '')
    if not secret or not re.fullmatch(r'[0-9]{6}', code):      # chiffres ASCII seuls (« ٣ » : isdigit vrai)
        return False
    now = time.time() if t is None else t
    for d in range(-derive, derive + 1):
        if hmac.compare_digest(totp_code(secret, now + 30 * d), code):
            return rejeu.premier(cle, int((now + 30 * d) // 30)) if rejeu else True
    return False


def totp_uri(secret: str, compte: str, appli: str, hote: str = '') -> str:
    """URI otpauth commune : otpauth://totp/<appli> (<hôte>):<compte>?secret=…&issuer=<appli>&…"""
    if not re.fullmatch(r'[A-Z2-7]{16,128}', secret or ''):
        raise ValueError('secret TOTP invalide')
    lib = f'{appli} ({hote}):{compte}' if hote else f'{appli}:{compte}'
    return (f'otpauth://totp/{urllib.parse.quote(lib)}?secret={secret}&issuer={urllib.parse.quote(appli)}'
            '&algorithm=SHA1&digits=6&period=30')


def secret_groupe(secret: str) -> str:
    """Secret en groupes de 4 (affichage sous le QR code)."""
    return ' '.join(secret[i:i + 4] for i in range(0, len(secret), 4))


# ---------------------------------------------------------------------------------------------- QR code
def _qrcode(vendor: str | None = None):
    try:
        import qrcode.image.svg  # noqa: F401
    except ImportError:
        if vendor and os.path.isdir(os.path.join(vendor, 'qrcode')) and vendor not in sys.path:
            sys.path.append(vendor)
        import qrcode.image.svg  # noqa: F401  — absente : erreur explicite (le QR code est obligatoire)
    import qrcode
    return qrcode


def qr_svg(donnees: str, vendor: str | None = None) -> str:
    """QR code SVG (bibliothèque « qrcode », paquet Debian python3-qrcode ou pip ; `vendor` = dossier d'une copie
    embarquée). Chemin noir, fond transparent : l'interface le pose sur un cadre blanc. Bibliothèque absente = erreur
    explicite, jamais un écran sans QR code."""
    qrcode = _qrcode(vendor)
    img = qrcode.make(donnees, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    b = io.BytesIO()
    img.save(b)
    t = b.getvalue().decode()
    return t[t.index('<svg'):]


def bloc_totp(secret: str, compte: str, appli: str, hote: str = '', vendor: str | None = None) -> dict:
    """Tout ce qu'affiche l'écran d'activation : QR code, secret groupé, lien otpauth."""
    uri = totp_uri(secret, compte, appli, hote)
    return {'qr_svg': qr_svg(uri, vendor), 'totp_secret': secret, 'secret_groupe': secret_groupe(secret),
            'otpauth': uri}


# ---------------------------------------------------------------------------------------------- code de premier accès
def code_nouveau() -> str:
    """XXXX-XXXX-XXXX-XXXX, 16 hexadécimaux majuscules."""
    h = secrets.token_hex(8).upper()
    return '-'.join(h[i:i + 4] for i in range(0, 16, 4))


def code_correct(saisi: str, attendu: str | None) -> bool:
    s = re.sub(r'[\s-]', '', str(saisi or '')).upper()
    a = str(attendu or '').replace('-', '').upper()
    # compare_digest lève TypeError sur une chaîne non ASCII : refus propre (revue kstore 1.9.0 N1-4)
    return bool(attendu) and s.isascii() and a.isascii() and secrets.compare_digest(s, a)


def code_enrolement(dossier: str, creer: bool = True, renouveler: bool = False) -> str | None:
    """Code du fichier <dossier>/enroll-code (0600), créé si absent et creer=True."""
    f = os.path.join(dossier, FICHIER_CODE)
    if renouveler and os.path.exists(f):
        os.unlink(f)
    if not os.path.exists(f):
        if not creer:
            return None
        os.makedirs(dossier, exist_ok=True)
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as h:
            h.write(code_nouveau() + '\n')
    with open(f) as h:
        return h.read().strip()


def effacer_code(dossier: str):
    f = os.path.join(dossier, FICHIER_CODE)
    if os.path.exists(f):
        os.unlink(f)


# ---------------------------------------------------------------------------------------------- règles des comptes
def identifiant_valide(u: str) -> bool:
    return bool(isinstance(u, str) and IDENTIFIANT_RE.match(u))


def mdp_valide(m: str) -> bool:
    return isinstance(m, str) and len(m) >= MDP_MIN
