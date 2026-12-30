"""kyslog. Bibliothèque commune ksocle (administration, sauvegarde .kbak, destinations, TOTP / QR, composant Ports) :
copie figée par ksocle/tools/integrer.py dans _vendor/, prioritaire sur toute autre copie installée."""
import os as _os
import sys as _sys

_VENDOR = _os.path.join(_os.path.dirname(__file__), "_vendor")
if _os.path.isdir(_VENDOR) and _VENDOR not in _sys.path:
    _sys.path.insert(0, _VENDOR)
PROFIL_KSOCLE = "local"
