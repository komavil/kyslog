# SPDX-License-Identifier: AGPL-3.0-or-later
"""python3 -m ksocle.appliance <paquet de déclaration> <commande> … : corps de /usr/sbin/<appli>-ctl."""
import importlib
import re
import sys

if len(sys.argv) < 2 or not re.fullmatch(r'[a-z][a-z0-9_]{1,40}', sys.argv[1]):
    sys.exit('usage : python3 -m ksocle.appliance <appli>_socle <commande> …')
importlib.import_module(sys.argv[1])
from ksocle.appliance import ctl  # noqa: E402 - lit la déclaration à l'import

sys.exit(ctl.main(sys.argv[2:]))
