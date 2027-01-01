# SPDX-License-Identifier: AGPL-3.0-or-later
"""Module chargé à sa première utilisation (importlib.util.LazyLoader) : le service répond plus tôt au démarrage.

    httpx = paresse.module("httpx")
"""
import importlib.util
import sys


def module(nom: str):
    if nom in sys.modules:
        return sys.modules[nom]
    spec = importlib.util.find_spec(nom)
    if spec is None or spec.loader is None:
        raise ModuleNotFoundError(f"No module named {nom!r}", name=nom)      # absent : dit au démarrage, comme un import
    spec.loader = importlib.util.LazyLoader(spec.loader)
    m = importlib.util.module_from_spec(spec)
    sys.modules[nom] = m
    spec.loader.exec_module(m)
    return m
