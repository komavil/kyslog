# SPDX-License-Identifier: AGPL-3.0-or-later
"""Aucun message français du serveur dans l'interface anglaise : chaque texte levé ou rendu par une route est relevé dans le
code (pas dans une liste tenue à la main) et doit avoir son anglais dans app/langue.py."""
from __future__ import annotations

import ast
import re
from pathlib import Path

from app.langue import traduire

APP = Path(__file__).resolve().parents[1] / "app"
MUETS = {"exception", "warning", "error", "info", "debug", "critical", "print", "execute", "executescript", "RuntimeError",
         "ValueError", "add_argument", "compile", "SystemExit"}       # journal du service, console, SQL, erreurs internes
MOTS = re.compile(r"[àâçéèêëîïôûùœÀÉÈÊÇ]|\b(?:le|la|les|une|des|du|de|et|ou|pas|non|sans|avec|sur|dans|par|pour|est|sont|vers"
                  r"|attendue?s?|invalides?|inconnue?|introuvable|injoignable|illisible|impossible|refusée?|trop|fichiers?"
                  r"|recherche|manquante?)\b|\b[ldnsc]'|\S : |[«»]", re.I)
TECHNIQUE = re.compile(r"\b(?:SELECT|UPDATE|INSERT|DELETE|CREATE|PRAGMA|FROM|WHERE)\b|^/|SPDX")


def gabarit(n) -> str | None:
    if isinstance(n, ast.Constant):
        return n.value if isinstance(n.value, str) else None
    if isinstance(n, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "12" for v in n.values)
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        a, b = gabarit(n.left), gabarit(n.right)
        return None if a is None and b is None else ("12" if a is None else a) + ("12" if b is None else b)
    return None


def messages_du_code(source: str) -> list[tuple[int, str]]:
    """Textes français du code, hors docstrings, commentaires, journaux et erreurs internes."""
    arbre, vus = ast.parse(source), []
    aides = {id(n.body[0].value) for n in ast.walk(arbre)
             if isinstance(getattr(n, "body", None), list) and n.body and isinstance(n.body[0], ast.Expr)}

    def visite(n):
        if id(n) in aides or isinstance(n, ast.Compare):
            return
        if isinstance(n, ast.Call) and (getattr(n.func, "attr", "") or getattr(n.func, "id", "")) in MUETS:
            return
        g = gabarit(n)
        if g is None:
            for c in ast.iter_child_nodes(n):
                visite(c)
        elif re.search(r"[^\W\d]{3}", g) and MOTS.search(g) and not TECHNIQUE.search(g) and (" " in g.strip() or re.search(r"[é]", g)):
            vus.append((n.lineno, g))

    for n in ast.walk(arbre):                        # français et anglais côte à côte : (fr, en, …), {"fr": …, "en": …}, « … if en else … »
        paire = isinstance(n, ast.Tuple) and len(n.elts) in (2, 3) and all(gabarit(e) for e in n.elts[:2])
        cles = {k.value for k in n.keys if isinstance(k, ast.Constant)} if isinstance(n, ast.Dict) else set()
        if paire or "en" in cles or isinstance(n, ast.IfExp) and isinstance(n.test, ast.Name) and n.test.id == "en":
            aides |= {id(c) for c in ast.walk(n)}
    visite(arbre)
    return vus


def relever():
    for f in sorted(APP.rglob("*.py")):
        if "_vendor" not in f.parts and f.name != "langue.py":
            for ligne, g in messages_du_code(f.read_text(encoding="utf-8")):
                yield f"{f.relative_to(APP)}:{ligne}", g


def test_le_releve_voit_les_messages():
    vus = messages_du_code("def f(a):\n    '''aide de la fonction'''\n    log.info('service de veille prêt')\n"
                           "    x = ('la cible', 'the target')\n    raise HTTPException(400, f'valeur {a} : nombre attendu')\n")
    assert [g for _, g in vus] == ["valeur 12 : nombre attendu"]
    assert len(list(relever())) >= 8, "relevé cassé"


def test_tout_message_a_son_anglais():
    sans = [f"{ou} : {g}" for ou, g in relever() if traduire(g, "en") == g]
    assert not sans, "messages sans traduction :\n" + "\n".join(sans)
