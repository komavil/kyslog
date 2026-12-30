# SPDX-License-Identifier: AGPL-3.0-or-later
"""Score de base CVSS v4.0 d'un vecteur (FIRST, spécification v4.0 : https://www.first.org/cvss/v4.0/specification-document).

Portage en Python du calculateur de référence FIRST / Red Hat (https://github.com/RedHatProductSecurity/cvss-v4-calculator,
fichier cvss40.js) : mêmes classes d'équivalence, même table des macro-vecteurs, même interpolation et même arrondi ;
vérifié contre ce calculateur (tests/test_cve.py). Bibliothèque standard seulement.

Avis de licence du calculateur d'origine (BSD à 2 clauses), dont la table et l'algorithme sont repris :

    Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors

    Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
    following conditions are met:
    1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
       disclaimer.
    2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
       following disclaimer in the documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
    DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
    SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
    SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
    WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
    OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
"""
from __future__ import annotations

VALEURS = {
    "AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA", "VC": "NLH", "VI": "NLH", "VA": "NLH",
    "SC": "NLH", "SI": "NLH", "SA": "NLH", "E": "XAPU", "CR": "XHML", "IR": "XHML", "AR": "XHML",
    "MAV": "XNALP", "MAC": "XLH", "MAT": "XNP", "MPR": "XNLH", "MUI": "XNPA", "MVC": "XHLN", "MVI": "XHLN",
    "MVA": "XHLN", "MSC": "XHLN", "MSI": "XSHLN", "MSA": "XSHLN",
}
SUPPLEMENTAIRES = {"S": ("X", "N", "P"), "AU": ("X", "N", "Y"), "R": ("X", "A", "U", "I"), "V": ("X", "D", "C"),
                   "RE": ("X", "L", "M", "H"), "U": ("X", "Clear", "Green", "Amber", "Red")}
OBLIGATOIRES = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")

NIVEAUX = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3}, "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2}, "AC": {"L": 0.0, "H": 0.1}, "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2}, "VI": {"H": 0.0, "L": 0.1, "N": 0.2}, "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3}, "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3}, "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2}, "AR": {"H": 0.0, "M": 0.1, "L": 0.2}, "E": {"U": 0.2, "P": 0.1, "A": 0},
}
MAX_COMPOSE = {
    1: {"0": ["AV:N/PR:N/UI:N/"], "1": ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        "2": ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"]},
    2: {"0": ["AC:L/AT:N/"], "1": ["AC:H/AT:N/", "AC:L/AT:P/"]},
    3: {"0": {"0": ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
              "1": ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"]},
        "1": {"0": ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
              "1": ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                    "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                    "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"]},
        "2": {"1": ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"]}},
    4: {"0": ["SC:H/SI:S/SA:S/"], "1": ["SC:H/SI:H/SA:H/"], "2": ["SC:L/SI:L/SA:L/"]},
    5: {"0": ["E:A/"], "1": ["E:P/"], "2": ["E:U/"]},
}
MAX_SEVERITE = {1: {0: 1, 1: 4, 2: 5}, 2: {0: 1, 1: 2}, 36: {0: {0: 7, 1: 6}, 1: {0: 8, 1: 8}, 2: {1: 10}},
                4: {0: 6, 1: 5, 2: 4}}

# Table des macro-vecteurs (EQ1..EQ6 -> score), reprise telle quelle du calculateur de référence.
TABLE = {
    "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2, "000100": 10,
    "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1, "000200": 9.3, "000201": 9,
    "000210": 8.9, "000211": 8, "000220": 8.1, "000221": 6.8, "001000": 9.8, "001001": 9.5, "001010": 9.5,
    "001011": 9.2, "001020": 9, "001021": 8.4, "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1,
    "001120": 8.1, "001121": 6.5, "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9,
    "001221": 4.8, "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5,
    "002201": 6.9, "002211": 5.5, "002221": 2.7, "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2,
    "010020": 9.2, "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9, "010111": 8.3, "010120": 8.4,
    "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2, "010211": 7.1, "010220": 7.2, "010221": 5.3,
    "011000": 9.5, "011001": 9.3, "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2,
    "011101": 8.2, "011110": 8, "011111": 7.2, "011120": 7, "011121": 5.9, "011200": 8.4, "011201": 7, "011210": 7.1,
    "011211": 5.2, "011220": 5, "011221": 3, "012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1,
    "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7, "100000": 9.8, "100001": 9.5,
    "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1, "100100": 9.4, "100101": 8.9, "100110": 8.6,
    "100111": 7.4, "100120": 7.7, "100121": 6.4, "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3,
    "100220": 6.3, "100221": 4.9, "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6,
    "101021": 6.7, "101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5, "102001": 8.3,
    "102011": 7, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6, "102201": 5.3, "102211": 2.1,
    "102221": 1.3, "110000": 9.5, "110001": 9, "110010": 8.8, "110011": 7.6, "110020": 7.6, "110021": 7, "110100": 9,
    "110101": 7.7, "110110": 7.5, "110111": 6.2, "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6,
    "110210": 6.8, "110211": 5.9, "110220": 5.2, "110221": 3, "111000": 8.9, "111001": 7.8, "111010": 7.6,
    "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7, "111111": 5.7,
    "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4,
    "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3, "112101": 5.8, "112111": 2.6, "112121": 1.5,
    "112201": 2.3, "112211": 1.3, "112221": 0.6, "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2,
    "200020": 7.5, "200021": 5.8, "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6,
    "200121": 3.4, "200200": 7, "200201": 5.4, "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2, "201000": 8.5,
    "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1, "201100": 7.2, "201101": 5.7,
    "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9, "201200": 5.3, "201201": 3.6, "201210": 3.4,
    "201211": 1.9, "201220": 1.9, "201221": 0.8, "202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7,
    "202111": 2.1, "202121": 1.1, "202201": 2.4, "202211": 0.9, "202221": 0.4, "210000": 8.8, "210001": 7.5,
    "210010": 7.3, "210011": 5.3, "210020": 6, "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9, "210111": 4,
    "210120": 4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2,
    "210221": 1.1, "211000": 7.5, "211001": 5.5, "211010": 5.8, "211011": 4.5, "211020": 4, "211021": 2.1,
    "211100": 6.1, "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2, "211121": 0.9, "211200": 4.6,
    "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8, "211221": 0.2, "212001": 5.3, "212011": 2.4,
    "212021": 1.4, "212101": 2.4, "212111": 1.2, "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1,
}


def lire(vecteur: str) -> dict | None:
    """« CVSS:4.0/AV:N/… » -> {métrique: valeur} ; None si le vecteur n'est pas un vecteur v4.0 valide."""
    if not isinstance(vecteur, str) or not vecteur.startswith("CVSS:4.0/") or len(vecteur) > 400:
        return None
    m: dict[str, str] = {}
    for part in vecteur[len("CVSS:4.0/"):].split("/"):
        k, _, v = part.partition(":")
        permis = VALEURS.get(k)
        if k in m or not v or (permis is not None and (len(v) != 1 or v not in permis)) or (
                permis is None and v not in SUPPLEMENTAIRES.get(k, ())):
            return None
        m[k] = v
    if any(k not in m for k in OBLIGATOIRES):
        return None
    return m


def _effective(m: dict, k: str) -> str:
    if m.get(k, "X") == "X" and k in ("E", "CR", "IR", "AR"):
        return {"E": "A", "CR": "H", "IR": "H", "AR": "H"}[k]
    if m.get("M" + k, "X") != "X":
        return m["M" + k]
    return m.get(k, "X")


def _classes(m: dict) -> str:
    e = lambda k: _effective(m, k)  # noqa: E731
    av, pr, ui = e("AV"), e("PR"), e("UI")
    if av == "N" and pr == "N" and ui == "N":
        eq1 = "0"
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = "1"
    else:
        eq1 = "2"
    eq2 = "0" if e("AC") == "L" and e("AT") == "N" else "1"
    vc, vi, va = e("VC"), e("VI"), e("VA")
    eq3 = "0" if vc == "H" and vi == "H" else "1" if "H" in (vc, vi, va) else "2"
    if e("MSI") == "S" or e("MSA") == "S":
        eq4 = "0"
    elif "H" in (e("SC"), e("SI"), e("SA")):
        eq4 = "1"
    else:
        eq4 = "2"
    eq5 = {"A": "0", "P": "1", "U": "2"}[e("E")]
    eq6 = "0" if (e("CR") == "H" and vc == "H") or (e("IR") == "H" and vi == "H") or (
        e("AR") == "H" and va == "H") else "1"
    return eq1 + eq2 + eq3 + eq4 + eq5 + eq6


def _extraire(k: str, s: str) -> str:
    reste = s[s.index(k) + len(k) + 1:]
    i = reste.find("/")
    return reste[:i] if i > 0 else reste


def score(vecteur: str) -> float | None:
    """Score de base (0,0 à 10,0, une décimale) ; None si le vecteur est invalide."""
    m = lire(vecteur)
    if m is None:
        return None
    if all(_effective(m, k) == "N" for k in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    mv = _classes(m)
    valeur = TABLE[mv]
    eq1, eq2, eq3, eq4, eq5, eq6 = (int(c) for c in mv)

    def t(a, b, c, d, e, f):
        return TABLE.get(f"{a}{b}{c}{d}{e}{f}")

    bas1, bas2 = t(eq1 + 1, eq2, eq3, eq4, eq5, eq6), t(eq1, eq2 + 1, eq3, eq4, eq5, eq6)
    if eq3 == 0 and eq6 == 0:
        g, d = t(eq1, eq2, eq3, eq4, eq5, eq6 + 1), t(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
        bas36 = max(g, d) if g is not None and d is not None else None   # Math.max(x, undefined) = NaN
    elif eq3 == 1 and eq6 == 0:
        bas36 = t(eq1, eq2, eq3, eq4, eq5, eq6 + 1)
    elif eq6 == 1 and eq3 in (0, 1):
        bas36 = t(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
    else:
        bas36 = t(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1)
    bas4, bas5 = t(eq1, eq2, eq3, eq4 + 1, eq5, eq6), t(eq1, eq2, eq3, eq4, eq5 + 1, eq6)

    maxi = [a + b + c + d + e for a in MAX_COMPOSE[1][mv[0]] for b in MAX_COMPOSE[2][mv[1]]
            for c in MAX_COMPOSE[3][mv[2]][mv[5]] for d in MAX_COMPOSE[4][mv[3]] for e in MAX_COMPOSE[5][mv[4]]]
    dist: dict[str, float] = {}
    for v in maxi:
        dist = {k: NIVEAUX[k][_effective(m, k)] - NIVEAUX[k][_extraire(k, v)] for k in NIVEAUX}
        if all(x >= 0 for x in dist.values()):
            break
    d1 = dist["AV"] + dist["PR"] + dist["UI"]
    d2 = dist["AC"] + dist["AT"]
    d36 = dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"]
    d4 = dist["SC"] + dist["SI"] + dist["SA"]
    n, somme = 0, 0.0
    for bas, d, ms in ((bas1, d1, MAX_SEVERITE[1][eq1]), (bas2, d2, MAX_SEVERITE[2][eq2]),
                       (bas36, d36, MAX_SEVERITE[36][eq3][eq6]), (bas4, d4, MAX_SEVERITE[4][eq4])):
        if bas is not None:
            n += 1
            somme += (valeur - bas) * (d / (ms * 0.1))
    if bas5 is not None:
        n += 1                                 # EQ5 : distance toujours nulle
    moyenne = somme / n if n else 0.0
    return _arrondi(max(0.0, min(10.0, valeur - moyenne)))


def _arrondi(x: float) -> float:
    import math
    return math.floor((x + 1e-6) * 10 + 0.5) / 10
