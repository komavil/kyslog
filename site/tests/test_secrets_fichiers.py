# SPDX-License-Identifier: AGPL-3.0-or-later
"""Secrets en fichiers (<NOM>_FILE, secrets Docker) : revue ksocle-maj 0.1.0, constat « secrets en variables »."""
import os
import tempfile

import pytest

os.environ.setdefault("KYSLOG_DONNEES", tempfile.mkdtemp(prefix="secrets-"))   # import de main : données jetables
from app.main import secrets_en_fichiers  # noqa: E402


def test_fichier_lu_quand_la_variable_est_vide(tmp_path):
    f = tmp_path / "s"
    f.write_text("valeur-secrete\n")
    env = {"X_CLE": "", "X_CLE_FILE": str(f)}
    assert secrets_en_fichiers(("X_CLE",), env) == ["X_CLE"]
    assert env["X_CLE"] == "valeur-secrete"


def test_variable_definie_prioritaire(tmp_path):
    f = tmp_path / "s"
    f.write_text("fichier")
    env = {"X_CLE": "variable", "X_CLE_FILE": str(f)}
    assert secrets_en_fichiers(("X_CLE",), env) == []
    assert env["X_CLE"] == "variable"


def test_fichier_absent_ou_trop_grand_refuse(tmp_path):
    with pytest.raises(OSError):
        secrets_en_fichiers(("X_CLE",), {"X_CLE_FILE": str(tmp_path / "absent")})
    g = tmp_path / "g"
    g.write_bytes(b"a" * 5000)
    with pytest.raises(RuntimeError):
        secrets_en_fichiers(("X_CLE",), {"X_CLE_FILE": str(g)})
