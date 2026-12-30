"""Sauvegarde de l'application (.kbak, socle/sauvegarde.py) : format v1 de la norme commune octet pour octet,
aller-retour (état restauré identique à l'état sauvegardé), refus (phrase fausse, fichier altéré, en-tête modifié,
autre appli, version plus récente), rétention, secrets scellés. Destinations réelles (SMB, NFS, SFTP) seulement si
APPBACKUP_TEST_HOST est défini (NAS de test), sinon sautées.
Même fichier, tel quel, dans chaque appli qui reprend le socle (kyslog, kisk, automation)."""
import base64
import hashlib
import io
import json
import os
import sqlite3
import tarfile
import time
from pathlib import Path

import pytest
import zstandard
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ksocle.admin import Appli, Socle, kbak, restauration_au_demarrage
from ksocle.admin import sauvegarde as sv
from ksocle.admin.acces import Identite
from ksocle.admin.messages import Refus

PHRASE = "phrase-de-passe-de-test"
ADMIN = Identite("admin-test", "admin", "local")


def empreinte(racine: Path, exclure=()) -> dict:
    """État comparable : contenu logique des bases SQLite (dump SQL), octets des autres fichiers."""
    out = {}
    for rel in sv.lister(racine, exclure):
        p = racine / rel
        if sv.est_sqlite(p):
            c = sqlite3.connect(str(p))
            out[rel] = hashlib.sha256("\n".join(c.iterdump()).encode()).hexdigest()
            c.close()
        else:
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def nouveau_socle(d: Path, version="1.0.0") -> Socle:
    a = Appli(nom="appli-de-test", version=version, donnees=d, base=d / "appli.sqlite")
    s = Socle(a)
    s.sauvegarde.quitter = lambda: None
    return s


def remplir(s: Socle, d: Path) -> None:
    s.acces.creer_local("admin-test", "un-long-mot-de-passe", "admin", False)
    s.acces.ecrire_secret("oidc-client-secret", "secret-oidc")
    s.stock.poser("appli", {"regle": 1})
    s.audit.ecrire("admin-test", "local", "test", "x")
    m = sqlite3.connect(str(d / "metier.sqlite"))
    m.execute("PRAGMA journal_mode=WAL")
    m.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
    m.executemany("INSERT INTO t (v) VALUES (?)", [(f"ligne {i}",) for i in range(500)])
    m.commit()
    m.close()
    (d / "journaux").mkdir(exist_ok=True)
    (d / "journaux" / "run-1.log").write_bytes(os.urandom(70000))
    (d / "cache").mkdir(exist_ok=True)
    (d / "cache" / "jetable.bin").write_bytes(b"x" * 100)


@pytest.fixture()
def instance(tmp_path):
    d = tmp_path / "donnees"
    s = nouveau_socle(d)
    s.sauvegarde.exclure.append("cache/*")
    remplir(s, d)
    yield s, d
    s.stock.fermer()


# ---------------------------------------------------------------------------------------------- format
def test_format_v1_octet_pour_octet(instance, tmp_path):
    s, d = instance
    chemin, h = s.sauvegarde.creer(PHRASE)
    brut = chemin.read_bytes()
    assert brut[:6] == b"KBAK1\n"
    fin = brut.index(b"\n", 6)
    ligne = brut[6:fin]
    entete = json.loads(ligne)
    assert list(entete) == ["format", "generation", "app", "version", "created", "host", "sha256", "kdf", "cipher"]
    assert list(entete["kdf"]) == ["name", "log_n", "r", "p", "salt"] and list(entete["cipher"]) == ["name", "nonce"]
    assert entete["format"] == 1 and entete["app"] == "appli-de-test" and entete["version"] == "1.0.0"
    assert entete["kdf"] | {"salt": None} == {"name": "scrypt", "log_n": 18, "r": 8, "p": 1, "salt": None}
    assert entete["cipher"]["name"] == "AES-256-GCM"
    assert ligne == json.dumps(entete, ensure_ascii=False, separators=(",", ":")).encode()
    assert len(base64.b64decode(entete["kdf"]["salt"])) == 16 and len(base64.b64decode(entete["cipher"]["nonce"])) == 12
    assert entete["created"][19:] in ("+01:00", "+02:00", "+00:00") or entete["created"][19] in "+-"
    # déchiffrement indépendant du module, d'après la norme seule
    cle = hashlib.scrypt(PHRASE.encode(), salt=base64.b64decode(entete["kdf"]["salt"]), n=2 ** 18, r=8, p=1,
                         maxmem=512 << 20, dklen=32)
    archive = AESGCM(cle).decrypt(base64.b64decode(entete["cipher"]["nonce"]), brut[fin + 1:], ligne)
    assert hashlib.sha256(archive).hexdigest() == entete["sha256"]
    tar = tarfile.open(fileobj=io.BytesIO(zstandard.ZstdDecompressor().stream_reader(io.BytesIO(archive)).read()))
    membres = tar.getmembers()
    assert membres[0].name == "manifest.json"
    man = json.loads(tar.extractfile(membres[0]).read())
    assert list(man) == ["app", "version", "created", "host", "files"]
    assert {f["path"] for f in man["files"]} == {m.name for m in membres[1:]}
    assert all(m.name.startswith("data/") for m in membres[1:])
    for f in man["files"]:
        assert hashlib.sha256(tar.extractfile(f["path"]).read()).hexdigest() == f["sha256"]
    noms = {f["path"] for f in man["files"]}
    assert {"data/files/appli.sqlite", "data/files/metier.sqlite", "data/files/secrets/oidc-client-secret",
            "data/files/journaux/run-1.log", "data/meta.json"} <= noms
    assert "data/files/secrets/session.key" not in noms        # clé des sessions jamais sauvegardée (ksocle >= 0.5.2)
    assert not [n for n in noms if n.startswith("data/files/cache/") or n.endswith(("-wal", "-shm"))]
    assert kbak.nom_valide(chemin.name) and chemin.name.startswith(f"appli-de-test-{entete['host']}-")
    assert chemin.name.endswith("-v1.0.0.kbak") and oct(chemin.stat().st_mode & 0o777) == "0o600"


def test_aller_retour_etat_identique(instance, tmp_path):
    s, d = instance
    avant = empreinte(d, s.sauvegarde.exclure)
    chemin, _ = s.sauvegarde.creer(PHRASE)
    # l'état change après la sauvegarde
    s.acces.creer_local("intrus", "un-autre-mot-de-passe", "reader", False)
    s.acces.effacer_secret("oidc-client-secret")
    m = sqlite3.connect(str(d / "metier.sqlite"))
    m.execute("DELETE FROM t WHERE id > 100")
    m.execute("INSERT INTO t (v) VALUES ('nouvelle')")
    m.commit()
    m.close()
    (d / "journaux" / "run-1.log").unlink()
    (d / "journaux" / "run-2.log").write_text("après")
    assert empreinte(d, s.sauvegarde.exclure) != avant
    r = s.sauvegarde.depuis_local(chemin.name)
    assert r["compatible"]["ok"] is True
    a = s.sauvegarde.apercu(r["id"], PHRASE)
    assert {b["base"] for b in a["bases"]} == {"appli.sqlite", "metier.sqlite"}
    assert next(b for b in a["bases"] if b["base"] == "metier.sqlite")["tables"]["t"] == 500
    res = s.sauvegarde.appliquer(r["id"], ADMIN, "127.0.0.1")
    assert res["redemarrage"] is True
    avant_restau = d / "appbackup" / "avant-restauration" / res["avant"]
    assert avant_restau.is_file()
    s.stock.fermer()                                        # le processus s'arrête…
    fait = restauration_au_demarrage(d, s.sauvegarde.exclure)  # …et applique la restauration au démarrage
    assert fait and fait["fichiers"] >= 5
    assert not (d / "secrets" / "session.key").exists()     # effacée : clé neuve au démarrage (ksocle >= 0.5.2)
    assert empreinte(d, s.sauvegarde.exclure) == avant
    assert (d / "cache" / "jetable.bin").exists()             # exclu : ni sauvegardé, ni effacé
    s2 = nouveau_socle(d)
    try:
        assert s2.sauvegarde.etat()["derniere_restauration"]["fichier"] == chemin.name
        assert s2.acces.lire_secret("oidc-client-secret") == "secret-oidc"
        assert [r["utilisateur"] for r in s2.stock.lire("SELECT utilisateur FROM socle_comptes")] == ["admin-test"]
        assert s2.audit.verifier()["ok"] is True
        dernier = s2.stock.lire("SELECT action FROM socle_audit ORDER BY id DESC LIMIT 1")[0][0]
        assert dernier == "appbackup.restored"
    finally:
        s2.stock.fermer()
        s.stock = s2.stock                                     # fermée par la fixture (fermer() est idempotent ici)


def test_refus(instance, tmp_path):
    s, d = instance
    chemin, h = s.sauvegarde.creer(PHRASE)
    r = s.sauvegarde.depuis_local(chemin.name)
    with pytest.raises(Refus) as e:
        s.sauvegarde.apercu(r["id"], "phrase-fausse-de-test")
    assert e.value.cle == "appbackup.dechiffrement"
    brut = bytearray(chemin.read_bytes())
    # octet du chiffré modifié
    altere = tmp_path / "altere.kbak"
    b = bytearray(brut)
    b[-40] ^= 1
    altere.write_bytes(b)
    with pytest.raises(Refus) as e:
        kbak.dechiffrer(altere, PHRASE, tmp_path / "x.zst")
    assert e.value.cle == "appbackup.dechiffrement"
    # en-tête modifié (données authentifiées) : même JSON valide, autre hôte
    fin = brut.index(b"\n", 6)
    hh = json.loads(brut[6:fin])
    hh["host"] = "autre"
    faux = tmp_path / "entete.kbak"
    faux.write_bytes(b"KBAK1\n" + json.dumps(hh, separators=(",", ":")).encode() + bytes(brut[fin:]))
    with pytest.raises(Refus) as e:
        kbak.dechiffrer(faux, PHRASE, tmp_path / "y.zst")
    assert e.value.cle == "appbackup.dechiffrement"
    # pas un .kbak
    autre = tmp_path / "rien.kbak"
    autre.write_bytes(b"PK\x03\x04 pas une sauvegarde")
    with pytest.raises(Refus) as e:
        with open(autre, "rb") as f:
            kbak.lire_entete(f)
    assert e.value.cle == "appbackup.pas_kbak"
    # autre appli, version plus récente
    with pytest.raises(Refus) as e:
        kbak.controler_entete({**h, "app": "autre-appli"}, "appli-de-test", "1.0.0")
    assert e.value.cle == "appbackup.appli"
    with pytest.raises(Refus) as e:
        kbak.controler_entete({**h, "version": "1.10.0"}, "appli-de-test", "1.9.3")
    assert e.value.cle == "appbackup.trop_recent"
    kbak.controler_entete({**h, "version": "1.6.0"}, "appli-de-test", "1.6.0")


def test_version_installee_plus_ancienne_refusee(tmp_path):
    d = tmp_path / "v"
    s = nouveau_socle(d, "2.0.0")
    try:
        chemin, _ = s.sauvegarde.creer(PHRASE)
    finally:
        s.stock.fermer()
    s1 = nouveau_socle(tmp_path / "v1", "1.9.9")
    try:
        (s1.sauvegarde.fichiers / chemin.name).write_bytes(chemin.read_bytes())
        r = s1.sauvegarde.depuis_local(chemin.name)
        assert r["compatible"]["ok"] is False and r["compatible"]["key"] == "appbackup.trop_recent"
        with pytest.raises(Refus):
            s1.sauvegarde.apercu(r["id"], PHRASE)
    finally:
        s1.stock.fermer()


def test_planif_destination_locale_retention_et_secrets(instance, tmp_path):
    s, d = instance
    cible = tmp_path / "nas-monte"
    cible.mkdir()
    with pytest.raises(Refus) as e:
        s.sauvegarde.poser({"planif": {"actif": True}})
    assert e.value.cle == "appbackup.sans_phrase"
    p = s.sauvegarde.poser({"phrase": PHRASE, "phrase_confirmation": PHRASE, "retention": 2,
                            "destination": {"type": "local", "chemin": str(cible)},
                            "planif": {"actif": True, "heure": "02:00"}, "hote": "poste-test"}, ADMIN)
    assert p["phrase_definie"] is True and "phrase" not in json.dumps(p["destination"])
    assert PHRASE not in (d / "secrets" / "appbackup-phrase").read_text()       # scellée, jamais en clair
    assert PHRASE not in json.dumps(p)
    noms = []
    for i in range(3):
        r = s.sauvegarde.executer("manuel", ADMIN)
        assert r["ok"] is True, r
        noms.append(r["nom"])
        time.sleep(1.05)                                 # noms de fichier à la seconde
    presents = sorted(f.name for f in cible.iterdir())
    assert presents == sorted(noms[1:]) and all(n.startswith("appli-de-test-poste-test-") for n in presents)
    assert s.sauvegarde.statut()["derniere_reussite"]["nom"] == noms[2]
    assert s.sauvegarde.problemes() == []
    # destination en panne -> problème d'alerte « échec »
    s.sauvegarde.poser({"destination": {"type": "local", "chemin": "/proc/interdit"}})
    r = s.sauvegarde.executer("planifiee")
    assert r["ok"] is False and [p["code"] for p in s.sauvegarde.problemes()] == ["appbackup.echec"]


def test_options_et_elagage(instance):
    s, d = instance
    s.sauvegarde.options_schema = {"inclure_t": {"type": "booleen", "defaut": False, "fr": "t", "en": "t"}}

    def elaguer(rel, copie, options):
        if rel == "metier.sqlite" and not options["inclure_t"]:
            c = sqlite3.connect(str(copie))
            c.execute("DELETE FROM t WHERE id > 10")
            c.commit()
            c.execute("VACUUM")
            c.close()
    s.sauvegarde.elaguer = elaguer
    chemin, _ = s.sauvegarde.creer(PHRASE)
    a = s.sauvegarde.apercu(s.sauvegarde.depuis_local(chemin.name)["id"], PHRASE)
    assert next(b for b in a["bases"] if b["base"] == "metier.sqlite")["tables"]["t"] == 10
    s.sauvegarde.poser({"options": {"inclure_t": True}})
    chemin, _ = s.sauvegarde.creer(PHRASE)
    a = s.sauvegarde.apercu(s.sauvegarde.depuis_local(chemin.name)["id"], PHRASE)
    assert next(b for b in a["bases"] if b["base"] == "metier.sqlite")["tables"]["t"] == 500
    assert a["options"] == {"inclure_t": True}


def test_extras_lecture_seule_rendus_a_part(tmp_path):
    d = tmp_path / "e"
    src = tmp_path / "scripts"
    src.mkdir()
    (src / "a.ps1").write_text("Write-Host a")
    cat = tmp_path / "catalogue.yaml"
    cat.write_text("scripts: []\n")
    s = nouveau_socle(d)
    s.sauvegarde.extras = {"scripts": src, "catalogue": cat}
    try:
        chemin, _ = s.sauvegarde.creer(PHRASE)
        r = s.sauvegarde.depuis_local(chemin.name)
        s.sauvegarde.apercu(r["id"], PHRASE)
        s.sauvegarde.appliquer(r["id"], ADMIN, "")
    finally:
        s.stock.fermer()
    (src / "a.ps1").write_text("modifié")
    os.chmod(src, 0o500)
    try:
        cat.write_text("modifié\n")
        fait = restauration_au_demarrage(d, extras={"scripts": src, "catalogue": cat})
    finally:
        os.chmod(src, 0o700)
    assert cat.read_text() == "scripts: []\n"                  # fichier seul inscriptible : remis en place
    if os.geteuid() == 0:
        pytest.skip("root : le dossier en lecture seule reste inscriptible")
    garde = Path(fait["extras_a_part"]["scripts"])
    assert (garde / "a.ps1").read_text() == "Write-Host a" and (src / "a.ps1").read_text() == "modifié"


# ---------------------------------------------------------------------------------------------- destinations réelles
NAS = os.environ.get("APPBACKUP_TEST_HOST")


def _dest(t: str) -> tuple[dict, str]:
    e = os.environ
    base = {"type": t, "serveur": NAS, "utilisateur": e.get("APPBACKUP_TEST_USER", "")}
    if t == "smb":
        base |= {"partage": e["APPBACKUP_TEST_SMB_SHARE"], "chemin": "smb/tests",
                 "domaine": e.get("APPBACKUP_TEST_SMB_DOMAIN", "")}
    elif t == "nfs":
        base |= {"export": e["APPBACKUP_TEST_NFS_EXPORT"].split(":", 1)[-1], "chemin": "nfs/tests"}
    else:
        base |= {"chemin": e.get("APPBACKUP_TEST_SFTP_DIR", "sftp") + "/tests", "empreinte": e["APPBACKUP_TEST_SSH_FP"]}
    return base, e.get("APPBACKUP_TEST_PASSWORD", "")


@pytest.mark.skipif(not NAS, reason="APPBACKUP_TEST_HOST non défini : destinations réelles non testées")
@pytest.mark.parametrize("t", ["smb", "nfs", "sftp"])
def test_destination_reelle_aller_retour(instance, t):
    s, d = instance
    brouillon, mdp = _dest(t)
    assert s.sauvegarde.tester(brouillon, mdp)["ok"] is True
    s.sauvegarde.poser({"phrase": PHRASE, "destination": brouillon, "mot_de_passe": mdp, "retention": 2,
                        "hote": f"test-{t}"})
    r = s.sauvegarde.executer("manuel", ADMIN)
    assert r["ok"] is True, r
    distants = [f["nom"] for f in s.sauvegarde.lister_destination()]
    assert r["nom"] in distants
    avant = empreinte(d, s.sauvegarde.exclure)
    rr = s.sauvegarde.depuis_destination(r["nom"])
    s.sauvegarde.apercu(rr["id"], PHRASE)
    s.sauvegarde.appliquer(rr["id"], ADMIN, "")
    s.stock.fermer()
    restauration_au_demarrage(d, s.sauvegarde.exclure)
    apres = empreinte(d, s.sauvegarde.exclure)
    assert {k: v for k, v in apres.items() if k != "appli.sqlite"} == {k: v for k, v in avant.items() if k != "appli.sqlite"}
    s.stock = nouveau_socle(d).stock


def test_fichier_162_lu_par_170(tmp_path):
    """Fichier .kbak écrit par le socle commun de kyslog 1.6.2 (même code dans kisk 1.6.2 et automation 1.1.1 ;
    référence figée de ksocle, empreintes connues) : relu par ksocle, contenu identique ; phrase fausse refusée."""
    from ksocle import kbak as k
    f = Path(__file__).parent / "donnees" / "kyslog-1.6.2.kbak"
    e, m = k.ouvrir(str(f), "phrase de test ksocle", str(tmp_path / "o"))
    assert e["app"] == "kyslog" and e["version"] == "1.6.2"
    k.verifier_compatibilite(e, "kyslog", "1.7.0")
    attendu = {"a.json": "75e5c187d371d79bf1e1d2fbe55935df2a0528d0f346ccc5078f8b33e87e9b0a",
               "sous/b.bin": "715c64bae4071789d847319b999d2ff169a991507d04fd2013c07fe1aa4bded3",
               "base.sqlite": "8cba9bef56f7073ff25296248f6a2899b795d23eb1f85d63e8d460a9bcd27dc1"}
    assert {r: hashlib.sha256((tmp_path / "o" / r).read_bytes()).hexdigest() for r in attendu} == attendu
    with pytest.raises(Exception):
        k.ouvrir(str(f), "phrase fausse de test", str(tmp_path / "o2"))
