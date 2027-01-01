"""Sauvegarde de l'application kyslog par l'API /api/v1/appbackup : réglages, sauvegarde vers un dossier, fichier
téléchargé puis renvoyé, aperçu, restauration (état identique : messages, sources, règles, comptes, secrets),
journaux exclus au-delà de N jours sauf option, assistant (restauration au premier démarrage)."""
import hashlib
import importlib
import os
import socket
import sqlite3
import time
from datetime import datetime


PHRASE = "phrase-de-passe-kyslog-test"
H = {"X-Kyslog-Cle": "cle-test", "X-Requested-With": "kyslog"}


def libre(kind):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def demarrer(donnees):
    os.environ.update({"KYSLOG_DONNEES": str(donnees), "KYSLOG_CLE_PASSERELLE": "cle-test", "KYSLOG_DEPOT_MAJ": "",
                       "KYSLOG_REAUTH_PASSERELLE": "1",        # passerelle de confiance du test (ksocle >= 0.5.2)
                       "KYSLOG_PORT_UDP": str(libre(socket.SOCK_DGRAM)), "KYSLOG_PORT_TCP": str(libre(socket.SOCK_STREAM))})
    from app import main
    importlib.reload(main)
    main.socle.sauvegarde.quitter = lambda: None
    return main


def etat_base(f) -> dict:
    c = sqlite3.connect(str(f))
    try:
        out = {}
        for t in ("messages", "sources", "socle_comptes", "socle_jetons", "socle_reglages"):
            rows = c.execute(f"SELECT * FROM {t} ORDER BY 1").fetchall()
            if t == "socle_reglages":
                rows = [r for r in rows if r[0] not in ("appbackup_etat", "maj_cache", "maj")]
            out[t] = hashlib.sha256(repr(rows).encode()).hexdigest()
        return out
    finally:
        c.close()


def test_aller_retour_api(tmp_path):
    from fastapi.testclient import TestClient
    d = tmp_path / "d"
    cible = tmp_path / "nas"
    cible.mkdir()
    main = demarrer(d)
    with TestClient(main.app) as c:
        base = main.base
        maint = time.time()
        base.inserer([{"recu": datetime.fromtimestamp(maint - 30 * 86400).astimezone(), "horodatage": None, "hote": "vieux", "ip_source": "10.0.0.1",
                       "facilite": 1, "gravite": 6, "appli": "a", "pid": None, "msgid": None, "message": "ancien",
                       "protocole": "udp", "format": "rfc3164", "brut": "x"},
                      {"recu": datetime.fromtimestamp(maint - 60).astimezone(), "horodatage": None, "hote": "recent", "ip_source": "10.0.0.2",
                       "facilite": 1, "gravite": 3, "appli": "b", "pid": None, "msgid": None, "message": "récent",
                       "protocole": "tcp", "format": "rfc3164", "brut": "y"}])
        assert c.put("/api/v1/settings", json={"retention_jours": 60, "alerte_gravite_max": 3}, headers=H).status_code == 200
        r = c.post("/api/v1/access/local", json={"username": "compte-test", "password": "un-long-mot-de-passe",
                                                  "confirmation": "un-long-mot-de-passe", "role": "reader", "totp": False}, headers=H)
        assert r.status_code == 200, r.text
        r = c.put("/api/v1/appbackup", json={"phrase": PHRASE, "phrase_confirmation": PHRASE, "hote": "kyslog-test",
                                            "destination": {"type": "local", "chemin": str(cible)},
                                            "planif": {"actif": True, "heure": "02:00"}}, headers=H)
        assert r.status_code == 200, r.text
        j = r.json()
        assert j["phrase_definie"] and PHRASE not in r.text and j["options"] == {"inclure_journaux": False, "journaux_jours": 7}
        assert c.get("/api/v1/appbackup/status", headers={"X-Kyslog-Cle": "cle-test"}).json()["planif"] is True
        avant = etat_base(d / "kyslog.sqlite")
        r = c.post("/api/v1/appbackup/run", json={}, headers=H).json()
        assert r["ok"] is True, r
        nom = r["nom"]
        assert (cible / nom).is_file() and nom.startswith("kyslog-kyslog-test-") and nom.endswith(f"-v{main.VERSION}.kbak")
        # option « inclure tous les journaux » : fichier téléchargé depuis les copies locales
        c.put("/api/v1/appbackup", json={"options": {"inclure_journaux": True}}, headers=H)
        main.socle.stock.poser("essai_volume", os.urandom(2 << 20).hex())       # fichier de plus de 1 Mio
        cr = c.post("/api/v1/appbackup/create", json={}, headers=H).json()
        brut = c.get(f"/api/v1/appbackup/files/{cr['nom']}", headers=H).content
        assert brut[:6] == b"KBAK1\n" and len(brut) > 2 << 20
        r = c.post("/api/v1/auth/login", content=b" " * ((1 << 20) + 1), headers=H)             # requête ordinaire : refusée
        assert r.status_code == 413 and r.json()["key"] == "corps.trop_grand"
        # l'état change
        base.inserer([{"recu": datetime.now().astimezone(), "horodatage": None, "hote": "apres", "ip_source": "10.0.0.3", "facilite": 1,
                       "gravite": 6, "appli": "c", "pid": None, "msgid": None, "message": "après", "protocole": "udp",
                       "format": "rfc3164", "brut": "z"}])
        c.delete("/api/v1/access/local/compte-test", headers=H)
        # 1) fichier planifié (journaux > 7 j exclus) pris sur la destination
        f = c.post("/api/v1/appbackup/restore/fetch", json={"nom": nom}, headers=H).json()
        a = c.post("/api/v1/appbackup/restore/preview", json={"id": f["id"], "passphrase": PHRASE}, headers=H).json()
        lignes = {x[0]: x[2] for x in a["resume"]["sauvegarde"]}
        assert lignes["Messages"] == 1 and lignes["Comptes locaux"] == 1
        assert {x[0]: x[2] for x in a["resume"]["actuel"]}["Messages"] == 3
        # 2) fichier « tous les journaux » renvoyé par le navigateur
        up = c.post("/api/v1/appbackup/restore/upload", content=brut, headers={**H, "Content-Type": "application/octet-stream",
                                                                               "X-Nom-Fichier": cr["nom"]}).json()
        assert up["compatible"]["ok"] and up["entete"]["app"] == "kyslog"
        mauvais = c.post("/api/v1/appbackup/restore/preview", json={"id": up["id"], "passphrase": "pas-la-bonne-phrase"}, headers=H)
        assert mauvais.status_code == 422 and mauvais.json()["key"] == "appbackup.dechiffrement"
        a = c.post("/api/v1/appbackup/restore/preview", json={"id": up["id"], "passphrase": PHRASE}, headers=H).json()
        assert {x[0]: x[2] for x in a["resume"]["sauvegarde"]}["Messages"] == 2
        r = c.post("/api/v1/appbackup/restore/apply", json={"id": up["id"]}, headers=H).json()
        assert r["redemarrage"] is True
    main.socle.stock.fermer()
    main.base.fermer()
    main2 = demarrer(d)                                   # redémarrage : restauration appliquée avant l'ouverture
    try:
        apres = etat_base(d / "kyslog.sqlite")
        assert {k: v for k, v in apres.items() if k != "socle_reglages"} == {k: v for k, v in avant.items() if k != "socle_reglages"}
        assert main2.socle.stock.reglage("kyslog")["retention_jours"] == 60
        e = main2.socle.sauvegarde.etat()
        assert e["derniere_restauration"]["fichier"] == cr["nom"]
        assert main2.socle.audit.verifier()["ok"] is True
    finally:
        main2.socle.stock.fermer()
        main2.base.fermer()


def test_assistant_restauration(tmp_path):
    """Instance neuve : code de premier accès, puis « Restaurer une sauvegarde » au lieu de créer le compte."""
    from fastapi.testclient import TestClient
    src = tmp_path / "source"
    main = demarrer(src)
    with TestClient(main.app) as c:
        c.post("/api/v1/access/local", json={"username": "admin-source", "password": "un-long-mot-de-passe",
                                              "confirmation": "un-long-mot-de-passe", "role": "admin", "totp": False}, headers=H)
        nom = c.post("/api/v1/appbackup/create", json={"passphrase": PHRASE}, headers=H).json()["nom"]
        brut = c.get(f"/api/v1/appbackup/files/{nom}", headers=H).content
    main.socle.stock.fermer()
    main.base.fermer()
    neuve = tmp_path / "neuve"
    os.environ["KYSLOG_CLE_PASSERELLE"] = ""
    main = demarrer(neuve)
    os.environ["KYSLOG_CLE_PASSERELLE"] = "cle-test"
    xrw = {"X-Requested-With": "kyslog"}
    with TestClient(main.app) as c:
        st = c.get("/api/v1/setup/status").json()
        assert st["needs_enrollment"] and st["restore"] and "backup" in st["steps"]
        assert c.post("/api/v1/setup/restore/upload", content=brut, headers=xrw).status_code == 400   # sans session
        code = (neuve / "secrets" / "enroll-code").read_text().strip()
        s = c.post("/api/v1/setup/start", json={"code": code}, headers=xrw).json()["session"]
        up = c.post("/api/v1/setup/restore/upload", content=brut, headers={**xrw, "X-Setup-Session": s}).json()
        a = c.post("/api/v1/setup/restore/preview", json={"session": s, "id": up["id"], "passphrase": PHRASE}, headers=xrw)
        assert a.status_code == 200, a.text
        r = c.post("/api/v1/setup/restore/apply", json={"session": s, "id": up["id"]}, headers=xrw).json()
        assert r["redemarrage"] is True
    main.socle.stock.fermer()
    main.base.fermer()
    main = demarrer(neuve)
    try:
        assert "admin-source" in main.socle.acces.admins_locaux()
        assert not main.socle.acces.besoin_enrolement()
    finally:
        main.socle.stock.fermer()
        main.base.fermer()
