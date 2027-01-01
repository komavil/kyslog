"""Page Système immuable (ksocle.appliance.page) : hors appliance (pas de socket) l'API répond « inactif » ; sur l'appliance,
chaque route relaie une action de la liste fermée au moteur root par le socket local (ici un faux moteur), avec la
confirmation (nom de la machine + mot de passe de l'appliance) et l'auteur ; réservé aux administrateurs."""
import importlib
import json
import os
import socket
import socketserver
import threading
import time

import pytest

os.environ["KYSLOG_CLE_PASSERELLE"] = "cle-test"
os.environ["KYSLOG_DEPOT_MAJ"] = ""


class FauxMoteur(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    CIBLE, PUBLICATION = "0.0.2", {"etat": "recente", "jours": 1}

    def __init__(self, chemin):
        self.recu = []

        class G(socketserver.StreamRequestHandler):
            def handle(h):
                req = json.loads(h.rfile.readline())
                self.recu.append(req)
                if req["action"] in ("basculer", "acces_systeme_ouvrir") and req["args"]["confirmation"]["secret"] != "bon":
                    rep = {"ok": False, "error": f"{req['action']} : confirmation refusée par le moteur root"}
                else:
                    rep = {"ok": True, "result": {"action": req["action"], "hostname": "kyslog-01a"}}
                    if req["action"] == "etat":
                        rep["result"]["propres"] = ["jeton_lire"]
                        rep["result"]["deux_images"] = {"images": [{"couche": "socle", "version": "0.0.1"},
                                                                   {"couche": "appli", "version": "1.8.0"}]}
                    if req["action"] == "maj_verifier":
                        rep["result"].update(cible=self.CIBLE + ":1.9.0", erreur=None, publication=self.PUBLICATION)
                h.wfile.write(json.dumps(rep).encode() + b"\n")
        super().__init__(chemin, G)


def libre(kind):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def client(tmp_path, monkeypatch):
    def fabriquer(sock: str | None):
        monkeypatch.setenv("KYSLOG_DONNEES", str(tmp_path / "d"))
        monkeypatch.setenv("KYSLOG_PORT_UDP", str(libre(socket.SOCK_DGRAM)))
        monkeypatch.setenv("KYSLOG_PORT_TCP", str(libre(socket.SOCK_STREAM)))
        monkeypatch.setenv("KYSLOG_SOCLE_MAJ", str(tmp_path / "maj"))
        if sock:
            monkeypatch.setenv("KYSLOG_SOCLE_SOCK", sock)
        else:
            monkeypatch.delenv("KYSLOG_SOCLE_SOCK", raising=False)
        from app import main
        importlib.reload(main)
        from fastapi.testclient import TestClient
        return TestClient(main.app, headers={"X-Kyslog-Cle": "cle-test", "X-Requested-With": "kyslog"})
    return fabriquer


def test_hors_appliance_inactif(client):
    c = client(None)
    assert c.get("/api/v1/immuable").json() == {"actif": False}
    assert c.post("/api/v1/immuable/integrite").status_code == 404


def test_relais_vers_le_moteur(client, tmp_path):
    chemin = str(tmp_path / "socle.sock")
    srv = FauxMoteur(chemin)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = client(chemin)
        assert c.get("/api/v1/immuable").json()["actif"] is True
        r = c.post("/api/v1/immuable/basculer", json={"couche": "appli", "version": "1.8.0", "machine": "kyslog-01a", "secret": "faux"})
        assert r.status_code == 409 and "confirmation" in r.json()["detail"]
        r = c.post("/api/v1/immuable/basculer", json={"couche": "appli", "version": "1.8.0", "machine": "kyslog-01a", "secret": "bon"})
        assert r.status_code == 200
        req = srv.recu[-1]
        assert req["action"] == "basculer" and req["args"]["version"] == "1.8.0"
        assert req["args"]["couche"] == "appli"
        n = len(srv.recu)                               # image visée : obligatoire pour une bascule, contrôlée partout
        assert c.post("/api/v1/immuable/basculer", json={"version": "1.8.0", "secret": "bon"}).status_code == 400
        assert c.post("/api/v1/immuable/maj", json={"couche": "noyau", "secret": "bon"}).status_code == 400
        assert len(srv.recu) == n
        assert c.post("/api/v1/immuable/maj", json={"couche": "socle", "secret": "bon"}).status_code == 200
        assert srv.recu[-1]["action"] == "maj_lancer" and srv.recu[-1]["args"]["couche"] == "socle"
        assert req["args"]["confirmation"] == {"machine": "kyslog-01a", "utilisateur": "passerelle", "secret": "bon"}
        assert req["args"]["auteur"] == "passerelle"
        assert c.post("/api/v1/immuable/config", json={"modif": {"syslog": "x"}, "machine": "m", "secret": "s"}) \
            .status_code == 200
        assert srv.recu[-1]["action"] == "config_ecrire" and srv.recu[-1]["args"]["modif"] == {"syslog": "x"}
        assert c.post("/api/v1/immuable/maintenance", json={"minutes": 30}).status_code in (404, 405)      # remplacé par l'accès système
        acces = {"duree": "1h", "ssh": True, "reseaux": ["192.0.2.0/24"], "machine": "kyslog-01a"}
        assert c.post("/api/v1/immuable/acces", json={**acces, "secret": "faux"}).status_code == 409
        assert c.post("/api/v1/immuable/acces", json={**acces, "secret": "bon"}).status_code == 200
        ouvert = srv.recu[-1]
        assert ouvert["action"] == "acces_systeme_ouvrir" and ouvert["args"]["confirmation"]["secret"] == "bon"
        assert (ouvert["args"]["duree"], ouvert["args"]["ssh"], ouvert["args"]["reseaux"]) == ("1h", True, ["192.0.2.0/24"])
        assert c.post("/api/v1/immuable/propre/Etat;x", json={}).status_code in (400, 404, 405)
        r = c.post("/api/v1/immuable/propre/jeton_lire", json={"machine": "kyslog-01a", "secret": "s"})
        assert r.status_code == 200 and srv.recu[-1]["action"] == "jeton_lire"
        assert srv.recu[-1]["args"]["confirmation"]["machine"] == "kyslog-01a"
    finally:
        srv.shutdown()
        srv.server_close()


def test_envoi_de_fichiers_de_mise_a_jour(client, tmp_path):
    chemin = str(tmp_path / "socle.sock")
    srv = FauxMoteur(chemin)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = client(chemin)
        assert c.put("/api/v1/immuable/maj/envoi/..%2Fpasswd", content=b"x").status_code in (400, 404, 405)
        assert c.put("/api/v1/immuable/maj/envoi/autre_1.8.0.efi", content=b"x").status_code == 400
        sums = b"abc  kyslog_1.8.0.efi\n"
        r = c.put("/api/v1/immuable/maj/envoi/SHA256SUMS", content=sums)
        assert r.status_code == 200 and r.json()["octets"] == len(sums)
        assert (tmp_path / "maj" / "SHA256SUMS").read_bytes() == sums
        assert c.get("/api/v1/immuable/maj").json()["envoyes"] == ["SHA256SUMS"]
        assert c.delete("/api/v1/immuable/maj/envoi").json() == {"supprimes": 1}
        u = "0f3c2a1e-6b7d-4c58-9a10-5e2d7b8c9f41"
        deux_images = ["SHA256SUMS", "SHA256SUMS.gpg", f"socle_0.0.2_{u}.root.raw", f"socle_0.0.2_{u}.verity.raw",
                       "socle_0.0.2.efi", f"kyslog_1.9.0_{u}.appli.raw", f"kyslog_1.9.0_{u}.appli-verity.raw",
                       "kyslog_1.9.0.manifeste", "kyslog_1.9.0.manifeste.sig", "kyslog.paires", "kyslog.paires.sig"]
        for f in deux_images:
            assert c.put(f"/api/v1/immuable/maj/envoi/{f}", content=b"x").status_code == 200, f
        assert c.get("/api/v1/immuable/maj").json()["envoyes"] == sorted(deux_images)
        for f in ("kisk_1.9.0.manifeste", "kisk.paires", f"kyslog_1.9.0_{u}.root.raw", "kyslog_1.9.0.efi"):
            assert c.put(f"/api/v1/immuable/maj/envoi/{f}", content=b"x").status_code == 400, f
    finally:
        srv.shutdown()
        srv.server_close()


def test_ligne_socle_de_la_page_securite(client, tmp_path, monkeypatch):
    """Page Sécurité : version de l'image du socle, dernière version publiée connue après une recherche."""
    client(None)
    from app import main
    assert main.socle.securite.etat_socle() is None                 # conteneur : pas de ligne « Socle »
    chemin = str(tmp_path / "socle.sock")
    srv = FauxMoteur(chemin)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = client(chemin)
        e = main.socle.securite.etat_socle()
        assert e["version"] == "0.0.1" and e["publiee"] is None and e["etat"] == "inconnu"
        assert c.post("/api/v1/immuable/maj/verifier", json={}).status_code == 200
        e = main.socle.securite.etat_socle()
        assert e["publiee"] == "0.0.2" and e["verifie"] and e["etat"] != "inconnu"
        # miroir figé (A-4) : la date signée de la publication lue suit jusqu'à la page ; « à jour » d'après une liste de
        # plus de 90 jours n'est plus dit « à jour »
        monkeypatch.setattr(FauxMoteur, "PUBLICATION", {"etat": "ancienne", "jours": 200, "date": time.time() - 200 * 86400})
        monkeypatch.setattr(FauxMoteur, "CIBLE", "0.0.1")
        assert c.post("/api/v1/immuable/maj/verifier", json={}).json()["publication"]["etat"] == "ancienne"
        assert main.socle.securite.etat_socle()["etat"] == "ancienne"
    finally:
        srv.shutdown()
        srv.server_close()


def test_reserve_aux_administrateurs(client):
    c = client(None)
    from app import main
    assert main.socle.role_requis("GET", "/api/v1/immuable") == "admin"
    assert main.socle.role_requis("POST", "/api/v1/immuable/basculer") == "admin"
    from fastapi.testclient import TestClient
    assert TestClient(main.app).get("/api/v1/immuable").status_code == 401
    assert c.get("/api/v1/immuable").status_code == 200


def test_revue_propre_et_alerte_danger(client, tmp_path):
    """Revue de sécurité S1-05 : /propre/{action} ne relaie que les actions déclarées propres par le moteur ;
    S1-04 : l'acquittement transmet la confirmation quand elle est saisie (alerte « danger »)."""
    chemin = str(tmp_path / "socle.sock")
    srv = FauxMoteur(chemin)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = client(chemin)
        for action in ("nettoyage", "maj_lancer", "confirmation_changer", "reinstaller"):
            n = len(srv.recu)
            r = c.post(f"/api/v1/immuable/propre/{action}", json={"machine": "kyslog-01a", "secret": "s"})
            assert r.status_code == 404, action
            assert [x["action"] for x in srv.recu[n:]] == ["etat"], action
        r = c.post("/api/v1/immuable/alertes/socle-integrite/acquitter", json={})
        assert r.status_code == 200 and "confirmation" not in srv.recu[-1]["args"]
        r = c.post("/api/v1/immuable/alertes/socle-integrite/acquitter", json={"machine": "kyslog-01a", "secret": "bon"})
        assert r.status_code == 200
        assert srv.recu[-1]["args"]["confirmation"]["secret"] == "bon"
    finally:
        srv.shutdown()
        srv.server_close()


def test_identite_redemandee_pour_la_sauvegarde_et_la_configuration(client):
    """Session volée : ni phrase de sauvegarde changée, ni configuration exportée avec ses secrets, sans le mot de passe du
    compte (Appli.confirmer_acces). Les actions root restent confirmées par le seul mot de passe de l'appliance."""
    c = client(None)
    from app import main
    assert main.socle.appli.confirmer_acces and not main.socle.appli.confiance
    c.headers = {k: v for k, v in c.headers.items() if not k.lower().endswith("-cle")}
    c.base_url = "https://testserver"
    mdp = "Essai-2026-solide!"
    main.socle.acces.creer_local("patron", mdp, "admin", False)
    assert c.post("/api/v1/auth/login", json={"username": "patron", "password": mdp}).status_code == 200
    for methode, chemin, corps in (("PUT", "/api/v1/appbackup", {"phrase": "phrase-de-remplacement"}),
                                   ("POST", "/api/v1/config/export", {"passphrase": "phrase-de-remplacement"})):
        r = c.request(methode, chemin, json=corps)
        assert r.status_code == 401 and r.json()["key"] == "auth.reauth", (chemin, r.text)
        r = c.request(methode, chemin, json=corps | {"reauth_password": mdp})
        assert r.status_code != 401, (chemin, r.text)


def test_page_ports_de_l_appliance():
    """Chaque affichage de la page Ports dit s'il est sur une appliance (schéma et phrase de l'appliance d'abord)."""
    import re
    from pathlib import Path
    js = (Path(__file__).resolve().parents[2] / "site/app/static/ports.js").read_text(encoding="utf-8")
    appels = re.findall(r"PortsView\.render\(.*", js)
    assert appels and all("{ appliance: surAppliance() }" in x for x in appels), appels
