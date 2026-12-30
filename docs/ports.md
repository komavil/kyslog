# kyslog — Ports et flux réseau

kyslog reçoit le syslog en UDP et en TCP sur 514 et sert son interface en HTTP sur 8080 (mettez un reverse proxy TLS devant). Toutes ses connexions sortantes sont optionnelles. Pas de syslog sur TLS (6514).

### Derrière un reverse proxy TLS avec SSO

Recommandé : syslog direct sur l'hôte, interface par le proxy.

![Derrière un reverse proxy TLS avec SSO](images/ports-proxy-sso-fr.svg)

### Seul sur le réseau local

Sans proxy : interface en HTTP sur 8080, comptes locaux (TOTP recommandé). À réserver au LAN.

![Seul sur le réseau local](images/ports-lan-fr.svg)

### Appliance immuable (.ova ou .iso)

VM ou serveur physique : interface HTTPS sur 443, syslog sur 514, mises à jour par image signée.

![Appliance immuable (.ova ou .iso)](images/ports-appliance-fr.svg)

_TCP ━━ · UDP ╍╍ · Autre (série, Bluetooth, local…) ┈┈ — la flèche part de qui ouvre la connexion ; pastille en tirets : optionnel._

## Flux

| Source → Destination | Port | Protocole |
|---|---|---|
| Poste de l'administrateur → kyslog _(optionnel)_ — appliance : accès système, fermé d'usine, ouvert pour une durée | 22 | TCP |
| Équipements → Hôte kyslog — 514 sur l'hôte → 5514 dans le conteneur | 514 | UDP |
| Équipements → Hôte kyslog _(optionnel)_ — à la place ou en plus d'UDP (RFC 6587) | 514 | TCP |
| Navigateur → Reverse proxy _(optionnel)_ — recommandé (TLS du proxy) | 443 | TCP |
| Reverse proxy (ou navigateur du LAN) → Conteneur kyslog — HTTP clair : limiter à l'adresse du proxy | 8080 | TCP |
| Navigateur → Fournisseur OIDC _(optionnel)_ | 443 | TCP |
| Conteneur kyslog → Fournisseur OIDC _(optionnel)_ | 443 | TCP |
| Conteneur kyslog → Contrôleurs AD _(optionnel)_ | 636 | TCP |
| Conteneur kyslog → Contrôleurs AD _(optionnel)_ — StartTLS en option | 389 | TCP |
| Conteneur kyslog → api.github.com _(optionnel)_ — vérification des mises à jour (6 h) | 443 | TCP |
| Conteneur kyslog → Bases de failles (Debian, OSV) _(optionnel)_ — security-tracker.debian.org, api.osv.dev ; après accord, rien si import par fichier | 443 | TCP |
| Conteneur kyslog → Serveur SMTP _(optionnel)_ — e-mails d'alerte | 587 / 465 / 25 | TCP |
| Conteneur kyslog → login.microsoftonline.com _(optionnel)_ — OAuth 2.0 SMTP, Microsoft 365 / Outlook.com seulement | 443 | TCP |
| Hôte Docker → ghcr.io _(optionnel)_ — à l'installation et aux mises à jour | 443 | TCP |
| Conteneur kyslog → NAS / serveur de sauvegarde _(optionnel)_ — sauvegarde de l'application vers un partage SMB 2/3 | 445 | TCP |
| Conteneur kyslog → NAS / serveur de sauvegarde _(optionnel)_ — sauvegarde vers un export NFS v3 (portmapper, mountd, nfs ; export « insecure ») | 111 / 2049 + mountd | TCP |
| Conteneur kyslog → NAS / serveur de sauvegarde _(optionnel)_ — sauvegarde vers un serveur SFTP (clé d'hôte épinglée) | 22 | TCP |
| Conteneur kyslog → Serveur syslog _(optionnel)_ — message à chaque sauvegarde (option) | 514 | UDP |
| Navigateur → Appliance kyslog — appliance : interface et API en HTTPS | 443 | TCP |
| Appliance kyslog → Serveurs DNS — appliance (et 53/TCP) | 53 | UDP |
| Appliance kyslog → Serveurs NTP _(optionnel)_ — appliance : horodatage des journaux reçus | 123 | UDP |
| Appliance kyslog → github.com _(optionnel)_ — appliance : images signées des mises à jour (ou miroir https, ou envoi) | 443 | TCP |
| Appliance kyslog → Serveur syslog _(optionnel)_ — appliance : renvoi des journaux du système | 514 | UDP |

**À savoir**

- Derrière un reverse proxy avec SSO, sans l'en-tête secret KYSLOG_CLE_PASSERELLE, kyslog demande sa propre connexion.
- Les comptes locaux (TOTP facultatif) ne font aucune connexion réseau.
- Appliance immuable : seuls 443/TCP et 514/UDP+TCP sont ouverts (ping et réponse DHCP en plus) ; SSH fermé d'usine (accès système). Le service écoute sur 8443 et 5514, joignables seulement au travers de la redirection du pare-feu.

_Logos : Simple Icons (CC0). Les noms et logos cités sont des marques de leurs propriétaires respectifs, utilisés pour désigner les produits._

_Généré par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py._
