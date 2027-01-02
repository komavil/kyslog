<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kyslog-logo-sombre.svg">
    <img alt="kyslog" src="docs/logo/kyslog-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Tous vos journaux au même endroit** : serveurs, switchs, pare-feu, hyperviseurs.
Version 0.0.1-alpha. *[English](README.md)*

| Tableau de bord | Recherche |
|---|---|
| ![Tableau de bord](docs/screenshots/dashboard-fr-dark.png) | ![Recherche](docs/screenshots/search-fr-dark.png) |

## Installation

[Dernière version](https://github.com/komavil/kyslog/releases)

| Système | Fichier |
|---|---|
| VMware | `kyslog-<version>.ova` |
| Proxmox VE, Hyper-V, XCP-ng, KVM, serveur | `kyslog-<version>-amd64.iso` |
| Clé USB, sans installation | `kyslog-<version>-usb-amd64.img.xz` |
| Docker | `ghcr.io/komavil/kyslog` |

```sh
git clone https://github.com/komavil/kyslog && cd kyslog/deploiement && ./installer.sh
```

## Fonctions

- **Réception** syslog, UDP et TCP
- **Recherche** plein texte
- **Direct** et tableau de bord
- **Alertes** par e-mail
- **Export** CSV
- **Durée de conservation** au choix
- **Connexion** : comptes locaux, double authentification, Active Directory, Keycloak
- **Sauvegarde** chiffrée, à la main ou planifiée
- **Mises à jour** depuis l'interface
- **Thème** : clair ou sombre
- **Langues** : français, anglais

## Compatible avec

Tout équipement qui envoie du syslog : lui donner l'adresse de kyslog, port 514.

## Documentation

[Ports réseau](docs/ports.md) · [API](docs/api.md) · [Construction](docs/building.md) · [Versions](CHANGELOG.md)

## Licence

[AGPL-3.0-or-later](LICENSE) — Gregory Roche et Claude Code.

> **L'intelligence artificielle est formidable, ne lui faites pas confiance.** Écrit avec l'aide d'une IA : vérifiez vos sauvegardes 😊
