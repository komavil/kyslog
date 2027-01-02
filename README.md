<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kyslog-logo-sombre.svg">
    <img alt="kyslog" src="docs/logo/kyslog-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**All your logs in one place**: servers, switches, firewalls, hypervisors.
Version 0.0.1-alpha. *[Français](README.fr.md)*

| Dashboard | Search |
|---|---|
| ![Dashboard](docs/screenshots/dashboard-en-dark.png) | ![Search](docs/screenshots/search-en-dark.png) |

## Install

[Latest release](https://github.com/komavil/kyslog/releases)

| System | File |
|---|---|
| VMware | `kyslog-<version>.ova` |
| Proxmox VE, Hyper-V, XCP-ng, KVM, server | `kyslog-<version>-amd64.iso` |
| USB drive, no installation | `kyslog-<version>-usb-amd64.img.xz` |
| Docker | `ghcr.io/komavil/kyslog` |

```sh
git clone https://github.com/komavil/kyslog && cd kyslog/deploiement && ./installer.sh
```

## Features

- **Syslog** over UDP and TCP
- **Search**, full text
- **Live view** and dashboard
- **Alerts** by e-mail
- **Export** to CSV
- **Retention** of your choice
- **Sign-in**: local accounts, two-factor codes, Active Directory, Keycloak
- **Backup**, encrypted, by hand or scheduled
- **Updates** from the interface
- **Theme**: light or dark
- **Languages**: English, French

## Works with

Any device that sends syslog: give it the address of kyslog, port 514.

## Documentation

[Network ports](docs/ports.en.md) · [API](docs/api.md) · [Build](docs/building.md) · [Changelog](CHANGELOG.md)

## License

[AGPL-3.0-or-later](LICENSE) — Gregory Roche and Claude Code.

> **Artificial intelligence is amazing — don't trust it.** Written with the help of an AI: check your backups 😊
