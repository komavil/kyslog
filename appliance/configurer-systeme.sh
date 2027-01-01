#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Réglages de l'image de l'appli kyslog, exécutés dans la racine de construction (chroot, socle dessous) par
# build-appli.sh. Usage : configurer-systeme.sh <version>
# Tout ce qui est écrit ici part dans l'image de l'appli : seulement des fichiers à elle. Les fichiers du socle qu'elle
# remplace sont ceux de socle/repris ; nom, fuseau, réseau et /etc/hosts viennent de la configuration signée, appliquée
# à chaque démarrage (kyslog-socle-config). Comptes : sysusers.d/kyslog.conf (service kyslog, uid/gid 971, sans shell ni
# mot de passe).
set -e
V="$1"
chown -R root:root /usr/lib/kyslog /usr/lib/kyslog-socle /etc/nftables.conf
chmod -R u=rwX,go=rX /usr/lib/kyslog /usr/lib/kyslog-socle
chmod 644 /etc/nftables.conf
systemd-sysusers /usr/lib/sysusers.d/kyslog.conf
# état de l'appli (persistant : disque de données, SOCLE_PERSISTE) ; droits remis à chaque démarrage par kyslog-premier
mkdir -p /etc/kyslog /var/lib/kyslog /var/lib/kyslog-coupure
chmod 700 /etc/kyslog /var/lib/kyslog-coupure
chmod 755 /var/lib/kyslog
# unités communes (service, moteur root, configuration, coupure sur faille) fabriquées par ksocle : la commande rend celles à activer
UNITES="$(kyslog-ctl unites /etc/systemd/system)"
systemctl enable $UNITES nftables.service
chown root:root /etc/systemd/system/kyslog*
chmod 644 /etc/systemd/system/kyslog*.service /etc/systemd/system/kyslog*.path /etc/systemd/system/kyslog*.timer
# réception syslog en rafales : tampon UDP jusqu'à 8 Mio (le service le demande, le noyau le plafonne ici)
install -d /etc/sysctl.d      # absent du socle
printf 'net.core.rmem_max = 8388608\nnet.core.rmem_default = 1048576\n' > /etc/sysctl.d/60-kyslog.conf
# bannière : /etc/issue minimal, le détail (adresse, empreinte, compte, code de premier accès, secours) est écrit par
# kyslog-premier dans /etc/issue.d/kyslog.issue
# sans numéro de version : /etc n'est pas remplacé par la voie « services », un fichier changé ici l'écarterait à chaque version
printf '\nkyslog \\l\n' > /etc/issue
mkdir -p /etc/issue.d
printf '\nInterface : https://\\4/\n\n' > /etc/issue.d/kyslog.issue
echo "$V" > /usr/lib/kyslog/VERSION
