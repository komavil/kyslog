#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# kyslog « système immuable » à deux images : ce script construit l'image de l'APPLI (ksocle figé, code de kyslog, ses
# paquets Debian, ses roues Python, ses unités), superposée au démarrage à l'image du SOCLE, commune à toutes les
# appliances et construite à part (appliance/socle-immuable/construction/build-socle.sh). Services natifs systemd (pas de
# Docker dans l'appliance) : kyslog (compte kyslog, sans privilège ni capacité), kyslog-socle (moteur root, socket
# local). Documentation : docs/systeme-immuable.md ; appliance/socle-immuable/README.md, « Deux images ».
#
# Usage (root, via sudo : la signature se fait sous le compte appelant) :
#   sudo appliance/build-appli.sh image <version> --socle DIR [--socle-precedent DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR]
#       image de l'appli construite sur le socle publié de DIR → dist/appli-<v>/ : kyslog_<v>_<uuid>.appli.raw,
#       .appli-verity.raw, kyslog_<v>.manifeste(.sig), couche.env, paquets-kyslog-<v>.txt, wheels-<v>.txt
#       --socle-precedent  socle d'avant : l'image accepte les deux (mise à jour de l'appli avant celle du socle)
#       --sans-signature   manifeste signé plus tard (flux GitHub : travail séparé, environnement protégé)
#       --cles-essai DIR   essai (flux GitHub sans secret) : kyslog.gpg et socle.gpg de DIR, clés publiques jetables, remplacent
#                          celles du dépôt ; livrables nommés kyslog-essai-…, avec ESSAI.txt, jamais à publier
#       --phrase-fd N      phrase de passe de la clé lue (une ligne) sur le descripteur N au lieu du clavier (0 avec sudo)
#   sudo appliance/build-appli.sh livrables <version> --socle DIR [--appli DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR] [--formats iso,ova,usb]
#       livrables assemblés à partir des deux images signées, sans rien reconstruire → dist/livrables-<v>/ :
#         kyslog-<v>.ova                    VM EFI : disque système 8 Gio + disque de données 64 Gio (à la demande)
#         kyslog-<v>-amd64.iso              installation EFI (serveur physique, Proxmox VE, Hyper-V, KVM, XCP-ng)
#         kyslog-<v>-usb-amd64.img.xz       appliance complète sur clé USB
#         kyslog-<v>-usb-arm64.img.xz       socle arm64 : ce seul livrable (Raspberry Pi), avec --formats usb
#         SHA256SUMS(.gpg)
# Entre les deux : paire (socle, appli) ajoutée à dist/appli-<v>/kyslog.paires par
# appliance/socle-immuable/outils/paires.py, puis signée ; refus des livrables sans elle.
# Paquets hôtes : squashfs-tools zstd fdisk dosfstools e2fsprogs xorriso mtools qemu-utils xz-utils gnupg curl kmod
set -euo pipefail
umask 022
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/.." && pwd)"
SOCLE="$ICI/socle-immuable"
CLE="$ICI/socle/kyslog-publication.gpg"
CLE_SOCLE="$ICI/socle/socle-publication.gpg"
ETAPE="${1:-}"
case "$ETAPE" in image|livrables) shift ;; *) echo "usage : $0 image|livrables <version> …" >&2; exit 2 ;; esac
V="${1:?version attendue (ex. 1.7.1)}"; shift
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc))?$ ]] || { echo "version x.y.z ou x.y.z-alpha attendue" >&2; exit 2; }
SIGN="" SANS=0 PHRASE_FD="" OUT="" DSOCLE="" PREC="" DAPPLI="" ESSAI="" FORMATS=iso,ova,usb
while [ $# -gt 0 ]; do
  case "$1" in
    --signature) SIGN="$2"; shift 2 ;;
    --sans-signature) SANS=1; shift ;;
    --phrase-fd) PHRASE_FD="$2"; shift 2 ;;
    --socle) DSOCLE="$2"; shift 2 ;;
    --socle-precedent) PREC="$2"; shift 2 ;;
    --appli) DAPPLI="$2"; shift 2 ;;
    --cles-essai) ESSAI="$2"; shift 2 ;;
    --formats) FORMATS="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
# construction d'essai : clés jetables à la place des clés de publication ; contrôles de signature inchangés
[ -z "$ESSAI" ] || { ESSAI="$(cd "$ESSAI" && pwd)"; CLE="$ESSAI/kyslog.gpg"; CLE_SOCLE="$ESSAI/socle.gpg"; }
[ "$(id -u)" = 0 ] || { echo "à lancer en root (sudo)" >&2; exit 1; }
[ -n "${SUDO_USER:-}" ] || { echo "lancer par sudo (signature sous le compte appelant)" >&2; exit 1; }
[ "$SANS" = 1 ] || [ -d "$SIGN" ] || { echo "--signature <GNUPGHOME> requis (clé de signature des images, hors dépôt)" >&2; exit 2; }
[ -f "$DSOCLE/socle.env" ] || { echo "--socle <dossier des fichiers publiés du socle> requis" >&2; exit 2; }
# architecture : celle du socle ; construction native seulement (contrôlée par construire-couche.sh et construire.sh)
ARCH="$(sed -n 's/^ARCH=//p' "$DSOCLE/socle.env" | tr -d '"')"; ARCH="${ARCH:-amd64}"
case "$ARCH" in amd64) SUFFIXE="" ROUES=x86_64 ;; arm64) SUFFIXE="-arm64" ROUES=aarch64 ;; *) echo "architecture du socle inconnue : $ARCH" >&2; exit 2 ;; esac
# l'appli scelle le mot de passe de l'appliance dans le socle (0.0.2) : sur un socle d'avant, elle ne démarrerait pas bien
for d in "$DSOCLE" ${PREC:+"$PREC"}; do
  sv="$(sed -n 's/^VERSION=//p' "$d/socle.env" | tr -d '"')"
  [ "$(printf '%s\n' 0.0.2 "$sv" | sort -V | head -1)" = 0.0.2 ] || { echo "socle $sv ($d) : socle 0.0.2 au moins requis" >&2; exit 2; }
done
[ -x "$SOCLE/construction/construire-couche.sh" ] || { echo "socle absent : $SOCLE" >&2; exit 1; }
[ -s "$CLE" ] || { echo "clé publique absente : appliance/socle/kyslog-publication.gpg (clé de publication à exporter, voir docs/systeme-immuable.md)" >&2; exit 1; }
[ -s "$CLE_SOCLE" ] || { echo "clé publique du socle absente : appliance/socle/socle-publication.gpg" >&2; exit 1; }
# clé protégée par une phrase de passe (demandée ici, jamais passée en argument ; revue de sécurité S2-01)
PHRASE=""
if [ -n "$PHRASE_FD" ]; then
  [[ "$PHRASE_FD" =~ ^[0-9]$ ]] || { echo "--phrase-fd : descripteur 0 à 9 attendu" >&2; exit 2; }
  IFS= read -r PHRASE <&"$PHRASE_FD" || true
  [ -n "$PHRASE" ] || { echo "--phrase-fd $PHRASE_FD : aucune phrase de passe lue" >&2; exit 2; }
  exec </dev/null
fi
gpg_signer() {   # $1 = fichier, $2 = signature ; phrase de passe au clavier, ou par un tube (--phrase-fd)
  if [ -n "$PHRASE" ]; then
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --batch --yes --pinentry-mode loopback --passphrase-fd 3 \
      --detach-sign --output "$2" "$1" 3< <(printf '%s\n' "$PHRASE")
  else
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --yes --pinentry-mode loopback --detach-sign --output "$2" "$1"
  fi
}
signer() {   # $1 = fichier, $2 = signature
  gpg_signer "$1" "$2"
  gpgv --keyring "$CLE" "$2" "$1"
}

if [ "$ETAPE" = livrables ]; then
  A="${DAPPLI:-$RACINE/dist/appli-$V}"
  OUT="${OUT:-$RACINE/dist/livrables-$V}"
  for f in "kyslog_$V.manifeste" "kyslog_$V.manifeste.sig" kyslog.paires kyslog.paires.sig; do
    [ -s "$A/$f" ] || { echo "$A/$f absent (image signée et paire validée requises)" >&2; exit 1; }
  done
  PAIRE="$(sed -n 's/^VERSION=//p' "$DSOCLE/socle.env" | head -1):$V"
  grep -qx "COURANTE=$PAIRE" "$A/kyslog.paires" || { echo "kyslog.paires : la paire courante n'est pas $PAIRE" >&2; exit 1; }
  install -d "$OUT"
  "$SOCLE/construction/construire.sh" assembler --socle "$DSOCLE" --cle-socle "$CLE_SOCLE" --appli "$A" --sortie "$OUT" --formats "$FORMATS" \
    --ovf "$ICI/ovf.py" --disque-go 8 --donnees-go 64 --usb-go 16
  mv "$OUT/kyslog-$V$SUFFIXE.SHA256SUMS" "$OUT/SHA256SUMS"
  # page qui prépare le fichier de setup : publiée avec l'ISO et l'OVA, sous les mêmes empreintes signées
  python3 -I "$RACINE/site/app/_vendor/ksocle/page_setup/generer.py" "$ICI/setup/setup.json" --version "$V" --sortie "$OUT/kyslog-setup.html"
  (cd "$OUT" && sha256sum kyslog-setup.html >> SHA256SUMS)
  if [ -n "$ESSAI" ]; then
    printf '%s\n' "Construction d'essai : images signées par des clés jetables. Ne pas publier, ne pas garder en service :" \
      "aucune mise à jour publiée ne sera acceptée par cette appliance." > "$OUT/ESSAI.txt"
    for f in "$OUT/kyslog-"*; do mv "$f" "$OUT/kyslog-essai-${f##*/kyslog-}"; done
    sed -i 's/  kyslog-/  kyslog-essai-/' "$OUT/SHA256SUMS"
    (cd "$OUT" && sha256sum --quiet -c SHA256SUMS)
  fi
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  # livrables signés aussi : l'OVA porte les clés publiques des mises à jour, son origine se vérifie (S2-05)
  [ "$SANS" = 1 ] || signer "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.gpg"
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  cat "$OUT/SHA256SUMS"
  exit 0
fi

for c in mksquashfs zstd gpg gpgv curl modinfo; do
  command -v "$c" >/dev/null || { echo "$c absent (voir les paquets hôtes en tête du script)" >&2; exit 1; }
done
grep -qx "VERSION = \"$V\"" "$RACINE/site/app/main.py" || { echo "site/app/main.py : VERSION différente de $V" >&2; exit 2; }
KSOCLE="$(sed -n '1s/^ksocle-\([0-9.]*\)-py3-none-any\.whl$/\1/p' "$RACINE/site/app/_vendor/KSOCLE")"
[[ "$KSOCLE" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version de ksocle illisible (site/app/_vendor/KSOCLE)" >&2; exit 2; }
OUT="${OUT:-$RACINE/dist/appli-$V}"
BUILD="${KYSLOG_BUILD_DIR:-/var/tmp/kyslog-build}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$RACINE" log -1 --format=%ct 2>/dev/null || date +%s)}"
# provenance : l'image signée contient exactement le commit annoncé (À propos, AGPL § 13) ; arbre de travail propre
# exigé, code extrait par git archive (jamais un fichier modifié ou non suivi ; revue de sécurité S2-04)
COMMIT="$(git -C "$RACINE" rev-parse --short=12 HEAD 2>/dev/null)" || { echo "dépôt git requis (provenance de l'image)" >&2; exit 2; }
SALE="$(git -C "$RACINE" status --porcelain --untracked-files=all -- site appliance LICENSE)"
[ -z "$SALE" ] || { printf 'modifications non commitées (commiter ou retirer avant de construire) :\n%s\n' "$SALE" >&2; exit 2; }

# dossier de travail root 0700, ni lien ni dossier créé d'avance par un autre compte (/var/tmp est partagé ; revue de
# sécurité S2-03)
[ ! -L "$BUILD" ] || { echo "$BUILD : lien symbolique refusé" >&2; exit 1; }
[ ! -e "$BUILD" ] || [ "$(stat -c %u "$BUILD")" = 0 ] || { echo "$BUILD : appartient à un autre compte, refusé" >&2; exit 1; }
install -d -m 0700 -o root -g root "$BUILD"
[ ! -L "$BUILD" ] && [ "$(stat -c %u:%a "$BUILD")" = "0:700" ] || { echo "$BUILD : dossier root 0700 attendu" >&2; exit 1; }
install -d "$OUT"
OUT="$(cd "$OUT" && pwd)"
W="$(mktemp -d "$BUILD/appli.XXXXXX")"
C="$W/couche"
R="$C/racine"
FINI=""
nettoyer() {
  set +e
  "$SOCLE/construction/construire-couche.sh" demonter --travail "$C"
  if [ -n "$FINI" ]; then rm -rf --one-file-system "$W"; else echo "échec : dossier de travail conservé pour diagnostic dans $W" >&2; fi
}
trap nettoyer EXIT
T="$W/telechargements"; install -d "$T" "$C"

echo "== roues Python figées (empreintes SHA-256 vérifiées)"
# cryptography 51.0.1 (+ cffi 2.0.0) : la version Debian 13 (43.0.0) a des failles publiées sans correctif Debian ;
# smbprotocol + pyspnego : destination SMB de la sauvegarde .kbak (moteur python de ksocle), absents de Debian 13.
# Mêmes fichiers et empreintes que klab. Placées avant les paquets Debian
# dans le PYTHONPATH du service (/usr/lib/kyslog/site-packages).
telecharger() {   # url fichier sha256
  curl -fsSL --proto '=https' --tlsv1.2 -o "$T/$2" "$1"
  echo "$3  $T/$2" | sha256sum -c - >/dev/null || { echo "empreinte fausse : $2" >&2; exit 1; }
}
WHEELS_LISTE="$(cat <<'EOF'
cryptography-51.0.1-cp311-abi3-manylinux_2_34_x86_64.whl 17805e0fa1d90997b0841d4091e7f96b333af9ad5807f6dfee3ea2e630f5ed54 https://files.pythonhosted.org/packages/fa/c2/26ca25185c0c1c42b6fbb1ec514c6fdf139be1d791c9071fd36d88987503/cryptography-51.0.1-cp311-abi3-manylinux_2_34_x86_64.whl
cryptography-51.0.1-cp311-abi3-manylinux_2_34_aarch64.whl 5aab91224c3816f77309554a2ffa0d00df12c335fee028e17d448678a2bd71c3 https://files.pythonhosted.org/packages/d8/a3/f19ac90e40ed072adba27feaf0175302576da40773314ad5cb120781868c/cryptography-51.0.1-cp311-abi3-manylinux_2_34_aarch64.whl
cffi-2.0.0-cp313-cp313-manylinux2014_x86_64.manylinux_2_17_x86_64.whl c8d3b5532fc71b7a77c09192b4a5a200ea992702734a2e9279a37f2478236f26 https://files.pythonhosted.org/packages/98/df/0a1755e750013a2081e863e7cd37e0cdd02664372c754e5560099eb7aa44/cffi-2.0.0-cp313-cp313-manylinux2014_x86_64.manylinux_2_17_x86_64.whl
cffi-2.0.0-cp313-cp313-manylinux2014_aarch64.manylinux_2_17_aarch64.whl d48a880098c96020b02d5a1f7d9251308510ce8858940e6fa99ece33f610838b https://files.pythonhosted.org/packages/a9/f5/a2c23eb03b61a0b8747f211eb716446c826ad66818ddc7810cc2cc19b3f2/cffi-2.0.0-cp313-cp313-manylinux2014_aarch64.manylinux_2_17_aarch64.whl
smbprotocol-1.18.0-py3-none-any.whl 73ff70f72b9f5276538dc499b7ee6bd4c30ab5687bb4630e31dd28c8dde1596d https://files.pythonhosted.org/packages/cd/51/c5f9aab0b8333cb442000c54d2e38c3b08f1ee617f03365c110724f51049/smbprotocol-1.18.0-py3-none-any.whl
pyspnego-0.13.0-py3-none-any.whl 4a07cc2ad81db26518ba9e0103afd2564a99be51e3bf1b546d3a8095506fc53b https://files.pythonhosted.org/packages/46/0f/e56ff79456fbc447e97afb9dd4ba84181162e044008546cfca31cc4bd899/pyspnego-0.13.0-py3-none-any.whl
EOF
)"
WHEELS=""
while read -r f h u; do
  [ -n "$f" ] || continue
  case "$f" in *-none-any.whl|*_"$ROUES".whl) ;; *) continue ;; esac      # roues compilées : celles de l'architecture
  telecharger "$u" "$f" "$h"
  WHEELS="$WHEELS $f:$h"
done <<< "$WHEELS_LISTE"

# moteur commun pris dans ksocle, jamais recopié ici ; crochets du socle tous déclarés
(cd "$RACINE/site/app/_vendor" && python3 -B -P -s -c 'import sys; sys.path.insert(0, "."); from ksocle.appliance import controle; sys.exit(controle.main(sys.argv[1:]))' "$RACINE") || exit 1

echo "== paquet kyslog $V (code servi aussi par l'appliance : AGPL-3.0 § 13, page « À propos »)"
S="$W/stage/kyslog"
install -d "$S/site-packages"
install -d "$W/src"
git -C "$RACINE" archive --format=tar HEAD site/app appliance/kyslog_socle | tar -x -C "$W/src"
cp -r "$W/src/site/app" "$S/app"
cp "$RACINE/LICENSE" "$S/LICENSE"
echo "$V" > "$S/VERSION"
echo "$COMMIT" > "$S/COMMIT"
for w in $WHEELS; do python3 -I -m zipfile -e "$T/${w%%:*}" "$S/site-packages/"; done
printf '%s\n' $WHEELS | sed 's/:/ sha256:/' > "$OUT/wheels-$V.txt"
install -d "$W/stage/kyslog-socle"
cp -r "$W/src/appliance/kyslog_socle" "$W/stage/kyslog-socle/kyslog_socle"
find "$W/stage" -name __pycache__ -prune -exec rm -rf {} +
chmod -R u=rwX,go=rX "$W/stage"

echo "== paquets Debian de kyslog, sur l'image du socle"
"$SOCLE/construction/construire-couche.sh" monter --socle "$DSOCLE" --travail "$C" --cle-socle "$CLE_SOCLE"
# seulement ce que le socle n'a pas (il fournit déjà fastapi, uvicorn, PyYAML, qrcode, sqlite, nftables, rsyslog…) :
# httpx, PyJWT, ldap3, zstandard, paramiko : versions Debian 13 ; cryptography, smbprotocol, pyspnego : roues figées
# ci-dessus ; libnfs14 : destination NFS v3 de la sauvegarde .kbak ; lsof : diagnostic
PAQUETS="python3-httpx python3-jwt python3-ldap3 python3-zstandard python3-paramiko libnfs14 lsof"
chroot "$R" env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 apt-get install -y --no-install-recommends $PAQUETS

echo "== kyslog dans l'image"
cp -a "$W/stage/kyslog" "$R/usr/lib/kyslog"
cp -a "$W/stage/kyslog-socle" "$R/usr/lib/kyslog-socle"
# compléments de l'appli à l'unité de son service ; les unités communes sont fabriquées dans l'image (configurer-systeme.sh)
for u in "$ICI"/systemd/kyslog.service.d/*.conf; do [ ! -e "$u" ] || install -D -m 0644 "$u" "$R/etc/systemd/system/kyslog.service.d/$(basename "$u")"; done
install -m 0644 "$ICI/sysusers.d/kyslog.conf" "$R/usr/lib/sysusers.d/kyslog.conf"
install -m 0755 "$ICI/kyslog-ctl" "$R/usr/sbin/kyslog-ctl"
install -m 0644 "$ICI/nftables.conf" "$R/etc/nftables.conf"
# résolution de noms locale seulement : ni LLMNR ni mDNS (5355, 5353), absents du tableau des ports
install -d "$R/etc/systemd/resolved.conf.d"
printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > "$R/etc/systemd/resolved.conf.d/kyslog.conf"
# logo, nom et couleur de l'appli à l'écran de la machine (outils/ecran-appli.py du socle)
for i in demarrage accueil nom couleur; do install -D -m 0644 "$ICI/ecran/$i.png" "$R/usr/share/plymouth/themes/socle/$i.png"; done
sed "s/@VERSION@/$V/" "$ICI/socle/app.conf" > "$W/app.conf"
install -m 0644 "$W/app.conf" "$R/usr/lib/socle-immuable/app.conf"
# failles connues examinées une par une (page Sécurité, KYSLOG_VEX)
install -D -m 0644 "$ICI/vex.cdx.json" "$R/usr/share/kyslog/vex.cdx.json"
install -m 0755 "$ICI/configurer-systeme.sh" "$R/tmp/configurer-systeme.sh"
chroot "$R" sh /tmp/configurer-systeme.sh "$V"
rm -f "$R/tmp/configurer-systeme.sh"

echo "== contrôles bloquants de l'image"
RESTE="$(chroot "$R" dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | grep -E '^ii +((unattended-upgrades|gcc|g\+\+|cpp|binutils|make|dpkg-dev|libc6-dev|linux-libc-dev|dkms|build-essential|python3-pip|python3-dev|docker\.io|docker-ce|containerd|podman)(-[0-9.]+)?(-x86-64-linux-gnu)?|linux-headers(-.*)?)$' || true)"
[ -z "$RESTE" ] || { echo "paquets interdits dans l'image : $RESTE" >&2; exit 1; }
for f in /usr/bin/login /usr/bin/sudo /etc/pam.d/login /usr/sbin/kyslog-ctl /usr/lib/kyslog/app/main.py \
         /usr/lib/kyslog/app/_vendor/ksocle/__init__.py /usr/lib/kyslog-socle/kyslog_socle/__init__.py /usr/lib/kyslog/app/_vendor/ksocle/appliance/moteur.py \
         /usr/lib/socle-immuable/socle.py /usr/sbin/rsyslogd /usr/sbin/nft /usr/bin/openssl; do
  [ -e "$R$f" ] || { echo "image : $f absent" >&2; exit 1; }
done
# compte du service : uid/gid fixes (propriétaire des fichiers du disque de données d'une version à l'autre)
[ "$(chroot "$R" id -u kyslog):$(chroot "$R" id -g kyslog)" = "971:971" ] || { echo "compte kyslog : uid/gid 971 attendus" >&2; exit 1; }
# durcissement du service (jamais affaibli sans le voir ici)
for l in User=kyslog NoNewPrivileges=yes ProtectSystem=strict CapabilityBoundingSet= AmbientCapabilities= \
         "NoExecPaths=/ -/usr/lib/klibc" PrivateTmp=yes RestrictSUIDSGID=yes SystemCallFilter=@system-service MemoryDenyWriteExecute=yes \
         Requires=nftables.service; do
  grep -qx "$l" "$R/etc/systemd/system/kyslog.service" || { echo "kyslog.service : $l absent" >&2; exit 1; }
done
# code de l'appli importable avec les paquets de l'image (Python et dépendances Debian + roues figées)
chroot "$R" /bin/sh -c 'd=$(mktemp -d) && cd /usr/lib/kyslog && KYSLOG_DONNEES=$d PYTHONPATH=/usr/lib/kyslog:/usr/lib/kyslog/site-packages python3 -B -c "import app.main as m; assert m.VERSION == \"'"$V"'\", m.VERSION" && rm -rf "$d"' \
  || { echo "image : kyslog $V non importable" >&2; exit 1; }
# bibliothèque commune embarquée : chaque fichier identique à celui de la roue publiée (RECORD)
chroot "$R" python3 -B -P -c 'import sys; sys.path.insert(0, "/usr/lib/kyslog/app/_vendor"); import ksocle; r = ksocle.integrite(); sys.exit(0 if r["ok"] else str(r["ecarts"])[:500])' \
  || { echo "image : ksocle différent de la roue publiée" >&2; exit 1; }
chroot "$R" /usr/sbin/kyslog-ctl version | grep -qxF "$V" \
  || { echo "image : kyslog-ctl ne rend pas la version $V" >&2; exit 1; }
chroot "$R" python3 -B -c 'import sqlite3; c = sqlite3.connect(":memory:"); c.execute("CREATE VIRTUAL TABLE t USING fts5(x)")' \
  || { echo "image : SQLite sans FTS5" >&2; exit 1; }
[ -z "$(ls -A "$R/etc/ssh" 2>/dev/null | grep ssh_host_ || true)" ] || { echo "clé d'hôte SSH dans l'image" >&2; exit 1; }
[ ! -s "$R/etc/machine-id" ] || { echo "machine-id non vide" >&2; exit 1; }
chroot "$R" systemctl is-enabled kyslog.service kyslog-premier.service kyslog-socle.service \
  kyslog-socle-config.service nftables.service socle-sain.service socle-integrite.timer >/dev/null
for u in apt-daily.timer apt-daily-upgrade.timer; do
  [ "$(chroot "$R" systemctl is-enabled "$u" 2>/dev/null || true)" != enabled ] || { echo "$u activé" >&2; exit 1; }
done
chroot "$R" nft -c -f /etc/nftables.conf || { echo "nftables.conf refusé par nft" >&2; exit 1; }

echo "== image, empreinte, manifeste"
# aucun module noyau : l'image accepte les socles suivants de la même série x.y, tant que leur niveau de compatibilité
# (SYSEXT_LEVEL) et les fichiers repris ne changent pas. Un nouveau socle se publie donc sans reconstruire kyslog : la
# paire est essayée au banc, puis ajoutée à la liste signée.
SVER="$(sed -n 's/^VERSION=//p' "$DSOCLE/socle.env" | head -1)"
"$SOCLE/construction/construire-couche.sh" finir --travail "$C" --app kyslog --socle-max "${SVER%.*}.999" --label KYSLOG --version "$V" --ksocle "$KSOCLE" \
  --sortie "$OUT" --repris "$ICI/socle/repris" --cle-socle "$CLE_SOCLE" ${PREC:+--socle-precedent "$PREC"}
chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
if [ "$SANS" = 1 ]; then echo "manifeste NON SIGNÉ (--sans-signature)"
else signer "$OUT/kyslog_$V.manifeste" "$OUT/kyslog_$V.manifeste.sig"; fi
FINI=1
ls -la "$OUT"
