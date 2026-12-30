// SPDX-License-Identifier: AGPL-3.0-or-later
//! Messages en anglais. Les règles (regles.rs, commun.rs, crypto.rs, iso.rs, lib.rs) écrivent leurs messages en français ; la page
//! en anglais les traduit ici.
//! Forme des messages : « chemin : message » (chemin vide possible), plusieurs messages joints par « ; ».
//! Le test `aucun_message_francais_oublie` relit les sources : tout nouveau message français doit avoir sa traduction.

use regex::Regex;
use std::sync::OnceLock;

/// (motif ancré sur le message entier, traduction avec $1, $2…). Les valeurs variables sont des jetons sans espace
/// (\S*), les listes de fin de message (.+) : un chemin en tête ne peut donc pas être pris pour une valeur.
const TABLE: &[(&str, &str)] = &[
    // regles.rs : install, réseau, annuaire, HA
    (r"disque en double", "duplicate disk"),
    (r"miroir : exactement 2 disques", "mirror: exactly 2 disks"),
    (r"un seul disque système sans miroir", "a single system disk without mirror"),
    (r"IP fixe : adresse requise", "static IP: address required"),
    (r"passerelle (\S*) hors du réseau", "gateway $1 outside the network"),
    (r"DHCP : ni adresse ni passerelle", "DHCP: neither address nor gateway"),
    (r"réseau : management OU full, pas les deux", "network: management OR full, not both"),
    (r"nom d'interface en double", "duplicate interface name"),
    (r"aucune interface adressée : la machine serait injoignable", "no interface has an address: the machine would be unreachable"),
    (r"une seule passerelle par défaut par famille", "only one default gateway per address family"),
    (r"interface parente (\S*) non déclarée", "parent interface $1 not declared"),
    (r"une règle « web » est obligatoire", "a \"web\" rule is required"),
    (r"Keycloak activé : issuer requis", "Keycloak enabled: issuer required"),
    (r"HA \(creer\) : champs requis : (.+)", "HA (create): required fields: $1"),
    (r"HA : les deux nœuds doivent avoir des noms différents", "HA: the two nodes must have different names"),
    (r"HA actif / actif : vip_b et disk_b requis", "HA active / active: vip_b and disk_b required"),
    (r"HA : interface de stockage \(iface\) ou VLAN de stockage requis", "HA: storage interface (iface) or storage VLAN required"),
    (r"HA : interface de management \(mgmt_iface\) ou VLAN de management requis",
     "HA: management interface (mgmt_iface) or management VLAN required"),
    (r"HA : disque répliqué \(disk\) requis", "HA: replicated disk (disk) required"),
    (r"port en double", "duplicate port"),
    (r"HA : management en IP fixe requis \(pas de DHCP\)", "HA: static IP management required (no DHCP)"),
    // regles.rs : stockage
    (r"(\S*) (\S*) : (\d+) disques minimum", "$1 $2: at least $3 disks"),
    (r"(\S*) : (\d+) disques minimum", "$1: at least $2 disks"),
    (r"pool sur disque répliqué : un seul périphérique", "pool on a replicated disk: a single device"),
    (r"un seul support : vg, disk, md ou zpool", "exactly one backing: vg, disk, md or zpool"),
    (r"taille requise pour un volume LVM", "size required for an LVM volume"),
    (r"provisionnement fin : LVM uniquement", "thin provisioning: LVM only"),
    (r"pool ZFS : fs « zfs » \(dataset\) ou « none » \(zvol\)", "ZFS pool: fs \"zfs\" (dataset) or \"none\" (zvol)"),
    (r"zvol : taille requise", "zvol: size required"),
    (r"fs zfs : support zpool requis", "fs zfs: zpool backing required"),
    (r"CHAP : utilisateur et secret requis", "CHAP: user and secret required"),
    (r"CHAP mutuel : utilisateur et secret de la cible requis", "mutual CHAP: target user and secret required"),
    (r"numéro de LUN en double", "duplicate LUN number"),
    (r"ACL : LUN (\S*) inexistante", "ACL: LUN $1 does not exist"),
    (r"quota : sous-dossier requis", "quota: subfolder required"),
    (r"limite douce > limite dure", "soft limit > hard limit"),
    (r"certificat d'autorité : seulement avec le protocole TLS", "certificate authority: only with the TLS protocol"),
    (r"disque utilisé deux fois : (.+)", "disk used twice: $1"),
    (r"RAID (\S*) inexistant", "RAID $1 does not exist"),
    (r"RAID utilisé deux fois", "RAID used twice"),
    (r"volume (\S*) : groupe (\S*) inexistant", "volume $1: group $2 does not exist"),
    (r"volume (\S*) : le groupe (\S*) n'a pas de pool fin", "volume $1: group $2 has no thin pool"),
    (r"volume (\S*) : pool (\S*) inexistant", "volume $1: pool $2 does not exist"),
    (r"export NFS : volume (\S*) absent ou sans système de fichiers", "NFS export: volume $1 missing or without a file system"),
    (r"partage (\S*) : volume (\S*) absent ou sans système de fichiers", "share $1: volume $2 missing or without a file system"),
    (r"partage (\S*) : « Versions précédentes » sans politique de snapshots", "share $1: \"Previous versions\" without a snapshot policy"),
    (r"LUN : volume bloc \(fs none\) (\S*) requis", "LUN: block volume (fs none) $1 required"),
    (r"namespace : volume bloc \(fs none\) (\S*) requis", "namespace: block volume (fs none) $1 required"),
    (r"un volume bloc ne peut être exporté qu'une fois \(iSCSI ou NVMe/TCP\)", "a block volume can only be exported once (iSCSI or NVMe/TCP)"),
    (r"utilisateur (\S*) : groupe (\S*) non géré par kstore", "user $1: group $2 not managed by kstore"),
    (r"quota : volume (\S*) ext4/xfs avec quotas requis", "quota: ext4/xfs volume $1 with quotas required"),
    (r"politique (\S*) : volume LVM fin ou ZFS requis", "policy $1: thin LVM or ZFS volume required"),
    // regles.rs : en-tête du document, lecture du fichier
    (r"document YAML/JSON \(dictionnaire\) attendu", "YAML/JSON document (mapping) expected"),
    (r"fichier non reconnu \(format: (\S*) attendu\)", "unrecognised file (format: $1 expected)"),
    // commun.rs
    (r"nom invalide \(lettres, chiffres et tirets, 63 caractères au plus entre deux points\)",
     "invalid name (letters, digits and hyphens, at most 63 characters between two dots)"),
    (r"fuseau horaire inconnu", "unknown time zone"),
    (r"(\d) serveurs au plus", "at most $1 servers"),
    (r"nom ou adresse invalide", "invalid name or address"),
    (r"nom ou adresse\[:port\] attendu", "name or address[:port] expected"),
    (r"adresse IPv4/préfixe requise, par exemple (\S*)", "IPv4 address/prefix required, for example $1"),
    (r"adresse inutilisable pour une machine", "address that a machine cannot use"),
    (r"passerelle hors du réseau", "gateway outside the network"),
    (r"passerelle identique à l'adresse de la machine", "gateway identical to the address of the machine"),
    (r"adresse IPv4 attendue", "IPv4 address expected"),
    (r"adresse IP attendue", "IP address expected"),
    (r"domaine invalide", "invalid domain"),
    (r"minuscules, 3 à 32 caractères, lettre en tête", "lowercase, 3 to 32 characters, starting with a letter"),
    (r"mot de passe à saisir \(empreinte absente ou invalide\)", "password to enter (missing or invalid hash)"),
    (r"numéro de série ou (\S*) attendu", "serial number or $1 expected"),
    (r"numéro de série, (\S*) ou « partition » attendu", "serial number, $1 or \"partition\" expected"),
    (r"disque système et disque de données identiques", "same disk for the system and for the data"),
    (r"effacer ou garder un disque : désigner le disque système", "erase or keep a disk: name the system disk"),
    (r"disques choisis ici : seulement pour une installation sans question", "disks chosen here: only for an unattended installation"),
    (r"réglage inconnu", "unknown setting"),
    (r"valeur refusée", "value rejected"),
    (r"section chiffrée attendue", "encrypted section expected"),
    // iso.rs, lib.rs
    (r"image ISO : étiquette refusée", "ISO image: label rejected"),
    (r"image ISO : nom de fichier refusé", "ISO image: file name rejected"),
    (r"octets aléatoires absents", "random bytes missing"),
    (r"schéma absent", "schema missing"),
    (r"version du format non prise en charge \(1 attendu\)", "unsupported format version (1 expected)"),
    (r"fichier trop gros \(4 Mio au plus\)", "file too large (4 MiB at most)"),
    (r"clé en double : (.*)", "duplicate key: $1"),
    // crypto.rs
    (r"phrase de passe : 12 caractères minimum", "passphrase: at least 12 characters"),
    (r"chiffrement impossible", "encryption failed"),
    (r"secrets\.(\S*) absent", "secrets.$1 missing"),
    (r"base64 invalide", "invalid base64"),
    (r"12 octets attendus", "12 bytes expected"),
    (r"phrase de passe incorrecte ou secrets altérés", "wrong passphrase or altered secrets"),
    (r"dictionnaire attendu", "mapping expected"),
    (r"champ inconnu", "unknown field"),
    (r"base32 \(16 à 64 caractères\)", "base32 (16 to 64 characters)"),
    (r"jeton d'appairage invalide", "invalid pairing token"),
    (r"1 à (\d+) caractères", "1 to $1 characters"),
    (r"référence (\S*) invalide", "invalid reference $1"),
    (r"12 à 16 caractères imprimables", "12 to 16 printable characters"),
    (r"utilisateur (\S*) invalide", "invalid user $1"),
    (r"8 caractères minimum", "at least 8 characters"),
    (r"requête illisible", "unreadable request"),
    (r"mot de passe : 12 à 200 caractères, sur une ligne", "password: 12 to 200 characters, on one line"),
];

/// Objets comptés par regles::uniques (« <objet> en double : <valeur> »).
const OBJETS: &[(&str, &str)] = &[
    ("RAID", "RAID"), ("pool ZFS", "ZFS pool"), ("groupe de volumes", "volume group"), ("volume", "volume"),
    ("export NFS", "NFS export"), ("partage SMB", "SMB share"), ("cible iSCSI", "iSCSI target"),
    ("sous-système NVMe", "NVMe subsystem"), ("groupe", "group"), ("GID", "GID"), ("utilisateur", "user"), ("UID", "UID"),
    ("quota", "quota"), ("projet de quota", "quota project"), ("politique de snapshots", "snapshot policy"), ("service", "service"),
];

/// Préfixes français suivis d'un message (« fichier illisible : <erreur du lecteur YAML/JSON> »).
const PREFIXES: &[(&str, &str)] = &[("fichier illisible", "unreadable file"), ("schéma illisible", "unreadable schema")];

/// Fragments français glissés dans des messages tiers ou des listes.
const FRAGMENTS: &[(&str, &str)] = &[("une valeur JSON", "a JSON value"), ("(ou replication)", "(or replication)")];

fn table() -> &'static Vec<(Regex, &'static str)> {
    static T: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    T.get_or_init(|| {
        let mut v: Vec<(Regex, &'static str)> = TABLE.iter().map(|(m, t)| (Regex::new(&format!("^{m}$")).expect("motif"), *t)).collect();
        let objets = OBJETS.iter().map(|(f, _)| regex::escape(f)).collect::<Vec<_>>().join("|");
        v.push((Regex::new(&format!("^({objets}) en double : (.*)$")).expect("motif"), "\u{0}"));
        v
    })
}

fn un(p: &str) -> String {
    for (r, t) in table() {
        if let Some(c) = r.captures(p) {
            if *t == "\u{0}" {
                let o = OBJETS.iter().find(|(f, _)| *f == &c[1]).map(|x| x.1).unwrap_or(&c[1]);
                return format!("duplicate {o}: {}", &c[2]);
            }
            let mut s = String::new();
            c.expand(t, &mut s);
            return s;
        }
    }
    match p.split_once(" : ") {
        Some((c, r)) => {
            let c = PREFIXES.iter().find(|(f, _)| *f == c).map(|x| x.1).unwrap_or(c);
            if c.is_empty() { un(r) } else { format!("{c}: {}", un(r)) }
        }
        None => p.to_string(),
    }
}

/// Traduit un message (ou plusieurs joints par « ; ») ; un message inconnu (ex. message du validateur de schéma, déjà
/// en anglais) est rendu tel quel, seul le séparateur « chemin : » passe à la forme anglaise.
pub fn traduire(msg: &str) -> String {
    let mut s = msg.split(" ; ").map(un).collect::<Vec<_>>().join("; ");
    for (f, t) in FRAGMENTS {
        s = s.replace(f, t);
    }
    s
}

/// En-tête du fichier YAML produit par la page.
pub fn entete_yaml(format: &str, en: bool) -> String {
    if en {
        format!("# Setup file (format {format}, version 1). No secret in clear text: password hashed, \"secrets\" section encrypted.\n")
    } else {
        format!("# Fichier de setup (format {format}, version 1). Aucun secret en clair : mot de passe haché, section « secrets » chiffrée.\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRANCAIS: &[&str] = &[
        "requis", "double", "inexistant", "aucun", "seul", "disque", "passerelle", "fichier", "sans ", "avec ", "pas ",
        " ou ", " et ", " jeton", "phrase de", "caractères", "illisible", "valeur", "attendu", "réseau", "utilisateur",
        "groupe", "partage", "politique", "obligatoire",
    ];

    fn reste_du_francais(s: &str) -> Option<String> {
        // les valeurs citées ("…") viennent du document, pas du programme
        let s = &Regex::new(r#""[^"]*""#).unwrap().replace_all(s, "\"\"").to_string();
        if s.chars().any(|c| "éèêàâçôûùîœ«»".contains(c)) {
            return Some(format!("accent : {s}"));
        }
        FRANCAIS.iter().find(|m| s.contains(*m)).map(|m| format!("« {m} » : {s}"))
    }

    /// Relit les messages français des sources (littéraux d'erreur) et vérifie que chacun a sa traduction.
    #[test]
    fn aucun_message_francais_oublie() {
        let src = [include_str!("regles.rs"), include_str!("crypto.rs"), include_str!("commun.rs"), include_str!("iso.rs"), include_str!("lib.rs")].join("\n");
        let lit = Regex::new(r#"(?:e\.add\((?:&format!\([^)]*\)|[^,]*),\s*|e\.push\(|Err\(|ok_or\(|map_err\(\|[^|]*\|\s*|vec!\[|json!\(\{"error":\s*)(?:format!\()?"([^"]+)""#).unwrap();
        let place = Regex::new(r"\{[^}]*\}").unwrap();
        let mut restes = Vec::new();
        let mut vus = 0;
        for c in lit.captures_iter(&src) {
            let m = &c[1];
            // {quoi} en double : vérifié plus bas objet par objet
            if !m.chars().any(|x| x.is_alphabetic()) || m.starts_with('^') || m.starts_with("{quoi}") {
                continue;
            }
            vus += 1;
            let exemple = place.replace_all(m, "1").to_string();
            let t = traduire(&exemple);
            if let Some(r) = reste_du_francais(&t) {
                restes.push(format!("{m} → {r}"));
            }
        }
        let quoi = Regex::new(r#"uniques\(e, "[^"]*", "([^"]+)""#).unwrap();
        for c in quoi.captures_iter(&src) {
            if !OBJETS.iter().any(|(f, _)| *f == &c[1]) {
                restes.push(format!("objet de uniques() absent de OBJETS : {}", &c[1]));
            }
        }
        for (f, _) in OBJETS {
            let t = traduire(&format!("storage.x : {f} en double : y"));
            if let Some(r) = reste_du_francais(&t) {
                restes.push(r);
            }
        }
        assert!(vus > 60, "relecture des sources incomplète : {vus} messages");
        assert!(restes.is_empty(), "messages sans traduction :\n{}", restes.join("\n"));
    }
}
