// SPDX-License-Identifier: AGPL-3.0-or-later
//! Règles du fichier commun « <appli>-setup » (version 1), identiques à ksocle/setup.py (corpus commun
//! tests/donnees/setup-corpus.json) : système, réseau, compte administrateur, installation, réglages propres à l'appli.

use crate::regles::{arr, b, dans_reseau, ip, ipv4_iface, o, re, s, strs, Erreurs};
use regex::Regex;
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

/// Réglage propre à l'appli : dans « options » (en clair) ou dans « secrets » (chiffré).
#[derive(Clone, Debug, serde::Deserialize)]
pub struct Plus {
    pub cle: String,
    pub motif: String,
    #[serde(default)]
    pub secret: bool,
}

const LABEL: &str = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?";

fn nom_dns(v: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    v.len() <= 253 && re_dyn(&R, &format!(r"^{LABEL}(?:\.{LABEL})*$")).is_match(v)
}
fn re_dyn(c: &'static OnceLock<Regex>, m: &str) -> &'static Regex {
    c.get_or_init(|| Regex::new(m).expect("motif"))
}

/// Adresse d'une machine : ni boucle, ni multicast, ni lien local, ni plage réservée.
fn hote_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    !(o[0] == 0 || o[0] >= 224 || a.is_loopback() || a.is_link_local())
}

/// Disque : /dev/disk/by-id/… ou numéro de série exact ; /dev/sdX change d'un démarrage à l'autre.
fn disque(v: &str) -> bool {
    static I: OnceLock<Regex> = OnceLock::new();
    static S: OnceLock<Regex> = OnceLock::new();
    re(&I, r"^/dev/disk/by-id/[A-Za-z0-9_.:+@=-]{1,200}$").is_match(v) || re(&S, r"^[A-Za-z0-9_.:+-]{1,128}$").is_match(v)
}

pub fn coherence(doc: &Value, plus: &[Plus], e: &mut Erreurs) {
    let nul = Value::Null;
    let sy = o(doc, "system").unwrap_or(&nul);
    if let Some(h) = s(sy, "hostname") {
        if !nom_dns(h) {
            e.add("system.hostname", "nom invalide (lettres, chiffres et tirets, 63 caractères au plus entre deux points)");
        }
    }
    if let Some(z) = s(sy, "timezone") {
        static R: OnceLock<Regex> = OnceLock::new();
        if !re(&R, r"^[A-Za-z0-9_+-]{1,32}(/[A-Za-z0-9_+-]{1,32}){0,2}$").is_match(z) {
            e.add("system.timezone", "fuseau horaire inconnu");
        }
    }
    let ntp = strs(sy, "ntp");
    if ntp.len() > 8 {
        e.add("system.ntp", "8 serveurs au plus");
    }
    if ntp.iter().any(|x| !nom_dns(x) && ip(x).is_none()) {
        e.add("system.ntp", "nom ou adresse invalide");
    }
    if let Some(v) = s(sy, "syslog") {
        static R: OnceLock<Regex> = OnceLock::new();
        let port = v.rsplit_once(':').map(|(_, p)| (1..=65535).contains(&p.parse::<u32>().unwrap_or(0))).unwrap_or(true);
        if !re(&R, r"^[A-Za-z0-9.-]{1,253}(:\d{1,5})?$").is_match(v) || !port {
            e.add("system.syslog", "nom ou adresse[:port] attendu");
        }
    }
    let n = o(doc, "network").unwrap_or(&nul);
    if s(n, "mode") == Some("static") {
        match s(n, "address").and_then(ipv4_iface) {
            None => e.add("network.address", "adresse IPv4/préfixe requise, par exemple 192.0.2.20/24"),
            Some((a, p)) => {
                let reste = if p == 0 { u32::MAX } else { u32::MAX.checked_shr(p as u32).unwrap_or(0) };
                let h = u32::from(a) & reste;
                if !hote_v4(a) || !(8..=32).contains(&p) || (p <= 30 && (h == 0 || h == reste)) {
                    e.add("network.address", "adresse inutilisable pour une machine");
                }
                if let Some(g) = s(n, "gateway") {
                    match ip(g) {
                        Some(IpAddr::V4(g)) if hote_v4(g) => {
                            if !dans_reseau(g, a, p) {
                                e.add("network.gateway", "passerelle hors du réseau");
                            } else if g == a {
                                e.add("network.gateway", "passerelle identique à l'adresse de la machine");
                            }
                        }
                        _ => e.add("network.gateway", "adresse IPv4 attendue"),
                    }
                }
            }
        }
    } else if o(n, "address").is_some() || o(n, "gateway").is_some() {
        e.add("network", "DHCP : ni adresse ni passerelle");
    }
    let dns = strs(n, "dns");
    if dns.len() > 3 {
        e.add("network.dns", "3 serveurs au plus");
    }
    if dns.iter().any(|x| ip(x).is_none_or(|a| a.is_unspecified() || a.is_multicast())) {
        e.add("network.dns", "adresse IP attendue");
    }
    if let Some(d) = s(n, "domain") {
        if !nom_dns(d) {
            e.add("network.domain", "domaine invalide");
        }
    }
    if let Some(a) = o(doc, "admin") {
        static U: OnceLock<Regex> = OnceLock::new();
        static H: OnceLock<Regex> = OnceLock::new();
        if s(a, "username").is_some_and(|u| !re(&U, r"^[a-z][a-z0-9_-]{2,31}$").is_match(u)) {
            e.add("admin.username", "minuscules, 3 à 32 caractères, lettre en tête");
        }
        if !s(a, "password_hash").is_some_and(|h| re(&H, r"^scrypt\$15\$8\$[13]\$[A-Za-z0-9+/]{22}==\$[A-Za-z0-9+/]{43}=$").is_match(h)) {
            e.add("admin.password_hash", "mot de passe à saisir (empreinte absente ou invalide)");
        }
    }
    if let Some(i) = o(doc, "install") {
        let (sd, dd) = (s(i, "system_disk"), s(i, "data_disk"));
        if sd.is_some_and(|d| !disque(d)) {
            e.add("install.system_disk", "numéro de série ou /dev/disk/by-id/… attendu");
        }
        if dd.is_some_and(|d| d != "partition" && !disque(d)) {
            e.add("install.data_disk", "numéro de série, /dev/disk/by-id/… ou « partition » attendu");
        }
        if sd.is_some() && sd == dd {
            e.add("install", "disque système et disque de données identiques");
        }
        if (b(i, "erase", false) || b(i, "keep", false)) && sd.is_none() {
            e.add("install", "effacer ou garder un disque : désigner le disque système");
        }
        if !b(i, "unattended", false) && ["system_disk", "data_disk", "erase", "keep"].iter().any(|k| o(i, k).is_some_and(|x| x != &Value::Bool(false))) {
            e.add("install", "disques choisis ici : seulement pour une installation sans question");
        }
    }
    if let Some(op) = o(doc, "options").and_then(|x| x.as_object()) {
        for (k, v) in op {
            match plus.iter().find(|p| &p.cle == k && !p.secret) {
                None => e.add(&format!("options.{k}"), "réglage inconnu"),
                Some(p) => {
                    if !v.as_str().is_some_and(|v| Regex::new(&p.motif).is_ok_and(|r| r.is_match(v))) {
                        e.add(&format!("options.{k}"), "valeur refusée");
                    }
                }
            }
        }
    }
    if !arr(doc, "secrets").is_empty() {
        e.add("secrets", "section chiffrée attendue");
    }
}

/// Contenu déchiffré de « secrets ».
pub fn secrets(x: &Value, plus: &[Plus]) -> Vec<String> {
    let Some(m) = x.as_object() else { return vec!["secrets : dictionnaire attendu".into()] };
    m.iter()
        .filter_map(|(k, v)| match plus.iter().find(|p| &p.cle == k && p.secret) {
            None => Some(format!("secrets.{k} : champ inconnu")),
            Some(p) => (!v.as_str().is_some_and(|v| Regex::new(&p.motif).is_ok_and(|r| r.is_match(v))))
                .then(|| format!("secrets.{k} : valeur refusée")),
        })
        .collect()
}
