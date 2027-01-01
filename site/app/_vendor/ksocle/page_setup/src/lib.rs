// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cœur de la page <appli>-setup.html (WebAssembly) : règles, empreinte du mot de passe, chiffrement des secrets, image ISO.
//! Aucun accès réseau ni fichier : la page fournit les octets aléatoires (crypto.getRandomValues) et enregistre les fichiers. Échange : JSON en UTF-8 dans la mémoire du module (reserver, appel, liberer).

pub mod commun;
pub mod crypto;
pub mod en;
pub mod iso;
pub mod regles;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use std::cell::RefCell;

thread_local! {
    static VAL: RefCell<Option<regles::Validateur>> = const { RefCell::new(None) };
    static COUT: std::cell::Cell<u32> = const { std::cell::Cell::new(1) };
}

fn alea<const N: usize>(d: &Value, k: &str) -> Result<[u8; N], String> {
    let v = B64.decode(d[k].as_str().unwrap_or("")).map_err(|_| "octets aléatoires absents".to_string())?;
    v.try_into().map_err(|_| "octets aléatoires absents".to_string())
}

/// Texte écrit sans guillemets seulement s'il ne peut être pris pour autre chose par aucun lecteur YAML (« yes », « 1:30 »,
/// « 0777 », dates : YAML 1.1 de Python) ; sinon chaîne JSON, qui est aussi du YAML.
fn mot(v: &str) -> String {
    let simple = v.starts_with(|c: char| c.is_ascii_alphabetic() || c == '/')
        && v.chars().all(|c| c.is_ascii_alphanumeric() || "_./@+-".contains(c))
        && !["y", "n", "yes", "no", "on", "off", "true", "false", "null"].contains(&v.to_lowercase().as_str());
    if simple { v.to_string() } else { Value::from(v).to_string() }
}

fn yaml(v: &Value, marge: usize, r: &mut String) {
    let m = "  ".repeat(marge);
    match v {
        Value::Object(o) => for (k, x) in o {
            r.push_str(&format!("{m}{}:", mot(k)));
            suite(x, marge + 1, r);
        },
        Value::Array(l) => for x in l {
            // élément de liste : objet en style JSON sur une ligne (toujours valable), valeur simple telle quelle
            r.push_str(&match x {
                Value::String(x) => format!("{m}- {}\n", mot(x)),
                x => format!("{m}- {x}\n"),
            });
        },
        _ => {}
    }
}

fn suite(x: &Value, marge: usize, r: &mut String) {
    match x {
        Value::Object(o) if !o.is_empty() => { r.push('\n'); yaml(x, marge, r) }
        Value::Array(l) if !l.is_empty() => { r.push('\n'); yaml(x, marge, r) }
        Value::String(x) => r.push_str(&format!(" {}\n", mot(x))),
        x => r.push_str(&format!(" {x}\n")),
    }
}

fn faire(d: &Value) -> Result<Value, String> {
    let texte = |k: &str| d[k].as_str().unwrap_or("").to_string();
    let en = d["lang"] == "en";
    if d["op"] == "schema" {
        let plus = serde_json::from_value(d["plus"].clone()).unwrap_or_default();
        let v = regles::Validateur::new(d["schema"].clone(), &texte("format"), plus)?;
        COUT.set(crypto::cout(&d["schema"]));
        VAL.with(|c| *c.borrow_mut() = Some(v));
        return Ok(json!({}));
    }
    VAL.with(|c| {
        let c = c.borrow();
        let v = c.as_ref().ok_or("schéma absent")?;
        let aad = format!("{}-file-1", v.format);
        Ok(match d["op"].as_str().unwrap_or("") {
            "verifier" => {
                let mut t = String::new();
                yaml(&d["doc"], 0, &mut t);
                json!({"text": format!("{}{t}", en::entete_yaml(&v.format, en)), "errors": v.erreurs(&d["doc"])})
            }
            "lire" => {
                let doc = regles::yaml_vers_json(&texte("text"))?;
                json!({"errors": v.erreurs(&doc), "doc": doc})
            }
            "hacher" => json!({"hash": crypto::hash_mot_de_passe(&texte("password"), alea(d, "sel")?, COUT.get())?}),
            "chiffrer" => {
                let e = v.erreurs_secrets(&d["secrets"]);
                if !e.is_empty() {
                    return Err(e.join(" ; "));
                }
                json!({"secrets": crypto::chiffrer(&d["secrets"], &texte("passphrase"), &aad, alea(d, "sel")?, alea(d, "nonce")?, COUT.get())?})
            }
            "dechiffrer" => json!({"secrets": crypto::dechiffrer(&d["secrets"], &texte("passphrase"), &aad)?}),
            "iso" => {
                let f: Vec<(String, Vec<u8>)> = d["fichiers"].as_object().map(|o| {
                    o.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").as_bytes().to_vec())).collect()
                }).unwrap_or_default();
                json!({"iso": B64.encode(iso::image(&texte("label"), &f)?)})
            }
            _ => return Err("requête illisible".into()),
        })
    })
}

/// Requête JSON → réponse JSON ; « error » et « errors » traduits si lang = en.
pub fn traiter(requete: &str) -> String {
    let d: Value = match serde_json::from_str(requete) {
        Ok(d) => d,
        Err(_) => json!({}),
    };
    let mut r = faire(&d).unwrap_or_else(|e| json!({"error": e}));
    if d["lang"] == "en" {
        if let Some(Value::String(e)) = r.get_mut("error") {
            *e = en::traduire(e);
        }
        if let Some(Value::Array(l)) = r.get_mut("errors") {
            for x in l.iter_mut() {
                if let Value::String(e) = x {
                    *e = en::traduire(e);
                }
            }
        }
    }
    r.to_string()
}

fn boite(v: Vec<u8>) -> (*mut u8, usize) {
    let b = v.into_boxed_slice();
    let n = b.len();
    (Box::into_raw(b) as *mut u8, n)
}

#[no_mangle]
pub extern "C" fn reserver(n: usize) -> *mut u8 {
    boite(vec![0u8; n]).0
}

/// # Safety
/// p et n viennent de `reserver` ou de `appel`.
#[no_mangle]
pub unsafe extern "C" fn liberer(p: *mut u8, n: usize) {
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(p, n)) });
}

/// # Safety
/// p et n viennent de `reserver`, mémoire remplie par la page ; reprise ici. Rend (adresse << 32) | taille, à libérer.
#[no_mangle]
pub unsafe extern "C" fn appel(p: *mut u8, n: usize) -> u64 {
    let b = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(p, n)) };
    let r = traiter(std::str::from_utf8(&b).unwrap_or(""));
    let (q, m) = boite(r.into_bytes());
    ((q as usize as u64) << 32) | m as u64
}

/// Hasard demandé par les tables de hachage du validateur de schéma : fourni par la page, comme les sels.
#[cfg(target_arch = "wasm32")]
mod hasard {
    #[link(wasm_import_module = "page")]
    extern "C" {
        fn alea(p: *mut u8, n: usize);
    }

    #[no_mangle]
    unsafe extern "Rust" fn __getrandom_v03_custom(p: *mut u8, n: usize) -> Result<(), getrandom::Error> {
        unsafe { alea(p, n) };
        Ok(())
    }
}
