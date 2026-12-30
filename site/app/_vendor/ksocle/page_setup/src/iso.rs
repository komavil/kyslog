// SPDX-License-Identifier: AGPL-3.0-or-later
//! Petite image ISO 9660 (niveau 2) avec noms longs Joliet : quelques fichiers à la racine, sans dossier. Suffit à un second
//! lecteur CD de VM ; l'étiquette du volume est celle que l'appliance cherche.

const S: usize = 2048;

fn deux16(v: u16) -> [u8; 4] {
    let (l, b) = (v.to_le_bytes(), v.to_be_bytes());
    [l[0], l[1], b[0], b[1]]
}
fn deux32(v: u32) -> [u8; 8] {
    let mut r = [0u8; 8];
    r[..4].copy_from_slice(&v.to_le_bytes());
    r[4..].copy_from_slice(&v.to_be_bytes());
    r
}
fn ucs2(t: &str) -> Vec<u8> {
    t.encode_utf16().flat_map(|x| x.to_be_bytes()).collect()
}

/// Entrée de dossier.
fn entree(nom: &[u8], bloc: u32, taille: u32, dossier: bool) -> Vec<u8> {
    let bourre = nom.len() % 2 == 0;
    let l = 33 + nom.len() + bourre as usize;
    let mut r = vec![l as u8, 0];
    r.extend(deux32(bloc));
    r.extend(deux32(taille));
    r.extend([126, 1, 1, 0, 0, 0, 0]); // 2026-01-01 00:00 UTC : même fichier pour les mêmes données
    r.extend([if dossier { 2 } else { 0 }, 0, 0]);
    r.extend(deux16(1));
    r.push(nom.len() as u8);
    r.extend(nom);
    if bourre {
        r.push(0);
    }
    r
}

fn champ(d: &mut [u8], pos: usize, long: usize, v: &[u8], joliet: bool) {
    let c = &mut d[pos..pos + long];
    if joliet {
        c.chunks_mut(2).for_each(|x| if x.len() == 2 { x.copy_from_slice(&[0, b' ']) });
    } else {
        c.fill(b' ');
    }
    let n = v.len().min(long);
    c[..n].copy_from_slice(&v[..n]);
}

fn descripteur(label: &str, joliet: bool, blocs: u32, table: (u32, u32), racine: u32, taille_racine: u32) -> Vec<u8> {
    let mut d = vec![0u8; S];
    d[0] = if joliet { 2 } else { 1 };
    d[1..6].copy_from_slice(b"CD001");
    d[6] = 1;
    let t = |x: &str| if joliet { ucs2(x) } else { x.as_bytes().to_vec() };
    champ(&mut d, 8, 32, b"", joliet);
    champ(&mut d, 40, 32, &t(label), joliet);
    d[80..88].copy_from_slice(&deux32(blocs));
    if joliet {
        d[88..91].copy_from_slice(b"%/E");
    }
    d[120..124].copy_from_slice(&deux16(1));
    d[124..128].copy_from_slice(&deux16(1));
    d[128..132].copy_from_slice(&deux16(S as u16));
    d[132..140].copy_from_slice(&deux32(10));
    d[140..144].copy_from_slice(&table.0.to_le_bytes());
    d[148..152].copy_from_slice(&table.1.to_be_bytes());
    d[156..190].copy_from_slice(&entree(&[0], racine, taille_racine, true));
    for (p, l) in [(190, 128), (318, 128), (446, 128), (574, 128), (702, 37), (739, 37), (776, 37)] {
        champ(&mut d, p, l, b"", joliet);
    }
    for (p, x) in [(813, "2026010100000000"), (830, "2026010100000000"), (847, "0000000000000000"), (864, "0000000000000000")] {
        d[p..p + 16].copy_from_slice(x.as_bytes());
    }
    d[881] = 1;
    d
}

/// Nom ISO 9660 : majuscules, chiffres et « _ », une extension, « ;1 ».
fn nom_iso(n: &str) -> String {
    let (b, x) = n.rsplit_once('.').unwrap_or((n, ""));
    let c = |t: &str, m: usize| t.chars().take(m).map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect::<String>();
    format!("{}.{};1", c(b, 24), c(x, 5))
}

pub fn image(label: &str, fichiers: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    if label.is_empty() || label.len() > 16 || !label.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'-') {
        return Err("image ISO : étiquette refusée".into());
    }
    if fichiers.is_empty() || fichiers.len() > 8 || fichiers.iter().any(|(n, _)| n.is_empty() || n.len() > 60 || n.contains(['/', '\\', ';'])) {
        return Err("image ISO : nom de fichier refusé".into());
    }
    let mut bloc = 25u32;
    let mut place = Vec::new();
    for (n, d) in fichiers {
        place.push((n, bloc, d));
        bloc += d.len().div_ceil(S).max(1) as u32;
    }
    let dossier = |num: u32, joliet: bool| -> Vec<u8> {
        let mut l: Vec<(Vec<u8>, u32, u32)> = place
            .iter()
            .map(|(n, b, d)| (if joliet { ucs2(&format!("{n};1")) } else { nom_iso(n).into_bytes() }, *b, d.len() as u32))
            .collect();
        l.sort();
        let mut r = entree(&[0], num, S as u32, true);
        r.extend(entree(&[1], num, S as u32, true));
        for (n, b, t) in l {
            r.extend(entree(&n, b, t, false));
        }
        r.resize(S, 0);
        r
    };
    let table = |racine: u32, gros: bool| -> Vec<u8> {
        let mut r = vec![1, 0];
        r.extend(if gros { racine.to_be_bytes() } else { racine.to_le_bytes() });
        r.extend(if gros { [0, 1] } else { [1, 0] });
        r.extend([0, 0]);
        r.resize(S, 0);
        r
    };
    let mut v = vec![0u8; 16 * S];
    v.extend(descripteur(label, false, bloc, (19, 20), 23, S as u32));
    v.extend(descripteur(label, true, bloc, (21, 22), 24, S as u32));
    let mut fin = vec![0u8; S];
    fin[0] = 255;
    fin[1..6].copy_from_slice(b"CD001");
    fin[6] = 1;
    v.extend(fin);
    v.extend(table(23, false));
    v.extend(table(23, true));
    v.extend(table(24, false));
    v.extend(table(24, true));
    v.extend(dossier(23, false));
    v.extend(dossier(24, true));
    for (_, _, d) in &place {
        v.extend(d.iter());
        v.resize(v.len().div_ceil(S).max(1) * S, 0);
    }
    v.resize(bloc as usize * S, 0);
    Ok(v)
}
