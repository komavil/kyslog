'use strict';
const CFG = JSON.parse(document.getElementById('config').textContent);
const $ = (i) => document.getElementById(i);
const COMMUN = CFG.format.endsWith('-setup');            // format commun : champs vides retirés, sections toujours ouvertes
const T = {
  setup: ['fichier de setup', 'setup file'], nouveau: ['Nouveau', 'New'], ouvrir: ['Ouvrir…', 'Open…'], theme: ['Thème', 'Theme'], langue: ['Langue', 'Language'],
  auto: ['Thème du système', 'System theme'], clair: ['Clair', 'Light'], sombre: ['Sombre', 'Dark'], verification: ['Vérification', 'Check'], valide: ['valide', 'valid'],
  erreurs: ['à corriger', 'to fix'], fichier: ['Enregistrer le fichier', 'Save the file'], iso: ['Enregistrer l\'image ISO', 'Save the ISO image'],
  apercu: ['Aperçu du fichier', 'File preview'], ajouter: ['Ajouter', 'Add'], retirer: ['Retirer', 'Remove'], defini: ['Renseigner', 'Fill in'],
  parligne: ['Une valeur par ligne.', 'One value per line.'], defaut: ['par défaut', 'default'], mdp: ['Mot de passe', 'Password'], mdp2: ['Confirmer le mot de passe', 'Confirm the password'],
  mdpaide: ['12 caractères au moins. Seule son empreinte est écrite dans le fichier.', 'At least 12 characters. Only its hash is written in the file.'],
  mdpdiff: ['Les deux saisies diffèrent.', 'The two entries differ.'], mdpok: ['Empreinte du mot de passe enregistrée dans le fichier.', 'Password hash stored in the file.'],
  mdpnon: ['Mot de passe à saisir.', 'Password to enter.'], phrase: ['Phrase de passe', 'Passphrase'],
  phraseaide: ['12 caractères au moins. Elle chiffre les secrets ; elle n\'est jamais écrite dans le fichier.', 'At least 12 characters. It encrypts the secrets; it is never written in the file.'],
  chiffrer: ['Chiffrer les secrets', 'Encrypt the secrets'], dechiffrer: ['Déchiffrer', 'Decrypt'], retirersec: ['Retirer les secrets', 'Remove the secrets'],
  secok: ['Secrets chiffrés dans le fichier.', 'Secrets encrypted in the file.'], secnon: ['Secrets saisis mais pas encore chiffrés : ils ne sont pas dans le fichier.', 'Secrets entered but not encrypted yet: they are not in the file.'],
  avecphrase: ['Joindre la phrase de passe à l\'image ISO', 'Add the passphrase to the ISO image'],
  avecphraseaide: ['Nécessaire pour que l\'appliance lise les secrets sans intervention. L\'image donne alors accès aux secrets : l\'effacer après usage.',
    'Needed for the appliance to read the secrets unattended. The image then gives access to the secrets: delete it after use.'],
  inconnu: ['inconnu', 'unknown'], echec: ['Cette page ne peut pas fonctionner dans ce navigateur : ', 'This page cannot work in this browser: '],
  utiliser: ['Utiliser le fichier', 'Use the file'], reference: ['Nom', 'Name'], valeur: ['Valeur', 'Value'],
};
const LIB = { name: ['Nom', 'Name'], hostname: ['Nom de la machine', 'Host name'], timezone: ['Fuseau horaire', 'Time zone'], ntp: ['Serveurs de temps (NTP)', 'Time servers (NTP)'],
  language: ['Langue', 'Language'], keyboard: ['Clavier', 'Keyboard'], disks: ['Disques', 'Disks'], mirror: ['Miroir RAID 1', 'RAID 1 mirror'], unattended: ['Sans aucune question', 'Unattended'],
  management: ['Réseau de gestion', 'Management network'], full: ['Réseau complet', 'Full network'], interface: ['Carte réseau', 'Network card'], mode: ['Mode', 'Mode'],
  address: ['Adresse / préfixe', 'Address / prefix'], gateway: ['Passerelle', 'Gateway'], dns: ['Serveurs DNS', 'DNS servers'], search: ['Domaines de recherche', 'Search domains'], vlan: ['VLAN', 'VLAN'],
  username: ['Identifiant', 'Username'], ssh_keys: ['Clés SSH', 'SSH keys'], enabled: ['Activé', 'Enabled'], comment: ['Commentaire', 'Comment'],
  wipe_disks: ['Effacer les disques au premier démarrage', 'Wipe the disks at first boot'], volumes: ['Volumes', 'Volumes'], raids: ['RAID logiciels', 'Software RAID'], zpools: ['Pools ZFS', 'ZFS pools'],
  volume_groups: ['Groupes LVM', 'LVM groups'], nfs_exports: ['Exports NFS', 'NFS exports'], smb_shares: ['Partages SMB', 'SMB shares'], iscsi_targets: ['Cibles iSCSI', 'iSCSI targets'],
  nvme_subsystems: ['Sous-systèmes NVMe/TCP', 'NVMe/TCP subsystems'], users: ['Utilisateurs', 'Users'], groups: ['Groupes', 'Groups'], quotas: ['Quotas', 'Quotas'],
  snapshot_policies: ['Politiques de snapshots', 'Snapshot policies'], services: ['Services', 'Services'], syslog: ['Serveur syslog', 'Syslog server'], realm: ['Domaine', 'Domain'], user: ['Compte', 'Account'],
  ou: ['Unité d\'organisation', 'Organizational unit'], oidc: ['Connexion OpenID Connect', 'OpenID Connect sign-in'], ad: ['Active Directory', 'Active Directory'], issuer: ['Émetteur (issuer)', 'Issuer'], ca_pem: ['Autorité de certification (PEM)', 'Certificate authority (PEM)'],
  client_id: ['Client', 'Client'], roles: ['Groupes et rôles', 'Groups and roles'], role: ['Rôle', 'Role'], public_url: ['Adresse publique', 'Public address'], cluster: ['Cluster', 'Cluster'], node: ['Ce nœud', 'This node'], peer: ['Partenaire', 'Partner'],
  vip: ['Adresse du cluster', 'Cluster address'], iface: ['Carte de stockage', 'Storage card'], mgmt_iface: ['Carte de gestion', 'Management card'], disk: ['Disque répliqué', 'Replicated disk'],
  layout: ['Disposition', 'Layout'], level: ['Niveau', 'Level'], size_gib: ['Taille (Gio)', 'Size (GiB)'], domain: ['Domaine', 'Domain'], host: ['Serveur', 'Server'], port: ['Port', 'Port'], url: ['Adresse', 'Address'],
  thumbprint: ['Empreinte du certificat', 'Certificate thumbprint'], password_hash: ['Mot de passe', 'Password'], drives: ['Lecteurs', 'Drives'], slots: ['Emplacements', 'Slots'], cartridges: ['Cartouches', 'Cartridges'],
  barcode: ['Code-barres', 'Barcode'], model: ['Modèle', 'Model'], serial: ['Numéro de série', 'Serial number'], accounts: ['Comptes', 'Accounts'], recipients: ['Destinataires', 'Recipients'] };
let LANG = (navigator.language || 'fr').toLowerCase().startsWith('fr') ? 'fr' : 'en';
let DOC = {}, CUR = CFG.sections[0].cle, SECRETS = {}, PHRASE = '', JOINDRE = true, NOM = CFG.fichier + '.yaml', DERNIER = null, W = null;
const L = (p) => Array.isArray(p) ? p[LANG === 'en' ? 1 : 0] : p;
const t = (k) => L(T[k]);

// ------------------------------------------------------------------------------------------------ cœur WebAssembly
function appel(q) {
  const e = new TextEncoder().encode(JSON.stringify(Object.assign({ lang: LANG }, q)));
  const p = W.reserver(e.length);
  new Uint8Array(W.memory.buffer, p, e.length).set(e);
  const r = BigInt.asUintN(64, W.appel(p, e.length)), a = Number(r >> 32n), n = Number(r & 0xffffffffn);
  const s = new TextDecoder().decode(new Uint8Array(W.memory.buffer, a, n));
  W.liberer(a, n);
  const j = JSON.parse(s);
  if (j.error) throw new Error(j.error);
  return j;
}
const octets = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
const alea = (n) => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(n))));
const contenu = (id) => new Response(new Blob([octets($(id).textContent.trim())]).stream().pipeThrough(new DecompressionStream('gzip')));
async function charger() {
  W = (await WebAssembly.instantiate(await contenu('wasm').arrayBuffer(), { page: { alea: (p, n) => { crypto.getRandomValues(new Uint8Array(W.memory.buffer, p, n)); } } })).instance.exports;
  appel({ op: 'schema', schema: CFG.schema, format: CFG.format, plus: CFG.plus || [] });
}

// ------------------------------------------------------------------------------------------------ affichage
function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else if (k === 'text') e.textContent = v; else if (k === 'value') e.value = v; else e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...kids.flat().filter((x) => x !== null && x !== undefined && x !== false));
  return e;
}
const bouton = (txt, f, cls) => el('button', { type: 'button', class: cls, onclick: f }, txt);
const ref = (s) => (s && s.$ref) ? Object.assign({}, CFG.schema.$defs[s.$ref.split('/').pop()], s, { $ref: undefined }) : s;
function nonNul(s) {
  s = ref(s);
  if (s && s.anyOf) { const x = s.anyOf.filter((b) => b.type !== 'null'); if (x.length === 1 && s.anyOf.length === 2) return { opt: true, s: ref(x[0]), def: s.default }; }
  return { opt: false, s, def: s.default };
}
function vide(s) {
  s = ref(s);
  if (s.const !== undefined) return s.const;
  if (s.default !== undefined && s.default !== null) return JSON.parse(JSON.stringify(s.default));
  if (s.enum) return s.enum[0];
  if (s.type === 'object' || s.properties) { const o = {}; for (const k of s.required || []) o[k] = vide(nonNul(s.properties[k]).s); return o; }
  if (s.type === 'array') return [];
  if (s.type === 'boolean') return false;
  if (s.type === 'integer' || s.type === 'number') return s.minimum !== undefined ? s.minimum : 0;
  return '';
}
let tVal = null, num = 0;
function change() { clearTimeout(tVal); tVal = setTimeout(verifier, 200); }
const libelle = (s, k) => s['x-' + LANG] || (LIB[k] ? L(LIB[k]) : k);
function visible(s, o) {
  if (!s['x-si']) return true;
  const [k, v] = s['x-si'].split('=');
  return v === undefined ? !!o[k] : o[k] === v;
}
function ligne(lab, zone, aide, chemin) {
  const i = 'c' + (++num), c = zone.matches('input,select,textarea') ? zone : zone.querySelector('input,select,textarea');
  const seul = c && (c === zone || zone.querySelectorAll('input,select,textarea').length === 1);
  if (seul) c.id = i;
  return el('div', { class: 'f', 'data-chemin': chemin }, el(seul ? 'label' : 'div', { class: 'lab', for: seul ? i : null }, lab), el('div', {}, zone, (aide || []).map((x) => el('p', { class: 'hint', text: x }))));
}

function champ(s, obj, key, requis, chemin) {
  const { opt, s: base, def } = nonNul(s);
  const x = Object.assign({}, base, s);
  chemin = chemin + '.' + key;
  if (key === 'password_hash') return motDePasse(obj, key, chemin);
  const aide = [];
  if (x['x-aide-' + LANG]) aide.push(x['x-aide-' + LANG]);
  const lab = [libelle(x, key), COMMUN ? null : el('code', { text: ' ' + key })];
  const present = obj[key] !== undefined && obj[key] !== null;
  const composite = base.properties || (base.type === 'object') || (base.type === 'array' && ref(base.items || {}).properties);
  if ((opt || !requis) && composite) {
    const cb = el('input', { type: 'checkbox' }), corps = el('div');
    cb.checked = present;
    const d = () => corps.replaceChildren(...(obj[key] !== undefined && obj[key] !== null ? [rendre(base, obj, key, false, chemin)] : []));
    cb.addEventListener('change', () => { if (cb.checked) obj[key] = vide(base); else delete obj[key]; d(); change(); });
    d();
    return ligne(lab, el('div', {}, el('label', {}, cb, ' ', t('defini')), corps), aide, chemin);
  }
  if (!present && (requis || x['x-requis'])) obj[key] = vide(base);
  if (base.type === 'array' && !composite) aide.push(t('parligne'));
  if (!COMMUN) {
    if (base.minimum !== undefined || base.maximum !== undefined) aide.push((base.minimum ?? '') + ' … ' + (base.maximum ?? ''));
    if (def !== undefined && def !== null && def !== '' && !Array.isArray(def)) aide.push(t('defaut') + ' : ' + (typeof def === 'object' ? JSON.stringify(def) : def));
  }
  if (base.type === 'boolean') {
    const z = rendre(base, obj, key, !requis, chemin, x), i = 'c' + (++num);
    z.id = i;
    return el('div', { class: 'f', 'data-chemin': chemin }, el('div', {}), el('div', {}, z, ' ', el('label', { for: i, class: x['x-danger'] ? 'danger' : null }, ...lab), aide.map((a) => el('p', { class: 'hint', text: a }))));
  }
  return ligne(lab, rendre(base, obj, key, opt || !requis, chemin, x), aide, chemin);
}

function rendre(s, obj, key, facultatif, chemin, x) {
  s = ref(s); x = x || s;
  const v = obj[key];
  const pose = (n) => { if ((n === '' || n === undefined) && facultatif) delete obj[key]; else obj[key] = n; change(); };
  if (s.const !== undefined) { obj[key] = s.const; return el('code', { text: String(s.const) }); }
  if (s.properties) {
    if (typeof v !== 'object' || v === null) obj[key] = vide(s);
    const box = el('div', { class: chemin.includes('.') ? 'obj' : null });
    champs(box, s, obj[key], chemin);
    return box;
  }
  if (s.type === 'object') { if (!v) obj[key] = {}; return dico(obj[key]); }
  if (s.type === 'array') {
    const it = ref(s.items || {});
    if (it.properties) {
      if (!Array.isArray(obj[key])) obj[key] = [];
      const lst = el('div');
      const d = () => lst.replaceChildren(...obj[key].map((e, i) => el('div', { class: 'item' }, el('div', { class: 'hd' }, '#' + (i + 1) + (e && e.name ? ' ' + e.name : ''),
        bouton(t('retirer'), () => { obj[key].splice(i, 1); d(); change(); }, 'dan')), rendre(it, obj[key], i, false, chemin + '.' + i))),
      bouton('+ ' + t('ajouter'), () => { obj[key].push(vide(it)); d(); change(); }));
      d();
      return lst;
    }
    const ta = el('textarea', { spellcheck: 'false', placeholder: x['x-exemple'], value: (v || []).join('\n') });
    ta.addEventListener('input', () => {
      const l = ta.value.split(/[\n,;]/).map((e) => e.trim()).filter(Boolean);
      pose(l.length || !facultatif ? (it.type === 'integer' || it.type === 'number' ? l.map(Number) : l) : undefined);
    });
    return ta;
  }
  if (s.enum) {
    const ch = x['x-choix'] || {};
    const sel = el('select', {}, facultatif && !x['x-requis'] ? el('option', { value: '' }, '') : null, s.enum.map((e) => el('option', { value: JSON.stringify(e) }, ch[e] ? L(ch[e]) : String(e))));
    sel.value = v === undefined || v === null ? (facultatif ? '' : JSON.stringify(s.enum[0])) : JSON.stringify(v);
    sel.addEventListener('change', () => { pose(sel.value === '' ? undefined : JSON.parse(sel.value)); if (COMMUN) dessiner(); });
    return sel;
  }
  if (s.type === 'boolean') {
    const cb = el('input', { type: 'checkbox' });
    cb.checked = v === undefined ? !!s.default : !!v;
    cb.addEventListener('change', () => { obj[key] = cb.checked; change(); if (COMMUN) dessiner(); });
    return cb;
  }
  if (s.type === 'integer' || s.type === 'number') {
    const i = el('input', { type: 'number', min: s.minimum, max: s.maximum, value: v === undefined ? '' : v });
    i.addEventListener('input', () => pose(i.value === '' ? undefined : Number(i.value)));
    return i;
  }
  const i = el(s.maxLength > 300 && !COMMUN ? 'textarea' : 'input', { spellcheck: 'false', autocomplete: 'off', placeholder: x['x-exemple'], list: x['x-liste'], value: v === undefined || v === null ? '' : v });
  i.addEventListener('input', () => pose(COMMUN ? i.value.trim() : i.value));
  return i;
}
function champs(box, s, o, chemin) {
  for (const [k, ps] of Object.entries(s.properties)) if (visible(ref(ps), o)) box.append(champ(ps, o, k, (s.required || []).includes(k), chemin));
}
function dico(o) {
  const box = el('div');
  const d = () => box.replaceChildren(...Object.keys(o).map((k) => {
    const kv = el('input', { value: k, 'aria-label': t('reference') }), vv = el('input', { value: o[k], 'aria-label': t('valeur'), autocomplete: 'off' });
    kv.addEventListener('change', () => { const x = o[k]; delete o[k]; o[kv.value] = x; d(); change(); });
    vv.addEventListener('input', () => { o[k] = vv.value; change(); });
    return el('div', { class: 'obj' }, kv, vv, bouton(t('retirer'), () => { delete o[k]; d(); change(); }, 'dan'));
  }), bouton('+ ' + t('ajouter'), () => { o['x' + (Object.keys(o).length + 1)] = ''; d(); change(); }));
  d();
  return box;
}

function motDePasse(obj, key, chemin) {
  const p = [0, 1].map(() => el('input', { type: 'password', autocomplete: 'new-password' }));
  const msg = el('p', { class: 'hint', role: 'status', text: obj[key] ? t('mdpok') : t('mdpnon') });
  const calcul = () => {
    if (!p[0].value || !p[1].value) return;
    delete obj[key];
    if (p[0].value !== p[1].value) msg.textContent = t('mdpdiff');
    else try { obj[key] = appel({ op: 'hacher', password: p[0].value, sel: alea(16) }).hash; msg.textContent = t('mdpok'); } catch (e) { msg.textContent = e.message; }
    change();
  };
  p.forEach((x) => x.addEventListener('change', calcul));
  return el('div', {}, ligne(t('mdp'), p[0], [t('mdpaide')], chemin), ligne(t('mdp2'), el('div', {}, p[1], msg), [], chemin));
}

function secrets(f) {
  const desc = CFG.secrets || [];
  for (const d of desc) {
    if (d.dico) { SECRETS[d.cle] = SECRETS[d.cle] || {}; f.append(ligne(L(d.nom), dico(SECRETS[d.cle]), d.aide ? [L(d.aide)] : [], 'secrets')); continue; }
    const i = el('input', { type: 'password', value: SECRETS[d.cle] || '', autocomplete: 'off' });
    i.addEventListener('input', () => { if (i.value) SECRETS[d.cle] = i.value; else delete SECRETS[d.cle]; etatSec(); });
    f.append(ligne(L(d.nom), i, d.aide ? [L(d.aide)] : [], 'secrets.' + d.cle));
  }
  const pp = el('input', { type: 'password', autocomplete: 'new-password', value: PHRASE }), msg = el('p', { class: 'note', role: 'status' });
  const jo = el('input', { type: 'checkbox' }); jo.checked = JOINDRE;
  jo.addEventListener('change', () => { JOINDRE = jo.checked; });
  const net = () => Object.fromEntries(Object.entries(SECRETS).filter(([, v]) => typeof v !== 'object' || Object.keys(v).length));
  function etatSec() { msg.textContent = DOC.secrets ? t('secok') : Object.keys(net()).length ? t('secnon') : ''; msg.hidden = !msg.textContent; }
  const essai = (g) => () => { try { g(); etatSec(); change(); } catch (e) { msg.textContent = e.message; msg.hidden = false; } };
  f.append(ligne(t('phrase'), pp, [t('phraseaide')], 'secrets.phrase'), el('div', { class: 'row' },
    bouton(t('chiffrer'), essai(() => { DOC.secrets = appel({ op: 'chiffrer', secrets: net(), passphrase: pp.value, sel: alea(16), nonce: alea(12) }).secrets; PHRASE = pp.value; }), 'pri'),
    bouton(t('dechiffrer'), essai(() => { SECRETS = appel({ op: 'dechiffrer', secrets: DOC.secrets || {}, passphrase: pp.value }).secrets; PHRASE = pp.value; dessiner(); })),
    bouton(t('retirersec'), essai(() => { delete DOC.secrets; SECRETS = {}; PHRASE = ''; dessiner(); }), 'dan')), msg,
  el('div', { class: 'note warn' }, el('label', {}, jo, ' ', t('avecphrase')), el('p', { class: 'hint', text: t('avecphraseaide') })));
  etatSec();
}

function utiliser(f) {
  const n = CFG.label + '-CFG', l = LANG === 'en';
  f.append(el('ol', {}, (l ? [
    `Virtual machine: save the ISO image and connect it to a second CD drive of the VM before its first start.`,
    `Physical server: copy the file "${CFG.fichier}.yaml" to the root of a USB key in FAT format, with the volume label ${n}, and plug it in before the first start.`,
    `Start the appliance. It reads the file once, at its first start, then ignores it. Remove the image or the key afterwards.`,
    `A rejected file changes nothing: the reason is shown on the console and in the alerts of the interface, and the appliance starts as without a file.`,
  ] : [
    `Machine virtuelle : enregistrer l'image ISO et la brancher dans un second lecteur CD de la VM avant son premier démarrage.`,
    `Serveur physique : copier le fichier « ${CFG.fichier}.yaml » à la racine d'une clé USB en FAT, avec l'étiquette de volume ${n}, et la brancher avant le premier démarrage.`,
    `Démarrer l'appliance. Elle lit le fichier une seule fois, à son premier démarrage, puis l'ignore. Retirer ensuite l'image ou la clé.`,
    `Un fichier refusé ne change rien : la raison est affichée sur la console et dans les alertes de l'interface, et l'appliance démarre comme sans fichier.`,
  ]).map((x) => el('li', { text: x }))));
  if ((CFG.secrets || []).length) f.append(el('p', { class: 'note', text: l ? `Encrypted secrets: the passphrase is read from the file "${CFG.fichier}.pass" next to the setup file. The ISO image can include it.`
    : `Secrets chiffrés : la phrase de passe est lue dans le fichier « ${CFG.fichier}.pass », à côté du fichier de setup. L'image ISO peut la contenir.` }));
  f.append(el('p', { class: 'note', text: l ? 'This page works offline: nothing you type leaves this computer.' : 'Cette page fonctionne hors ligne : rien de ce que vous saisissez ne quitte cet ordinateur.' }));
  const lic = el('pre', { tabindex: '0', hidden: '' });
  f.append(el('button', { type: 'button', id: 'b-licences', text: l ? 'Licences of the embedded components' : 'Licences des composants embarqués',
    onclick: async () => { lic.textContent = await contenu('licences').text(); lic.hidden = !lic.hidden; } }), lic);
}

const sections = () => [...CFG.sections, ...((CFG.secrets || []).length ? [{ cle: 'secrets', nom: ['Secrets', 'Secrets'], aide: ['Toujours chiffrés par une phrase de passe.', 'Always encrypted with a passphrase.'] }] : []),
  { cle: '=utiliser', nom: T.utiliser }];
function dessinerNav() {
  const e = (DERNIER && DERNIER.errors) || [];
  $('nav').replaceChildren(...sections().map((s) => el('button', { type: 'button', 'aria-current': s.cle === CUR ? 'page' : null, onclick: () => { CUR = s.cle; dessiner(); } }, L(s.nom),
    e.some((x) => x.startsWith(s.cle + '.') || x.startsWith(s.cle + ' ') || x.startsWith(s.cle + ':')) ? el('span', { class: 'faute', text: '!' }) : null)));
}
function dessiner() {
  dessinerNav();
  num = 0;
  const f = $('form'), s = sections().find((x) => x.cle === CUR), k = s.cle;
  f.replaceChildren(el('h2', { text: L(s.nom) }), s.aide ? el('p', { class: 'lead', text: L(s.aide) }) : '');
  if (k === '=utiliser') return utiliser(f);
  if (k === 'secrets') return secrets(f);
  const { s: sch } = nonNul(CFG.schema.properties[k]);
  if (COMMUN) { DOC[k] = DOC[k] || {}; champs(f, sch, DOC[k], k); return marquer(); }
  const cb = el('input', { type: 'checkbox' }), corps = el('div');
  cb.checked = DOC[k] !== undefined && DOC[k] !== null;
  const d = () => corps.replaceChildren(...(DOC[k] !== undefined && DOC[k] !== null ? [rendre(sch, DOC, k, false, k)] : []));
  cb.addEventListener('change', () => { if (cb.checked) DOC[k] = vide(sch); else delete DOC[k]; d(); change(); });
  f.append(el('label', {}, cb, ' ', t('defini')), corps);
  d(); marquer();
}
function marquer() {
  const e = ((DERNIER && DERNIER.errors) || []).map((x) => x.split(/ ?: /)[0]);
  document.querySelectorAll('[data-chemin]').forEach((x) => x.classList.toggle('faute', e.includes(x.dataset.chemin)));
}

// ------------------------------------------------------------------------------------------------ document
function nettoie() {
  const d = JSON.parse(JSON.stringify(DOC));
  if (!COMMUN) return d;
  for (const s of CFG.sections) {
    const o = d[s.cle], ps = CFG.schema.properties[s.cle].properties;
    if (!o) continue;
    const plein = Object.assign({}, o);
    for (const k of Object.keys(o)) {
      if ((ps[k] && !visible(ps[k], plein)) || o[k] === '' || o[k] === false || (Array.isArray(o[k]) && !o[k].length)) delete o[k];
    }
    // identifiant proposé, mais aucun mot de passe : pas de compte demandé
    if (s.cle === 'admin' && !o.password_hash && (!o.username || o.username === CFG.depart.admin.username)) delete d.admin;
    if (!Object.keys(o).length) delete d[s.cle];
  }
  return Object.fromEntries(['format', 'version', 'meta', ...CFG.sections.map((s) => s.cle), 'secrets'].filter((k) => k in d).map((k) => [k, d[k]]));
}
function verifier() {
  clearTimeout(tVal);
  const doc = nettoie();
  DERNIER = appel({ op: 'verifier', doc });
  const z = COMMUN && doc.system && doc.system.timezone;
  if (z && !DERNIER.errors.some((e) => e.startsWith('system.timezone'))) { try { new Intl.DateTimeFormat('fr', { timeZone: z }); } catch (e) { DERNIER.errors.push('system.timezone : ' + t('inconnu')); } }
  $('apercu').textContent = DERNIER.text;
  $('errs').replaceChildren(...DERNIER.errors.map((e) => el('li', { text: lisible(e) })));
  const n = DERNIER.errors.length;
  $('etat').replaceChildren(el('span', { class: 'pill ' + (n ? 'err' : 'ok'), text: n ? n + ' ' + t('erreurs') : t('valide') }));
  $('b-save').disabled = $('b-iso').disabled = !!n;
  dessinerNav(); marquer();
  return !n;
}
// « system.hostname : … » → « Système › Nom de la machine : … »
function lisible(e) {
  const m = /^([a-z_]+)(?:\.([a-z_]+))?( ?: )/.exec(e), s = m && sections().find((x) => x.cle === m[1]);
  if (!COMMUN || !s) return e;
  const p = m[2] && ((CFG.schema.properties[m[1]].properties || {})[m[2]] || (CFG.secrets || []).filter((x) => x.cle === m[2]).map((x) => ({ 'x-fr': x.nom[0], 'x-en': x.nom[1] }))[0]);
  return L(s.nom) + (m[2] ? ' › ' + (p && p['x-mdp'] ? t('mdp') : libelle(p || {}, m[2])) : '') + m[3] + e.slice(m[0].length);
}
function telecharger(nom, donnees, type) {
  const a = el('a', { href: URL.createObjectURL(new Blob([donnees], { type })), download: nom });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}
function nouveau() {
  DOC = Object.assign({ format: CFG.format, version: 1 }, JSON.parse(JSON.stringify(CFG.depart || {})));
  if (COMMUN) DOC.system = { language: LANG };
  SECRETS = {}; PHRASE = ''; dessiner(); verifier();
}
function traduire() {
  document.documentElement.lang = LANG;
  document.querySelectorAll('[data-t]').forEach((x) => { x.textContent = t(x.dataset.t); });
  document.querySelectorAll('[data-ta]').forEach((x) => { x.setAttribute('aria-label', t(x.dataset.ta)); });
  $('t-setup').textContent = t('setup');
  $('aide-iso').textContent = LANG === 'en' ? 'ISO image: for the second CD drive of a virtual machine. File: for a USB key.' : 'Image ISO : pour le second lecteur CD d\'une machine virtuelle. Fichier : pour une clé USB.';
}
function theme(p) {
  const d = document.documentElement;
  d.dataset.pref = p;
  d.dataset.theme = p === 'auto' ? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light') : p;
  $('logo').src = CFG.logo[d.dataset.theme === 'dark' ? 1 : 0];
}

$('b-new').onclick = nouveau;
$('b-open').onclick = () => $('f-open').click();
$('f-open').addEventListener('change', async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  try {
    const r = appel({ op: 'lire', text: await f.text() });
    if (r.errors.some((x) => /^(format|version|document|YAML)/.test(x)) || !r.doc || typeof r.doc !== 'object') throw new Error(r.errors.join(' ; '));
    DOC = r.doc; SECRETS = {}; PHRASE = ''; dessiner(); verifier();
  } catch (x) { $('errs').replaceChildren(el('li', { text: f.name + ' : ' + x.message })); }
  e.target.value = '';
});
$('b-save').onclick = () => { if (verifier()) telecharger(NOM, DERNIER.text, 'application/yaml'); };
$('b-iso').onclick = () => {
  if (!verifier()) return;
  const fichiers = { [NOM]: DERNIER.text };
  if (DOC.secrets && JOINDRE && PHRASE) fichiers[CFG.fichier + '.pass'] = PHRASE + '\n';
  telecharger(CFG.fichier + '.iso', octets(appel({ op: 'iso', label: CFG.label + '-CFG', fichiers }).iso), 'application/x-iso9660-image');
};
$('lang').value = LANG;
$('lang').addEventListener('change', () => { LANG = $('lang').value; traduire(); dessiner(); verifier(); });
$('theme').value = document.documentElement.dataset.pref;
$('theme').addEventListener('change', () => { try { localStorage.setItem('setup.theme', $('theme').value); } catch (e) { /* choix non mémorisé */ } theme($('theme').value); });
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { if ($('theme').value === 'auto') theme('auto'); });
theme($('theme').value);
traduire();
if (Intl.supportedValuesOf) document.body.append(el('datalist', { id: 'fuseaux' }, ['UTC', ...Intl.supportedValuesOf('timeZone')].map((z) => el('option', { value: z }))));
charger().then(() => { nouveau(); document.body.dataset.pret = '1'; }).catch((e) => { $('form').replaceChildren(el('p', { class: 'note warn', text: t('echec') + e.message })); });
