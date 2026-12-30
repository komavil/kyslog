/* SPDX-License-Identifier: AGPL-3.0-or-later
   Exemple du menu de gauche du socle et de la page Accès & sécurité à onglets (acces-exemple.html) : noyau minimal
   d'une appli de la charte ($, esc, t, tn, api…) et API simulée en mémoire, puis les vrais écrans de socle/socle.js.
   Chargé AVANT socle/i18n.js et socle/socle.js. Données fictives (exemple.lan), rien n'est envoyé.
   Connexion OIDC simulée : ?fournisseur=keycloak|entra|pocketid|google|… (réglage enregistré de départ), « Tester la
   connexion » ouvre ?ecran=essai et rend un résultat fictif après deux attentes ; écrans hors page d'administration :
   ?ecran=connexion&oidc=1 (écran de connexion avec / sans OIDC), ?ecran=assistant (premier démarrage).
   Page Sécurité simulée (#/security?onglet=…) : ?securite=accord|vide (voir plus bas) ; onglet Coupure automatique :
   ?coupure=inactive|jamais|ok|hors_ligne|attente|retablie|coupee, ?role=operator (lecture seule).
   Menu d'aide : ?aide=serveur (clé « aide » de /api/v1/auth/methods simulée).
   Page Mises à jour simulée (#/updates) : ?maj=docker (service ksocle-maj actif, bouton « Mettre à jour »),
   ?maj=echec (idem, la nouvelle version n'est pas saine : retour arrière), ?maj=sans (Docker sans le service),
   ?maj=appliance, ?maj=kubernetes. État gardé dans sessionStorage (la page se recharge après une mise à jour). */
'use strict';
const _q = new URLSearchParams(location.search);
if (_q.get('lang')) document.documentElement.lang = _q.get('lang') === 'en' ? 'en' : 'fr';
let LANGUE = document.documentElement.lang === 'en' ? 'en' : 'fr';
const I18N = { fr: { 'cnx.tagline': 'Exemple', 'apropos.desc': 'Exemple de la charte commune.', 'jetons.retirer': 'Retirer {v}', 'ex.exploitation': 'Exploitation', 'ex.tableau': 'Tableau de bord', 'ex.ports_lead': 'Page Ports de l\'appli (flux réseau et schémas) : son entrée est dans le groupe Infrastructure, son adresse #/ports ne change pas.', 'ex.essai_fini': 'Test terminé, vous pouvez fermer cette fenêtre.', 'ex.simule': 'Exemple : action simulée non prévue.' },
  en: { 'cnx.tagline': 'Example', 'apropos.desc': 'Example of the common style guide.', 'jetons.retirer': 'Remove {v}', 'ex.exploitation': 'Operations', 'ex.tableau': 'Dashboard', 'ex.ports_lead': 'The application Ports page (network flows and diagrams): its entry is in the Infrastructure group, its #/ports address does not change.', 'ex.essai_fini': 'Test finished, you can close this window.', 'ex.simule': 'Example: simulated action not available.' } };
function t(cle, p) {
  let s = I18N[LANGUE][cle];
  if (s === undefined) s = I18N.en[cle] !== undefined ? I18N.en[cle] : cle;
  return p ? s.replace(/\{(\w+)\}/g, (m, k) => (p[k] !== undefined ? p[k] : m)) : s;
}
function tn(cle, n, p) { return t(`${cle}.${(LANGUE === 'fr' ? Math.abs(n) < 2 : n === 1) ? '1' : 'n'}`, p); }
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
function esc(v) { return String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
const nf = n => (n === null || n === undefined || Number.isNaN(Number(n)) ? '—' : new Intl.NumberFormat(LANGUE === 'fr' ? 'fr-FR' : 'en-GB').format(n));
const octets = n => `${nf(Math.round(n / 1048576))} Mio`;
const fmtDateHeure = iso => new Date(iso).toLocaleString(LANGUE === 'fr' ? 'fr-FR' : 'en-GB', { dateStyle: 'short', timeStyle: 'short' });
function relatif(iso) {
  const ecart = Math.round((Date.now() - new Date(iso).getTime()) / 60000), m = Math.abs(ecart);
  const d = m < 60 ? `${m} min` : m < 2880 ? `${Math.round(m / 60)} h` : LANGUE === 'fr' ? `${Math.round(m / 1440)} j` : `${Math.round(m / 1440)} days`;
  if (ecart < 0) return LANGUE === 'fr' ? `dans ${d}` : `in ${d}`;
  return LANGUE === 'fr' ? `il y a ${d}` : `${d} ago`;
}
const estAnnulation = e => e && e.name === 'AbortError';
const htmlChargement = (txt = t('commun.chargement')) => `<div class="chargement"><span class="roue"></span>${esc(txt)}</div>`;
const htmlErreur = e => `<div class="bandeau-erreur" role="alert">${esc(e && e.message)}</div>`;
function toast(msg, erreur = false) {
  const el = document.createElement('div');
  el.className = 'toast' + (erreur ? ' erreur' : '');
  el.setAttribute('role', 'status');
  el.textContent = msg;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 3500);
}
function copier(texte) { if (navigator.clipboard) navigator.clipboard.writeText(texte).catch(() => {}); toast(t('commun.copier')); }
function champJetons(o) {
  const valeurs = [...(o.valeurs || [])];
  const boite = document.createElement('div');
  boite.className = 'jetons';
  const saisie = document.createElement('input');
  saisie.type = 'text'; saisie.setAttribute('aria-label', o.titre || '');
  if (o.id) saisie.id = o.id;
  boite.appendChild(saisie);
  function dessiner() {
    $$('.jeton', boite).forEach(j => j.remove());
    valeurs.forEach((v, i) => {
      const j = document.createElement('span'); j.className = 'jeton';
      const l = document.createElement('span'); l.textContent = v;
      const x = document.createElement('button'); x.type = 'button'; x.textContent = '×'; x.title = t('jetons.retirer', { v });
      x.addEventListener('click', () => { valeurs.splice(i, 1); dessiner(); if (o.surChangement) o.surChangement(); });
      j.append(l, x); boite.insertBefore(j, saisie);
    });
  }
  saisie.addEventListener('keydown', e => {
    if (e.key === 'Enter' && saisie.value.trim()) { e.preventDefault(); valeurs.push(saisie.value.trim()); saisie.value = ''; dessiner(); if (o.surChangement) o.surChangement(); }
  });
  dessiner();
  return { el: boite, valeurs: () => [...valeurs] };
}
const NIVEAUX = { reader: 1, operator: 2, admin: 3 };
let MOI = { utilisateur: 'admin', role: ['admin', 'operator'].includes(_q.get('role')) ? _q.get('role') : 'admin', methode: 'local' };
const aLeRole = r => (NIVEAUX[MOI.role] || 0) >= (NIVEAUX[r] || 9);
window.SOCLE = { appli: 'exemple', marque: grand => `<span class="marque${grand ? ' marque-lg' : ''}"><span class="logo">APP</span><span class="product">exemple</span></span>`, accueil: '#/access' };

/* ------------------------------------------------------------------ API simulée */
const _maintenant = Date.now() / 1000;
const _fonctions = _q.get('fonctions') ? _q.get('fonctions').split(',') : ['comptes', 'totp', 'oidc', 'ad', 'jetons', 'sessions'];
/* mêmes préréglages que ksocle/admin/oidc.py (FOURNISSEURS) */
const _FOURNISSEURS = [
  { id: 'keycloak', nom: 'Keycloak', emetteur: 'https://{hôte}/realms/{realm}', portees: 'openid profile email', claim_groupes: 'groups', claim_utilisateur: 'preferred_username', type_client: 'confidentiel', end_session: true },
  { id: 'entra', nom: 'Microsoft Entra ID', emetteur: 'https://login.microsoftonline.com/{tenant-id}/v2.0', portees: 'openid profile email', claim_groupes: 'groups, roles', claim_utilisateur: 'preferred_username', type_client: 'confidentiel', end_session: true },
  { id: 'authentik', nom: 'authentik', emetteur: 'https://{hôte}/application/o/{slug}/', portees: 'openid profile email', claim_groupes: 'groups', claim_utilisateur: 'preferred_username', type_client: 'confidentiel', end_session: true },
  { id: 'authelia', nom: 'Authelia', emetteur: 'https://{hôte}', portees: 'openid profile email groups', claim_groupes: 'groups', claim_utilisateur: 'preferred_username', type_client: 'confidentiel', end_session: false },
  { id: 'pocketid', nom: 'Pocket ID', emetteur: 'https://{hôte}', portees: 'openid profile email groups', claim_groupes: 'groups', claim_utilisateur: 'preferred_username', type_client: 'confidentiel', end_session: true },
  { id: 'zitadel', nom: 'Zitadel', emetteur: 'https://{instance}.zitadel.cloud', portees: 'openid profile email urn:zitadel:iam:org:projects:roles', claim_groupes: 'urn:zitadel:iam:org:project:roles', claim_utilisateur: 'preferred_username', type_client: 'confidentiel', end_session: true },
  { id: 'okta', nom: 'Okta', emetteur: 'https://{org}.okta.com/oauth2/default', portees: 'openid profile email groups', claim_groupes: 'groups', claim_utilisateur: 'preferred_username', type_client: 'confidentiel', end_session: true },
  { id: 'google', nom: 'Google', emetteur: 'https://accounts.google.com', portees: 'openid profile email', claim_groupes: 'email, hd', claim_utilisateur: 'email', type_client: 'confidentiel', end_session: false },
  { id: 'dex', nom: 'Dex', emetteur: 'https://{hôte}/dex', portees: 'openid profile email groups', claim_groupes: 'groups', claim_utilisateur: 'preferred_username', type_client: 'confidentiel', end_session: false },
  { id: 'autre', nom: 'OIDC', emetteur: '', portees: 'openid profile email', claim_groupes: 'groups', claim_utilisateur: 'preferred_username', type_client: 'confidentiel', end_session: true },
];
/* réglages enregistrés fictifs, un par fournisseur montré (?fournisseur=…) */
const _GUID_ADMINS = '6f1c2a4e-1111-4b2c-9d3e-0a1b2c3d4e5f', _GUID_EXPLOIT = '7a2d3b5f-2222-4c3d-8e4f-1b2c3d4e5f60';
const _OIDC_EX = {
  keycloak: { emetteur: 'https://idp.exemple.lan/realms/exemple', groupes_admin: ['/dl-exemple-admins'], groupes_operateur: ['/dl-exemple-operateurs'], libelles: {} },
  entra: { emetteur: 'https://login.microsoftonline.com/0c9e8d7f-0000-4a1b-8c2d-3e4f5a6b7c8d/v2.0', claim_groupes: 'groups, roles', groupes_admin: [_GUID_ADMINS], groupes_operateur: [], libelles: { [_GUID_ADMINS]: 'Admins appli exemple' }, nom_affiche: 'Compte Microsoft de l\'entreprise' },
  pocketid: { emetteur: 'https://id.exemple.lan', portees: 'openid profile email groups', type_client: 'public', secret_defini: false, groupes_admin: ['exemple-admins'], groupes_operateur: [], libelles: {} },
  google: { emetteur: 'https://accounts.google.com', claim_groupes: 'email, hd', claim_utilisateur: 'email', groupes_admin: ['admin@exemple.lan'], groupes_operateur: ['exemple.lan'], libelles: { 'exemple.lan': 'Tout le domaine Workspace' } },
};
const _fourn = _FOURNISSEURS.some(p => p.id === _q.get('fournisseur')) ? _q.get('fournisseur') : 'keycloak';
const _preset = _FOURNISSEURS.find(p => p.id === _fourn);
const _etat = {
  fonctions: ['comptes', 'totp', 'oidc', 'ad', 'jetons', 'sessions'].filter(f => _fonctions.includes(f) || f === 'comptes' || f === 'sessions'),
  methodes: { local: true, oidc: true, ad: false, passerelle: false },
  oidc: Object.assign({ actif: true, fournisseur: _fourn, nom_affiche: '', emetteur: _preset.emetteur, client_id: 'exemple', type_client: _preset.type_client, auth_client: 'auto', portees: _preset.portees,
    claim_groupes: _preset.claim_groupes, claim_utilisateur: _preset.claim_utilisateur, url_publique: 'https://exemple.exemple.lan', ca_pem: '', groupes_admin: [], groupes_operateur: [], groupes_lecture: [], libelles: {}, secret_defini: true },
  _OIDC_EX[_fourn] || {}),
  oidc_fournisseurs: _FOURNISSEURS,
  ad: { actif: false, serveurs: [], starttls: false, verifier_tls: true, ca_pem: '', base_dn: '', compte_liaison: '', attribut_utilisateur: 'sAMAccountName', groupes_admin: [], groupes_operateur: [], groupes_lecture: [], mot_de_passe_defini: false },
  locaux: [
    { utilisateur: 'admin', role: 'admin', totp: true, totp_etat: 'on', cree: _maintenant - 864000, derniere_connexion: _maintenant - 300, origine: 'setup' },
    { utilisateur: 'exploitation', role: 'operator', totp: false, totp_etat: 'pending', cree: _maintenant - 400000, derniere_connexion: _maintenant - 7200, origine: 'web' },
    { utilisateur: 'lecture', role: 'reader', totp: false, totp_etat: 'off', cree: _maintenant - 300000, derniere_connexion: null, origine: 'web' },
  ],
  jetons: [
    { id: 'j1a2b3', nom: 'supervision', role: 'reader', cree: _maintenant - 600000, cree_par: 'admin', expire: _maintenant + 5000000, dernier: _maintenant - 120 },
    { id: 'j4c5d6', nom: 'sauvegarde', role: 'operator', cree: _maintenant - 500000, cree_par: 'admin', expire: null, dernier: null },
  ],
  passerelle: false,
  regles: { inactivite: 28800, duree_max: 86400, mdp_min: 12, mdp_max: 1024, hachage: 'scrypt (N=2^15, r=8, p=1)', essais_max: 5, essais_fenetre: 300, identifiant: '^[a-z][a-z0-9_-]{2,31}$' },
  essai: null,
};
if (_q.get('ecran') === 'assistant') Object.assign(_etat.oidc, { actif: false, fournisseur: 'autre', emetteur: '', groupes_admin: [], groupes_operateur: [], libelles: {}, secret_defini: false, url_publique: '' });
function _refus(fr, en, status = 422) { const e = new Error(LANGUE === 'fr' ? fr : en); e.status = status; return e; }
/* PUT /api/v1/access/oidc simulé : mêmes refus principaux que acces.poser_oidc */
function _poserOidc(b) {
  const o = Object.assign({}, _etat.oidc);
  ['fournisseur', 'nom_affiche', 'emetteur', 'client_id', 'type_client', 'auth_client', 'portees', 'claim_groupes', 'claim_utilisateur', 'url_publique', 'ca_pem', 'actif'].forEach(k => { if (k in b) o[k] = b[k]; });
  if (/[{}]/.test(o.emetteur)) throw _refus('Remplacez les parties {…} du modèle d\'émetteur.', 'Replace the {…} parts of the issuer template.');
  if (o.emetteur && !/^https?:\/\/[^\s/]+/.test(o.emetteur)) throw _refus('emetteur : URL http(s) attendue.', 'emetteur: http(s) URL expected.');
  if (!o.portees.split(' ').includes('openid')) throw _refus('Les portées doivent contenir openid.', 'Scopes must contain openid.');
  const libelles = {};
  ['groupes_admin', 'groupes_operateur', 'groupes_lecture'].forEach(k => {
    if (!(k in b)) return;
    o[k] = b[k].map(g => { if (typeof g === 'object') { if (g.libelle) libelles[g.id] = g.libelle; return g.id; } return g; });
  });
  if (['groupes_admin', 'groupes_operateur', 'groupes_lecture'].some(k => k in b)) o.libelles = libelles;
  if (o.actif && (!o.emetteur || !o.client_id)) throw _refus('Émetteur et identifiant du client requis pour activer.', 'Issuer and client ID required to enable.');
  if ('secret' in b) o.secret_defini = !!b.secret;
  _etat.oidc = o;
  _etat.methodes.oidc = !!(o.actif && o.emetteur);
}
const _decouverte = () => { const o = _etat.oidc; const p = _FOURNISSEURS.find(x => x.id === o.fournisseur) || {};
  return { ok: true, emetteur: o.emetteur, autorisation: o.emetteur.replace(/\/$/, '') + (o.fournisseur === 'keycloak' ? '/protocol/openid-connect/auth' : '/authorize'), fin_session: p.end_session !== false, pkce: true, algorithmes: ['RS256', 'ES256'],
    auth_client: o.type_client === 'public' ? 'none' : 'client_secret_basic', type_client: o.type_client, secret_defini: o.secret_defini }; };
/* résultat fictif d'un aller-retour, selon le fournisseur enregistré */
function _resultatEssai() {
  const o = _etat.oidc, maint = Math.round(Date.now() / 1000);
  const base = { ok: true, emetteur: o.emetteur, claim_utilisateur: o.claim_utilisateur, avertissements: [] };
  const commun = { iss: o.emetteur, aud: o.client_id, exp: maint + 300, iat: maint, nonce: '•••', sid: '•••', at_hash: '•••' };
  if (o.fournisseur === 'entra') {
    const g = [_GUID_EXPLOIT, '9b3e4c6a-3333-4d4e-9f50-2c3d4e5f6071', 'Exemple.Lecture'];
    return Object.assign(base, { utilisateur: 'alice@exemple.lan', groupes: g, claims_groupes: ['groups', 'roles'], role: null, avertissements: ['aucun_role'],
      claims: Object.assign({ sub: 'Qm9uam91ciBleGVtcGxl', oid: '3c4d5e6f-4444-4e5f-a061-3d4e5f607182', tid: '0c9e8d7f-0000-4a1b-8c2d-3e4f5a6b7c8d', preferred_username: 'alice@exemple.lan', name: 'Alice Exemple', groups: g.slice(0, 2), roles: ['Exemple.Lecture'], ver: '2.0' }, commun) });
  }
  if (o.fournisseur === 'google') {
    return Object.assign(base, { utilisateur: 'alice@exemple.lan', groupes: ['alice@exemple.lan', 'exemple.lan'], claims_groupes: ['email', 'hd'], role: 'operator',
      claims: Object.assign({ sub: '104857600000000000001', email: 'alice@exemple.lan', email_verified: true, hd: 'exemple.lan', name: 'Alice Exemple' }, commun) });
  }
  const g = o.fournisseur === 'keycloak' ? ['/dl-exemple-admins', '/equipe-reseau', '/tous'] : ['exemple-admins', 'equipe-reseau'];
  return Object.assign(base, { utilisateur: 'alice', groupes: g, claims_groupes: ['groups'], role: 'admin',
    claims: Object.assign({ sub: 'f3a1c2d4-5555-4f60-b172-4e5f60718293', preferred_username: 'alice', email: 'alice@exemple.lan', email_verified: true, name: 'Alice Exemple', groups: g }, commun) });
}
const _copie = () => JSON.parse(JSON.stringify(Object.assign({}, _etat, { essai: undefined, jetons: _etat.fonctions.includes('jetons') ? _etat.jetons : [] })));
function _essaiDebut() { _etat.essai = { tours: 0 }; return { url: new URL(`acces-exemple.html?ecran=essai&lang=${LANGUE}`, location.href).href }; }
function _essaiLire() {
  const e = _etat.essai;
  if (!e) throw _refus('Aucun test en cours.', 'No test in progress.', 404);
  if (++e.tours < 3) return { attente: true };
  _etat.essai = null;
  return _resultatEssai();
}

/* ------------------------------------------------------------------ coupure automatique simulée (#/security?onglet=coupure)
   ?coupure=inactive (défaut : désactivée, serveur d'envoi pas réglé) | jamais (activée, jamais contrôlée) | ok |
   hors_ligne (base injoignable depuis 26 h) | attente (CVE détectée, coupure prévue dans 18 min, bandeau global) |
   retablie (remise en service depuis la console il y a 1 h) | coupee (l'API répond 503 securite.coupure) ;
   ?smtp=1 : serveur d'envoi réglé même désactivée ; ?protection=applicative (pas de pare-feu) ; ?role=operator : lecture seule. Noms fictifs : CVE-2099-…, admin1@exemple.test. Rien n'est envoyé. */
const _cpMode = ['inactive', 'jamais', 'ok', 'hors_ligne', 'attente', 'retablie', 'coupee'].includes(_q.get('coupure')) ? _q.get('coupure') : 'inactive';
const _cpModules = ['PyJWT', 'httpx', 'h11', 'ldap3', 'qrcode'];
const _cpVersions = [{ nom: 'PyJWT', version: '2.8.0' }, { nom: 'httpx', version: '0.27.2' }, { nom: 'h11', version: '0.14.0' }, { nom: 'qrcode', version: '7.4.2' }];
const _cpDecl = [
  { id: 'CVE-2099-0001', module: 'PyJWT', version: '2.8.0', severite: 'critique', score: 9.1, corrigee: '2.10.0', lien: 'https://osv.dev/vulnerability/CVE-2099-0001' },
  { id: 'CVE-2099-0002', module: 'h11', version: '0.14.0', severite: 'haute', score: 7.5, corrigee: '', lien: 'https://osv.dev/vulnerability/CVE-2099-0002' },
];
const _cp = (() => {
  const m = _maintenant, actif = _cpMode !== 'inactive';
  const c = {
    reglages: actif ? { actif: true, emails: ['admin1@exemple.test', 'admin2@exemple.test'], seuil: 'haute', active_par: 'admin', active_le: m - 3 * 86400 }
      : { actif: false, emails: [], seuil: 'haute', active_par: null, active_le: null },
    smtp: actif || _q.get('smtp') === '1', etat: { etat: 'en_service', declencheurs: [] }, confirmation_s: 1800, periode_s: 21600, confirmation_le: null,
    surveillance: { etat: actif ? 'ok' : 'inactive', ok: m - 7200, essai: m - 7200, erreur: null, modules: _cpVersions, absents: ['ldap3'], trouvees: 3, prochain: actif ? m + 4 * 3600 : null },
    modules_surveilles: _cpModules, en_cours: false, coupure: { ports: [443], garder: [], unites: [], protection: _q.get('protection') === 'applicative' ? 'applicative' : 'reseau' }, _tours: 0, _manuel: 0, _essai: 0,
  };
  if (!actif) Object.assign(c.surveillance, { ok: null, essai: null, trouvees: null });
  if (_cpMode === 'jamais') Object.assign(c.surveillance, { etat: 'jamais', ok: null, essai: null, trouvees: null, prochain: m + 600, absents: [] });
  if (_cpMode === 'hors_ligne') Object.assign(c.surveillance, { etat: 'hors_ligne', ok: m - 26 * 3600, essai: m - 20 * 60, prochain: m + 40 * 60,
    erreur: { cle: 'securite.injoignable', params: { url: 'https://api.osv.dev', e: 'ConnectTimeout' } } });
  if (_cpMode === 'attente') {
    const depuis = m - 12 * 60;
    c.etat = { etat: 'en_attente', declencheurs: _cpDecl, depuis };
    c.confirmation_le = depuis + 1800;
    Object.assign(c.surveillance, { ok: depuis, essai: depuis, prochain: depuis + 1805, trouvees: 5 });
  }
  if (_cpMode === 'retablie') {
    c.etat = { etat: 'en_service', declencheurs: [], coupee_le: m - 5 * 3600, email: { envoye: true, a: 2, ts: m - 5 * 3600 },
      retablie: { par: 'console (admin)', ts: m - 3600, ids: ['CVE-2099-0001'] } };
    Object.assign(c.surveillance, { ok: m - 3000, essai: m - 3000, prochain: m + 5 * 3600 });
  }
  return c;
})();
/* compte non admin : version réduite comme l'API (adresses masquées, ni auteur, ni déclencheurs, ni modules) */
const _cpMasque = a => String(a).replace(/^(.)[^@]*@/, '$1***@');
const _cpCopie = () => {
  const c = JSON.parse(JSON.stringify(_cp)); delete c._tours; delete c._manuel; delete c._essai;
  if (MOI.role !== 'admin') {
    c.reglages.emails = c.reglages.emails.map(_cpMasque); c.reglages.active_par = null;
    c.etat = { etat: c.etat.etat, coupee_le: c.etat.coupee_le };
    const s = c.surveillance; c.surveillance = { etat: s.etat, ok: s.ok, essai: s.essai, prochain: s.prochain };
  }
  return c;
};
function _cpErreur(fr, en, status, cle) { const e = _refus(fr, en, status); e.cle = cle; return e; }
function _cpLire() {
  if (_cp.en_cours && ++_cp._tours >= 2) {
    const m = Date.now() / 1000, s = _cp.surveillance;
    _cp.en_cours = false;
    s.essai = m;
    if (s.etat !== 'hors_ligne') Object.assign(s, { etat: 'ok', ok: m, erreur: null, trouvees: s.trouvees === null ? 3 : s.trouvees, absents: ['ldap3'] });
    s.prochain = _cp.etat.etat === 'en_attente' ? _cp.confirmation_le + 5 : m + _cp.periode_s;
  }
  return _cpCopie();
}
function _cpPoser(b) {
  const c = _cp.reglages, r = MOI.methode === 'local' && !b.confirmation;
  if (_cp.etat.etat === 'en_attente') throw _cpErreur('Réglages figés pendant une coupure en attente.', 'Settings locked while a shut-off is pending.', 409, 'coupure.verrou');
  if (r) throw _cpErreur('Confirmer avec le mot de passe ou le code TOTP.', 'Confirm with your password or TOTP code.', 401, 'auth.reauth');
  const em = Array.isArray(b.emails) ? b.emails : c.emails;
  if (em.length > 2) throw _cpErreur('Coupure automatique : deux adresses e-mail différentes (deux administrateurs).', 'Automatic shut-off: two different e-mail addresses (two administrators).', 422, 'coupure.emails');
  const actif = typeof b.actif === 'boolean' ? b.actif : c.actif;
  if (actif && (em.length !== 2 || em[0].toLowerCase() === em[1].toLowerCase())) throw _cpErreur('Coupure automatique : deux adresses e-mail différentes (deux administrateurs).', 'Automatic shut-off: two different e-mail addresses (two administrators).', 422, 'coupure.emails');
  if (actif && !_cp.smtp) throw _cpErreur('Coupure automatique : régler d\'abord le serveur d\'envoi dans Alertes.', 'Automatic shut-off: set up the mail server in Alerts first.', 422, 'coupure.smtp');
  const allume = actif && !c.actif;
  Object.assign(c, { emails: em, seuil: ['haute', 'critique'].includes(b.seuil) ? b.seuil : c.seuil, actif });
  if (allume) { c.active_par = MOI.utilisateur; c.active_le = Date.now() / 1000; _cp.surveillance.etat = 'jamais'; _cp.en_cours = true; _cp._tours = 0; }
  if (!actif) { c.active_par = c.active_le = null; _cp.surveillance.etat = 'inactive'; _cp.surveillance.prochain = null; }
  return _cpCopie();
}
function _cpApi(chemin, m, b) {
  if (!chemin.startsWith('/api/v1/security/cutoff')) return undefined;
  if (_cpMode === 'coupee') throw _cpErreur('Interface d\'administration coupée : remise en service depuis la console.', 'Administration interface shut off: turn it back on from the console.', 503, 'securite.coupure');
  if (chemin === '/api/v1/security/cutoff' && m === 'GET') return _cpLire();
  if (chemin === '/api/v1/security/cutoff' && m === 'PUT') return _cpPoser(b || {});
  if (chemin === '/api/v1/security/cutoff/check' && m === 'POST') {
    const reste = 300 - (Date.now() / 1000 - _cp._manuel);
    if (_cp._manuel && reste > 0) throw _cpErreur(`Contrôle manuel déjà lancé il y a peu : réessayer dans ${Math.ceil(reste)} s.`, `Manual check started recently: try again in ${Math.ceil(reste)} s.`, 429, 'securite.trop_tot');
    _cp._manuel = Date.now() / 1000;
    if (_cp.reglages.actif) { _cp.en_cours = true; _cp._tours = 0; }
    return _cpCopie();
  }
  if (chemin === '/api/v1/security/cutoff/test-email' && m === 'POST') {
    if (_cp.reglages.emails.length !== 2) throw _cpErreur('Coupure automatique : deux adresses e-mail différentes (deux administrateurs).', 'Automatic shut-off: two different e-mail addresses (two administrators).', 422, 'coupure.emails');
    if (Date.now() / 1000 - _cp._essai < 60) throw _cpErreur('E-mail d\'essai déjà envoyé il y a peu : réessayer dans une minute.', 'Test e-mail sent recently: try again in a minute.', 429, 'securite.trop_tot');
    _cp._essai = Date.now() / 1000;
    return { ok: true, destinataires: _cp.reglages.emails.slice() };
  }
  return undefined;
}
/* ------------------------------------------------------------------ page Sécurité simulée (#/security)
   Données fictives (identifiants CVE-2026-9xxxx et GHSA-ex…, inventés) ; rien n'est envoyé, aucune base n'est lue.
   ?securite=accord : accord pour l'accès réseau donné, bases en ligne ; ?securite=vide : jamais vérifié, aucune base ;
   ?securite=sans_base : contrôle fait sans aucune base (rien comparé) ;
   sinon (défaut) : accord désactivé, bases importées à la main. « Vérifier maintenant » : en_cours pendant deux
   relectures (≈ 4 s), puis nouveau résultat. */
const _secMode = ['accord', 'vide', 'sans_base'].includes(_q.get('securite')) ? _q.get('securite') : 'hors_ligne';
const _secDefauts = { debian_url: 'https://security-tracker.debian.org/tracker/data/json', osv_url: 'https://api.osv.dev' };
function _secConstats() {
  const L = 'https://security-tracker.debian.org/tracker/';
  const deb = (id, paquet, binaires, version, corrigee, severite, statut, titre, detail = []) => ({ id, alias: [], origine: 'debian', ecosysteme: 'debian', paquet, binaires, version, corrigee, severite, score: null, statut, detail, titre, lien: L + id, vex: null });
  const osv = (id, alias, eco, paquet, version, corrigee, severite, score, titre, vex = null) => ({ id, alias, origine: 'osv', ecosysteme: eco, paquet, binaires: [], version, corrigee, severite, score, statut: vex ? 'non_concerne' : corrigee ? 'correctif_publie' : 'sans_correctif', detail: [], titre, lien: 'https://osv.dev/vulnerability/' + id, vex });
  const l = [
    osv('GHSA-ex7c-2m4q-9w3r', ['CVE-2026-90011'], 'PyPI', 'h11', '0.14.0', '0.16.0', 'critique', 9.1, 'Example: incorrect parsing of chunked HTTP requests allows request smuggling.'),
    deb('CVE-2026-90002', 'openssl', ['libssl3t64', 'openssl'], '3.5.1-1', '3.5.1-1+deb13u1', 'haute', 'correctif_publie', 'Example: out-of-bounds read when verifying some X.509 certificates.'),
    osv('GHSA-ex3f-8k2v-p6hd', ['CVE-2026-90014'], 'crates.io', 'rustls-webpki', '0.103.1', '0.103.4', 'haute', 7.5, 'Example: expensive verification loop on a crafted certificate chain.'),
    deb('CVE-2026-90003', 'glibc', ['libc6', 'libc-bin'], '2.41-12', '', 'haute', 'sans_correctif', 'Example: buffer overflow in a rarely used character set conversion function.'),
    osv('GHSA-ex9a-4d7j-x2c8', ['CVE-2026-90015'], 'npm', 'vite', '6.2.0', '', 'moyenne', 5.3, 'Example: files outside the root served by the development server.'),
    deb('CVE-2026-90004', 'curl', ['curl', 'libcurl4t64'], '8.14.1-2', '', 'moyenne', 'sans_correctif', 'Example: connection reused with different credentials.', [{ cle: 'nodsa', texte: 'Minor issue', raison: 'postponed' }]),
    osv('GHSA-ex2b-6h9r-m4tz', ['CVE-2026-90016'], 'PyPI', 'jinja2', '3.1.5', '3.1.7', 'moyenne', 5.4, 'Example: sandbox escape through a user-supplied template.'),
    deb('CVE-2026-90005', 'systemd', ['systemd', 'libsystemd0', 'udev', 'libudev1', 'systemd-boot', 'systemd-sysv', 'systemd-timesyncd', 'libpam-systemd'], '257.7-1', '', 'basse', 'sans_correctif', 'Example: local information leak in a debug log.', [{ cle: 'sans_importance' }]),
    osv('GHSA-ex5k-1p8n-q7vb', ['CVE-2026-90017'], 'PyPI', 'cryptography', '44.0.1', '44.0.3', 'haute', 7.4, 'Example: opening a malformed PKCS#12 file may cause a crash.',
      { etat: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', detail: 'PKCS#12 files are never opened.' }),
    deb('CVE-2026-90006', 'expat', ['libexpat1'], '2.7.1-2', '', 'critique', 'non_concerne', 'Example: unbounded recursion on a nested XML document.'),
  ];
  l[l.length - 1].vex = { etat: 'not_affected', justification: 'code_not_reachable', detail: 'No external XML is parsed.' };
  const paquets = ['binutils', 'linux', 'perl', 'python3.13', 'sqlite3', 'tar', 'zlib', 'gnutls28', 'krb5', 'libxml2', 'nghttp2', 'pam', 'shadow', 'util-linux', 'xz-utils', 'ncurses', 'gnupg2', 'e2fsprogs'];
  for (let i = 0; i < 230; i++) {
    const p = paquets[i % paquets.length];
    l.push(deb(`CVE-2026-9${String(1000 + i).padStart(4, '0')}`, p, [p === 'linux' ? 'linux-image-amd64' : p.startsWith('lib') ? p : 'lib' + p], '1.' + (i % 9) + '-' + (1 + i % 3), '', 'inconnue', 'sans_correctif',
      i % 2 ? 'Example: vulnerability not yet rated by the Debian security team.' : '', i % 7 === 0 ? [{ cle: 'fin_de_support' }] : i % 5 === 0 ? [{ cle: 'nodsa', texte: '', raison: 'ignored' }] : []));
  }
  const rang = { critique: 4, haute: 3, moyenne: 2, basse: 1, inconnue: 0 }, ost = { correctif_publie: 0, sans_correctif: 1, non_concerne: 2 };
  return l.sort((a, b) => (a.statut === 'non_concerne') - (b.statut === 'non_concerne') || rang[b.severite] - rang[a.severite] || ost[a.statut] - ost[b.statut] || (b.score || 0) - (a.score || 0) || a.id.localeCompare(b.id));
}
function _secResultat(declencheur, ts) {
  const vide = _secMode === 'sans_base', c = vide ? [] : _secConstats();
  const r = { critique: 0, haute: 0, moyenne: 0, basse: 0, inconnue: 0, correctif_publie: 0, sans_correctif: 0, non_concerne: 0, total: c.length };
  c.forEach(x => { r[x.statut]++; if (x.statut !== 'non_concerne') r[x.severite]++; });
  r.a_traiter = r.total - r.non_concerne;
  return { verifie: ts, declencheur, release: 'trixie', en_ligne: _sec.reglages.actif, inventaire: { debian: 412, python: 38, autres: 126, total: 576 },
    sbom: { fourni: true, erreur: null, release: 'trixie', non_identifies: 0, composants: 164 }, vex: { fourni: true, declarations: 2 }, couverture: { total: 576, compares: vide ? 0 : 576, complete: !vide },
    erreurs: vide ? [{ source: 'debian', cle: 'securite.base_absente', detail: LANGUE === 'fr' ? 'Base Debian absente.' : 'Debian database missing.' }] : [], resume: r, constats: c };
}
const _sec = {
  reglages: { actif: _secMode === 'accord', consenti_par: _secMode === 'accord' ? 'admin' : null, consenti_le: _secMode === 'accord' ? _maintenant - 3 * 86400 : null,
    debian_url: _secDefauts.debian_url, osv_url: _secDefauts.osv_url, syslog: { actif: false, serveur: '', port: 514 } },
  defauts: _secDefauts, en_cours: false, _tours: 0,
  bases: ['vide', 'sans_base'].includes(_secMode) ? { debian: null, osv: null, osv_import: null }
    : _secMode === 'accord' ? { debian: { type: 'debian', mode: 'en_ligne', date: _maintenant - 5400, publiee: 'Sat, 26 Dec 2026 18:12:04 GMT', url: _secDefauts.debian_url }, osv: { type: 'osv', mode: 'en_ligne', date: _maintenant - 5400, url: _secDefauts.osv_url }, osv_import: null }
    : { debian: { type: 'debian', mode: 'importee', date: _maintenant - 2 * 86400, fichier: 'debian-security-tracker.json.gz', paquets: 41873, releases: ['bookworm', 'trixie', 'forky', 'sid'] },
      osv: { type: 'osv', mode: 'importee', date: _maintenant - 2 * 86400, fichier: 'PyPI-all.zip', fiches: 214 }, osv_import: { type: 'osv', mode: 'importee', date: _maintenant - 2 * 86400, fichier: 'PyPI-all.zip', fiches: 214, ajoutees: 214 } },
  resultat: null,
  maj: { maj_disponible: true, derniere: '1.1.0', active: true },
  socle: { version: '0.0.1', publiee: '0.0.3', verifie: _maintenant - 7200, etat: 'en_retard', retard: 2 },
  durcissement: [
    { id: 'immuable', etat: 'ok', source: 'appli', detail_fr: 'Image du système vérifiée au démarrage (empreinte signée).', detail_en: 'System image verified at boot (signed digest).' },
    { id: 'verity', etat: 'ok', source: 'socle', code: 'actif' },
    { id: 'secureboot', etat: 'non_fourni', source: null },
    { id: 'tls', etat: 'ok', source: 'socle', code: 'https' },
    { id: 'ports', etat: 'ok', source: 'socle', code: 'ports', ports: [{ proto: 'tcp', port: 22, portee: 'toutes' }, { proto: 'tcp', port: 443, portee: 'toutes' }, { proto: 'udp', port: 514, portee: 'autre' }, { proto: 'tcp', port: 8080, portee: 'local' }, { proto: 'udp', port: 323, portee: 'local' }] },
    { id: 'journal_signe', etat: 'attention', source: 'appli', titre_fr: 'Journal d\'audit chaîné', titre_en: 'Chained audit log', detail_fr: 'Copie distante du journal non configurée.', detail_en: 'Remote copy of the log not configured.' },
  ],
};
if (_secMode !== 'vide') _sec.resultat = _secResultat(_secMode === 'accord' ? 'planifie' : 'import', _maintenant - 5400);
const _secCopie = () => { const c = JSON.parse(JSON.stringify(_sec)); delete c._tours; return c; };
function _secLire() {
  if (_sec.en_cours && ++_sec._tours >= 2) {
    _sec.en_cours = false;
    _sec.resultat = _secResultat(_sec._declencheur || 'manuel', Date.now() / 1000);
  }
  return _secCopie();
}
function _secPoser(b) {
  const c = _sec.reglages;
  if ('actif' in b) {
    if (b.actif && !c.actif) { c.consenti_par = MOI.utilisateur; c.consenti_le = Date.now() / 1000; }
    if (!b.actif) c.consenti_par = c.consenti_le = null;
    c.actif = !!b.actif;
  }
  ['debian_url', 'osv_url'].forEach(k => {
    if (!(k in b)) return;
    if (!b[k]) { c[k] = _secDefauts[k]; return; }
    if (!/^https:\/\/[^\s/]+/.test(b[k])) throw _refus(`${k} : adresse https attendue.`, `${k}: https address expected.`);
    c[k] = b[k];
  });
  if (b.syslog) {
    const s = Object.assign({}, c.syslog, b.syslog);
    if (s.actif && !s.serveur) throw _refus('Serveur syslog requis pour activer l\'envoi.', 'Syslog server required to enable sending.');
    c.syslog = s;
  }
}
function _secLancer(declencheur) { if (_sec.en_cours) return false; _sec.en_cours = true; _sec._tours = 0; _sec._declencheur = declencheur; return true; }
/* POST /api/v1/security/import (corps brut, envoyé par envoyerKbak via fetch) : simulé sans réseau */
if (typeof ErreurApi === 'undefined') {
  window.ErreurApi = class ErreurApi extends Error { constructor(message, status, cle, donnees) { super(message); this.status = status; this.cle = cle; this.donnees = donnees; } };
}
const _fetch = window.fetch.bind(window);
window.fetch = async (url, o = {}) => {
  if (String(url) !== '/api/v1/security/import') return _fetch(url, o);
  await new Promise(r => setTimeout(r, 300));
  const nom = decodeURIComponent((o.headers || {})['X-Nom-Fichier'] || '');
  const repondre = (corps, status = 200) => new Response(JSON.stringify(corps), { status, headers: { 'Content-Type': 'application/json' } });
  const maint = Date.now() / 1000;
  let r;
  if (/\.zip$/i.test(nom) || /osv/i.test(nom)) {
    const n = 120;
    r = { type: 'osv', mode: 'importee', date: maint, fichier: nom, fiches: ((_sec.bases.osv_import || {}).fiches || 0) + n, ajoutees: n };
    _sec.bases.osv = r; _sec.bases.osv_import = r;
  } else if (/\.(json|gz)$/i.test(nom)) {
    r = { type: 'debian', mode: 'importee', date: maint, fichier: nom, paquets: 41873, releases: ['bookworm', 'trixie', 'forky', 'sid'] };
    _sec.bases.debian = r;
  } else {
    return repondre({ detail: LANGUE === 'fr' ? 'Base ? : format non reconnu (JSON du Debian Security Tracker, export OSV en zip ou JSON).' : 'Database ?: unrecognised format (Debian Security Tracker JSON, OSV export as zip or JSON).', key: 'securite.base_format' }, 422);
  }
  _secLancer('import');
  return repondre(r);
};
function _secApi(chemin, m) {
  if (chemin === '/api/v1/security' && m === 'GET') return _secLire();
  if (chemin === '/api/v1/security/check' && m === 'POST') return { en_cours: true, lance: _secLancer('manuel') };
  if (chemin.startsWith('/api/v1/security/import/') && m === 'DELETE') {
    const q = chemin.split('/').pop();
    if (q === 'debian') _sec.bases.debian = null;
    else if (q === 'osv') { _sec.bases.osv_import = null; if ((_sec.bases.osv || {}).mode === 'importee') _sec.bases.osv = null; }
    else throw _refus('Base inconnue (debian ou osv).', 'Unknown database (debian or osv).', 404);
    return _secCopie();
  }
  return undefined;
}

/* menu d'aide : adresses telles que ksocle.admin les renvoie (?aide=serveur) — base propre, base de connaissances masquée */
const _AIDE_SERVEUR = Object.fromEntries(['fr', 'en'].map(l => [l, {
  site: `https://docs.exemple.org/${l}/exemple/`,
  prerequis: `https://docs.exemple.org/${l}/exemple/${l === 'fr' ? 'prerequis' : 'requirements'}/`,
  documentation: `https://docs.exemple.org/${l}/${l === 'fr' ? 'manuels' : 'manuals'}/exemple/`,
}]));

/* ------------------------------------------------------------------ page Mises à jour simulée (#/updates) */
const _majMode = ['docker', 'echec', 'sans', 'appliance', 'kubernetes'].includes(_q.get('maj')) ? _q.get('maj') : 'docker';
function _majLire() {
  const s = sessionStorage.getItem('ex.maj.' + _majMode);
  if (s) return JSON.parse(s);
  const mode = ['docker', 'echec', 'sans'].includes(_majMode) ? 'docker' : _majMode;
  return { actuelle: '1.4.0', derniere: '1.5.0', maj_disponible: true, active: true, mode, erreur: null,
    source: { type: 'github', depot: 'proprio/exemple', url: '', projet: '' }, url: 'https://github.com/proprio/exemple/releases/tag/v1.5.0',
    notes: 'Exemple : notes de version.', publiee: new Date(Date.now() - 86400000).toISOString(), verifie: new Date().toISOString(),
    image: 'ghcr.io/proprio/exemple', annonce: { image: 'ghcr.io/proprio/exemple', version: '1.5.0', digest: 'sha256:' + 'e'.repeat(64) },
    commande_maj: mode === 'docker' ? 'docker compose pull && docker compose up -d' : mode === 'kubernetes' ? 'helm upgrade exemple <chart> --reuse-values --set image.tag=<version>' : null,
    service: { actif: _majMode === 'docker' || _majMode === 'echec', maj: { etat: 'inactif', journal: [] }, erreur: null }, lectures: 0 };
}
function _majEcrire(e) { sessionStorage.setItem('ex.maj.' + _majMode, JSON.stringify(e)); }
function _majResume(e) { return Object.assign({}, e, { bouton: !!(e.mode === 'docker' && e.service.actif && e.maj_disponible && e.annonce) }); }
function _majApi(chemin, m, corps) {
  const e = _majLire();
  if (chemin === '/api/v1/updates' && m === 'GET') {
    if (e.service.maj.etat === 'en_cours') { e.lectures += 1; _majEcrire(e); }
    if (e.service.maj.etat === 'en_cours' && e.lectures >= 2) {
      const ok = _majMode !== 'echec';
      e.service.maj.etat = ok ? 'reussi' : 'retour_arriere';
      e.service.maj.journal.push(ok ? '10:00:12 exemple : sain' : '10:00:40 exemple : ancienne version remise en service');
      if (ok) Object.assign(e, { actuelle: e.service.maj.version, maj_disponible: false });
      else e.service.maj.erreur = 'santé : unhealthy';
      _majEcrire(e);
    }
    return _majResume(e);
  }
  if (chemin === '/api/v1/updates/service') return e.service;
  if (chemin === '/api/v1/updates/check' && m === 'POST') return _majResume(e);
  if (chemin === '/api/v1/updates/apply' && m === 'POST') {
    if (!_majResume(e).bouton) throw _refus('Service de mise à jour non activé.', 'Update service not enabled.', 409);
    e.service.maj = { etat: 'en_cours', version: corps.version, journal: ['10:00:01 mise à jour vers ' + corps.version + ' demandée', '10:00:02 téléchargement de ghcr.io/proprio/exemple:' + corps.version] };
    e.lectures = 0; _majEcrire(e);
    return e.service.maj;
  }
  return undefined;
}

async function api(chemin, o = {}) {
  await new Promise(r => setTimeout(r, 10));
  const m = o.method || 'GET', e = _etat;
  if (chemin === '/api/v1/access') return _copie();
  if (chemin === '/api/v1/access/oidc' && m === 'PUT') { _poserOidc(o.body); return _copie(); }
  if (chemin === '/api/v1/access/oidc/test' || chemin === '/api/v1/setup/access/test') return _decouverte();
  if ((chemin === '/api/v1/access/oidc/trial' && m === 'POST') || chemin === '/api/v1/setup/access/trial') return _essaiDebut();
  if (chemin === '/api/v1/access/oidc/trial' || chemin === '/api/v1/setup/access/trial/result') return _essaiLire();
  if (chemin === '/api/v1/setup/account') return {};
  if (chemin === '/api/v1/setup/access') { if (o.body.oidc) _poserOidc(o.body.oidc); return { ok: true, access: _copie() }; }
  if (chemin === '/api/v1/auth/methods') return Object.assign({}, e.methodes, _q.get('aide') === 'serveur' ? { aide: _AIDE_SERVEUR } : {});
  if (chemin === '/api/v1/access/tokens') return e.jetons;
  if (chemin.startsWith('/api/v1/access/tokens/') && m === 'DELETE') { e.jetons = e.jetons.filter(j => j.id !== chemin.split('/').pop()); return e.jetons; }
  if (chemin.startsWith('/api/v1/access/local/') && chemin.endsWith('/totp/reset')) { const u = decodeURIComponent(chemin.split('/')[5]); e.locaux.forEach(c => { if (c.utilisateur === u) { c.totp_etat = 'pending'; c.totp = false; } }); return e.locaux; }
  if (chemin.startsWith('/api/v1/access/local/') && m === 'PATCH') { const u = decodeURIComponent(chemin.split('/').pop()); e.locaux.forEach(c => { if (c.utilisateur === u) c.role = o.body.role; }); return e.locaux; }
  if (chemin === '/api/v1/access/sessions/close') return { ok: true, generation: 2 };
  if (chemin.startsWith('/api/v1/security/cutoff')) { const r = _cpApi(chemin, m, o.body); if (r !== undefined) return r; }
  if (chemin === '/api/v1/security/settings' && m === 'PUT') { _secPoser(o.body || {}); return _secCopie(); }
  if (chemin.startsWith('/api/v1/security')) { const r = _secApi(chemin, m); if (r !== undefined) return r; }
  if (chemin.startsWith('/api/v1/updates')) { const r = _majApi(chemin, m, o.body || {}); if (r !== undefined) return r; }
  if (chemin === '/api/v1/me') return Object.assign({ totp: true, totp_propose: e.fonctions.includes('totp') }, MOI);
  throw _refus(t('ex.simule'), t('ex.simule'), 409);
}

/* ------------------------------------------------------------------ menu et routage */
document.addEventListener('DOMContentLoaded', () => {
  LANGUE = document.documentElement.lang === 'en' ? 'en' : 'fr';
  const ecran = _q.get('ecran');
  if (ecran) {
    $('#topbar').hidden = true; $('#shell').hidden = true;
    const hote = document.createElement('div');
    hote.id = 'plein';
    document.body.prepend(hote);
    if (ecran === 'essai') hote.innerHTML = `<div class="plein plein-erreur"><div class="resultat ok">${ICA.coche}<span>${esc(t('ex.essai_fini'))}</span></div></div>`;
    else if (ecran === 'assistant') ecranAssistant(hote, { steps: ['account', 'access', 'done'], hostname: 'exemple-01', admin_user: 'exemple-admin', totp_default: false, access_methods: ['oidc', 'ad'], oidc_fournisseurs: _FOURNISSEURS }, { surFin: () => {}, methodes: _etat.methodes });
    else {
      const oidc = _q.get('oidc') === '1';
      const nom = _etat.oidc.nom_affiche || (_FOURNISSEURS.find(p => p.id === _etat.oidc.fournisseur) || {}).nom;
      ecranConnexion(hote, { local: true, ad: false, oidc, oidc_nom: oidc ? nom : '', oidc_fournisseur: oidc ? _etat.oidc.fournisseur : '', passerelle: false, hote: 'exemple-01', version: '1.0.0' }, { surConnecte: () => {} });
    }
    return;
  }
  $('#nav-app').innerHTML = `<div class="nav-group-title">${esc(t('ex.exploitation'))}</div><a class="nav-item" href="#/access" data-route="tableau">${esc(t('ex.tableau'))}</a>`;
  $('#nav-admin').innerHTML = socleNavAdmin();
  suivreCoupure();                  /* bandeau « coupure prévue » (l'appli l'obtient par remplirMenuUtilisateur / chargerMaj) */
  let ctrl = null;
  function route() {
    const brut = location.hash.replace(/^#\/?/, '') || 'access';
    const [nom, qs] = brut.split('?');
    if (ctrl) ctrl.abort();
    ctrl = new AbortController();
    const c = ctrl;
    $$('#sidenav .nav-item').forEach(a => a.classList.toggle('active', a.dataset.route === nom));
    const page = $('#page');
    if (nom === 'ports') {
      page.innerHTML = `<div class="ph"><div class="ph-txt"><h1>${esc(t('adm.ports'))}</h1></div></div><section class="card"><div class="card-body"><p>${esc(t('ex.ports_lead'))}</p></div></section>`;
      return;
    }
    const ec = SOCLE_ECRANS[nom] || SOCLE_ECRANS.access;
    const nettoyages = [];
    c.signal.addEventListener('abort', () => nettoyages.forEach(fn => fn()));
    ec.fn(page, { params: new URLSearchParams(qs || ''), signal: c.signal, actif: () => !c.signal.aborted, surNettoyage: fn => nettoyages.push(fn), intervalle: () => {} });
  }
  window.addEventListener('hashchange', route);
  route();
});
