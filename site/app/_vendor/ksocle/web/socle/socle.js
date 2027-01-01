/* SPDX-License-Identifier: AGPL-3.0-or-later
   Socle — interface commune de l'administration des applis locales (docs/socle.md) :
   connexion en deux temps (mot de passe, puis code TOTP si le compte l'a activé), assistant de premier démarrage
   (Code de premier accès → Compte administrateur → Double authentification → Accès centralisé → Terminé), menu
   utilisateur (Mon compte, Langue, Thème, À propos, Déconnexion), groupe « Infrastructure » (Ports) puis entrées
   « Administration » dans l'ordre du socle § 3.2 et leurs pages : Accès & sécurité (un onglet par fonction : comptes
   locaux, double authentification, OIDC, Active Directory, jetons d'API, sessions et mots de passe ; onglet gardé
   dans l'adresse #/access?onglet=…), Système, Mises à jour, Sécurité (CVE des paquets embarqués et durcissement,
   à onglets : Vulnérabilités, Durcissement, Réglages, Hors ligne, Coupure automatique ; onglet et filtres gardés dans l'adresse
   #/security?onglet=…), Configuration, Sauvegarde de l'application, Alertes,
   Journal d'audit, À propos. L'assistant propose aussi « Restaurer une sauvegarde » et la sauvegarde planifiée.
   Après le premier login : bouton « Setup » de la barre du haut et écran #/setup (assistant de configuration, entrée
   « Assistant de configuration » du menu Administration) : socle/setup.js et socle/setup.css, à charger AVANT ce
   fichier (la frise des deux assistants vient de KSetup.htmlFrise).
   Menu d'aide ouvert depuis le logo et le nom de l'appli (barre du haut) : socle/aide.js et socle/aide.css, à charger
   AVANT ce fichier ; branché seul (socleAide), adresses lues dans /api/v1/auth/methods, surcharges window.SOCLE.aide.

   L'appli fournit (noyau commun aux applis de la charte) : $, $$, esc, t, tn, nf, api (erreurs ErreurApi {status, cle}),
   toast, copier, champJetons, htmlChargement, htmlErreur, fmtDateHeure, relatif, estAnnulation, octets, MOI, aLeRole,
   LANGUE ; et règle window.SOCLE = { appli: '<appli>', marque: grand => html, accueil: '#/…', fonctions: [html…],
   aide: { … } (facultatif) }.
   Les secrets (secret du client OIDC, mot de passe de liaison AD, mot de passe SMTP) ne sont jamais renvoyés par l'API :
   champs vides = inchangé, case « effacer » = suppression. Le SVG du QR code est parsé, jamais injecté tel quel. */
'use strict';

const ts = (cle, p) => t(cle, Object.assign({ appli: SOCLE.appli }, p || {}));
let METHODES = null;       /* réponse de /api/v1/auth/methods, posée au chargement */
const surAppliance = () => !!(METHODES && METHODES.appliance);
let PAGES_OFFERTES = null;  /* pages que le serveur offre (/api/v1/auth/methods › pages), posées par la coquille ; null : toutes sauf « logs » */
const pageOfferte = r => (PAGES_OFFERTES ? ['settings', 'immuable'].includes(r) || PAGES_OFFERTES.includes(r) : r !== 'logs');
let ERREUR_RETOUR = null;   /* refus OIDC : référence lue dans ?erreur=… par l'appli ; son motif vient du serveur */

const ICA = {
  cle: '<svg class="ico" viewBox="0 0 24 24"><circle cx="8" cy="15" r="4"/><path d="M10.8 12.2L20 3M16 7l3 3M14 9l2 2"/></svg>',
  bouclier: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6z"/><path d="M8.8 12l2.2 2.2 4.4-4.4"/></svg>',
  annuaire: '<svg class="ico" viewBox="0 0 24 24"><rect x="4" y="3.5" width="16" height="17" rx="1.5"/><path d="M8 3.5v17M11.5 8h5M11.5 12h5M11.5 16h3"/></svg>',
  personne: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="8.5" r="3.8"/><path d="M4.5 20.5c.8-3.8 3.8-6 7.5-6s6.7 2.2 7.5 6"/></svg>',
  passerelle: '<svg class="ico" viewBox="0 0 24 24"><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/><circle cx="12" cy="12" r="9"/></svg>',
  entrer: '<svg class="ico" viewBox="0 0 24 24"><path d="M10 4H5.5A1.5 1.5 0 0 0 4 5.5v13A1.5 1.5 0 0 0 5.5 20H10M14 16l4-4-4-4M18 12H8"/></svg>',
  sortir: '<svg class="ico" viewBox="0 0 24 24"><path d="M14 4h4.5A1.5 1.5 0 0 1 20 5.5v13a1.5 1.5 0 0 1-1.5 1.5H14M10 16l-4-4 4-4M6 12h10"/></svg>',
  coche: '<svg class="ico" viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>',
  suite: '<svg class="ico" viewBox="0 0 24 24"><path d="M9 5l7 7-7 7"/></svg>',
  plus: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>',
  poubelle: '<svg class="ico" viewBox="0 0 24 24"><path d="M4.5 7h15M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13M10 11v5.5M14 11v5.5"/></svg>',
  test: '<svg class="ico" viewBox="0 0 24 24"><path d="M9 3.5h6M10 3.5v6L4.8 18.3A1.5 1.5 0 0 0 6.1 20.5h11.8a1.5 1.5 0 0 0 1.3-2.2L14 9.5v-6"/><path d="M7.5 14.5h9"/></svg>',
  info: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5h.01"/></svg>',
  alerte: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3.5l9.5 16.5h-19z"/><path d="M12 10v4.5M12 17.5h.01"/></svg>',
  horloge: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/></svg>',
  serveur: '<svg class="ico" viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="6.5" rx="1"/><rect x="4" y="13.5" width="16" height="6.5" rx="1"/><path d="M7.5 7.25h.01M7.5 16.75h.01"/></svg>',
  telecharger: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 4v11M7 10.5l5 5 5-5M5 19.5h14"/></svg>',
  totp: '<svg class="ico" viewBox="0 0 24 24"><rect x="6.5" y="2.5" width="11" height="19" rx="2"/><path d="M10.5 18.5h3M9.5 10.5l2 2 3.5-3.5"/></svg>',
  jeton: '<svg class="ico" viewBox="0 0 24 24"><path d="M3.5 7h17v3.2a1.8 1.8 0 0 0 0 3.6V17h-17v-3.2a1.8 1.8 0 0 0 0-3.6z"/><path d="M14.5 7v2M14.5 11v2M14.5 15v2"/></svg>',
  envoyer: '<svg class="ico" viewBox="0 0 24 24"><path d="M3.5 11.5L20.5 4l-6 16.5-3.2-6.8z"/><path d="M11.3 13.7L20.5 4"/></svg>',
  /* menu Administration (formes inspirées des icônes lucide citées par le socle § 3.2) */
  m_acces: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6z"/><path d="M8.8 12l2.2 2.2 4.4-4.4"/></svg>',
  m_reglages: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1"/></svg>',
  m_systeme: '<svg class="ico" viewBox="0 0 24 24"><rect x="3.5" y="3.5" width="17" height="7" rx="1"/><rect x="3.5" y="13.5" width="10" height="7" rx="1"/><path d="M7 7h.01M7 17h.01"/><circle cx="18" cy="17" r="2.5"/></svg>',
  m_securite: '<svg class="ico" viewBox="0 0 24 24"><path d="M9 7.5a3 3 0 0 1 6 0"/><rect x="7.5" y="7.5" width="9" height="12" rx="4.5"/><path d="M12 11v8.5M3.5 10.5h4M16.5 10.5h4M3.5 15.5h4M16.5 15.5h4"/></svg>',
  m_maj: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 16.5v-9M8 11l4-4 4 4"/></svg>',
  m_sauvegarde: '<svg class="ico" viewBox="0 0 24 24"><rect x="3.5" y="4" width="17" height="5" rx="1"/><path d="M5 9v9.5A1.5 1.5 0 0 0 6.5 20h11a1.5 1.5 0 0 0 1.5-1.5V9"/><path d="M12 11.5v5.5M9.5 14.5L12 17l2.5-2.5"/></svg>',
  m_config: '<svg class="ico" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="4.5" rx="1"/><path d="M5 8.5v10A1.5 1.5 0 0 0 6.5 20h11a1.5 1.5 0 0 0 1.5-1.5v-10M10 12.5h4"/></svg>',
  m_alertes: '<svg class="ico" viewBox="0 0 24 24"><path d="M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 2h-15z"/><path d="M10 20.5a2 2 0 0 0 4 0"/></svg>',
  m_journaux: '<svg class="ico" viewBox="0 0 24 24"><rect x="3.5" y="4.5" width="17" height="15" rx="1.5"/><path d="M7 9l2.5 2.5L7 14M12 15h5"/></svg>',
  m_audit: '<svg class="ico" viewBox="0 0 24 24"><path d="M7 3.5h10.5A1.5 1.5 0 0 1 19 5v14.5a1 1 0 0 1-1 1H7.5A2.5 2.5 0 0 1 5 18V5.5"/><path d="M9 8h6M9 11.5h6M9 15h4"/></svg>',
  m_ports: '<svg class="ico" viewBox="0 0 24 24"><rect x="3.5" y="9" width="5" height="6" rx="1"/><rect x="15.5" y="4" width="5" height="6" rx="1"/><rect x="15.5" y="14" width="5" height="6" rx="1"/><path d="M8.5 12h3.5M12 7v10M12 7h3.5M12 17h3.5"/></svg>',
  m_setup: '<svg class="ico" viewBox="0 0 24 24"><path d="M4 20l9.5-9.5M14.5 4.5l1 2.5 2.5 1-2.5 1-1 2.5-1-2.5-2.5-1 2.5-1zM19 13l.6 1.4 1.4.6-1.4.6L19 17l-.6-1.4-1.4-.6 1.4-.6z"/></svg>',
  m_apropos: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5h.01"/></svg>',
};

/* entrées du menu de gauche (socle § 3.2) : route, clé de libellé, icône, rôle minimum (null = sans session).
   Groupe « Infrastructure » : Ports (déplacé depuis Administration le 2026-12-27, adresse #/ports inchangée). */
const SOCLE_MENU_INFRA = [
  { route: 'ports', cle: 'adm.ports', ico: 'm_ports', role: 'reader' },
];
const SOCLE_MENU = [
  { route: 'access', cle: 'adm.acces', ico: 'm_acces', role: 'admin' },
  { route: 'settings', cle: 'adm.reglages', ico: 'm_reglages', role: 'admin' },
  { route: 'setup', cle: 'adm.setup', ico: 'm_setup', role: 'admin' },
  { route: 'system', cle: 'adm.systeme', ico: 'm_systeme', role: 'reader' },
  { route: 'updates', cle: 'adm.maj', ico: 'm_maj', role: 'reader' },
  { route: 'security', cle: 'adm.securite', ico: 'm_securite', role: 'operator' },
  { route: 'config', cle: 'adm.config', ico: 'm_config', role: 'admin' },
  { route: 'appbackup', cle: 'adm.sauvegarde', ico: 'm_sauvegarde', role: 'admin' },
  { route: 'alerts', cle: 'adm.alertes', ico: 'm_alertes', role: 'admin' },
  { route: 'logs', cle: 'adm.journaux', ico: 'm_journaux', role: 'admin' },
  { route: 'audit', cle: 'adm.audit', ico: 'm_audit', role: 'reader' },
];
/* écrans du socle, à fusionner dans la table de routage de l'appli */
const SOCLE_ECRANS = {
  access: { fn: (a, c) => ecranAccesSecurite(a, c), titre: 'adm.acces', role: 'admin' },
  setup: { fn: (a, c) => ecranSetup(a, c), titre: 'adm.setup', role: 'admin' },
  system: { fn: (a, c) => ecranSysteme(a, c), titre: 'adm.systeme', role: 'reader' },
  updates: { fn: (a, c) => ecranMisesAJour(a, c), titre: 'adm.maj', role: 'reader' },
  security: { fn: (a, c) => ecranSecurite(a, c), titre: 'adm.securite', role: 'operator' },
  config: { fn: (a, c) => ecranConfiguration(a, c), titre: 'adm.config', role: 'admin' },
  appbackup: { fn: (a, c) => ecranSauvegarde(a, c), titre: 'adm.sauvegarde', role: 'admin' },
  alerts: { fn: (a, c) => ecranAlertes(a, c), titre: 'adm.alertes', role: 'admin' },
  logs: { fn: (a, c) => ecranJournaux(a, c), titre: 'adm.journaux', role: 'admin' },
  audit: { fn: (a, c) => ecranAudit(a, c), titre: 'adm.audit', role: 'reader' },
  about: { fn: (a, c) => ecranAPropos(a, c), titre: 'adm.apropos', role: 'reader' },
};
const htmlEntreesNav = (l, couleur) => l.filter(m => aLeRole(m.role) && pageOfferte(m.route))
  .map(m => `<a class="nav-item" href="#/${m.route}" data-route="${m.route}">${ICA[m.ico].replace('class="ico"', `class="ico ${couleur}"`)}<span>${esc(t(m.cle))}</span></a>`).join('');
/* entrées du groupe « Infrastructure » (Ports) ; titre : false = l'appli les pose sous son propre titre Infrastructure */
function socleNavInfra({ titre = true } = {}) {
  const e = htmlEntreesNav(SOCLE_MENU_INFRA, 'ico-orange');
  return e && titre ? `<div class="nav-group-title">${esc(t('adm.infra'))}</div>${e}` : e;
}
/* HTML des groupes « Infrastructure » puis « Administration » de la barre latérale ; sansReglages : l'appli n'a pas de
   page Réglages ; infra : false = l'appli a déjà sa section Infrastructure et y place socleNavInfra({ titre: false }) */
function socleNavAdmin({ sansReglages = false, infra = true } = {}) {
  return (infra ? socleNavInfra() : '') + `<div class="nav-group-title">${esc(t('adm.groupe'))}</div>`
    + htmlEntreesNav(SOCLE_MENU.filter(m => !(sansReglages && m.route === 'settings')), 'ico-violet');
}

/* ------------------------------------------------------------------ utilitaires */
function texteRefus(e) {
  if (!e) return t('refus.inconnu');
  if (e.status === 0) return e.message;
  const d = String(e.message || e).replace(/[.\s]+$/, '');
  return d.charAt(0).toUpperCase() + d.slice(1) + '.';
}
function dateEpoch(s) {
  if (s === null || s === undefined || s === '' || Number.isNaN(Number(s))) return null;
  return new Date(Number(s) * 1000).toISOString();
}
const quand = s => { const d = dateEpoch(s); return d ? `${fmtDateHeure(d)} <span class="faible">(${esc(relatif(d))})</span>` : '<span class="faible">—</span>'; };
function libRole(r) { return ['admin', 'operator', 'reader'].includes(r) ? t(`role.${r}`) : String(r || '—'); }
function libMethode(m) { return ['passerelle', 'local', 'oidc', 'ad', 'dev', 'jeton', 'console'].includes(m) ? t(`source.${m}`) : String(m || '—'); }
function insererQr(conteneur, svgTexte) {
  if (!svgTexte) return false;
  const doc = new DOMParser().parseFromString(svgTexte, 'image/svg+xml');
  const svg = doc.documentElement;
  if (!svg || svg.nodeName.toLowerCase() !== 'svg' || doc.querySelector('parsererror')) return false;
  svg.querySelectorAll('script, foreignObject').forEach(n => n.remove());
  svg.querySelectorAll('*').forEach(n => [...n.attributes].forEach(a => { if (/^on/i.test(a.name) || /^\s*javascript:/i.test(a.value)) n.removeAttribute(a.name); }));
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', t('wiz.qr_aria'));
  conteneur.appendChild(document.importNode(svg, true));
  return true;
}
const groupes4 = s => String(s || '').replace(/(.{4})(?=.)/g, '$1 ');
function focusDiffere(el, zone) {
  setTimeout(() => {
    const a = document.activeElement;
    if (el && el.isConnected && (!a || a === document.body || !zone.contains(a))) el.focus();
  }, 30);
}
async function executer(bt, fn) {
  bt.disabled = true;
  try { return await fn(); } finally { bt.disabled = false; }
}
function dialogue({ titre, large = false, surFermer } = {}) {
  const precedent = document.activeElement;
  const voile = document.createElement('div');
  voile.className = 'voile voile-dlg';
  const d = document.createElement('div');
  d.className = 'dlg' + (large ? ' dlg-large' : '');
  d.setAttribute('role', 'dialog');
  d.setAttribute('aria-modal', 'true');
  d.setAttribute('aria-label', titre);
  d.innerHTML = `<div class="dlg-tete"><h2>${esc(titre)}</h2><button type="button" class="btn-fermer" title="${esc(t('commun.fermer_echap'))}">×</button></div><div class="dlg-corps"></div>`;
  function echap(e) { if (e.key === 'Escape') { e.stopPropagation(); fermer(); } }
  function fermer() {
    document.removeEventListener('keydown', echap, true);
    voile.remove(); d.remove();
    if (precedent && precedent.focus) precedent.focus();
    if (surFermer) surFermer();
  }
  voile.addEventListener('click', fermer);
  $('.btn-fermer', d).addEventListener('click', fermer);
  document.addEventListener('keydown', echap, true);
  document.body.append(voile, d);
  return { el: $('.dlg-corps', d), fermer };
}
/* `option` : texte d'une case, cochée d'avance ; la réponse est alors false ou { option: cochée } */
function confirmer(titre, texte, libelle = t('commun.confirmer'), option = '') {
  return new Promise(res => {
    let reponse = false;
    const dl = dialogue({ titre, surFermer: () => res(reponse) });
    dl.el.innerHTML = `<p class="dlg-texte"></p>${option ? '<label class="case"><input type="checkbox" data-option checked><span></span></label>' : ''}<div class="btn-ligne"><button type="button" class="btn btn-ghost" data-r="non">${esc(t('commun.annuler'))}</button>
      <button type="button" class="btn btn-danger-plein" data-r="oui">${esc(libelle)}</button></div>`;
    $('.dlg-texte', dl.el).textContent = texte;
    if (option) $('.case span', dl.el).textContent = option;
    dl.el.addEventListener('click', e => {
      const b = e.target.closest('[data-r]');
      if (!b) return;
      reponse = b.dataset.r === 'oui' && (!option || { option: $('[data-option]', dl.el).checked });
      dl.fermer();
    });
    $('[data-r="non"]', dl.el).focus();
  });
}
/* ré-authentification (socle § 3.4) : 401 auth.reauth -> mot de passe ou code TOTP, puis nouvel essai ;
   401 auth.reauth_mdp (`mdp`) -> mot de passe seulement */
function demanderReauth(mdp) {
  return new Promise(res => {
    let valeur = null;
    const dl = dialogue({ titre: t('reauth.titre'), surFermer: () => res(valeur) });
    dl.el.innerHTML = `<form class="form-pile" novalidate><p class="dlg-texte">${esc(t(mdp ? 'reauth.texte_mdp' : 'reauth.texte'))}</p>
      <div class="champ"><label for="ra-v">${esc(t(mdp ? 'reauth.champ_mdp' : 'reauth.champ'))}</label><input class="input" id="ra-v" type="password" autocomplete="current-password" required></div>
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" data-r="non">${esc(t('commun.annuler'))}</button><button type="submit" class="btn btn-primary">${esc(t('commun.confirmer'))}</button></div></form>`;
    const f = $('form', dl.el);
    $('[data-r="non"]', f).addEventListener('click', () => dl.fermer());
    f.addEventListener('submit', e => { e.preventDefault(); const v = $('#ra-v', f).value; if (v) { valeur = v; dl.fermer(); } });
    focusDiffere($('#ra-v', f), dl.el);
  });
}
/* ré-authentification d'une session OIDC (401 auth.reauth_oidc) : fenêtre à part chez le fournisseur (prompt=login,
   POST /api/v1/auth/reauth/oidc), suivi par GET toutes les 1,5 s (au plus 5 min, arrêt à la fermeture du dialogue).
   Résout true quand le serveur a la preuve (5 min, un seul geste), false si le dialogue est fermé avant. */
const REAUTH_OIDC = '/api/v1/auth/reauth/oidc';
function demanderReauthOidc() {
  return new Promise(res => {
    let confirme = false, minuterie = null, limite = 0, fourn = null, ouvert = true;
    const arreter = () => { if (minuterie) clearInterval(minuterie); minuterie = null; };
    const dl = dialogue({ titre: t('reoidc.titre'), surFermer: () => { ouvert = false; arreter(); res(confirme); } });
    dl.el.innerHTML = `<div class="form-pile"><p class="dlg-texte">${esc(t('reoidc.texte'))}</p><p class="aide">${esc(t('reoidc.aide'))}</p>
      <div class="reoidc-etat" role="status" aria-live="polite"></div><div class="reoidc-err" role="alert"></div>
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" data-r="non">${esc(t('commun.annuler'))}</button><button type="button" class="btn btn-primary" data-r="oui">${esc(t('reoidc.confirmer'))}</button></div></div>`;
    const etat = $('.reoidc-etat', dl.el), err = $('.reoidc-err', dl.el), bt = $('[data-r="oui"]', dl.el);
    const attente = cle => { etat.innerHTML = `<div class="resultat attente"><span class="roue" aria-hidden="true"></span><span>${esc(t(cle))}</span></div>`; };
    const echec = html => { arreter(); etat.innerHTML = ''; err.innerHTML = `<div class="resultat ko">${html}</div>`; bt.disabled = false; bt.textContent = t('reoidc.recommencer'); bt.focus(); };
    async function suivre() {
      if (!ouvert) return;
      if (Date.now() > limite) { echec(esc(t('reoidc.expire'))); return; }
      let r;
      try { r = await api(REAUTH_OIDC); } catch (e) { if (ouvert) echec(esc(texteRefus(e))); return; }
      if (!ouvert) return;
      if (r && r.confirme) {
        arreter(); confirme = true;
        etat.innerHTML = `<div class="resultat ok"><span>${esc(t('reoidc.confirme'))}</span></div>`;
        setTimeout(() => dl.fermer(), 400);
      } else if (r && r.echec) echec(esc(r.detail || t('reoidc.expire')));
      else if (fourn && fourn.closed) {
        fourn = null; bt.disabled = false; bt.textContent = t('reoidc.recommencer');
        attente('reoidc.fenetre_fermee');
      }
    }
    $('[data-r="non"]', dl.el).addEventListener('click', () => dl.fermer());
    bt.addEventListener('click', async () => {
      err.innerHTML = ''; arreter();
      /* fenêtre ouverte dans le geste de l'utilisateur (sinon bloquée), sans lien vers cette page (opener coupé) */
      fourn = window.open('', 'socle-reauth-oidc', 'popup,width=560,height=720');
      if (fourn) { try { fourn.opener = null; } catch (x) { /* fenêtre déjà ailleurs */ } }
      bt.disabled = true;
      attente('reoidc.attente');
      let url;
      try { url = (await api(REAUTH_OIDC, { method: 'POST', body: {} })).url; }
      catch (e) { if (fourn) fourn.close(); if (ouvert) echec(esc(texteRefus(e))); return; }
      if (!ouvert) { if (fourn) fourn.close(); return; }
      if (fourn && !fourn.closed) fourn.location.href = url;
      else {
        fourn = null;
        echec(`${esc(t('reoidc.bloquee'))} <a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(t('reoidc.lien'))}</a>`);
        attente('reoidc.attente');
        bt.disabled = false;
      }
      limite = Date.now() + 5 * 60 * 1000;
      minuterie = setInterval(suivre, 1500);
    });
    focusDiffere(bt, dl.el);
  });
}
/* geste sensible : le serveur redemande le mot de passe ou un code TOTP (401 auth.reauth, compte local ou AD) ou une
   confirmation chez le fournisseur d'identité (401 auth.reauth_oidc, session OIDC), puis le geste est rejoué */
async function avecReauth(appel) {
  const annule = () => { const a = new Error('annulé'); a.name = 'AbortError'; return a; };
  try { return await appel({}); }
  catch (e) {
    if (e.cle === 'auth.reauth_oidc') {
      if (!await demanderReauthOidc()) throw annule();
      return appel({});
    }
    if (e.cle !== 'auth.reauth' && e.cle !== 'auth.reauth_mdp') throw e;
    const v = await demanderReauth(e.cle === 'auth.reauth_mdp');
    if (v === null) throw annule();
    return appel({ confirmation: v });
  }
}
/* geste qui ouvre un accès (Appli.confirmer_acces) : preuve dans reauth_password */
const avecPreuve = (chemin, method, corps, signal) => avecReauth(x => api(chemin, { method, signal, body: Object.assign({}, corps, x.confirmation ? { reauth_password: x.confirmation } : {}) }));
const resultatOk = lignes => `<div class="resultat ok">${ICA.coche}<dl>${lignes.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl></div>`;
const resultatKo = ex => `<div class="resultat ko" role="alert">${ICA.alerte}<span>${esc(t('ac.test_ko', { e: texteRefus(ex) }))}</span></div>`;
const pillEtat = actif => actif ? `<span class="pill pill-ok">${esc(t('commun.actif'))}</span>` : `<span class="pill">${esc(t('commun.inactif'))}</span>`;
function entetePage(titre, actions = '') {
  return `<div class="ph"><div class="ph-txt"><h1>${esc(titre)}</h1><span class="releve" id="releve"></span></div>${actions ? `<div class="ph-actions">${actions}</div>` : ''}</div>`;
}
function releve() { const r = $('#releve'); if (r) r.textContent = t('commun.releve', { h: new Date().toLocaleTimeString(LANGUE === 'fr' ? 'fr-FR' : 'en-GB') }); }
/* bloc QR code + clé + lien otpauth replié (socle § 2.3 étape 3) */
function htmlBlocTotp() {
  return `<div class="totp-bloc"><div class="qr" data-qr></div>
      <ol class="totp-instr"><li>${esc(t('wiz.totp_1'))}</li><li>${esc(t('wiz.totp_2'))}</li><li>${esc(t('wiz.totp_3'))}</li></ol></div>
    <div class="champ"><span class="lbl">${esc(t('wiz.cle'))}</span>
      <div class="secret-ligne"><code class="secret" data-secret></code><button type="button" class="btn btn-sm" data-copier-secret>${esc(t('commun.copier'))}</button></div></div>
    <details class="avance"><summary>${esc(t('wiz.lien'))} otpauth://</summary><div class="secret-ligne"><code class="secret petit" data-uri></code><button type="button" class="btn btn-sm" data-copier-uri>${esc(t('commun.copier'))}</button></div></details>`;
}
function remplirBlocTotp(zone, b) {
  const qr = $('[data-qr]', zone);
  if (!insererQr(qr, b.qr_svg)) qr.replaceWith(Object.assign(document.createElement('div'), { className: 'qr-absent', textContent: t('wiz.qr_absent') }));
  $('[data-secret]', zone).textContent = groupes4(b.totp_secret);
  $('[data-uri]', zone).textContent = b.otpauth || '';
  $('[data-copier-secret]', zone).addEventListener('click', () => copier(b.totp_secret || ''));
  $('[data-copier-uri]', zone).addEventListener('click', () => copier(b.otpauth || ''));
}
const champCode6 = (id, aide = 'wiz.totp_aide') => `<div class="champ"><label for="${id}">${esc(t('wiz.code6'))}</label>
  <input class="input mono input-totp" id="${id}" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" required aria-describedby="${id}-aide">
  <span class="aide" id="${id}-aide">${esc(t(aide))}</span></div>`;
function suiviMdp(champ, aide) {
  champ.addEventListener('input', () => {
    const l = champ.value.length;
    aide.textContent = l === 0 ? t('wiz.mdp_min') : l < 12 ? t('wiz.mdp_compte', { n: l }) : t('wiz.mdp_ok', { n: l });
    aide.classList.toggle('ok-txt', l >= 12);
  });
}
const preferences = () => `<div class="socle-prefs">${kyLangue.html()}${kyTheme.html()}</div>`;
function brancherPreferences(z) { kyTheme.brancher(z); kyLangue.brancher(z); }

/* ================================================================== connexion (deux temps) */
function ecranConnexion(hote, etat, { ancre = '', expiree = false, surConnecte }) {
  const formulaire = etat.local || etat.ad;
  const suivant = '/' + (ancre && ancre.startsWith('#/') ? ancre : SOCLE.accueil);
  const aideId = t(etat.ad && etat.local ? 'cnx.aide_id_mixte' : etat.ad ? 'cnx.aide_id_ad' : 'cnx.aide_id_local');
  /* le motif vient du serveur, jamais de l'adresse : un lien forgé n'affiche rien */
  const retour = ERREUR_RETOUR ? api(`/api/v1/auth/methods?erreur=${encodeURIComponent(ERREUR_RETOUR)}`, { publique: true }).then(r => r.erreur_retour, () => null) : null;
  ERREUR_RETOUR = null;
  hote.innerHTML = `<div class="auth-wrap">
    <aside class="auth-side">
      <div>${SOCLE.marque(true)}<p class="tagline">${esc(t('cnx.tagline'))}</p>
        <div class="auth-feats">${(SOCLE.fonctions || []).map(f => `<div class="auth-feat">${f}</div>`).join('')}<div class="auth-feat">${ICA.bouclier}${esc(t('cnx.feat_acces'))}</div></div></div>
      <div class="auth-bas"><div class="auth-host">${ICA.serveur}<span>${esc(etat.hote || location.host)}</span></div>${preferences()}</div>
    </aside>
    <main class="auth-main"><div class="auth-card" id="cx-carte"></div></main></div>`;
  brancherPreferences(hote);
  const carte = $('#cx-carte', hote);

  function premier() {
    carte.innerHTML = `<h1>${esc(t('cnx.titre'))}</h1><p class="lead">${esc(ts('cnx.lead'))}</p>
      ${expiree ? `<div class="note note-warn">${ICA.horloge}<span>${esc(t('cnx.expiree'))}</span></div>` : ''}
      <div id="cx-retour"></div>
      ${formulaire ? `<form class="form-pile" id="f-cnx" novalidate>
        <div class="champ"><label for="cx-u">${esc(t('cnx.identifiant'))}</label>
          <input class="input" id="cx-u" autocomplete="username" autocapitalize="none" spellcheck="false" required aria-describedby="cx-u-aide">
          <span class="aide" id="cx-u-aide">${esc(aideId)}</span></div>
        <div class="champ"><label for="cx-p">${esc(t('cnx.mdp'))}</label>
          <input class="input" id="cx-p" type="password" autocomplete="current-password" required></div>
        <div class="form-erreur" id="cx-err" role="alert"></div>
        <button class="btn btn-primary btn-grand btn-block" type="submit">${ICA.entrer}${esc(t('cnx.entrer'))}</button>
      </form>` : ''}
      ${etat.oidc && formulaire ? `<div class="ou">${esc(t('cnx.ou'))}</div>` : ''}
      ${etat.oidc ? `<a class="btn ${formulaire ? '' : 'btn-primary '}btn-grand btn-block btn-oidc" id="cx-oidc" href="/auth/oidc?suivant=${esc(encodeURIComponent(suivant))}">${ICA.cle}<span>${esc(t('cnx.oidc', { nom: etat.oidc_nom || t('source.oidc') }))}</span></a>` : ''}
      ${!etat.oidc && !formulaire ? `<div class="note note-warn">${ICA.alerte}<span>${esc(ts(etat.passerelle ? 'cnx.aucune_methode_portail' : 'cnx.aucune_methode'))}</span></div>` : ''}
      ${etat.passerelle ? `<p class="auth-pied">${ICA.passerelle}<span>${esc(ts('cnx.portail'))}</span></p>` : ''}
      <p class="auth-pied"><button type="button" class="lien-btn" id="cx-apropos">${esc(t('apropos.menu'))}</button><span class="faible">· v${esc(etat.version || '')}</span></p>`;
    $('#cx-apropos', carte).addEventListener('click', () => ouvrirAPropos());
    const zr = $('#cx-retour', carte);
    if (retour) retour.then(e => {
      if (!e) return;
      zr.innerHTML = `<div class="note note-danger" role="alert">${ICA.alerte}<span></span></div>`;
      $('span', zr).textContent = t('cnx.refus_keycloak', { e });
    });
    /* formulaire en haut, focus clavier sur l'identifiant ; OIDC actif : « ou » puis le bouton du fournisseur en
       dessous ; OIDC seul : focus sur son bouton */
    const form = $('#f-cnx', carte), k = $('#cx-oidc', carte);
    if (!form) { if (k) focusDiffere(k, carte); return; }
    const u = $('#cx-u', form), p = $('#cx-p', form), err = $('#cx-err', form);
    focusDiffere(u, carte);
    form.addEventListener('input', () => { err.textContent = ''; });
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const username = u.value.trim();
      if (!username) { err.textContent = t('cnx.err_id'); u.focus(); return; }
      if (!p.value) { err.textContent = t('cnx.err_mdp'); p.focus(); return; }
      await executer($('button[type="submit"]', form), async () => {
        try {
          const r = await api('/api/v1/auth/login', { method: 'POST', body: { username, password: p.value }, publique: true });
          if (r.etape) deuxieme(r); else surConnecte(r);
        } catch (ex) {
          err.textContent = texteRefus(ex);
          p.value = '';
          (ex.status === 429 ? u : p).focus();
        }
      });
    });
  }

  /* deuxième écran : code TOTP, ou enregistrement de l'application (compte créé « TOTP à la première connexion ») */
  function deuxieme(r) {
    const enrol = r.etape === 'totp_enrolement';
    carte.innerHTML = `<h1>${esc(t(enrol ? 'cnx.enrol_titre' : 'cnx.totp_titre'))}</h1><p class="lead">${esc(t(!enrol ? 'cnx.totp_lead' : r.facultatif ? 'cnx.enrol_lead_libre' : 'cnx.enrol_lead'))}</p>
      <form class="form-pile" id="f-totp" novalidate>${enrol ? htmlBlocTotp() : ''}${champCode6('cx-t', enrol ? 'wiz.totp_aide' : 'cnx.totp_aide')}
        <div class="form-erreur" id="cx-err" role="alert"></div>
        <div class="btn-ligne"><button type="button" class="btn btn-ghost" id="cx-retour-1">${esc(t('commun.revenir'))}</button>
          ${enrol && r.facultatif ? `<button type="button" class="btn" id="cx-sans">${esc(t('wiz.totp_sans'))}</button>` : ''}<button class="btn btn-primary" type="submit">${ICA.entrer}${esc(t(enrol ? 'wiz.activer' : 'cnx.valider'))}</button></div></form>`;
    const f = $('#f-totp', carte), c = $('#cx-t', f), err = $('#cx-err', f);
    if (enrol) remplirBlocTotp(f, r);
    focusDiffere(c, carte);
    $('#cx-retour-1', f).addEventListener('click', premier);
    const sans = $('#cx-sans', f);
    if (sans) sans.addEventListener('click', () => executer(sans, async () => {
      try { surConnecte(await api('/api/v1/auth/totp', { method: 'POST', body: { ticket: r.ticket, sans: true }, publique: true })); }
      catch (ex) { premier(); toast(texteRefus(ex), true); }
    }));
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const code = c.value.replace(/\s+/g, '');
      if (!/^\d{6}$/.test(code)) { err.textContent = t('cnx.err_totp'); c.focus(); return; }
      await executer($('button[type="submit"]', f), async () => {
        try { surConnecte(await api('/api/v1/auth/totp', { method: 'POST', body: { ticket: r.ticket, code }, publique: true })); }
        catch (ex) {
          c.value = '';
          if (ex.status === 400) { premier(); toast(texteRefus(ex), true); return; }
          err.textContent = texteRefus(ex); c.focus();
        }
      });
    });
  }
  premier();
}

/* ================================================================== assistant de premier démarrage (socle § 2.3) */
function ecranAssistant(hote, statut, { surFin, methodes }) {
  METHODES = methodes || METHODES;
  /* frise : étapes présentes seulement, numérotées dans l'ordre du socle (4 Machine : appliances seulement) */
  /* étapes propres de l'appli entre la double authentification et l'accès centralisé (Appli.etapes_installation) :
     SOCLE.etapesInstallation = [{ id, titre: clé, rendre(zone, { session, suite }) }] */
  const propres = (SOCLE.etapesInstallation || []).filter(e => (statut.steps || []).includes(e.id));
  const ETAPES = [['code', 'wiz.e_code'], ['account', 'wiz.e_compte'], ['totp', 'wiz.e_totp'], ...propres.map(e => [e.id, e.titre]), ['access', 'wiz.e_acces'], ['backup', 'wiz.e_sauvegarde'], ['done', 'wiz.e_fin']]
    .filter(([id]) => (statut.steps || []).includes(id));
  const totpPropose = (statut.steps || []).includes('totp');
  let session = null, cocheTotp = totpPropose && statut.totp_default !== false, nomCompte = statut.admin_user || `${SOCLE.appli}-admin`, totpActif = false, sauvegarde = null;
  hote.innerHTML = `<div class="setup-wrap">
    <div class="setup-marque">${SOCLE.marque()}<span class="setup-sous">${esc(t('wiz.titre_page'))}</span><span class="setup-hote mono">${esc(statut.hostname || location.host)}</span></div>
    <section class="card setup-carte">
      <div class="card-head">${ICA.bouclier}<span class="card-title">${esc(t('wiz.titre_page'))}</span>${preferences()}</div>
      <div class="wiz"><ol class="wiz-etapes"></ol><div class="wiz-main"></div></div>
    </section></div>`;
  brancherPreferences(hote);
  const liste = $('.wiz-etapes', hote), main = $('.wiz-main', hote);

  function cadre(id, lead, corps, cible) {
    const n = ETAPES.findIndex(([x]) => x === id);
    liste.innerHTML = KSetup.htmlFrise(ETAPES.map(([, lib]) => ({ titre: t(lib) })), n, { coche: ICA.coche });
    main.innerHTML = `<h3>${esc(t(ETAPES[n][1]))}</h3>${lead ? `<p class="wiz-lead">${esc(lead)}</p>` : ''}${corps}`;
    const f = (cible && $(cible, main)) || $('input:not([disabled]):not([type="hidden"]):not([type="checkbox"])', main) || $('button[type="submit"]', main);
    if (f) focusDiffere(f, main);
  }
  function erreurSession(ex, err) {
    if (ex.status === 400) {
      err.innerHTML = `${esc(texteRefus(ex))} <button type="button" class="btn btn-sm" data-recommencer>${esc(t('wiz.recommencer'))}</button>`;
      $('[data-recommencer]', err).addEventListener('click', () => location.reload());
    } else err.textContent = texteRefus(ex);
  }

  function etapeCode() {
    const autre = methodes && (methodes.oidc || methodes.ad || methodes.passerelle);
    cadre('code', ts('wiz.code_lead'), `<form class="form-pile" id="w-f" novalidate>
        <div class="champ"><label for="w-code">${esc(t('wiz.e_code'))}</label>
          <input class="input code-input mono" id="w-code" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="19" placeholder="XXXX-XXXX-XXXX-XXXX" required aria-describedby="w-code-aide">
          <span class="aide" id="w-code-aide">${esc(ts(methodes && methodes.appliance ? 'wiz.code_aide_console' : 'wiz.code_aide'))}</span></div>
        ${methodes && methodes.appliance ? '' : `<div class="note">${ICA.info}<span>${esc(t('wiz.code_nouveau'))} <code>docker exec ${esc(SOCLE.appli)} ${esc(SOCLE.appli)}-ctl enroll-code --new</code></span></div>`}
        <div class="form-erreur" id="w-err" role="alert"></div>
        <div class="btn-ligne">${autre ? `<button type="button" class="btn btn-ghost" id="w-cnx">${esc(t('wiz.vers_cnx'))}</button>` : ''}
          <button class="btn btn-primary" type="submit">${esc(t('wiz.continuer'))}${ICA.suite}</button></div></form>`);
    const f = $('#w-f', main), champ = $('#w-code', f), err = $('#w-err', f);
    const cnx = $('#w-cnx', f);
    if (cnx) cnx.addEventListener('click', () => surFin(null));
    /* mise en forme XXXX-XXXX-XXXX-XXXX pendant la saisie */
    champ.addEventListener('input', () => {
      const brut = champ.value.toUpperCase().replace(/[^0-9A-F]/g, '').slice(0, 16);
      champ.value = brut.replace(/(.{4})(?=.)/g, '$1-');
      err.textContent = '';
    });
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const code = champ.value.replace(/-/g, '');
      if (!code) { err.textContent = t('wiz.err_code_vide'); return; }
      await executer($('button[type="submit"]', f), async () => {
        try { session = (await api('/api/v1/setup/start', { method: 'POST', body: { code }, publique: true })).session; etapeCompte(); }
        catch (ex) {
          if (ex.status === 409) {
            err.innerHTML = `${esc(texteRefus(ex))} <button type="button" class="btn btn-sm" id="w-vers-cnx">${esc(t('wiz.vers_cnx'))}</button>`;
            $('#w-vers-cnx', f).addEventListener('click', () => location.reload());
          } else err.textContent = texteRefus(ex);
        }
      });
    });
  }

  function etapeCompte() {
    cadre('account', t('wiz.compte_lead'), `<form class="form-pile" id="w-f" novalidate>
        <div class="champ"><label for="w-u">${esc(t('cnx.identifiant'))}</label>
          <input class="input" id="w-u" autocomplete="username" autocapitalize="none" spellcheck="false" value="${esc(nomCompte)}" required aria-describedby="w-u-aide">
          <span class="aide" id="w-u-aide">${esc(t('wiz.id_aide'))}</span></div>
        <div class="champ"><label for="w-p">${esc(t('cnx.mdp'))}</label>
          <input class="input" id="w-p" type="password" autocomplete="new-password" minlength="12" required aria-describedby="w-p-aide">
          <span class="aide" id="w-p-aide">${esc(t('wiz.mdp_min'))}</span></div>
        <div class="champ"><label for="w-p2">${esc(t('wiz.mdp_conf'))}</label>
          <input class="input" id="w-p2" type="password" autocomplete="new-password" required></div>
        ${totpPropose ? `<label class="case case-forte"><input type="checkbox" id="w-totp"${cocheTotp ? ' checked' : ''}> ${esc(t('wiz.case_totp'))}</label>
        <span class="aide">${esc(t('wiz.case_totp_aide'))}</span>` : ''}
        <div class="form-erreur" id="w-err" role="alert"></div>
        <div class="btn-ligne">${statut.restore && (SOCLE.restaurer || (statut.steps || []).includes('backup')) ? `<button type="button" class="btn btn-ghost" id="w-restau">${ICA.m_sauvegarde}${esc(t('wiz.restaurer'))}</button>` : ''}<button class="btn btn-primary" type="submit">${esc(t('wiz.continuer'))}${ICA.suite}</button></div></form>`, '#w-p');
    const f = $('#w-f', main), u = $('#w-u', f), p = $('#w-p', f), p2 = $('#w-p2', f), err = $('#w-err', f);
    const br = $('#w-restau', f);
    if (br) br.addEventListener('click', SOCLE.restaurer ? etapeRestaurerAppli : etapeRestaurer);
    suiviMdp(p, $('#w-p-aide', f));
    f.addEventListener('input', () => { err.textContent = ''; });
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const username = u.value.trim();
      cocheTotp = totpPropose && $('#w-totp', f).checked;
      if (!/^[a-z][a-z0-9_-]{2,31}$/.test(username)) { err.textContent = t('wiz.err_id'); u.focus(); return; }
      if (p.value.length < 12) { err.textContent = t('wiz.err_mdp'); p.focus(); return; }
      if (p.value !== p2.value) { err.textContent = t('wiz.err_conf'); p2.focus(); return; }
      await executer($('button[type="submit"]', f), async () => {
        try {
          const r = await api('/api/v1/setup/account', { method: 'POST', body: { session, username, password: p.value, confirmation: p2.value, totp: cocheTotp }, publique: true });
          nomCompte = username;
          if (r && r.totp_secret) etapeTotp(r); else suiteApresTotp();
        } catch (ex) { erreurSession(ex, err); }
      });
    });
  }

  function etapeTotp(b) {
    cadre('totp', t('wiz.totp_lead'), `<form class="form-pile" id="w-f" novalidate>${htmlBlocTotp()}
        <div class="note">${ICA.horloge}<span>${esc(t('wiz.cle_note'))}</span></div>
        ${champCode6('w-t')}
        <div class="form-erreur" id="w-err" role="alert"></div>
        <div class="btn-ligne"><button type="button" class="btn btn-ghost" id="w-sans">${esc(t('wiz.totp_sans'))}</button>
          <button class="btn btn-primary" type="submit">${ICA.bouclier}${esc(t('wiz.activer'))}</button></div></form>`, '#w-t');
    const f = $('#w-f', main), c = $('#w-t', f), err = $('#w-err', f);
    remplirBlocTotp(f, b);
    $('#w-sans', f).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      try { await api('/api/v1/setup/totp', { method: 'POST', body: { session, sans: true }, publique: true }); suiteApresTotp(); }
      catch (ex) { erreurSession(ex, err); }
    }));
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const code = c.value.replace(/\s+/g, '');
      if (!/^\d{6}$/.test(code)) { err.textContent = t('cnx.err_totp'); c.focus(); return; }
      await executer($('button[type="submit"]', f), async () => {
        try { await api('/api/v1/setup/totp', { method: 'POST', body: { session, code }, publique: true }); totpActif = true; suiteApresTotp(); }
        catch (ex) { c.value = ''; if (ex.status === 401) { err.textContent = t('wiz.err_totp'); c.focus(); } else erreurSession(ex, err); }
      });
    });
  }
  function suiteApresTotp() { propre(0); }
  function propre(i) {
    if (i >= propres.length) { versAcces(); return; }
    cadre(propres[i].id, '', '<div id="w-propre"></div>');
    propres[i].rendre($('#w-propre', main), { session, suite: () => propre(i + 1), erreur: erreurSession, statut });
    const f = $('#w-propre input:not([type="checkbox"]), #w-propre button', main);
    if (f) focusDiffere(f, main);
  }
  /* restauration propre à l'appli (elle garde sa page Sauvegarde) : SOCLE.restaurer(zone, { session, retour }) */
  function etapeRestaurerAppli() {
    cadre('account', '', '<div id="w-propre"></div>');
    $('h3', main).textContent = t('sv.restaurer');
    SOCLE.restaurer($('#w-propre', main), { session, retour: etapeCompte, erreur: erreurSession });
  }
  function versAcces() { if (ETAPES.some(([x]) => x === 'access')) etapeAcces(); else apresAcces(); }
  function apresAcces() { if (ETAPES.some(([x]) => x === 'backup')) etapeSauvegarde(); else etapeFin(); }

  /* restaurer une sauvegarde au lieu de créer le compte : fichier envoyé ou pris sur une destination */
  function etapeRestaurer() {
    cadre('account', ts('wiz.restau_lead'), `<div class="form-pile"><div id="w-rf"></div>
      <details class="avance"><summary>${ICA.serveur} ${esc(t('wiz.restau_dest'))}</summary><div id="w-rd"></div>
        <div class="form-erreur" role="alert" id="w-rd-err"></div><div class="btn-ligne"><button type="button" class="btn" id="w-rd-l">${esc(t('sv.lister_dest'))}</button></div><div id="w-rd-liste"></div></details>
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" id="w-retour">${esc(t('wiz.restau_retour'))}</button></div></div>`);
    $('h3', main).textContent = t('sv.restaurer');
    const pan = panneauRestauration($('#w-rf', main), { id: 'wr', base: '/api/v1/setup/restore', corps: { session }, entetes: { 'X-Setup-Session': session } });
    const fd = formDestination($('#w-rd', main), { type: 'smb' }, false, 'wrd');
    let brouillon = null;
    $('#w-rd-l', main).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      const zl = $('#w-rd-liste', main), e2 = $('#w-rd-err', main);
      e2.textContent = ''; zl.innerHTML = htmlChargement();
      brouillon = fd.lire();
      try { zl.innerHTML = htmlListeKbak(await api('/api/v1/setup/restore/list', { method: 'POST', body: Object.assign({ session }, brouillon), publique: true })); }
      catch (ex) { zl.innerHTML = ''; if (/SHA256:/.test(ex.message)) resultatEssai(e2, ex, fd); else erreurSession(ex, e2); }
    }));
    $('#w-rd-liste', main).addEventListener('click', async e => {
      const b = e.target.closest('[data-restaurer]');
      if (!b) return;
      try { pan.montrer(await api('/api/v1/setup/restore/fetch', { method: 'POST', body: Object.assign({ session, nom: b.dataset.restaurer }, brouillon), publique: true })); $('#w-rf', main).scrollIntoView({ block: 'start' }); }
      catch (ex) { erreurSession(ex, $('#w-rd-err', main)); }
    });
    $('#w-retour', main).addEventListener('click', etapeCompte);
  }

  /* sauvegarde planifiée proposée dès l'assistant (quotidienne 02:00, rétention 14) */
  function etapeSauvegarde() {
    cadre('backup', ts('wiz.sauv_lead'), `<form class="form-pile" id="w-f" novalidate>
        <div class="champ"><label for="w-sp">${esc(t('sv.phrase'))}</label><input class="input" id="w-sp" type="password" autocomplete="new-password" minlength="12" aria-describedby="w-sp-aide"><span class="aide" id="w-sp-aide">${esc(t('sv.phrase_aide'))}</span></div>
        <div class="champ"><label for="w-sp2">${esc(t('wiz.mdp_conf'))}</label><input class="input" id="w-sp2" type="password" autocomplete="new-password"></div>
        <label class="case case-forte"><input type="checkbox" id="w-sa" checked> ${esc(t('sv.planif_case'))}</label>
        <div class="form-2"><div class="champ"><label for="w-sh">${esc(t('sv.heure'))}</label><input class="input mono" id="w-sh" type="time" value="02:00"></div>
          <div class="champ"><label for="w-sr">${esc(t('sv.retention'))}</label><input class="input" id="w-sr" inputmode="numeric" value="14"></div></div>
        <details class="avance" open><summary>${ICA.serveur} ${esc(t('sv.destination'))}</summary><div id="w-sd"></div></details>
        <div data-essai></div><div class="form-erreur" id="w-err" role="alert"></div>
        <div class="btn-ligne"><button type="button" class="btn btn-ghost" id="w-passer">${esc(t('wiz.passer'))}</button><button type="button" class="btn" id="w-st">${ICA.test}${esc(t('sv.tester'))}</button>
          <button class="btn btn-primary" type="submit">${esc(t('wiz.continuer'))}${ICA.suite}</button></div></form>`, '#w-sp');
    const f = $('#w-f', main), err = $('#w-err', f), essai = $('[data-essai]', f);
    const fd = formDestination($('#w-sd', f), { type: 'local' }, false, 'wsd');
    $('#w-passer', f).addEventListener('click', () => { sauvegarde = null; etapeFin(); });
    $('#w-st', f).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      essai.innerHTML = htmlChargement();
      try { resultatEssai(essai, null, fd, await api('/api/v1/setup/appbackup/test', { method: 'POST', body: Object.assign({ session }, fd.lire()), publique: true })); }
      catch (ex) { resultatEssai(essai, ex, fd); }
    }));
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const ph = $('#w-sp', f).value;
      if (ph.length < 12) { err.textContent = t('sv.err_phrase'); $('#w-sp', f).focus(); return; }
      if (ph !== $('#w-sp2', f).value) { err.textContent = t('sv.err_phrase_conf'); $('#w-sp2', f).focus(); return; }
      await executer($('button[type="submit"]', f), async () => {
        try {
          const corps = Object.assign({ session, phrase: ph, phrase_confirmation: ph, planif: { actif: $('#w-sa', f).checked, heure: $('#w-sh', f).value || '02:00' }, retention: parseInt($('#w-sr', f).value, 10) || 14 }, fd.lire());
          sauvegarde = await api('/api/v1/setup/appbackup', { method: 'PUT', body: corps, publique: true });
          etapeFin();
        } catch (ex) { erreurSession(ex, err); }
      });
    });
  }

  /* étape 5 : connexion OIDC (choix du fournisseur, test aller-retour) et/ou Active Directory, mêmes formulaires que
     la page Accès & sécurité */
  function etapeAcces() {
    const m = Array.isArray(statut.access_methods) ? statut.access_methods : ['oidc', 'ad'];
    cadre('access', ts('wiz.acces_lead'), `<div class="form-pile">
      ${m.includes('oidc') ? `<details class="avance" open><summary>${ICA.cle} ${esc(t('wiz.oidc_titre'))}</summary><div id="w-oidc"></div></details>` : ''}
      ${m.includes('ad') ? `<details class="avance"${m.includes('oidc') ? '' : ' open'}><summary>${ICA.annuaire} Active Directory (LDAPS)</summary><div id="w-ad"></div></details>` : ''}
      <div class="form-erreur" id="w-err" role="alert"></div>
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" id="w-passer">${esc(t('wiz.passer'))}</button>
        <button type="button" class="btn btn-primary" id="w-suite">${esc(t('wiz.continuer'))}${ICA.suite}</button></div></div>`, '#w-suite');
    const err = $('#w-err', main);
    const ecrire = async (quoi, corps) => (await api('/api/v1/setup/access', { method: 'PUT', body: { session, [quoi]: corps }, publique: true })).access;
    const tester = (quoi, extra) => api('/api/v1/setup/access/test', { method: 'POST', body: Object.assign({ session, kind: quoi }, extra || {}), publique: true });
    api('/api/v1/auth/methods', { publique: true }).catch(() => null);
    if (m.includes('oidc')) formOidc($('#w-oidc', main), { oidc: { actif: false, fournisseur: 'autre', client_id: SOCLE.appli }, oidc_fournisseurs: statut.oidc_fournisseurs || [] },
      { enregistrer: c => ecrire('oidc', c), tester: () => tester('oidc'), erreur: e => erreurSession(e, err),
        essai: () => api('/api/v1/setup/access/trial', { method: 'POST', body: { session }, publique: true }),
        resultat: () => api('/api/v1/setup/access/trial/result', { method: 'POST', body: { session }, publique: true }) });
    if (m.includes('ad')) formAd($('#w-ad', main), { ad: { actif: false, serveurs: [], starttls: false, verifier_tls: true, ca_pem: '', base_dn: '', compte_liaison: '', attribut_utilisateur: 'sAMAccountName', groupes_admin: [], groupes_operateur: [], groupes_lecture: [], mot_de_passe_defini: false } },
      { enregistrer: c => ecrire('ad', c), tester: x => tester('ad', x), erreur: e => erreurSession(e, err) });
    $('#w-passer', main).addEventListener('click', apresAcces);
    $('#w-suite', main).addEventListener('click', apresAcces);
  }

  function etapeFin() {
    const adresse = location.origin;
    cadre('done', ts('wiz.fin_lead'), `<ul class="specs">
        <li><span class="k">${esc(t('wiz.r_adresse'))}</span><span class="v mono">${esc(adresse)}</span></li>
        <li><span class="k">${esc(t('wiz.r_compte'))}</span><span class="v">${esc(nomCompte)} · ${esc(t('role.admin'))}</span></li>
        <li><span class="k">${esc(t('wiz.r_totp'))}</span><span class="v">${esc(t(totpActif ? 'commun.oui' : 'commun.non'))}</span></li>
        ${!ETAPES.some(([x]) => x === 'backup') ? '' : `<li><span class="k">${esc(t('adm.sauvegarde'))}</span><span class="v">${sauvegarde && sauvegarde.planif.actif ? `${esc(t('sv.planif_tous', { h: sauvegarde.planif.heure }))} → <span class="mono">${esc(sauvegarde.destination_libelle)}</span>` : esc(t('sv.planif_off'))}</span></li>`}
        <li><span class="k">${esc(t('wiz.r_secours'))}</span><span class="v">${statut.appliance ? esc(t('wiz.r_secours_console')) : `<code>docker exec ${esc(SOCLE.appli)} ${esc(SOCLE.appli)}-ctl reset-admin</code>`}</span></li>
        <li><span class="k">${esc(t('wiz.r_liens'))}</span><span class="v"><a href="#/ports" data-fin="#/ports">${esc(t('adm.ports'))}</a> · <a href="#/access" data-fin="#/access">${esc(t('adm.acces'))}</a></span></li>
      </ul><div class="form-erreur" id="w-err" role="alert"></div>
      <div class="btn-ligne"><button type="button" class="btn btn-primary" id="w-ouvrir">${ICA.entrer}${esc(t('wiz.ouvrir'))}</button></div>`, '#w-ouvrir');
    const err = $('#w-err', main);
    const finir = async ancre => {
      try {
        const moi = await api('/api/v1/setup/finish', { method: 'POST', body: { session }, publique: true });
        surFin(moi, ancre);
        toast(ts('wiz.bienvenue', { u: nomCompte }));
      } catch (ex) { erreurSession(ex, err); }
    };
    $('#w-ouvrir', main).addEventListener('click', e => executer(e.currentTarget, () => finir('#/access')));
    main.querySelectorAll('[data-fin]').forEach(a => a.addEventListener('click', e => { e.preventDefault(); finir(a.dataset.fin); }));
  }

  if (ETAPES.some(([x]) => x === 'code')) etapeCode(); else etapeCompte();
}

/* ================================================================== formulaires OIDC / Active Directory
   (page Accès & sécurité et étape « Accès centralisé » de l'assistant) ;
   fonctions : enregistrer(corps) -> config publique, tester(extra) -> résultat, erreur(ex) facultatif */
function htmlSecret(id, libelle, defini) {
  return `<div class="champ"><label for="${id}">${esc(libelle)} ${defini ? `<span class="pill pill-ok">${esc(t('ac.defini'))}</span>` : `<span class="pill pill-warn">${esc(t('ac.non_defini'))}</span>`}</label>
    <input class="input" id="${id}" type="password" autocomplete="new-password" spellcheck="false" placeholder="${esc(t(defini ? 'ac.secret_inchange' : 'ac.secret_saisir'))}">
    ${defini ? `<label class="case"><input type="checkbox" id="${id}-effacer"> ${esc(t('ac.effacer'))}</label>` : ''}</div>`;
}
function lireSecret(form, id) {
  const eff = $(`#${id}-effacer`, form);
  if (eff && eff.checked) return '';
  const v = $(`#${id}`, form).value;
  return v ? v : undefined;
}
function suivi(form, marque) {
  let sale = false;
  const maj = v => { sale = v; marque.hidden = !v; };
  form.addEventListener('input', e => { if (!e.target.closest('[data-hors-suivi]')) maj(true); });
  form.addEventListener('change', e => { if (!e.target.closest('[data-hors-suivi]')) maj(true); });
  return { sale: () => sale, propre: () => maj(false), toucher: () => maj(true) };
}
function champsGroupes(prefixe, o, s, aideAdmin) {
  const ex = { ga: `dl-${SOCLE.appli}-admins`, go: `dl-${SOCLE.appli}-operateurs`, gl: `dl-${SOCLE.appli}-lecture` };
  const j = (cle, id, v) => champJetons({ valeurs: v || [], titre: t(cle) + ' ' + t('ac.entree_ajouter'), id: `${prefixe}-${id}`, placeholder: t('ac.ex_groupe', { g: ex[id] }), surChangement: s.toucher });
  const r = { a: j('ac.g_admin', 'ga', o.groupes_admin), o: j('ac.g_operateur', 'go', o.groupes_operateur), l: j('ac.g_lecture', 'gl', o.groupes_lecture) };
  const html = `<div class="form-3">
    <div class="champ"><label>${esc(t('ac.g_admin'))}</label><div data-j="${prefixe}-ga"></div><span class="aide">${esc(aideAdmin)}</span></div>
    <div class="champ"><label>${esc(t('ac.g_operateur'))}</label><div data-j="${prefixe}-go"></div><span class="aide">${esc(t('ac.g_operateur_aide'))}</span></div>
    <div class="champ"><label>${esc(t('ac.g_lecture'))}</label><div data-j="${prefixe}-gl"></div><span class="aide">${esc(t('ac.g_lecture_aide'))}</span></div></div>`;
  return { html, poser: f => { $(`[data-j="${prefixe}-ga"]`, f).replaceWith(r.a.el); $(`[data-j="${prefixe}-go"]`, f).replaceWith(r.o.el); $(`[data-j="${prefixe}-gl"]`, f).replaceWith(r.l.el); },
    valeurs: () => ({ groupes_admin: r.a.valeurs(), groupes_operateur: r.o.valeurs(), groupes_lecture: r.l.valeurs() }) };
}
/* ------------------------------------------------------------------ connexion OIDC (fournisseurs préréglés)
   Le choix du fournisseur ne fait que préremplir (émetteur modèle, portées, claims, type de client : liste
   `oidc_fournisseurs` du serveur, ksocle/admin/oidc.py) ; les consignes « à déclarer » sont les textes oidc.d_<id>.
   fx : enregistrer(corps), tester() (découverte), essai() -> {url}, resultat() -> {attente} | résultat, erreur(ex). */
const OIDC_PRESET = ['emetteur', 'portees', 'claim_groupes', 'claim_utilisateur', 'type_client'];
const OIDC_CLAIMS_UTIL = ['preferred_username', 'email', 'upn', 'sub', 'name'];
const OIDC_ROLES = [['a', 'admin', 'groupes_admin'], ['o', 'operator', 'groupes_operateur'], ['l', 'reader', 'groupes_lecture']];
const oidcPreset = (liste, id) => (Array.isArray(liste) ? liste : []).find(p => p.id === id) || null;
const oidcNomFournisseur = p => (!p ? t('source.oidc') : p.id === 'autre' ? t('oidc.autre') : p.nom);
/* modèle d'émetteur -> HTML échappé, parties {…} à remplacer dans des <mark> */
const htmlModele = s => esc(s).replace(/\{[^{}]*\}/g, m => `<mark class="a-remplacer">${m}</mark>`);
/* préremplissage vers le préréglage `vers` depuis `de` : valeurs à poser, et champs saisis (non vides, différents
   du préréglage précédent et du nouveau) qui seraient écrasés -> confirmation */
function oidcPreremplir(actuel, de, vers) {
  const valeurs = {}, ecrases = [];
  for (const k of OIDC_PRESET) {
    const v = vers && vers[k];
    if (v === undefined || v === null || v === '') continue;
    const a = String((actuel && actuel[k]) || '').trim();
    if (a && a !== v && !(de && a === de[k])) ecrases.push(k);
    valeurs[k] = v;
  }
  return { valeurs, ecrases };
}
/* groupes d'un rôle : identifiant (nom, /chemin, GUID, rôle) + libellé facultatif, envoyés en {id, libelle} */
function champGroupesOidc({ id, titre, valeurs, libelles, surChangement }) {
  const liste = (valeurs || []).map(g => ({ id: String(g), libelle: String((libelles || {})[g] || '') }));
  const el = document.createElement('div');
  el.className = 'grp-oidc';
  el.innerHTML = `<div class="jetons grp-boite"><input type="text" class="grp-id" id="${esc(id)}" spellcheck="false" autocomplete="off" maxlength="256" aria-label="${esc(titre)} — ${esc(t('oidc.g_id'))}" placeholder="${esc(t('oidc.g_id_ex'))}"></div>
    <input type="text" class="input grp-lib" spellcheck="false" autocomplete="off" maxlength="100" aria-label="${esc(titre)} — ${esc(t('oidc.g_libelle'))}" placeholder="${esc(t('oidc.g_libelle'))}">
    <button type="button" class="btn btn-sm grp-ajout">${ICA.plus}${esc(t('oidc.g_ajouter'))}</button>`;
  const boite = $('.grp-boite', el), saisie = $('.grp-id', el), lib = $('.grp-lib', el);
  function dessiner() {
    boite.querySelectorAll('.jeton').forEach(j => j.remove());
    liste.forEach((g, i) => {
      const j = document.createElement('span');
      j.className = 'jeton jeton-grp';
      j.title = g.libelle ? `${g.id} — ${g.libelle}` : g.id;
      const a = document.createElement('span'); a.className = 'grp-v mono'; a.textContent = g.id;
      j.appendChild(a);
      if (g.libelle) { const b = document.createElement('span'); b.className = 'grp-l'; b.textContent = g.libelle; j.appendChild(b); }
      const x = document.createElement('button');
      x.type = 'button'; x.textContent = '×'; x.setAttribute('aria-label', t('oidc.g_retirer', { g: g.id }));
      x.addEventListener('click', () => { liste.splice(i, 1); dessiner(); saisie.focus(); if (surChangement) surChangement(); });
      j.appendChild(x);
      boite.insertBefore(j, saisie);
    });
  }
  function ajouter(v, l) {
    const g = String(v || '').trim();
    if (!g) return false;
    const x = liste.find(e => e.id === g);
    if (x) { if (l) x.libelle = String(l).trim(); }
    else liste.push({ id: g, libelle: String(l || '').trim() });
    dessiner();
    if (surChangement) surChangement();
    return true;
  }
  const depuisSaisie = () => { if (ajouter(saisie.value, lib.value)) { saisie.value = ''; lib.value = ''; saisie.focus(); } };
  [saisie, lib].forEach(c => c.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); depuisSaisie(); } }));
  $('.grp-ajout', el).addEventListener('click', depuisSaisie);
  boite.addEventListener('click', e => { if (e.target === boite) saisie.focus(); });
  dessiner();
  return { el, ajouter, contient: g => liste.some(e => e.id.toLowerCase() === String(g).toLowerCase()), valeurs: () => liste.map(e => ({ id: e.id, libelle: e.libelle })) };
}
/* origine de la page si elle est servie en http(s) (une page ouverte en file:// n'a pas d'origine utilisable) */
const origineHttp = () => (/^https?:\/\//.test(location.origin) ? location.origin : '');
const htmlAttention = (txt, role = 'status') => `<div class="resultat attention" role="${role}">${ICA.info}<span>${esc(txt)}</span></div>`;
function formOidc(z, cfg, fx) {
  if (z._arreterEssai) z._arreterEssai();
  const o = Object.assign({ actif: false, fournisseur: 'autre', nom_affiche: '', emetteur: '', client_id: SOCLE.appli, type_client: 'confidentiel', auth_client: 'auto',
    portees: 'openid profile email', claim_groupes: 'groups', claim_utilisateur: 'preferred_username', url_publique: '', ca_pem: '', groupes_admin: [], groupes_operateur: [], groupes_lecture: [], libelles: {}, secret_defini: false }, cfg.oidc || {});
  const fourn = Array.isArray(cfg.oidc_fournisseurs) ? cfg.oidc_fournisseurs : [];
  const id = z.id || 'oidc';
  let courant = oidcPreset(fourn, o.fournisseur) ? o.fournisseur : (fourn.length ? 'autre' : o.fournisseur);
  const radio = (nom, v, lib, coche) => `<label class="case choix-radio"><input type="radio" name="${id}-${nom}" value="${esc(v)}"${coche ? ' checked' : ''}> ${esc(lib)}</label>`;
  z.innerHTML = `<form class="form-pile oidc-form" novalidate>
    ${fourn.length ? `<fieldset class="oidc-fourn"><legend class="oidc-titre" id="${id}-fl">${esc(t('oidc.fournisseur'))}</legend>
      <div class="fourn-grille" role="radiogroup" aria-labelledby="${id}-fl" aria-describedby="${id}-fa">${fourn.map(p => `<label class="fourn">
        <input type="radio" name="${id}-fourn" value="${esc(p.id)}"${p.id === courant ? ' checked' : ''}><span class="fourn-ico" aria-hidden="true">${p.id === 'autre' ? ICA.passerelle : ICA.cle}</span><span class="fourn-nom">${esc(oidcNomFournisseur(p))}</span></label>`).join('')}</div>
      <span class="aide" id="${id}-fa">${esc(t('oidc.fournisseur_aide'))}</span></fieldset>` : ''}
    <section class="oidc-section"><h4 class="oidc-titre">${esc(t('oidc.s_connexion'))}</h4>
      <div class="champ"><label for="${id}-em">${esc(t('ac.o_emetteur'))}</label>
        <input class="input mono" id="${id}-em" data-c="emetteur" type="text" inputmode="url" spellcheck="false" autocomplete="off" value="${esc(o.emetteur)}" aria-describedby="${id}-em-m ${id}-em-a">
        <div class="modele" id="${id}-em-m" data-modele></div>
        <span class="aide" id="${id}-em-a" data-aide-em></span></div>
      <div class="champ"><label for="${id}-ca">${esc(t('ac.a_ca'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label>
        <textarea class="input mono zone-pem" id="${id}-ca" data-c="ca_pem" rows="3" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----&#10;…&#10;-----END CERTIFICATE-----" aria-describedby="${id}-ca-a">${esc(o.ca_pem)}</textarea>
        <span class="aide" id="${id}-ca-a">${esc(t('oidc.ca_aide'))}</span></div>
      <div class="form-2">
        <div class="champ"><label for="${id}-cid">${esc(t('oidc.client_id'))}</label><input class="input mono" id="${id}-cid" data-c="client_id" spellcheck="false" autocomplete="off" placeholder="${esc(SOCLE.appli)}" value="${esc(o.client_id)}"></div>
        <div class="champ"><span class="lbl" id="${id}-tcl">${esc(t('oidc.type_client'))}</span>
          <div class="choix-ligne" role="radiogroup" aria-labelledby="${id}-tcl" aria-describedby="${id}-tca">${radio('tc', 'confidentiel', t('oidc.tc_confidentiel'), o.type_client !== 'public')}${radio('tc', 'public', t('oidc.tc_public'), o.type_client === 'public')}</div>
          <span class="aide" id="${id}-tca" data-aide-tc></span>${o.secret_defini ? `<span class="aide warn-txt" data-tc-efface hidden>${esc(t('oidc.tc_public_efface'))}</span>` : ''}</div>
      </div>
      <div class="champ"><label for="${id}-url">${esc(ts('ac.o_url'))}</label>
        <input class="input mono" id="${id}-url" data-c="url_publique" type="text" inputmode="url" spellcheck="false" autocomplete="off" placeholder="https://${esc(SOCLE.appli)}.exemple.lan" value="${esc(o.url_publique || origineHttp())}" aria-describedby="${id}-url-a">
        <span class="aide" id="${id}-url-a">${esc(t('ac.o_url_aide'))}</span></div>
      <div data-secret>${htmlSecret(`${id}-sec`, t('ac.o_secret'), o.secret_defini)}</div>
    </section>
    <section class="oidc-section"><h4 class="oidc-titre">${esc(t('oidc.s_bouton'))}</h4>
      <div class="champ"><label for="${id}-nom">${esc(t('oidc.nom_affiche'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label>
        <input class="input" id="${id}-nom" data-c="nom_affiche" maxlength="60" autocomplete="off" value="${esc(o.nom_affiche)}" aria-describedby="${id}-nom-a">
        <span class="aide" id="${id}-nom-a" data-apercu></span></div>
    </section>
    <section class="oidc-section"><h4 class="oidc-titre">${esc(t('oidc.s_claims'))}</h4>
      <div class="champ"><label for="${id}-po">${esc(t('ac.o_portees'))}</label><input class="input mono" id="${id}-po" data-c="portees" spellcheck="false" autocomplete="off" value="${esc(o.portees)}" aria-describedby="${id}-po-a"><span class="aide" id="${id}-po-a">${esc(t('oidc.portees_aide'))}</span></div>
      <div class="form-2">
        <div class="champ"><label for="${id}-cg">${esc(t('ac.o_claim_groupes'))}</label><input class="input mono" id="${id}-cg" data-c="claim_groupes" spellcheck="false" autocomplete="off" value="${esc(o.claim_groupes)}" aria-describedby="${id}-cg-a"><span class="aide" id="${id}-cg-a" data-aide-cg></span></div>
        <div class="champ"><label for="${id}-cu">${esc(t('ac.o_claim_util'))}</label><input class="input mono" id="${id}-cu" data-c="claim_utilisateur" list="${id}-cu-l" spellcheck="false" autocomplete="off" value="${esc(o.claim_utilisateur)}" aria-describedby="${id}-cu-a">
          <datalist id="${id}-cu-l" aria-label="${esc(t('oidc.cu_liste'))}">${OIDC_CLAIMS_UTIL.map(x => `<option value="${x}"></option>`).join('')}</datalist><span class="aide" id="${id}-cu-a">${esc(t('oidc.cu_aide'))}</span></div>
      </div>
    </section>
    <section class="oidc-section"><h4 class="oidc-titre">${esc(t('oidc.s_groupes'))}</h4>
      <p class="aide oidc-g-aide">${esc(t('oidc.g_aide'))}</p>
      ${OIDC_ROLES.map(([k, , cle]) => `<div class="champ grp-champ"><label for="${id}-g${k}">${esc(t({ a: 'ac.g_admin', o: 'ac.g_operateur', l: 'ac.g_lecture' }[k]))}</label><div data-g="${k}"></div>
        <span class="aide">${esc(t({ a: 'ac.g_admin_aide_o', o: 'ac.g_operateur_aide', l: 'ac.g_lecture_aide' }[k]))}</span></div>`).join('')}
    </section>
    <details class="avance oidc-avance"><summary>${ICA.m_reglages} ${esc(t('oidc.s_avance'))}</summary><div class="form-pile">
      <div class="champ"><label for="${id}-ac">${esc(t('oidc.auth_client'))}</label>
        <select class="input" id="${id}-ac" data-c="auth_client" aria-describedby="${id}-ac-a">${[['auto', 'oidc.ac_auto'], ['client_secret_basic', 'oidc.ac_basic'], ['client_secret_post', 'oidc.ac_post']].map(([v, k]) => `<option value="${v}"${v === o.auth_client ? ' selected' : ''}>${esc(t(k))}</option>`).join('')}</select>
        <span class="aide" id="${id}-ac-a" data-aide-ac></span></div>
    </div></details>
    <div class="a-declarer" data-declarer>
      <div class="ad-titre" data-declarer-titre></div>
      <div class="ad-ligne"><span class="k">${esc(t('oidc.k_redirect'))}</span><code data-redir></code><button type="button" class="btn btn-sm" data-copie="redir">${esc(t('commun.copier'))}</button></div>
      <div class="ad-ligne" data-ligne-postlo><span class="k">${esc(t('oidc.k_postlogout'))}</span><code data-postlo></code><button type="button" class="btn btn-sm" data-copie="postlo">${esc(t('commun.copier'))}</button></div>
      <div class="ad-ligne"><span class="k">${esc(t('oidc.k_portees'))}</span><code data-d-portees></code><button type="button" class="btn btn-sm" data-copie="d-portees">${esc(t('commun.copier'))}</button></div>
      <div class="ad-ligne"><span class="k">${esc(t('oidc.k_type'))}</span><span class="ad-v" data-d-type></span><span></span></div>
      <div class="ad-aide" data-sans-fin hidden>${ICA.info}<span>${esc(ts('oidc.sans_fin_session'))}</span></div>
      <ul class="ad-consignes" data-consignes></ul>
      <div class="ad-aide">${esc(t('ac.o_declarer_aide'))}</div>
    </div>
    <label class="case case-forte"><input type="checkbox" data-c="actif"${o.actif ? ' checked' : ''}> ${esc(t('ac.o_activer'))}</label>
    <div class="form-erreur" role="alert" data-err></div><div data-res aria-live="polite"></div>
    <div class="btn-ligne"><span class="non-enreg" data-sale hidden>${esc(t('ac.non_enreg'))}</span>
      <button type="button" class="btn" data-tester title="${esc(t('ac.o_tester_titre'))}">${ICA.test}${esc(t('oidc.decouvrir'))}</button>
      ${fx.essai ? `<button type="button" class="btn" data-essai title="${esc(t('oidc.essayer_titre'))}">${ICA.entrer}${esc(t('oidc.essayer'))}</button>` : ''}
      <button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div>
  </form>`;
  const f = $('form', z);
  const s = suivi(f, $('[data-sale]', f));
  const c = n => $(`[data-c="${n}"]`, f);
  const res = $('[data-res]', f);
  const groupes = {};
  OIDC_ROLES.forEach(([k, , cle]) => {
    groupes[k] = champGroupesOidc({ id: `${id}-g${k}`, titre: t({ a: 'ac.g_admin', o: 'ac.g_operateur', l: 'ac.g_lecture' }[k]), valeurs: o[cle], libelles: o.libelles, surChangement: s.toucher });
    $(`[data-g="${k}"]`, f).replaceWith(groupes[k].el);
  });
  const typeClient = () => (($(`input[name="${id}-tc"]:checked`, f) || {}).value || 'confidentiel');
  const lire = () => ({ emetteur: c('emetteur').value.trim(), portees: c('portees').value.trim(), claim_groupes: c('claim_groupes').value.trim(), claim_utilisateur: c('claim_utilisateur').value.trim(), type_client: typeClient() });

  function majModele() {
    const v = c('emetteur').value, m = $('[data-modele]', f);
    const modele = /[{}]/.test(v);
    c('emetteur').setAttribute('aria-invalid', String(modele));
    m.innerHTML = modele ? `<span class="modele-lib">${esc(t('oidc.modele_aide'))}</span> <code>${htmlModele(v)}</code>` : '';
  }
  function majApercu() {
    const p = oidcPreset(fourn, courant);
    const nom = c('nom_affiche').value.trim() || oidcNomFournisseur(p);
    c('nom_affiche').placeholder = oidcNomFournisseur(p);
    $('[data-apercu]', f).textContent = t('oidc.nom_apercu', { b: t('cnx.oidc', { nom }) });
    $('[data-declarer-titre]', f).textContent = p && p.id !== 'autre' ? t('oidc.declarer', { nom: p.nom }) : t('ac.o_declarer');
  }
  function majType() {
    const pub = typeClient() === 'public';
    $('[data-secret]', f).hidden = pub;
    const ef = $('[data-tc-efface]', f);
    if (ef) ef.hidden = !pub;
    c('auth_client').disabled = pub;
    $('[data-aide-tc]', f).textContent = ts(pub ? 'oidc.tc_public_aide' : 'oidc.tc_confidentiel_aide');
    $('[data-aide-ac]', f).textContent = t(pub ? 'oidc.ac_public' : 'oidc.ac_aide');
    $('[data-d-type]', f).textContent = t(pub ? 'oidc.tc_public' : 'oidc.tc_confidentiel');
  }
  function majRedir() {
    const base = (c('url_publique').value.trim() || origineHttp()).replace(/\/+$/, '');
    $('[data-redir]', f).textContent = base + '/auth/callback';
    $('[data-postlo]', f).textContent = base + '/';
    $('[data-d-portees]', f).textContent = c('portees').value.trim();
  }
  function majFournisseur() {
    const p = oidcPreset(fourn, courant);
    const pid = p ? p.id : 'autre';
    c('emetteur').placeholder = (p && p.emetteur) || 'https://idp.exemple.lan';
    $('[data-aide-em]', f).textContent = `${t(`oidc.e_${pid}`)} — ${t('ac.o_emetteur_aide')}`;
    $('[data-aide-cg]', f).textContent = t(`oidc.cg_${pid}`);
    const fin = !p || p.end_session !== false;
    $('[data-ligne-postlo]', f).hidden = !fin;
    $('[data-sans-fin]', f).hidden = fin;
    const ul = $('[data-consignes]', f);
    ul.textContent = '';
    t(`oidc.d_${pid}`).split('\n').filter(Boolean).forEach(l => { const li = document.createElement('li'); li.textContent = l; ul.appendChild(li); });
    majApercu();
  }
  function poser(valeurs) {
    for (const [k, v] of Object.entries(valeurs)) {
      if (k === 'type_client') { const r = $(`input[name="${id}-tc"][value="${v === 'public' ? 'public' : 'confidentiel'}"]`, f); if (r) r.checked = true; }
      else c(k).value = v;
    }
    s.toucher();
    majModele(); majType(); majRedir();
  }
  majFournisseur(); majModele(); majType(); majRedir();
  c('emetteur').addEventListener('input', majModele);
  /* au focus, la première partie {…} du modèle est sélectionnée : il suffit de taper la valeur */
  c('emetteur').addEventListener('focus', () => {
    const m = /\{[^{}]*\}/.exec(c('emetteur').value);
    if (m) setTimeout(() => { if (document.activeElement === c('emetteur')) c('emetteur').setSelectionRange(m.index, m.index + m[0].length); }, 0);
  });
  c('url_publique').addEventListener('input', majRedir);
  c('portees').addEventListener('input', majRedir);
  c('nom_affiche').addEventListener('input', majApercu);
  f.addEventListener('change', async e => {
    if (e.target.name === `${id}-tc`) { majType(); return; }
    if (e.target.name !== `${id}-fourn`) return;
    const vers = oidcPreset(fourn, e.target.value);
    if (!vers || vers.id === courant) return;
    const { valeurs, ecrases } = oidcPreremplir(lire(), oidcPreset(fourn, courant), vers);
    if (ecrases.length && !await confirmer(t('oidc.ecraser_titre'), t('oidc.ecraser_texte', { n: oidcNomFournisseur(vers), c: ecrases.map(k => t(`oidc.c_${k}`)).join(', ') }), t('oidc.ecraser_ok'))) {
      const avant = $(`input[name="${id}-fourn"][value="${CSS.escape(courant)}"]`, f);
      if (avant) { avant.checked = true; avant.focus(); }
      return;
    }
    courant = vers.id;
    poser(valeurs);
    majFournisseur();
  });
  f.addEventListener('click', e => { const b = e.target.closest('[data-copie]'); if (b) copier($(`[data-${b.dataset.copie}]`, f).textContent); });

  f.addEventListener('submit', async e => {
    e.preventDefault();
    const err = $('[data-err]', f);
    err.textContent = '';
    const v = lire();
    if (/[{}]/.test(v.emetteur)) { err.textContent = t('oidc.err_modele'); c('emetteur').focus(); return; }
    const corps = Object.assign({ actif: c('actif').checked, fournisseur: courant, nom_affiche: c('nom_affiche').value.trim(), client_id: c('client_id').value.trim(),
      url_publique: c('url_publique').value.trim(), ca_pem: c('ca_pem').value.trim(), auth_client: c('auth_client').value }, v,
      ...OIDC_ROLES.map(([k, , cle]) => ({ [cle]: groupes[k].valeurs() })));
    const sec = v.type_client === 'public' ? undefined : lireSecret(f, `${id}-sec`);
    if (sec && sec !== sec.trim()) { err.textContent = t('oidc.err_secret_espaces'); $(`#${id}-sec`, f).focus(); return; }
    if (corps.actif && !corps.url_publique) { err.textContent = t('oidc.err_url'); c('url_publique').focus(); return; }
    if (sec !== undefined) corps.secret = sec;
    await executer($('button[type="submit"]', f), async () => {
      try {
        const n = await fx.enregistrer(corps);
        formOidc(z, n, fx);
        toast(t(n.oidc.actif ? 'ac.o_ok_actif' : 'ac.o_ok_inactif'));
        if (fx.apres) fx.apres(n);
      } catch (ex) { if (estAnnulation(ex)) return; if (fx.erreur && ex.status === 400) fx.erreur(ex); else err.textContent = t('commun.refuse', { e: texteRefus(ex) }); }
    });
  });

  /* « Vérifier la découverte » : lecture de .well-known seule */
  $('[data-tester]', f).addEventListener('click', async ev => {
    arreter();
    if (s.sale()) { res.innerHTML = htmlAttention(t('ac.test_sale')); return; }
    res.innerHTML = htmlChargement(t('ac.o_decouverte'));
    await executer(ev.currentTarget, async () => {
      try {
        const r = await fx.tester();
        const oui = b => esc(t(b ? 'commun.oui' : 'commun.non'));
        const lignes = [[t('ac.o_r_emetteur'), `<span class="mono">${esc(r.emetteur)}</span>`], [t('ac.o_r_autorisation'), `<span class="mono">${esc(r.autorisation)}</span>`]];
        if (r.fin_session !== undefined) lignes.push([t('oidc.r_fin_session'), oui(r.fin_session)]);
        if (r.pkce !== undefined) lignes.push([t('oidc.r_pkce'), r.pkce ? oui(true) : `<span class="warn-txt">${oui(false)}</span>`]);
        if (Array.isArray(r.algorithmes)) lignes.push([t('oidc.r_algos'), `<span class="mono">${esc(r.algorithmes.join(', ') || '—')}</span>`]);
        if (r.auth_client) lignes.push([t('oidc.r_auth_client'), r.auth_client === 'none' ? esc(t('oidc.ac_none')) : `<span class="mono">${esc(r.auth_client)}</span>`]);
        if (r.type_client !== 'public') lignes.push([t('ac.o_secret'), r.secret_defini ? esc(t('ac.defini')) : `<span class="warn-txt">${esc(t('ac.non_defini'))}</span>`]);
        res.innerHTML = resultatOk(lignes);
      } catch (ex) { if (!estAnnulation(ex)) { if (fx.erreur && ex.status === 400) fx.erreur(ex); res.innerHTML = resultatKo(ex); } }
    });
  });

  /* « Tester la connexion » : vrai aller-retour dans une fenêtre, résultat lu par la page toutes les 1,5 s (5 min) */
  let essai = null;
  function arreter() { if (essai) { essai.fini = true; clearTimeout(essai.minuteur); essai = null; } }
  z._arreterEssai = arreter;
  function afficherEssai(r) {
    if (!r || r.ok === false) { res.innerHTML = resultatKo({ message: (r && (r.detail || r.key)) || t('refus.inconnu') }); return; }
    const groupesRecus = Array.isArray(r.groupes) ? r.groupes : [];
    const av = Array.isArray(r.avertissements) ? r.avertissements : [];
    const chemins = Array.isArray(r.claims_groupes) ? r.claims_groupes : [];
    const lignes = [
      [t('oidc.r_utilisateur'), `<b>${esc(r.utilisateur || '—')}</b>${r.claim_utilisateur ? ` <span class="faible">(${esc(t('oidc.r_claim', { c: r.claim_utilisateur }))})</span>` : ''}`],
      [t('oidc.r_role'), r.role ? `<b>${esc(libRole(r.role))}</b>` : `<span class="danger-txt">${esc(t('oidc.r_aucun_role'))}</span>`],
      [t('ac.o_r_emetteur'), `<span class="mono">${esc(r.emetteur || '—')}</span>`],
      [t('oidc.r_chemins'), chemins.length ? chemins.map(x => `<span class="jeton-lu mono">${esc(x)}</span>`).join(' ') : `<span class="faible">${esc(t('ac.a_r_aucun'))}</span>`],
    ];
    const msg = { aucun_claim: t('oidc.av_aucun_claim', { c: c('claim_groupes').value.trim() || '—' }), depassement: t('oidc.av_depassement'), aucun_role: t('oidc.av_aucun_role') };
    const claims = r.claims && typeof r.claims === 'object' ? Object.entries(r.claims) : [];
    res.innerHTML = `<div class="resultat ${r.role ? 'ok' : 'attention'} essai-res">${r.role ? ICA.coche : ICA.alerte}<div class="essai-corps"><div class="essai-titre">${esc(t('oidc.essai_ok'))}</div>
        <dl>${lignes.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl></div></div>
      ${av.filter(a => msg[a]).map(a => `<div class="note note-warn">${ICA.alerte}<span>${esc(msg[a])}</span></div>`).join('')}
      <div class="essai-groupes"><div class="ad-titre">${esc(t('oidc.r_groupes', { n: nf(groupesRecus.length) }))}</div>
        ${groupesRecus.length ? `<span class="aide">${esc(t('oidc.r_groupes_aide'))}</span><ul class="essai-liste">${groupesRecus.map((g, i) => `<li><code class="essai-g">${esc(g)}</code>${o.libelles && o.libelles[g] ? `<span class="faible">${esc(o.libelles[g])}</span>` : ''}
          <span class="essai-roles" role="group" aria-label="${esc(t('oidc.r_ajouter_a', { g }))}">${OIDC_ROLES.map(([k, role]) => `<button type="button" class="btn btn-sm" data-ajout-g="${i}" data-ajout-r="${k}">${ICA.plus}${esc(libRole(role))}</button>`).join('')}</span></li>`).join('')}</ul>`
        : `<span class="faible">${esc(t('oidc.r_aucun_groupe'))}</span>`}</div>
      ${claims.length ? `<details class="avance essai-claims"><summary>${ICA.info} ${esc(t('oidc.r_claims', { n: nf(claims.length) }))}</summary><span class="aide">${esc(t('oidc.r_claims_aide'))}</span>
        <div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('oidc.r_cle'))}</th><th>${esc(t('oidc.r_valeur'))}</th></tr></thead><tbody></tbody></table></div></details>` : ''}`;
    const tb = $('.essai-claims tbody', res);
    if (tb) claims.forEach(([k, v]) => {
      const tr = document.createElement('tr'), a = document.createElement('td'), b = document.createElement('td');
      a.className = 'mono'; b.className = 'mono essai-v';
      a.textContent = k;
      b.textContent = typeof v === 'string' ? v : JSON.stringify(v);
      tr.append(a, b); tb.appendChild(tr);
    });
    const etatBoutons = () => res.querySelectorAll('[data-ajout-g]').forEach(b => {
      const g = groupesRecus[Number(b.dataset.ajoutG)], deja = groupes[b.dataset.ajoutR].contient(g);
      b.disabled = deja;
      b.setAttribute('aria-pressed', String(deja));
      b.title = deja ? t('oidc.r_deja', { g }) : '';
    });
    etatBoutons();
    res.querySelectorAll('[data-ajout-g]').forEach(b => b.addEventListener('click', () => {
      const g = groupesRecus[Number(b.dataset.ajoutG)], k = b.dataset.ajoutR;
      groupes[k].ajouter(g);
      etatBoutons();
      toast(t('oidc.g_ajoute', { g, r: libRole(OIDC_ROLES.find(x => x[0] === k)[1]) }));
    }));
  }
  if (z._essaiRes) afficherEssai(z._essaiRes);
  const be = $('[data-essai]', f);
  if (be) be.addEventListener('click', async () => {
    arreter();
    if (s.sale()) { res.innerHTML = htmlAttention(t('ac.test_sale')); return; }
    /* fenêtre ouverte DANS le clic (sinon bloquée), adresse posée après la réponse du serveur */
    let w = null;
    try { w = window.open('', 'oidc-essai', 'popup,width=560,height=720'); } catch (ex) { w = null; }
    z._essaiRes = null;
    res.innerHTML = htmlChargement(t('oidc.essai_attente'));
    let r;
    try { r = await executer(be, () => fx.essai()); }
    catch (ex) {
      if (w) w.close();
      if (estAnnulation(ex)) return;
      if (fx.erreur && ex.status === 400) fx.erreur(ex);
      res.innerHTML = resultatKo(ex);
      return;
    }
    const url = r && typeof r.url === 'string' && /^https?:\/\//i.test(r.url) ? r.url : '';
    const ouverte = !!(w && !w.closed && url);
    if (ouverte) { try { w.opener = null; } catch (ex) { /* fenêtre déjà ailleurs */ } w.location.href = url; }
    else if (w) w.close();
    res.innerHTML = `<div class="resultat attente" role="status"><span class="roue" aria-hidden="true"></span><div class="essai-corps">
        <div class="essai-titre">${esc(t('oidc.essai_attente'))}</div><p>${esc(ts('oidc.essai_attente_aide'))}</p>
        ${ouverte ? '' : `<p class="warn-txt">${esc(t('oidc.essai_bloque'))}</p>`}
        <div class="btn-ligne gauche">${url ? `<a class="btn btn-sm${ouverte ? '' : ' btn-primary'}" href="${esc(url)}" target="oidc-essai" rel="noopener noreferrer" data-ouvrir>${esc(t(ouverte ? 'oidc.essai_rouvrir' : 'oidc.essai_ouvrir'))}</a>` : ''}
          <button type="button" class="btn btn-sm btn-ghost" data-essai-stop>${esc(t('oidc.essai_arreter'))}</button></div></div></div>`;
    const moi = { fini: false, minuteur: 0 };
    essai = moi;
    $('[data-essai-stop]', res).addEventListener('click', () => { arreter(); res.innerHTML = htmlAttention(t('oidc.essai_arrete')); be.focus(); });
    const lien = $('[data-ouvrir]', res);
    if (!ouverte && lien) lien.focus();
    const debut = Date.now();
    let fermee = 0;
    const tour = async () => {
      if (moi.fini) return;
      if (!z.isConnected) { arreter(); return; }
      let rr;
      try { rr = await fx.resultat(); }
      catch (ex) {
        if (moi.fini || estAnnulation(ex)) return;
        arreter();
        res.innerHTML = ex.status === 404 ? htmlAttention(t('oidc.essai_perdu'), 'alert') : resultatKo(ex);
        return;
      }
      if (moi.fini) return;
      if (rr && rr.attente) {
        if (ouverte && w.closed) fermee++;
        if (fermee > 2) { arreter(); res.innerHTML = htmlAttention(t('oidc.essai_ferme'), 'alert'); return; }
        if (Date.now() - debut > 300000) { arreter(); res.innerHTML = htmlAttention(t('oidc.essai_delai'), 'alert'); return; }
        moi.minuteur = setTimeout(tour, 1500);
        return;
      }
      arreter();
      z._essaiRes = rr;
      afficherEssai(rr);
    };
    moi.minuteur = setTimeout(tour, 1500);
  });
}
function formAd(z, cfg, fx) {
  const a = cfg.ad;
  const attrs = ['sAMAccountName', 'userPrincipalName', 'uid', 'mail'];
  z.innerHTML = `<form class="form-pile" novalidate>
    <label class="case case-forte"><input type="checkbox" data-c="actif"${a.actif ? ' checked' : ''}> ${esc(t('ac.a_activer'))}</label>
    <div class="champ"><label>${esc(t('ac.a_serveurs'))}</label><div data-j="srv"></div><span class="aide">${esc(t('ac.a_serveurs_aide'))}</span></div>
    <div class="cases-ligne">
      <label class="case"><input type="checkbox" data-c="starttls"${a.starttls ? ' checked' : ''}> ${esc(t('ac.a_starttls'))}</label>
      <label class="case"><input type="checkbox" data-c="verifier_tls"${a.verifier_tls ? ' checked' : ''}> ${esc(t('ac.a_verif'))}</label>
    </div>
    <div class="champ"><label>${esc(t('ac.a_ca'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label>
      <textarea class="input mono zone-pem" data-c="ca_pem" rows="4" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----&#10;…&#10;-----END CERTIFICATE-----">${esc(a.ca_pem)}</textarea>
      <span class="aide">${esc(t('ac.a_ca_aide'))}</span></div>
    <div class="form-2">
      <div class="champ"><label>Base DN</label><input class="input mono" data-c="base_dn" spellcheck="false" placeholder="DC=exemple,DC=lan" value="${esc(a.base_dn)}"></div>
      <div class="champ"><label>${esc(t('ac.a_attr'))}</label><select class="input" data-c="attribut_utilisateur">${attrs.map(x => `<option value="${x}"${x === a.attribut_utilisateur ? ' selected' : ''}>${x}</option>`).join('')}</select></div>
      <div class="champ"><label>${esc(t('ac.a_compte'))}</label><input class="input mono" data-c="compte_liaison" spellcheck="false" autocomplete="off" placeholder="${esc(ts('ac.a_compte_ex'))}" value="${esc(a.compte_liaison)}">
        <span class="aide">${esc(t('ac.a_compte_aide'))}</span></div>
      ${htmlSecret(`${z.id}-mdp`, t('ac.a_mdp'), a.mot_de_passe_defini)}
    </div>
    <div data-groupes></div>
    <div class="form-erreur" role="alert" data-err></div>
    <div class="btn-ligne"><span class="non-enreg" data-sale hidden>${esc(t('ac.non_enreg'))}</span><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div>
  </form>
  <form class="test-ad" novalidate data-test>
    <div class="ad-titre">${esc(t('ac.a_tester_titre'))}</div>
    <div class="form-ligne">
      <div class="champ"><label>${esc(t('ac.a_t_util'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label><input class="input" data-t="u" autocomplete="off" spellcheck="false" placeholder="${esc(t('ac.a_t_util_ex'))}"></div>
      <div class="champ"><label>${esc(t('cnx.mdp'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label><input class="input" data-t="p" type="password" autocomplete="new-password"></div>
      <button type="submit" class="btn">${ICA.test}${esc(t('ac.tester'))}</button>
    </div>
    <span class="aide">${esc(t('ac.a_tester_aide'))}</span><div data-res></div>
  </form>`;
  const f = $('form', z), ft = $('[data-test]', z);
  const s = suivi(f, $('[data-sale]', f));
  const jS = champJetons({ valeurs: a.serveurs, titre: t('ac.a_serveurs') + ' ' + t('ac.entree_ajouter'), id: `${z.id}-srv`, placeholder: 'ldaps://dc01.exemple.lan:636', surChangement: s.toucher });
  $('[data-j="srv"]', f).replaceWith(jS.el);
  const gr = champsGroupes(`${z.id}-a`, a, s, t('ac.a_groupes_aide'));
  $('[data-groupes]', f).outerHTML = gr.html;
  gr.poser(f);
  const c = n => $(`[data-c="${n}"]`, f);
  f.addEventListener('submit', async e => {
    e.preventDefault();
    const err = $('[data-err]', f);
    err.textContent = ''; $('[data-res]', ft).innerHTML = '';
    const corps = Object.assign({ actif: c('actif').checked, serveurs: jS.valeurs(), starttls: c('starttls').checked, verifier_tls: c('verifier_tls').checked,
      ca_pem: c('ca_pem').value.trim(), base_dn: c('base_dn').value.trim(), compte_liaison: c('compte_liaison').value.trim(), attribut_utilisateur: c('attribut_utilisateur').value }, gr.valeurs());
    const mdp = lireSecret(f, `${z.id}-mdp`);
    if (mdp !== undefined) corps.mot_de_passe = mdp;
    await executer($('button[type="submit"]', f), async () => {
      try {
        const n = await fx.enregistrer(corps);
        formAd(z, n, fx);
        toast(t(n.ad.actif ? 'ac.a_ok_actif' : 'ac.a_ok_inactif'));
        if (fx.apres) fx.apres(n);
      } catch (ex) { if (estAnnulation(ex)) return; if (fx.erreur && ex.status === 400) fx.erreur(ex); else err.textContent = t('commun.refuse', { e: texteRefus(ex) }); }
    });
  });
  ft.addEventListener('submit', async e => {
    e.preventDefault();
    const res = $('[data-res]', ft);
    if (s.sale()) { res.innerHTML = `<div class="resultat attention">${ICA.info}<span>${esc(t('ac.test_sale'))}</span></div>`; return; }
    const username = $('[data-t="u"]', ft).value.trim();
    res.innerHTML = htmlChargement(t('ac.a_interrogation'));
    await executer($('button[type="submit"]', ft), async () => {
      try {
        const r = await fx.tester(username ? { username, password: $('[data-t="p"]', ft).value } : {});
        const lignes = [[t('ac.a_r_serveur'), `<span class="mono">${esc(r.serveur || '—')}</span>`], [t('ac.a_compte'), `${esc(r.liaison || '—')} <span class="ok-txt">${esc(t('ac.a_r_accepte'))}</span>`], [t('ac.a_r_duree'), `${esc(nf(r.ms))} ms`]];
        if (r.utilisateur !== undefined) {
          lignes.push([t('ac.a_t_util'), esc(r.utilisateur)]);
          lignes.push([t('ac.a_r_groupes'), r.groupes && r.groupes.length ? r.groupes.map(g => `<span class="jeton-lu">${esc(g)}</span>`).join(' ') : `<span class="faible">${esc(t('ac.a_r_aucun'))}</span>`]);
          lignes.push([t('ac.a_r_role'), r.role ? `<b>${esc(libRole(r.role))}</b>` : `<span class="danger-txt">${esc(t('ac.a_r_sans_role'))}</span>`]);
        }
        res.innerHTML = resultatOk(lignes);
      } catch (ex) { if (!estAnnulation(ex)) res.innerHTML = resultatKo(ex); }
      finally { $('[data-t="p"]', ft).value = ''; }
    });
  });
}

/* ================================================================== onglets (motif WAI-ARIA « Tabs »)
   role tablist / tab / tabpanel, un seul onglet atteignable par Tab (tabindex roulant), flèches gauche / droite,
   Début / Fin ; activation automatique (l'onglet qui prend le focus s'affiche). Panneaux : id `<prefixe>-p-<id>`.
   Une seule ligne qui défile quand la place manque : l'onglet choisi (clic, clavier, adresse) est ramené dans la vue,
   classes deb-g / deb-d (fondu) tant que des onglets sont cachés à gauche / à droite. */
function htmlOnglets(prefixe, onglets, actif, libelle) {
  return `<div class="socle-onglets" role="tablist" aria-label="${esc(libelle)}">${onglets.map(o => {
    const on = o.id === actif;
    return `<button type="button" class="socle-onglet" role="tab" id="${prefixe}-t-${o.id}" aria-controls="${prefixe}-p-${o.id}" aria-selected="${on}" tabindex="${on ? 0 : -1}" data-onglet="${o.id}">${o.ico || ''}<span class="onglet-titre" data-texte="${esc(o.titre)}">${esc(o.titre)}</span><span class="onglet-etat" data-etat="${o.id}"></span></button>`;
  }).join('')}</div>`;
}
function htmlPanneau(prefixe, id, actif, corps) {
  return `<div class="socle-panneau" role="tabpanel" id="${prefixe}-p-${id}" aria-labelledby="${prefixe}-t-${id}" tabindex="0"${id === actif ? '' : ' hidden'}>${corps}</div>`;
}
function brancherOnglets(racine, surChoix) {
  const liste = $('[role="tablist"]', racine);
  const tabs = () => Array.from(liste.querySelectorAll('[role="tab"]'));
  /* bords cachés (fondu) et onglet ramené dans la vue, marge de 32 px pour qu'il ne reste pas sous le fondu */
  function bords() {
    const max = liste.scrollWidth - liste.clientWidth;
    liste.classList.toggle('deb-g', liste.scrollLeft > 1);
    liste.classList.toggle('deb-d', liste.scrollLeft < max - 1);
  }
  function montrer(b) {
    const m = 32, g = b.offsetLeft, d = g + b.offsetWidth;
    if (g - m < liste.scrollLeft) liste.scrollLeft = Math.max(0, g - m);
    else if (d + m > liste.scrollLeft + liste.clientWidth) liste.scrollLeft = d + m - liste.clientWidth;
    bords();
  }
  liste.addEventListener('scroll', bords, { passive: true });
  liste.addEventListener('focusin', e => { const b = e.target.closest('[role="tab"]'); if (b) montrer(b); });
  /* largeur de la barre ou d'un onglet changée (fenêtre, pastille d'état remplie après coup) : onglet actif gardé en vue */
  if (typeof ResizeObserver === 'function') {
    const ro = new ResizeObserver(() => { const a = liste.querySelector('[aria-selected="true"]'); if (a) montrer(a); else bords(); });
    ro.observe(liste);
    tabs().forEach(x => ro.observe(x));
  }
  function choisir(b, focus) {
    tabs().forEach(x => {
      const on = x === b;
      x.setAttribute('aria-selected', String(on));
      x.tabIndex = on ? 0 : -1;
      const p = document.getElementById(x.getAttribute('aria-controls'));
      if (p) p.hidden = !on;
    });
    if (focus) b.focus();
    montrer(b);
    if (surChoix) surChoix(b.dataset.onglet);
  }
  liste.addEventListener('click', e => { const b = e.target.closest('[role="tab"]'); if (b) choisir(b, false); });
  liste.addEventListener('keydown', e => {
    const l = tabs(), i = l.indexOf(document.activeElement);
    if (i < 0) return;
    const j = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: l.length - 1 }[e.key];
    if (j === undefined) return;
    e.preventDefault();
    choisir(l[(j + l.length) % l.length], true);
  });
  const sel = liste.querySelector('[role="tab"][aria-selected="true"]');
  if (sel) montrer(sel); else bords();
  return { choisir: id => { const b = tabs().find(x => x.dataset.onglet === id); if (b) choisir(b, false); } };
}

/* ================================================================== Accès & sécurité (socle § 3.3 point 1)
   Un onglet par fonction : comptes locaux,
   double authentification, OIDC, Active Directory, jetons d'API, sessions et mots de passe. Seules les fonctions
   que l'appli propose (cfg.fonctions, côté serveur Appli.acces ; SOCLE.acces côté page) ont leur onglet. Onglet
   actif dans l'adresse (#/access?onglet=totp) : un lien ou un rechargement rouvre le même onglet. */
const ONGLETS_ACCES = [
  { id: 'comptes', cle: 'ong.comptes' }, { id: 'totp', cle: 'ong.totp' }, { id: 'oidc', cle: 'ong.oidc' },
  { id: 'ad', cle: 'ong.ad' }, { id: 'jetons', cle: 'ong.jetons' }, { id: 'sessions', cle: 'ong.sessions' },
];
/* fonctions d'accès montrées : celles du serveur, restreintes par SOCLE.acces (liste d'id) ; TOTP sans comptes = rien */
function fonctionsAcces(cfg) {
  const ids = ONGLETS_ACCES.map(o => o.id);
  let l = Array.isArray(cfg && cfg.fonctions) ? cfg.fonctions.filter(f => ids.includes(f)) : ids.slice();
  const page = window.SOCLE && Array.isArray(SOCLE.acces) ? SOCLE.acces : null;
  if (page) l = l.filter(f => page.includes(f) || f === 'comptes' || f === 'sessions');
  if (!l.includes('comptes')) l = l.filter(f => f !== 'totp');
  return ids.filter(f => l.includes(f));
}
function dureeH(s) { const h = Number(s) / 3600; return t('ses.heures', { n: nf(Math.round(h * 10) / 10) }); }
function ecranAccesSecurite(app, ctx) {
  app.innerHTML = `${entetePage(t('ac.titre'))}<div id="ac-zone">${htmlChargement()}</div>`;
  let cfg = null, fonctions = [];
  const integre = !!ctx.integre;
  /* onglet dans l'adresse ; page intégrée à l'assistant (#/setup) : l'adresse ne bouge pas */
  function adresse(id) {
    if (integre) return;
    const base = (location.hash || '#/access').split('?')[0];
    const h = `${base}?onglet=${encodeURIComponent(id)}`;
    if (location.hash !== h) history.replaceState(null, '', location.pathname + location.search + h);
  }
  const corps = {
    comptes: () => `<p class="onglet-intro">${esc(t('ong.comptes_lead'))}</p>
      <section class="card"><div class="card-head">${ICA.personne}<span class="card-title">${esc(t('ac.locaux'))}<small>${esc(t('ac.locaux_sous'))}</small></span>
        ${cfg && cfg.compte_unique ? '' : `<div class="card-actions"><button type="button" class="btn btn-sm" id="ac-ajout">${ICA.plus}${esc(t('ac.ajouter'))}</button></div>`}</div>
        <div class="card-body flush" id="ac-locaux"></div></section>`,
    totp: () => `<p class="onglet-intro">${esc(t('ong.totp_lead'))}</p>
      <section class="card"><div class="card-head">${ICA.totp}<span class="card-title">${esc(t('ong.totp'))}<small>${esc(t('ong.totp_sous'))}</small></span>
        ${MOI && MOI.methode === 'local' ? `<div class="card-actions"><button type="button" class="btn btn-sm" id="ac-moncompte">${ICA.personne}${esc(t('menu.compte'))}</button></div>` : ''}</div>
        <div class="card-body flush" id="ac-totp"></div></section>
      ${fonctions.includes('oidc') || fonctions.includes('ad') ? `<div class="note">${ICA.info}<span>${esc(t('ong.totp_externe'))}</span></div>` : ''}`,
    oidc: () => `<p class="onglet-intro">${esc(t('ong.oidc_lead'))}</p>
      <section class="card"><div class="card-head">${ICA.cle}<span class="card-title">${esc(t('oidc.titre'))}<small id="ac-oidc-nom"></small></span><span id="ac-oidc-etat"></span></div><div class="card-body" id="ac-oidc"></div></section>`,
    ad: () => `<p class="onglet-intro">${esc(t('ong.ad_lead'))}</p>
      <section class="card"><div class="card-head">${ICA.annuaire}<span class="card-title">Active Directory (LDAPS)</span><span id="ac-ad-etat"></span></div><div class="card-body" id="ac-ad"></div></section>`,
    jetons: () => `<p class="onglet-intro">${esc(t('ong.jetons_lead'))}</p>
      <section class="card"><div class="card-head">${ICA.jeton}<span class="card-title">${esc(t('jt.titre'))}<small>${esc(t('jt.sous'))}</small></span>
        <div class="card-actions"><button type="button" class="btn btn-sm" id="jt-creer">${ICA.plus}${esc(t('jt.creer'))}</button></div></div>
        <div class="card-body flush" id="ac-jetons"></div></section>`,
    sessions: () => `<p class="onglet-intro">${esc(t('ong.sessions_lead'))}</p><div class="grille grille-2">
      <section class="card"><div class="card-head">${ICA.horloge}<span class="card-title">${esc(t('ses.titre'))}</span></div><div class="card-body" id="ac-ses"></div></section>
      <section class="card"><div class="card-head">${ICA.bouclier}<span class="card-title">${esc(t('ses.mdp_titre'))}</span></div><div class="card-body" id="ac-mdp"></div></section></div>`,
  };

  function etats() {
    const pose = (id, html) => { const z = $(`[data-etat="${id}"]`, app); if (z) z.innerHTML = html; };
    const o = cfg.oidc, a = cfg.ad;
    const oA = !!(o.actif && o.emetteur), aA = !!(a.actif && a.serveurs.length);
    const pt = on => `<span class="point${on ? ' ok' : ''}" aria-hidden="true"></span><span class="sr-only">${esc(t(on ? 'commun.actif' : 'commun.inactif'))}</span>`;
    pose('comptes', `<span class="onglet-nb">${esc(nf(cfg.locaux.length))}</span>`);
    pose('totp', `<span class="onglet-nb">${esc(nf(cfg.locaux.filter(c => c.totp_etat === 'on').length))}/${esc(nf(cfg.locaux.length))}</span>`);
    pose('oidc', pt(oA));
    pose('ad', pt(aA));
    pose('jetons', `<span class="onglet-nb">${esc(nf((cfg.jetons || []).length))}</span>`);
    const eo = $('#ac-oidc-etat', app), ea = $('#ac-ad-etat', app);
    if (eo) eo.innerHTML = pillEtat(oA);
    const no = $('#ac-oidc-nom', app);
    if (no) no.textContent = oidcNomFournisseur(oidcPreset(cfg.oidc_fournisseurs, o.fournisseur));
    if (ea) ea.innerHTML = pillEtat(aA);
  }
  const majCfg = n => { cfg = n; etats(); locaux(); totp(); };
  const etatTotp = c => c.totp_etat === 'on' ? `<span class="pill pill-ok">${esc(t('ac.l_totp_on'))}</span>` : ['pending', 'choix'].includes(c.totp_etat) ? `<span class="pill pill-warn">${esc(t('ac.l_totp_pending'))}</span>` : `<span class="pill">${esc(t('ac.l_totp_off'))}</span>`;
  const moiLocal = () => (MOI && MOI.methode === 'local' ? MOI.utilisateur : null);
  const aApprouver = c => (c.a_approuver ? ` <span class="pill pill-warn" title="${esc(t('ac.l_appr_aide'))}">${esc(t('ac.l_appr_etat'))}</span>` : '');
  const vous = u => (u === moiLocal() ? ` <span class="pill">${esc(t('ac.l_vous'))}</span>` : '');

  /* comptes locaux */
  function locaux() {
    const z = $('#ac-locaux', app);
    if (!z) return;
    z.innerHTML = cfg.locaux.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('ac.l_compte'))}</th><th>${esc(t('ac.l_role'))}</th><th>${esc(t('ac.l_derniere'))}</th><th class="num"></th></tr></thead><tbody>
      ${cfg.locaux.map(c => `<tr><td><b>${esc(c.utilisateur)}</b>${vous(c.utilisateur)}${aApprouver(c)}</td>
        <td>${cfg.compte_unique ? esc(libRole(c.role)) : `<select class="input input-sm" data-role="${esc(c.utilisateur)}" aria-label="${esc(t('ac.l_role'))} — ${esc(c.utilisateur)}">${['admin', 'operator', 'reader'].map(r => `<option value="${r}"${r === c.role ? ' selected' : ''}>${esc(libRole(r))}</option>`).join('')}</select>`}</td>
        <td>${quand(c.derniere_connexion)}</td>
        <td class="num nowrap">${c.a_approuver ? `<button type="button" class="btn btn-sm" data-approuver="${esc(c.utilisateur)}">${esc(t('ac.l_appr'))}</button> ` : ''}${cfg.compte_unique ? '' : `<button type="button" class="btn btn-sm btn-danger" data-suppr="${esc(c.utilisateur)}">${ICA.poubelle}${esc(t('commun.supprimer'))}</button>`}</td></tr>`).join('')}</tbody></table></div>`
      : `<div class="vide">${esc(t('ac.l_vide'))}</div>`;
  }
  /* double authentification : état par compte local, réinitialisation */
  function totp() {
    const z = $('#ac-totp', app);
    if (!z) return;
    const n = cfg.locaux.filter(c => c.totp_etat === 'on').length;
    z.innerHTML = cfg.locaux.length ? `<div class="onglet-resume">${esc(t('ong.totp_resume', { a: nf(n), n: nf(cfg.locaux.length) }))}</div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('ac.l_compte'))}</th><th>${esc(t('ac.l_totp'))}</th><th class="num"></th></tr></thead><tbody>
      ${cfg.locaux.map(c => `<tr><td><b>${esc(c.utilisateur)}</b>${vous(c.utilisateur)}</td><td>${etatTotp(c)}</td>
        <td class="num nowrap">${c.totp_etat === 'off' || cfg.compte_unique ? '' : `<button type="button" class="btn btn-sm" data-reinit="${esc(c.utilisateur)}">${esc(t('ac.l_reinit'))}</button>`}</td></tr>`).join('')}</tbody></table></div>`
      : `<div class="vide">${esc(t('ac.locaux_aucun'))}</div>`;
  }
  /* jetons d'API */
  async function jetons(liste) {
    const z = $('#ac-jetons', app);
    if (!z) return;
    const l = liste || await api('/api/v1/access/tokens', { signal: ctx.signal });
    if (!ctx.actif()) return;
    cfg.jetons = l; etats();
    z.innerHTML = l.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('jt.nom'))}</th><th>${esc(t('jt.role'))}</th><th>${esc(t('jt.expire'))}</th><th>${esc(t('jt.dernier'))}</th><th>${esc(t('jt.cree_par'))}</th><th class="num"></th></tr></thead><tbody>
      ${l.map(j => `<tr><td><b>${esc(j.nom)}</b> <span class="faible mono">${esc(j.id)}</span></td><td>${esc(libRole(j.role))}</td><td>${j.expire ? quand(j.expire) : esc(t('jt.sans'))}</td>
        <td>${j.dernier ? quand(j.dernier) : `<span class="faible">${esc(t('jt.jamais'))}</span>`}</td><td>${esc(j.cree_par)}</td>
        <td class="num"><button type="button" class="btn btn-sm btn-danger" data-revoquer="${esc(j.id)}" data-nom="${esc(j.nom)}">${esc(t('jt.revoquer'))}</button></td></tr>`).join('')}</tbody></table></div>`
      : `<div class="vide">${esc(t('jt.vide'))}</div>`;
  }
  /* sessions et règles des mots de passe (lecture seule, valeurs du serveur) + fermer toutes les sessions */
  function sessions() {
    const r = cfg.regles || {};
    const ligne = (k, v) => `<li><span class="k">${esc(t(k))}</span><span class="v">${v}</span></li>`;
    const zs = $('#ac-ses', app), zm = $('#ac-mdp', app);
    if (zs) {
      zs.innerHTML = `<ul class="specs">${ligne('ses.inactivite', esc(dureeH(r.inactivite)))}${ligne('ses.duree_max', esc(r.duree_oidc && !cfg.compte_unique ? t('ses.duree_oidc', { d: dureeH(r.duree_max), o: dureeH(r.duree_oidc) }) : dureeH(r.duree_max)))}
        ${ligne('ses.cookie', esc(t('ses.cookie_v')))}${ligne('ses.role', esc(t('ses.role_v')))}
        ${cfg.compte_unique ? '' : ligne('ac.passerelle', pillEtat(cfg.passerelle))}</ul>
        ${cfg.compte_unique ? '' : `<div class="note">${ICA.passerelle}<span>${cfg.passerelle ? esc(t('ac.passerelle_on')) : `${esc(t('ac.passerelle_off'))} <code>${esc(SOCLE.appli.toUpperCase())}_CLE_PASSERELLE</code>).`}</span></div>`}
        <div class="btn-ligne"><button type="button" class="btn btn-danger" id="ac-ses-fermer">${ICA.sortir}${esc(t('ses.fermer'))}</button></div>
        <span class="aide">${esc(t('ses.fermer_aide'))}</span>`;
      $('#ac-ses-fermer', zs).addEventListener('click', async ev => {
        if (!await confirmer(t('ses.fermer'), t('ses.fermer_texte'), t('ses.fermer'))) return;
        await executer(ev.currentTarget, async () => {
          try { await avecReauth(x => api('/api/v1/access/sessions/close', { method: 'POST', body: x || {}, signal: ctx.signal })); toast(t('ses.fermer_ok')); }
          catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
        });
      });
    }
    if (zm) {
      zm.innerHTML = `<ul class="specs">${ligne('ses.mdp_long', esc(t('ses.mdp_long_v', { min: nf(r.mdp_min), max: nf(r.mdp_max) })))}
        ${ligne('ses.mdp_hachage', `<span class="mono">${esc(r.hachage || '—')}</span>`)}
        ${ligne('ses.essais', esc(t('ses.essais_v', { n: nf(r.essais_max), m: nf(Math.round((r.essais_fenetre || 0) / 60)) })))}
        ${ligne('ses.identifiant', esc(t('wiz.id_aide')))}</ul>
        <div class="note">${ICA.info}<span>${esc(t('ses.mdp_note'))}</span></div>`;
    }
  }

  function brancher() {
    const zl = $('#ac-locaux', app);
    if (zl) {
      zl.addEventListener('change', async e => {
        const s = e.target.closest('[data-role]');
        if (!s) return;
        const u = s.dataset.role;
        try {
          cfg.locaux = await avecPreuve(`/api/v1/access/local/${encodeURIComponent(u)}`, 'PATCH', { role: s.value }, ctx.signal);
          toast(t('ac.l_role_ok', { u, r: libRole(s.value) }));
        } catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
        if (ctx.actif()) majCfg(cfg);
      });
      zl.addEventListener('click', async e => {
        const a = e.target.closest('[data-approuver]');
        if (a) {
          const u = a.dataset.approuver;
          if (!await confirmer(t('ac.l_appr_titre'), t('ac.l_appr_texte', { u }), t('ac.l_appr'))) return;
          try { cfg.locaux = await avecPreuve(`/api/v1/access/local/${encodeURIComponent(u)}/approve`, 'POST', {}, ctx.signal); toast(t('ac.l_appr_ok', { u })); if (ctx.actif()) majCfg(cfg); }
          catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
          return;
        }
        const d = e.target.closest('[data-suppr]');
        if (!d) return;
        const u = d.dataset.suppr;
        try {
          const siens = (await api('/api/v1/access/tokens', { signal: ctx.signal }).catch(() => [])).filter(j => j.cree_par === u);
          const r = await confirmer(t('ac.l_suppr_titre'), t('ac.l_suppr_texte', { u }), t('commun.supprimer'), siens.length ? t('ac.l_suppr_jetons', { l: siens.map(j => j.nom).join(', ') }) : '');
          if (!r) return;
          cfg.locaux = await avecReauth(x => api(`/api/v1/access/local/${encodeURIComponent(u)}`, { method: 'DELETE', body: Object.assign({}, x, r.option ? { revoke_tokens: true } : {}), signal: ctx.signal }));
          if (ctx.actif()) { majCfg(cfg); if (siens.length) await jetons(); }
          toast(t('ac.l_suppr_ok', { u }));
        } catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
      });
      const aj = $('#ac-ajout', app);
      if (aj) aj.addEventListener('click', () => dialogueAjoutLocal(fonctions.includes('totp'), l => { cfg.locaux = l; if (ctx.actif()) majCfg(cfg); }));
    }
    const zt = $('#ac-totp', app);
    if (zt) {
      zt.addEventListener('click', async e => {
        const r = e.target.closest('[data-reinit]');
        if (!r) return;
        const u = r.dataset.reinit;
        if (!await confirmer(t('ac.l_reinit'), t('ac.l_reinit_texte', { u }), t('ac.l_reinit'))) return;
        try { cfg.locaux = await avecPreuve(`/api/v1/access/local/${encodeURIComponent(u)}/totp/reset`, 'POST', {}, ctx.signal); toast(t('ac.l_reinit_ok', { u })); if (ctx.actif()) majCfg(cfg); }
        catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
      });
      const mc = $('#ac-moncompte', app);
      if (mc) mc.addEventListener('click', () => ouvrirMonCompte());
    }
    const zj = $('#ac-jetons', app);
    if (zj) {
      zj.addEventListener('click', async e => {
        const b = e.target.closest('[data-revoquer]');
        if (!b) return;
        if (!await confirmer(t('jt.revoquer'), t('jt.revoquer_texte', { n: b.dataset.nom }), t('jt.revoquer'))) return;
        try { await jetons(await api(`/api/v1/access/tokens/${encodeURIComponent(b.dataset.revoquer)}`, { method: 'DELETE', signal: ctx.signal })); toast(t('jt.revoque', { n: b.dataset.nom })); }
        catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
      });
      $('#jt-creer', app).addEventListener('click', () => dialogueJeton(() => jetons().catch(() => {})));
    }
    if ($('#ac-oidc', app)) formOidc($('#ac-oidc', app), cfg, { enregistrer: c => avecPreuve('/api/v1/access/oidc', 'PUT', c, ctx.signal), tester: () => api('/api/v1/access/oidc/test', { method: 'POST', body: {}, signal: ctx.signal }),
      essai: () => api('/api/v1/access/oidc/trial', { method: 'POST', body: {}, signal: ctx.signal }), resultat: () => api('/api/v1/access/oidc/trial', { signal: ctx.signal }), apres: majCfg });
    if ($('#ac-ad', app)) formAd($('#ac-ad', app), cfg, { enregistrer: c => avecPreuve('/api/v1/access/ad', 'PUT', c, ctx.signal), tester: x => api('/api/v1/access/ad/test', { method: 'POST', body: x, signal: ctx.signal }), apres: majCfg });
  }

  (async () => {
    try { cfg = await api('/api/v1/access', { signal: ctx.signal }); }
    catch (ex) { if (!estAnnulation(ex) && ctx.actif()) $('#ac-zone', app).innerHTML = htmlErreur({ message: texteRefus(ex) }); return; }
    if (!ctx.actif()) return;
    fonctions = fonctionsAcces(cfg);
    const demande = ctx.params && ctx.params.get('onglet');
    const actif = fonctions.includes(demande) ? demande : fonctions[0];
    if (demande && demande !== actif) adresse(actif);           // onglet inconnu ou absent de l'appli : le premier
    const onglets = ONGLETS_ACCES.filter(o => fonctions.includes(o.id)).map(o => ({ id: o.id, titre: t(o.cle) }));
    $('#ac-zone', app).innerHTML = htmlOnglets('ac', onglets, actif, t('ong.liste'))
      + onglets.map(o => htmlPanneau('ac', o.id, actif, corps[o.id]())).join('');
    brancherOnglets($('#ac-zone', app), adresse);
    etats(); locaux(); totp(); sessions(); brancher();
    if ($('#ac-jetons', app)) jetons(cfg.jetons);
    releve();
  })();
}
function dialogueAjoutLocal(avecTotp, surCree) {
  const dl = dialogue({ titre: t('ac.l_ajout_titre') });
  dl.el.innerHTML = `<form class="form-pile" novalidate>
    <div class="champ"><label for="la-u">${esc(t('cnx.identifiant'))}</label><input class="input" id="la-u" autocomplete="off" autocapitalize="none" spellcheck="false" required><span class="aide">${esc(t('wiz.id_aide'))}</span></div>
    <div class="form-2"><div class="champ"><label for="la-p">${esc(t('cnx.mdp'))}</label><input class="input" id="la-p" type="password" autocomplete="new-password" required><span class="aide" id="la-p-aide">${esc(t('wiz.mdp_min'))}</span></div>
      <div class="champ"><label for="la-p2">${esc(t('wiz.mdp_conf'))}</label><input class="input" id="la-p2" type="password" autocomplete="new-password" required></div></div>
    <div class="champ"><label for="la-r">${esc(t('ac.l_role'))}</label><select class="input" id="la-r">${['reader', 'operator', 'admin'].map(r => `<option value="${r}">${esc(libRole(r))}</option>`).join('')}</select></div>
    ${avecTotp ? `<label class="case"><input type="checkbox" id="la-t" checked> ${esc(t('ac.l_totp_case'))}</label>` : ''}
    <div class="form-erreur" role="alert" id="la-err"></div>
    <div class="btn-ligne"><button type="button" class="btn btn-ghost" data-annuler>${esc(t('commun.annuler'))}</button><button type="submit" class="btn btn-primary">${esc(t('ac.ajouter'))}</button></div></form>`;
  const f = $('form', dl.el), err = $('#la-err', f);
  suiviMdp($('#la-p', f), $('#la-p-aide', f));
  focusDiffere($('#la-u', f), dl.el);
  $('[data-annuler]', f).addEventListener('click', () => dl.fermer());
  f.addEventListener('submit', async e => {
    e.preventDefault();
    const username = $('#la-u', f).value.trim(), p = $('#la-p', f).value, p2 = $('#la-p2', f).value;
    if (!/^[a-z][a-z0-9_-]{2,31}$/.test(username)) { err.textContent = t('wiz.err_id'); return; }
    if (p.length < 12) { err.textContent = t('wiz.err_mdp'); return; }
    if (p !== p2) { err.textContent = t('wiz.err_conf'); return; }
    await executer($('button[type="submit"]', f), async () => {
      try {
        const l = await avecPreuve('/api/v1/access/local', 'POST', { username, password: p, confirmation: p2, role: $('#la-r', f).value, totp: avecTotp && $('#la-t', f).checked });
        dl.fermer(); toast(t('ac.l_ajout_ok', { u: username }));
        surCree(l);
      } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
    });
  });
}
function dialogueJeton(surCree) {
  const dl = dialogue({ titre: t('jt.creer') });
  dl.el.innerHTML = `<form class="form-pile" novalidate>
    <div class="champ"><label for="jt-n">${esc(t('jt.nom'))}</label><input class="input" id="jt-n" maxlength="64" required placeholder="supervision"></div>
    <div class="form-2"><div class="champ"><label for="jt-r">${esc(t('jt.role'))}</label><select class="input" id="jt-r">${['reader', 'operator', 'admin'].map(r => `<option value="${r}">${esc(libRole(r))}</option>`).join('')}</select></div>
      <div class="champ"><label for="jt-j">${esc(t('jt.jours'))}</label><input class="input" id="jt-j" type="number" min="0" max="3650" value="90"></div></div>
    <div class="form-erreur" role="alert" id="jt-err"></div><div id="jt-val"></div>
    <div class="btn-ligne"><button type="button" class="btn btn-ghost" data-annuler>${esc(t('commun.fermer'))}</button><button type="submit" class="btn btn-primary">${esc(t('jt.creer'))}</button></div></form>`;
  const f = $('form', dl.el);
  focusDiffere($('#jt-n', f), dl.el);
  $('[data-annuler]', f).addEventListener('click', () => dl.fermer());
  f.addEventListener('submit', async e => {
    e.preventDefault();
    const days = Number($('#jt-j', f).value || 0);
    await executer($('button[type="submit"]', f), async () => {
      try {
        const j = await avecPreuve('/api/v1/access/tokens', 'POST', { name: $('#jt-n', f).value.trim(), role: $('#jt-r', f).value, days });
        $('button[type="submit"]', f).hidden = true;
        $('#jt-val', f).innerHTML = `<div class="resultat attention">${ICA.alerte}<span>${esc(t('jt.valeur'))}</span></div>
          <div class="secret-ligne"><code class="secret petit" id="jt-v"></code><button type="button" class="btn btn-sm" id="jt-c">${esc(t('commun.copier'))}</button></div>
          <span class="aide">${esc(t('jt.exemple'))} : <code>curl -H "Authorization: Bearer …" ${esc(location.origin)}/api/v1/me</code></span>`;
        $('#jt-v', f).textContent = j.valeur;
        $('#jt-c', f).addEventListener('click', () => copier(j.valeur));
        surCree();
      } catch (ex) { if (!estAnnulation(ex)) $('#jt-err', f).textContent = texteRefus(ex); }
    });
  });
}

/* ================================================================== Système (socle § 3.3 point 3) */
function ecranSysteme(app, ctx) {
  app.innerHTML = `${entetePage(t('adm.systeme'))}<div id="sys-zone">${htmlChargement()}</div>`;
  (async () => {
    let s;
    try { s = await api('/api/v1/system', { signal: ctx.signal }); } catch (ex) { if (!estAnnulation(ex) && ctx.actif()) $('#sys-zone').innerHTML = htmlErreur(ex); return; }
    if (!ctx.actif()) return;
    const m = s.machine, mem = m.memoire || {};
    const ligne = (k, v) => `<li><span class="k">${esc(t(k))}</span><span class="v">${v}</span></li>`;
    const memoire = mem.utilisee ? esc(t('sys.memoire_val', { u: octets(mem.utilisee), l: mem.limite ? octets(mem.limite) : t('sys.sans_limite') })) : (mem.hote_total ? esc(octets(mem.hote_total)) : '—');
    const gere = k => `<section class="card"><div class="card-head">${ICA.serveur}<span class="card-title">${esc(t(k))}</span></div><div class="card-body"><div class="note">${ICA.info}<span>${esc(t('sys.hote_docker'))}</span></div></div></section>`;
    const cert = s.certificat.mode === 'appliance' ? ts('sys.cert_appliance') : s.certificat.mode === 'proxy' ? t('sys.cert_proxy') : ts('sys.cert_http');
    $('#sys-zone').innerHTML = `<div class="grille grille-2">
      <section class="card"><div class="card-head">${ICA.serveur}<span class="card-title">${esc(t('sys.machine'))}${s.docker ? `<small>${esc(t('sys.conteneur'))}</small>` : ''}</span></div><div class="card-body"><ul class="specs">
        ${ligne('sys.hote', `<span class="mono">${esc(m.hote)}</span>`)}
        ${m.adresse ? ligne('sys.adresse', `<span class="mono">${esc(m.adresse)}</span>`) : ''}
        ${ligne('sys.systeme', esc(m.systeme))}${ligne('sys.noyau', esc(m.noyau))}
        ${ligne('sys.version', `${esc(m.appli)} ${esc(m.version)}`)}
        ${ligne('sys.depuis', quand(m.en_service_depuis))}
        ${ligne('sys.charge', m.charge ? esc(m.charge.join(' · ')) : '—')}
        ${ligne('sys.memoire', memoire)}
        ${ligne('sys.heure', esc(fmtDateHeure(m.heure)))}${ligne('sys.fuseau', esc(m.fuseau || '—'))}
        ${ligne('sys.ntp', esc(s.docker ? t('sys.ntp_hote') : (m.ntp || []).join(', ') || '—'))}
        ${typeof m.heure_synchro === 'boolean' ? ligne('sys.synchro', `<span class="pill pill-${m.heure_synchro ? 'ok' : 'warn'}">${esc(t(m.heure_synchro ? 'sys.synchro_oui' : 'sys.synchro_non'))}</span>`) : ''}
      </ul></div></section>
      <section class="card"><div class="card-head">${ICA.bouclier}<span class="card-title">${esc(t('sys.certificat'))}</span></div><div class="card-body"><div class="note">${ICA.info}<span>${esc(cert)}</span></div></div></section>
    </div>
    ${s.docker ? `<div class="grille grille-3">${gere('sys.reglages_machine')}${gere('sys.reseau')}${gere('sys.alimentation')}</div>` : ''}`;
    releve();
  })();
}

/* ================================================================== assistant de configuration (bouton « Setup ») */
/* Bouton de la barre du haut, posé avant le menu utilisateur (#tb-user) ; rafraîchi avec chargerMaj (connexion de
   l'administrateur, puis toutes les heures) et à chaque changement fait dans l'assistant. */
let BOUTON_SETUP = null;
const apiSetup = {
  lire: () => api('/api/v1/setup/progress'),
  poser: corps => api('/api/v1/setup/progress', { method: 'PUT', body: corps }),
};
function majBoutonSetup(e) { if (BOUTON_SETUP && e) BOUTON_SETUP.maj(e); }
async function chargerSetup() {
  if (!window.KSetup || !aLeRole('admin')) return;
  const user = $('#tb-user');
  const zone = user ? user.parentNode : $('.topbar');
  if (!zone) return;
  let e;
  try { e = await apiSetup.lire(); } catch (ex) { return; }
  const parent = zone.parentNode && zone.classList.contains('tb-user-zone') ? zone.parentNode : zone;
  BOUTON_SETUP = BOUTON_SETUP || KSetup.bouton(parent, { avant: parent === zone ? user : zone, langue: LANGUE, ouvrir: () => { location.hash = '#/setup'; } });
  majBoutonSetup(e);
}
function ecranSetup(app, ctx) {
  app.innerHTML = `${entetePage(KSetup.texte('titre', LANGUE))}<section class="card"><div id="setup-zone"></div></section>`;
  const ecrans = Object.assign({}, SOCLE_ECRANS, (window.SOCLE && SOCLE.ecrans) || {});      // l'écran de l'appli d'abord, comme la coquille
  KSetup.assistant($('#setup-zone', app), Object.assign({}, apiSetup, {
    langue: LANGUE,
    depart: ctx.params && ctx.params.get('etape'),
    surEtat: majBoutonSetup,
    fermer: () => { location.hash = (window.SOCLE && SOCLE.accueil) || '#/'; },
    /* l'étape affiche la vraie page de l'appli qui la configure (écran du socle ou de l'appli, SOCLE.ecrans) */
    rendre: (etape, zone, { signal }) => {
      const [chemin, qs] = String(etape.route || '').replace(/^#\//, '').split('?');
      const nom = chemin.split('/')[0];
      const ec = nom !== 'setup' && ecrans[nom];
      if (!ec || !aLeRole(ec.role || 'admin')) return false;
      const nettoyages = [];
      const ctrl = new AbortController(), fin = () => ctrl.abort();
      signal.addEventListener('abort', fin);
      if (ctx.signal) ctx.signal.addEventListener('abort', fin);         // sortie de #/setup : la page intégrée aussi
      ctrl.signal.addEventListener('abort', () => nettoyages.forEach(fn => { try { fn(); } catch (e) { console.error(e); } }));
      ec.fn(zone, {
        params: new URLSearchParams(qs || ''), segments: chemin.split('/').slice(1), integre: true, etape: etape.id, signal: ctrl.signal, actif: () => !ctrl.signal.aborted,
        surNettoyage: fn => nettoyages.push(fn),
        intervalle: (fn, ms) => { const id = setInterval(() => { if (!ctrl.signal.aborted && !document.hidden) fn(); }, ms); nettoyages.push(() => clearInterval(id)); },
      });
      return true;
    },
  }));
}

/* ================================================================== Mises à jour (socle § 3.3 point 4) */
let MAJ = null;
const isoMaj = v => v ? String(v).replace(/([+-]\d{2})(\d{2})$/, '$1:$2') : null;
async function chargerMaj() {
  chargerSetup();
  suivreCoupure();
  try { MAJ = await api('/api/v1/updates'); } catch (e) { return; }
  signalMaj();
}
function signalMaj() {
  const dispo = !!(MAJ && MAJ.active && MAJ.maj_disponible && aLeRole('admin'));
  const bt = $('#tb-user');
  if (bt) {
    bt.classList.toggle('a-maj', dispo);
    bt.title = (bt.dataset.titre || bt.title) + (dispo ? ' · ' + t('maj.disponible_v', { v: MAJ.derniere }) : '');
  }
  const pied = $('#nav-maj');
  if (pied) { pied.hidden = !dispo; if (dispo) $('#nav-maj-txt').textContent = t('maj.disponible_v', { v: MAJ.derniere }); }
}
/* Motif donné par le serveur (en français) : début connu traduit, le reste (code HTTP, adresse…) gardé tel quel. */
const ERREURS_MAJ = {
  'aucune release publiée': 'maj.err_release',
  'objet JSON attendu': 'maj.err_json',
  'JSON {version, notes, url} attendu': 'maj.err_format',
  'réponse compressée refusée': 'maj.err_compresse',
  'réponse trop grande': 'maj.err_taille',
  'délai dépassé': 'maj.err_delai',
  'service de mise à jour non activé (jeton absent)': 'maj.err_service',
  'service de mise à jour injoignable': 'maj.err_injoignable',
};
function texteErreurMaj(e) {
  const debut = Object.keys(ERREURS_MAJ).find((d) => String(e).startsWith(d));
  return debut ? t(ERREURS_MAJ[debut]) + String(e).slice(debut.length) : e;
}
function htmlEtatMaj(m, commande) {
  const lien = (url, txt) => url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(txt)}</a>` : '';
  if (!m.active) return `<div class="resultat attention">${ICA.info}<span>${esc(t('maj.desactivee'))}</span></div>`;
  if (m.erreur) return `<div class="resultat ko">${ICA.alerte}<span>${esc(t('maj.impossible', { e: texteErreurMaj(m.erreur) }))}</span></div>`;
  const bouton = !!(m.bouton && aLeRole('admin'));
  if (m.maj_disponible) return `<div class="resultat attention">${ICA.alerte}<div><b>${esc(t('maj.disponible_v', { v: m.derniere }))}</b>${m.publiee ? ` <span class="faible">· ${esc(t('maj.publiee', { d: fmtDateHeure(m.publiee) }))}</span>` : ''}<div>${lien(m.url, t('maj.voir_release'))}</div></div></div>
    ${m.notes ? `<div class="ap-sous">${esc(t('maj.notes'))}</div><pre class="ap-notes" data-notes></pre>` : ''}
    ${bouton ? `<div class="btn-ligne"><button type="button" class="btn btn-primary" id="mj-appliquer">${ICA.m_maj}${esc(t('maj.appliquer', { v: m.derniere }))}</button></div><p class="aide ap-aide">${esc(ts('maj.appliquer_aide'))}</p>` : ''}
    ${!bouton && m.mode === 'appliance' ? `<div class="note">${ICA.info}<span>${esc(ts('maj.appliance'))}</span></div>` : ''}
    ${!bouton && commande ? `<div class="ap-sous">${esc(t('maj.commande'))}</div><div class="code"><pre>${esc(commande)}</pre><button type="button" class="btn btn-sm copier" data-copier-cmd>${esc(t('commun.copier'))}</button></div><p class="aide ap-aide">${esc(ts('maj.commande_aide'))}</p>` : ''}`;
  if (m.derniere) return `<div class="resultat ok">${ICA.coche}<span>${esc(ts('maj.a_jour', { v: m.actuelle }))}</span></div>`;
  return `<div class="resultat attention">${ICA.info}<span>${esc(t('maj.pas_verifie'))}</span></div>`;
}
function brancherEtatMaj(z, m, commande) {
  const n = $('[data-notes]', z);
  if (n) n.textContent = m.notes;
  const c = $('[data-copier-cmd]', z);
  if (c) c.addEventListener('click', () => copier(commande));
}
function ecranMisesAJour(app, ctx) {
  app.innerHTML = `${entetePage(t('adm.maj'))}<div class="grille grille-2">
    <section class="card"><div class="card-head">${ICA.m_maj}<span class="card-title">${esc(t('adm.maj'))}</span></div><div class="card-body" id="mj-etat">${htmlChargement()}</div></section>
    <section class="card"><div class="card-head">${ICA.m_config}<span class="card-title">${esc(t('maj.source'))}</span></div><div class="card-body" id="mj-src">${htmlChargement()}</div></section>
    <section class="card" hidden><div class="card-head">${ICA.m_maj}<span class="card-title">${esc(t('maj.svc_titre'))}</span></div><div class="card-body" id="mj-svc"></div></section></div>`;
  function etat(m) {
    MAJ = m; signalMaj();
    const v = isoMaj(m.verifie);
    const z = $('#mj-etat');
    z.innerHTML = `<ul class="specs"><li><span class="k">${esc(t('maj.installee'))}</span><span class="v">${esc(m.actuelle)}</span></li>
        <li><span class="k">${esc(t('maj.disponible'))}</span><span class="v">${esc(m.derniere || '—')}</span></li>
        <li><span class="k">${esc(t('maj.verifie', { d: '' }).replace(/[:\s]+$/, ''))}</span><span class="v">${v ? `${esc(fmtDateHeure(v))} <span class="faible">(${esc(relatif(v))})</span>` : esc(t('maj.jamais'))}</span></li>
        <li><span class="k">${esc(t('maj.mode'))}</span><span class="v">${esc(t(`maj.mode_${['appliance', 'docker', 'kubernetes'].includes(m.mode) ? m.mode : 'classique'}`))}</span></li></ul>
      ${htmlEtatMaj(m, m.commande_maj)}
      <div class="btn-ligne">${aLeRole('operator') && m.active ? `<button type="button" class="btn" id="mj-verif">${esc(t('maj.rechercher'))}</button>` : ''}</div>`;
    brancherEtatMaj(z, m, m.commande_maj);
    service(m);
    const ba = $('#mj-appliquer', z);
    if (ba) ba.addEventListener('click', () => appliquer(ba, m.derniere));
    const b = $('#mj-verif', z);
    if (b) b.addEventListener('click', () => executer(b, async () => {
      b.textContent = t('maj.verification');
      try { etat(await api('/api/v1/updates/check', { method: 'POST', body: {}, signal: ctx.signal })); }
      catch (ex) { if (!estAnnulation(ex)) { b.textContent = t('maj.rechercher'); toast(t('maj.impossible', { e: texteRefus(ex) }), true); } }
    }));
  }
  /* Docker : carte du service ksocle-maj (actif ou non, dernière mise à jour et son journal) */
  function service(m) {
    const z = $('#mj-svc');
    if (!z) return;
    z.closest('section').hidden = m.mode !== 'docker';
    if (m.mode !== 'docker') return;
    const s = m.service || {}, d = s.maj || null;
    const etatMaj = d && d.etat && d.etat !== 'inactif'
      ? `<li><span class="k">${esc(t('maj.svc_derniere'))}</span><span class="v">${esc(d.version || '—')} · ${esc(t(`maj.svc_${['en_cours', 'reussi', 'echec', 'retour_arriere', 'retour_arriere_echoue'].includes(d.etat) ? d.etat : 'echec'}`))}</span></li>` : '';
    z.innerHTML = s.actif
      ? `<ul class="specs"><li><span class="k">${esc(t('maj.svc_etat'))}</span><span class="v">${pillEtat(true)}</span></li>${etatMaj}</ul>
         ${d && d.erreur ? `<div class="resultat ko" role="alert">${ICA.alerte}<span>${esc(d.erreur)}</span></div>` : ''}
         ${d && (d.journal || []).length ? `<div class="ap-sous">${esc(t('maj.svc_journal'))}</div><pre class="ap-notes" data-journal></pre>` : ''}`
      : `<ul class="specs"><li><span class="k">${esc(t('maj.svc_etat'))}</span><span class="v">${pillEtat(false)}</span></li></ul>
         ${s.erreur ? `<div class="resultat ko">${ICA.alerte}<span>${esc(t('maj.impossible', { e: texteErreurMaj(s.erreur) }))}</span></div>` : ''}
         <p class="aide">${esc(ts('maj.svc_inactif'))}</p><div class="code"><pre>docker compose --profile maj up -d</pre></div>`;
    const j = $('[data-journal]', z);
    if (j) j.textContent = d.journal.join('\n');
  }
  /* bouton « Mettre à jour » : confirmation (+ mot de passe ou code TOTP d'un compte local), puis suivi de l'état du
     service ; l'appli redémarre pendant la mise à jour, les erreurs de lecture sont donc attendues et ignorées */
  async function appliquer(bt, version) {
    if (!await confirmer(t('maj.appliquer', { v: version }), ts('maj.appliquer_texte', { v: version }), t('maj.appliquer_ok'))) return;
    await executer(bt, async () => {
      try { await avecReauth(x => api('/api/v1/updates/apply', { method: 'POST', body: Object.assign({ version }, x), signal: ctx.signal })); }
      catch (ex) { if (!estAnnulation(ex)) toast(t('maj.impossible', { e: texteRefus(ex) }), true); return; }
      toast(t('maj.appliquer_lancee', { v: version }));
      const fin = Date.now() + 15 * 60 * 1000;
      while (ctx.actif() && Date.now() < fin) {
        await new Promise(r => setTimeout(r, 3000));
        let m;
        try { m = await api('/api/v1/updates', { signal: ctx.signal }); m.service = await api('/api/v1/updates/service', { signal: ctx.signal }); }
        catch (ex) { if (estAnnulation(ex)) return; continue; }
        const e = m.service && m.service.maj ? m.service.maj.etat : null;
        if (ctx.actif()) service(m);
        if (e === 'en_cours') continue;
        if (e === 'reussi' && m.actuelle === version) { toast(t('maj.appliquer_reussie', { v: version })); location.reload(); return; }
        if (e && e !== 'reussi') { toast(t('maj.appliquer_echec', { e: (m.service.maj.erreur || e) }), true); if (ctx.actif()) etat(m); return; }
      }
    });
  }
  function source(m) {
    const s = m.source || {}, admin = aLeRole('admin');
    const z = $('#mj-src');
    z.innerHTML = `<form class="form-pile" novalidate>
      ${['github', 'gitlab', 'http', 'aucune'].map(x => `<label class="case"><input type="radio" name="mj-type" value="${x}"${s.type === x ? ' checked' : ''}${admin ? '' : ' disabled'}> ${esc(t(`maj.src_${x}`))}</label>`).join('')}
      <div class="champ" data-pour="github"><label>${esc(t('maj.depot'))}</label><input class="input mono" data-c="depot" value="${esc(s.depot || '')}" placeholder="owner/${esc(SOCLE.appli)}"${admin ? '' : ' disabled'}></div>
      <div class="champ" data-pour="gitlab http"><label>${esc(t('maj.url'))}</label><input class="input mono" data-c="url" value="${esc(s.url || '')}" placeholder="https://gitlab.exemple.lan"${admin ? '' : ' disabled'}><span class="aide" data-pour="http">${esc(t('maj.http_aide'))}</span></div>
      <div class="champ" data-pour="gitlab"><label>${esc(t('maj.projet'))}</label><input class="input mono" data-c="projet" value="${esc(s.projet || '')}" placeholder="groupe/${esc(SOCLE.appli)}"${admin ? '' : ' disabled'}></div>
      ${m.mode === 'docker' ? `<div class="note">${ICA.info}<span>${esc(t('maj.fichier_docker'))}</span></div>` : ''}
      <div class="form-erreur" role="alert" data-err></div>
      ${admin ? `<div class="btn-ligne"><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div>` : ''}</form>`;
    const f = $('form', z);
    const vis = () => { const ty = ($('input[name="mj-type"]:checked', f) || {}).value; $$('[data-pour]', f).forEach(e => { e.hidden = !e.dataset.pour.split(' ').includes(ty); }); };
    vis();
    f.addEventListener('change', vis);
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const corps = { type: ($('input[name="mj-type"]:checked', f) || {}).value };
      ['depot', 'url', 'projet'].forEach(k => { corps[k] = $(`[data-c="${k}"]`, f).value.trim(); });
      await executer($('button[type="submit"]', f), async () => {
        try { const n = await api('/api/v1/updates/source', { method: 'PUT', body: corps, signal: ctx.signal }); etat(n); source(n); toast(t('maj.source_ok')); }
        catch (ex) { if (!estAnnulation(ex)) $('[data-err]', f).textContent = texteRefus(ex); }
      });
    });
  }
  api('/api/v1/updates', { signal: ctx.signal }).then(m => { if (ctx.actif()) { etat(m); source(m); releve(); } })
    .catch(ex => { if (!estAnnulation(ex) && ctx.actif()) { $('#mj-etat').innerHTML = htmlErreur(ex); $('#mj-src').innerHTML = ''; } });
}

/* ================================================================== Sécurité (CVE des paquets embarqués, durcissement)
   Page Administration › Sécurité (ksocle/admin/securite.py) : résumé à compteurs au-dessus des onglets, puis un onglet
   par fonction, gardé dans l'adresse avec les filtres (#/security?onglet=vulnerabilites&sev=haute&statut=…&eco=…&q=…) :
   Vulnérabilités (liste triée par sévérité, filtres, recherche, tri par colonne, « afficher plus »), Durcissement,
   Réglages (accord pour l'accès réseau, désactivé par défaut ; adresses des bases ; syslog), Hors ligne (import d'une
   base, « Oublier »). « Vérifier maintenant » lance le contrôle en fond ; la page relit l'état toutes les 2 s tant
   qu'il tourne. Titres, détails et liens viennent de bases externes : tout est échappé, liens https seulement. */
const SEC_SEVERITES = ['critique', 'haute', 'moyenne', 'basse', 'inconnue'];
const SEC_STATUTS = ['correctif_publie', 'sans_correctif', 'non_concerne'];
/* codes de justification VEX (CycloneDX 1.6 et OpenVEX 0.2 : ksocle/cve.py JUSTIFICATIONS) -> sec.j_<code> */
const SEC_JUSTIFICATIONS = ['code_not_present', 'code_not_reachable', 'requires_configuration', 'requires_dependency',
  'requires_environment', 'protected_by_compiler', 'protected_at_runtime', 'protected_at_perimeter',
  'protected_by_mitigating_control', 'component_not_present', 'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path', 'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist'];
const SEC_ETATS_VEX = ['not_affected', 'false_positive', 'resolved', 'resolved_with_pedigree', 'fixed', 'exploitable',
  'in_triage', 'affected', 'under_investigation'];
const SEC_DURCISSEMENT = ['immuable', 'verity', 'secureboot', 'tls', 'ports'];
const ONGLETS_SECURITE = [
  { id: 'vulnerabilites', cle: 'sec.o_vuln' }, { id: 'durcissement', cle: 'sec.o_durc' },
  { id: 'reglages', cle: 'sec.o_reglages' }, { id: 'hors_ligne', cle: 'sec.o_hors_ligne' },
  { id: 'coupure', cle: 'sec.o_coupure' },
];
const SEC_PAGE = 100;
const secSev = s => (SEC_SEVERITES.includes(s) ? s : 'inconnue');
const secLien = (url, txt, cls = '') => (/^https:\/\//i.test(String(url || '')) ? `<a${cls ? ` class="${cls}"` : ''} href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(txt)}</a>` : `<span class="${cls}">${esc(txt)}</span>`);
const secPastille = (s, score) => `<span class="sev sev-${secSev(s)}">${esc(t('sec.s_' + secSev(s)))}${score !== null && score !== undefined && !Number.isNaN(Number(score)) ? `<span class="sev-score">${esc(nf(Number(score)))}</span>` : ''}</span>`;
const secEco = e => (e === 'debian' ? 'Debian' : String(e || ''));
const secJustif = j => (SEC_JUSTIFICATIONS.includes(j) ? t('sec.j_' + j) : '');
/* ================================================================== Sécurité › Coupure automatique
   Onglet « Coupure automatique » de la page Sécurité (ksocle/admin/coupure.py, GET / PUT /api/v1/security/cutoff) :
   surveillance des seuls modules de connexion à leur version exacte ; une CVE haute ou critique (seuil réglable) dont
   la plage contient cette version, revue 30 min plus tard, envoie un e-mail aux deux adresses puis coupe l'interface
   web d'administration et son API (le service rendu continue) ; remise en service uniquement depuis la console de la
   machine. Désactivée par défaut ; activer = avertissement en gras, case « j'ai accès à la console », puis mot de
   passe ou code TOTP (compte local). Bandeau global « coupure prévue » sur toutes les pages (suivreCoupure).
   Identifiants, modules et versions viennent de l'API (fiches OSV) : tout est échappé, liens https seulement. */
const CP_SEUILS = ['haute', 'critique'];
const CP_ERREURS = ['injoignable', 'http', 'reponse', 'trop_gros', 'trop_long', 'url', 'trop_de_failles', 'incomplet', 'hors_ligne'];
const cpHeure = s => { const d = dateEpoch(s); return d ? new Date(d).toLocaleTimeString(LANGUE === 'fr' ? 'fr-FR' : 'en-GB', { hour: '2-digit', minute: '2-digit' }) : '—'; };
const cpDate = s => { const d = dateEpoch(s); return d ? fmtDateHeure(d) : '—'; };
const cpRelatif = s => { const d = dateEpoch(s); return d ? relatif(d) : ''; };
const cpAttente = c => !!(c && c.reglages && c.reglages.actif && c.etat && c.etat.etat === 'en_attente');   /* compte non admin : etat réduit à {etat, coupee_le}, sans déclencheurs */
function cpErreur(er) {
  if (!er || typeof er !== 'object') return t('cp.err_autre', { c: '?' });
  const k = String(er.cle || '').replace(/^securite\./, '');
  const p = er.params && typeof er.params === 'object' ? er.params : {};
  const v = x => String(x === null || x === undefined ? '' : x).slice(0, 200);
  return CP_ERREURS.includes(k) ? t('cp.err_' + k, { url: v(p.url), code: v(p.code), e: v(p.e), n: v(p.n) }) : t('cp.err_autre', { c: v(er.cle || '?').slice(0, 60) });
}
function cpSev(x) { return secPastille(x.severite, x.score); }
function cpHtmlDecl(l) {
  if (!Array.isArray(l) || !l.length) return '';
  return `<ul class="cp-decl">${(l || []).map(x => `<li><span class="cp-decl-id">${secLien(x.lien, x.id, 'mono')}</span>
      <span class="cp-decl-mod"><b>${esc(x.module)}</b> <span class="mono">${esc(x.version)}</span></span>${cpSev(x)}
      <span class="cp-decl-corr">${esc(x.corrigee ? t('cp.corrigee', { v: x.corrigee }) : t('cp.sans_correctif'))}</span></li>`).join('')}</ul>`;
}
/* fenêtre d'activation : avertissement en gras et case « j'ai accès à la console » avant le bouton */
function cpConfirmerActivation(emails) {
  return new Promise(res => {
    let ok = false;
    const dl = dialogue({ titre: t('cp.activer_titre'), surFermer: () => res(ok) });
    dl.el.innerHTML = `<div class="note note-warn cp-avert">${ICA.alerte}<div><p><b>${esc(t('cp.avert'))}</b></p><p>${esc(t('cp.avert_console'))}</p></div></div>
      <p class="dlg-texte">${esc(t('cp.activer_texte', { a: emails[0] || '—', b: emails[1] || '—' }))}</p>
      <label class="case case-forte cp-compris"><input type="checkbox" id="cp-compris"> ${esc(t('cp.compris'))}</label>
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" data-r="non">${esc(t('commun.annuler'))}</button>
        <button type="button" class="btn btn-danger-plein" data-r="oui" disabled>${esc(t('cp.activer'))}</button></div>`;
    const oui = $('[data-r="oui"]', dl.el), caseC = $('#cp-compris', dl.el);
    caseC.addEventListener('change', () => { oui.disabled = !caseC.checked; });
    dl.el.addEventListener('click', e => {
      const b = e.target.closest('[data-r]');
      if (!b || b.disabled) return;
      ok = b.dataset.r === 'oui';
      dl.fermer();
    });
    focusDiffere(caseC, dl.el);
  });
}

/* ---------------------------------------------------------------- bandeau global « coupure prévue »
   Posé sous la barre du haut, sur toutes les pages, pour les opérateurs et administrateurs ; relu toutes les 5 min
   (toutes les minutes pendant une attente), jamais quand l'onglet du navigateur est caché ; arrêté sur 401 / 403 / 404.
   Interface coupée (503 securite.coupure) : bandeau neutre, sans détail. */
let CP_SUIVI = null;
function majBandeauCoupure(c, coupee = false) {
  const barre = document.querySelector('.topbar');
  if (!barre) return;
  let b = document.getElementById('socle-cp-bandeau');
  const attente = cpAttente(c);
  if (!attente && !coupee) { if (b) b.remove(); return; }
  let html;
  if (coupee) html = `${ICA.alerte}<span class="txt"><b>${esc(t('cp.b_coupee'))}</b> ${esc(t('cp.b_coupee_texte'))}</span>`;
  else {
    const l = Array.isArray(c.etat.declencheurs) ? c.etat.declencheurs : [], x = l[0], echeance = c.confirmation_le;
    const passe = echeance && echeance * 1000 <= Date.now();
    const prevue = echeance ? t('cp.b_prevue', { h: cpHeure(echeance), r: cpRelatif(echeance) }) : t('cp.b_prevue_sans');
    /* détail (CVE, module, version) seulement pour l'administrateur : l'API ne le donne pas aux autres comptes */
    html = `${ICA.alerte}<span class="txt"><b>${esc(passe ? t('cp.b_imminente') : prevue)}</b>
      ${x ? `<span class="cp-b-detail">${esc(t('cp.b_detail', { id: x.id, m: x.module, v: x.version, s: t('sec.s_' + secSev(x.severite)) }))}${l.length > 1 ? ' ' + esc(t('cp.b_autres', { n: nf(l.length - 1) })) : ''}</span>` : ''}
      <span class="cp-b-conseil">${esc(t('cp.b_conseil'))}</span></span>
      <a class="btn btn-sm" href="#/security?onglet=coupure">${esc(t('cp.b_voir'))}</a>`;
  }
  if (!b) {
    b = document.createElement('div');
    b.id = 'socle-cp-bandeau';
    b.className = 'bandeau-erreur cp-bandeau';
    b.setAttribute('role', 'alert');
    barre.after(b);
  }
  if (b.dataset.v !== html) { b.innerHTML = html; b.dataset.v = html; }
}
function suivreCoupure() {
  if (CP_SUIVI || typeof aLeRole !== 'function' || !aLeRole('operator') || !document.querySelector('.topbar')) return;
  const s = CP_SUIVI = { minuteur: null, dernier: 0 };
  async function tour() {
    clearTimeout(s.minuteur);
    if (CP_SUIVI !== s) return;
    let delai = 300000;
    if (!document.hidden) {
      s.dernier = Date.now();
      try {
        const c = await api('/api/v1/security/cutoff');
        majBandeauCoupure(c);
        if (c && c.etat && c.etat.etat === 'en_attente') delai = 60000;
      } catch (e) {
        if (e && e.status === 503 && e.cle === 'securite.coupure') majBandeauCoupure(null, true);
        else if (e && [401, 403, 404].includes(e.status)) { if (CP_SUIVI === s) CP_SUIVI = null; return; }
      }
    }
    if (CP_SUIVI === s) s.minuteur = setTimeout(tour, delai);
  }
  document.addEventListener('visibilitychange', () => { if (!document.hidden && CP_SUIVI === s && Date.now() - s.dernier > 30000) tour(); });
  tour();
}

/* ---------------------------------------------------------------- onglet */
function panneauCoupure(z, ctx, { admin, operateur, surEtat }) {
  let c = null, sondage = null, compteur = null;
  ctx.surNettoyage(() => { clearTimeout(sondage); clearInterval(compteur); });
  const ro = admin ? '' : ' disabled';

  function etatSurv() {
    const s = c.surveillance || {};
    return ['inactive', 'jamais', 'ok', 'hors_ligne'].includes(s.etat) ? s.etat : 'jamais';
  }
  /* point de l'onglet : rouge en attente ou hors ligne, vert si surveillé, gris si désactivé */
  function etatOnglet() {
    const e = etatSurv();
    const k = cpAttente(c) ? 'attente' : e;
    const point = { attente: ' ko', hors_ligne: ' ko', ok: ' ok', jamais: ' pause', inactive: '' }[k];
    return `<span class="point${point}" aria-hidden="true"></span><span class="sr-only">${esc(t('cp.o_' + k))}</span>`;
  }

  function htmlEtapes() {
    const ports = ((c.coupure || {}).ports || []).filter(p => Number.isInteger(Number(p)));
    const garder = ((c.coupure || {}).garder || []).length > 0;
    const etape = (n, cle, detail) => `<li class="cp-etape"><span class="cp-etape-n" aria-hidden="true">${n}</span><div><b>${esc(t(cle))}</b><p>${detail}</p></div></li>`;
    return `<section class="card cp-comment"><div class="card-head">${ICA.info}<span class="card-title">${esc(t('cp.comment'))}</span></div><div class="card-body">
      <ol class="cp-etapes">
        ${etape(1, 'cp.e1', esc(t('cp.e1_d', { h: nf(Math.round((c.periode_s || 21600) / 3600)) })))}
        ${etape(2, 'cp.e2', esc(t('cp.e2_d')))}
        ${etape(3, 'cp.e3', esc(t('cp.e3_d', { m: nf(Math.round((c.confirmation_s || 1800) / 60)) })))}
        ${etape(4, 'cp.e4', esc(t('cp.e4_d')) + (ports.length ? ` <span class="cp-ports">${esc(t('cp.e4_ports', { p: ports.map(p => 'tcp/' + p).join(', ') }))}</span>` : '') + (garder ? ` ${esc(ts('cp.e4_garder'))}` : ''))}
        ${etape(5, 'cp.e5', esc(t('cp.e5_d')))}
      </ol></div></section>`;
  }

  function htmlAlerte() {
    const e = c.etat || {};
    if (e.etat === 'coupee') return `<div class="resultat ko cp-alerte" role="alert">${ICA.alerte}<div><b>${esc(t('cp.b_coupee'))}</b><p>${esc(t('cp.b_coupee_texte'))}</p>${cpHtmlDecl(e.declencheurs)}</div></div>`;
    if (e.etat === 'en_attente') {
      if (!c.reglages.actif) return `<div class="note note-warn cp-alerte">${ICA.info}<div><p><b>${esc(t('cp.attente_inactive'))}</b></p>${cpHtmlDecl(e.declencheurs)}</div></div>`;
      const h = c.confirmation_le ? cpHeure(c.confirmation_le) : '—', passe = c.confirmation_le && c.confirmation_le * 1000 <= Date.now();
      return `<div class="resultat ko cp-alerte cp-attente" role="alert">${ICA.alerte}<div>
        <p class="cp-alerte-titre"><b>${esc(passe ? t('cp.b_imminente') : t('cp.attente_titre', { h }))}</b>${passe ? '' : ` <span class="cp-dans" data-cp-dans>${esc(cpRelatif(c.confirmation_le))}</span>`}</p>
        <p>${esc(e.depuis ? t('cp.attente_texte', { d: cpDate(e.depuis), h }) : t('cp.attente_texte_court', { h }))}</p>
        ${Array.isArray(e.declencheurs) ? cpHtmlDecl(e.declencheurs) : `<p class="faible">${esc(t('cp.detail_admin'))}</p>`}
        <p class="cp-eviter"><b>${esc(t('cp.attente_eviter'))}</b> ${esc(t('cp.attente_eviter_texte'))} <a href="#/updates">${esc(t('adm.maj'))}</a></p></div></div>`;
    }
    if (etatSurv() === 'hors_ligne') {
      const sv = c.surveillance || {}, depuis = sv.ok || c.reglages.active_le;
      return `<div class="resultat ko cp-alerte cp-hors-ligne" role="alert">${ICA.alerte}<div>
        <p class="cp-alerte-titre"><b>${esc(sv.ok ? t('cp.s_hl_depuis', { d: cpDate(depuis), r: cpRelatif(depuis) }) : t('cp.s_hl_jamais', { d: cpDate(depuis) }))}</b></p>
        <p>${esc(t('cp.s_hl_consequence'))}</p></div></div>`;
    }
    if (e.retablie && e.retablie.ts) {
      const ids = Array.isArray(e.retablie.ids) ? e.retablie.ids.map(String).join(', ') : '';
      const m = e.email || null;
      return `<div class="resultat attention cp-alerte cp-retablie" role="status">${ICA.info}<div>
        <p><b>${esc(t('cp.retablie', { d: cpDate(e.retablie.ts), u: String(e.retablie.par || '?').replace(/^console\s*\((.*)\)$/, '$1') }))}</b></p>
        ${ids ? `<p>${esc(t('cp.retablie_ids', { ids }))}</p>` : ''}
        ${m && m.ts ? `<p>${esc(m.envoye ? t('cp.email_envoye', { d: cpDate(m.ts) }) : t('cp.email_rate', { d: cpDate(m.ts), e: m.erreur || '?' }))}</p>` : ''}
        <p>${esc(t('cp.retablie_suite'))}</p></div></div>`;
    }
    return '';
  }

  function htmlSurveillance() {
    const s = c.surveillance || {}, e = etatSurv(), actif = c.reglages.actif;
    const li = (k, v) => `<li><span class="k">${esc(t(k))}</span><span class="v">${v}</span></li>`;
    const quandR = x => (x ? `${esc(cpDate(x))} <span class="faible">(${esc(cpRelatif(x))})</span>` : `<span class="faible">${esc(t('cp.jamais'))}</span>`);
    const pill = { inactive: `<span class="pill">${esc(t('cp.s_inactive'))}</span>`, jamais: `<span class="pill pill-warn">${esc(t('cp.s_jamais'))}</span>`,
      ok: `<span class="pill pill-ok">${esc(t('cp.s_ok'))}</span>`, hors_ligne: `<span class="pill pill-danger">${esc(t('cp.s_hors_ligne'))}</span>` }[e];
    let bloc;
    if (c.en_cours) bloc = `<div class="resultat attente" role="status"><span class="roue" aria-hidden="true"></span><span>${esc(t('cp.en_cours'))}</span></div>`;
    else if (e === 'inactive') bloc = `<div class="note">${ICA.info}<span>${esc(t('cp.s_inactive_texte'))}</span></div>`;
    else if (e === 'jamais') bloc = `<div class="resultat attention">${ICA.horloge}<span>${esc(t('cp.s_jamais_texte'))}</span></div>`;
    else if (e === 'ok') bloc = `<div class="resultat ok">${ICA.coche}<span>${esc(t(cpAttente(c) ? 'cp.s_ok_attente' : 'cp.s_ok_texte', { d: cpDate(s.ok) }))}</span></div>`;
    else bloc = `<div class="resultat ko">${ICA.alerte}<div><p><b>${esc(t('cp.s_hl_court'))}</b></p><p>${esc(s.erreur ? cpErreur(s.erreur) : t('cp.detail_admin'))}</p></div></div>`;
    const specs = actif ? `<ul class="specs">
        ${li('cp.k_ok', quandR(s.ok))}
        ${s.essai && s.essai !== s.ok ? li('cp.k_essai', quandR(s.essai)) : ''}
        ${li('cp.k_prochain', s.prochain ? `${esc(cpDate(s.prochain))} <span class="faible">(${esc(cpRelatif(s.prochain))})</span>` : '—')}
        ${li('cp.k_seuil', esc(t('cp.seuil_' + (CP_SEUILS.includes(c.reglages.seuil) ? c.reglages.seuil : 'haute'))))}
        ${s.trouvees !== null && s.trouvees !== undefined ? li('cp.k_trouvees', esc(nf(s.trouvees))) : ''}</ul>` : '';
    /* modules : la liste à surveiller, version lue au dernier contrôle (ou à l'instant), absents signalés */
    const vers = {};
    (s.modules || []).forEach(m => { if (m && m.nom) vers[String(m.nom).toLowerCase()] = m.version; });
    const absents = new Set((s.absents || []).map(x => String(x).toLowerCase()));
    const reduit = !Array.isArray(s.modules);           /* compte non admin : versions non données par l'API */
    const noms = (c.modules_surveilles && c.modules_surveilles.length ? c.modules_surveilles : (s.modules || []).map(m => m.nom)).map(String);
    const lignes = noms.map(n => {
      const v = vers[n.toLowerCase()], absent = !reduit && (absents.has(n.toLowerCase()) || !v);
      const etat = reduit ? `<span class="faible">—</span>` : absent ? `<span class="pill">${esc(t('cp.m_absent'))}</span>` : actif && e === 'hors_ligne' ? `<span class="pill pill-warn">${esc(t('cp.m_hors_ligne'))}</span>` : actif ? `<span class="pill pill-ok">${esc(t('cp.m_surveille'))}</span>` : `<span class="faible">${esc(t('cp.m_inactif'))}</span>`;
      return `<tr><td><b>${esc(n)}</b></td><td class="mono">${absent || reduit ? '<span class="faible">—</span>' : esc(v)}</td><td>${etat}</td></tr>`;
    }).join('');
    const bouton = operateur ? `<div class="btn-ligne"><button type="button" class="btn" id="se-cp-verif"${!actif || c.en_cours ? ' disabled' : ''} aria-busy="${!!c.en_cours}">${esc(t(c.en_cours ? 'cp.verification' : 'cp.verifier'))}</button></div>
      ${actif ? '' : `<p class="aide">${esc(t('cp.verifier_inactif'))}</p>`}` : '';
    return `<section class="card cp-surv"><div class="card-head">${ICA.horloge}<span class="card-title">${esc(t('cp.surveillance'))}</span>${pill}</div>
      <div class="card-body">${bloc}${specs}${bouton}</div>
      <div class="card-sous">${esc(t('cp.modules'))}</div>
      <div class="card-body flush"><div class="tbl-wrap"><table class="tbl cp-modules"><caption class="sr-only">${esc(t('cp.modules'))}</caption>
        <thead><tr><th scope="col">${esc(t('cp.c_module'))}</th><th scope="col">${esc(t('cp.c_version'))}</th><th scope="col">${esc(t('cp.c_etat'))}</th></tr></thead>
        <tbody>${lignes || `<tr><td colspan="3" class="vide">${esc(t('cp.m_vide'))}</td></tr>`}</tbody></table></div>
        <p class="aide cp-modules-aide">${esc(ts('cp.modules_aide'))}${reduit && lignes ? ' ' + esc(t('cp.detail_admin')) : ''}</p></div></section>`;
  }

  function htmlReglages() {
    const r = c.reglages, em = r.emails || [];
    /* réglages figés pendant une attente (PUT refusé en 409 coupure.verrou) */
    const fige = (c.etat || {}).etat === 'en_attente';
    const ro = admin && !fige ? '' : ' disabled';
    const applicative = (c.coupure || {}).protection === 'applicative';
    const champ = (i) => `<div class="champ"><label for="se-cp-e${i}">${esc(t('cp.admin_n', { n: i + 1 }))}</label>
      <input class="input" id="se-cp-e${i}" type="email" inputmode="email" autocomplete="off" spellcheck="false" maxlength="254" value="${esc(em[i] || '')}" placeholder="${esc(t('cp.email_ph', { n: i + 1 }))}" aria-describedby="se-cp-e-aide"${ro}></div>`;
    return `<section class="card cp-reglages"><div class="card-head">${ICA.m_reglages}<span class="card-title">${esc(t('cp.reglages'))}</span>${pillEtat(r.actif)}</div><div class="card-body">
      <form class="form-pile" id="se-cp-f" novalidate>
        <label class="cp-inter"><input type="checkbox" role="switch" id="se-cp-actif"${r.actif ? ' checked' : ''}${ro} aria-describedby="se-cp-actif-aide"><span class="cp-glissiere" aria-hidden="true"></span><span class="cp-inter-lib">${esc(t('cp.activer_case'))}</span></label>
        <p class="aide" id="se-cp-actif-aide">${esc(r.actif && r.active_le ? (r.active_par ? t('cp.active_par', { u: r.active_par, d: cpDate(r.active_le) }) : t('cp.active_le', { d: cpDate(r.active_le) })) : t('cp.defaut_off'))}</p>
        <div class="note note-warn cp-avert">${ICA.alerte}<div><p><b>${esc(t('cp.avert'))}</b></p><p>${esc(t('cp.avert_console'))}</p></div></div>
        ${fige ? `<div class="note note-warn cp-fige" role="status">${ICA.horloge}<span><b>${esc(t('cp.fige'))}</b></span></div>` : ''}
        ${applicative ? `<div class="note cp-applicative">${ICA.info}<span>${esc(t('cp.applicative'))}</span></div>` : ''}
        ${c.smtp ? '' : `<div class="note note-danger cp-smtp">${ICA.alerte}<span>${esc(t('cp.smtp_absent'))}${admin ? ` <a href="#/alerts">${esc(t('cp.smtp_lien'))}</a>` : ''}</span></div>`}
        <fieldset class="cp-groupe"><legend>${esc(t('cp.destinataires'))}</legend>
          <div class="form-2">${champ(0)}${champ(1)}</div><span class="aide" id="se-cp-e-aide">${esc(t('cp.emails_aide'))}</span></fieldset>
        <fieldset class="cp-groupe"><legend>${esc(t('cp.seuil'))}</legend><div class="cases-ligne">
          ${CP_SEUILS.map(x => `<label class="case"><input type="radio" name="se-cp-seuil" value="${x}"${r.seuil === x ? ' checked' : ''}${ro}> ${esc(t('cp.seuil_' + x))}</label>`).join('')}</div></fieldset>
        <div class="form-erreur" role="alert" data-err></div>
        ${admin ? `<div class="btn-ligne"><button type="submit" class="btn btn-primary"${fige ? ' disabled' : ''}>${esc(t('commun.enregistrer'))}</button>
          <button type="button" class="btn" id="se-cp-essai"${c.smtp && em.length === 2 ? '' : ' disabled'}>${ICA.envoyer}<span>${esc(t('cp.essai'))}</span></button></div>
          <p class="aide">${esc(t(c.smtp && em.length === 2 ? 'cp.essai_aide' : 'cp.essai_aide_off'))}</p>` : `<p class="aide"><b>${esc(t('sec.lecture_seule'))}</b></p>`}
      </form></div></section>`;
  }

  function dessiner() {
    const garde = document.activeElement && z.contains(document.activeElement) ? document.activeElement.id : '';
    z.innerHTML = `<p class="onglet-intro">${esc(ts('cp.lead'))}</p>${htmlAlerte()}
      <div class="grille grille-2 cp-grille">${htmlReglages()}${htmlSurveillance()}</div>${htmlEtapes()}`;
    brancher();
    if (garde && document.getElementById(garde)) document.getElementById(garde).focus();
    if (surEtat) surEtat(etatOnglet());
    majBandeauCoupure(c);
    clearInterval(compteur);
    if (cpAttente(c)) compteur = setInterval(() => { const x = $('[data-cp-dans]', z); if (x && ctx.actif()) x.textContent = cpRelatif(c.confirmation_le); }, 30000);
    if (c.en_cours) sonder();
  }
  function poser(n) { c = n; if (ctx.actif()) dessiner(); }
  function sonder() {
    clearTimeout(sondage);
    sondage = setTimeout(async () => {
      if (!ctx.actif()) return;
      try {
        const n = await api('/api/v1/security/cutoff', { signal: ctx.signal });
        if (!ctx.actif()) return;
        const fini = c.en_cours && !n.en_cours;
        poser(n);
        if (fini) toast(n.surveillance && n.surveillance.etat === 'hors_ligne' ? t('cp.fini_hl') : cpAttente(n) ? t('cp.fini_attente') : t('cp.fini_ok'), n.surveillance && n.surveillance.etat === 'hors_ligne' || cpAttente(n));
      } catch (ex) { if (!estAnnulation(ex) && ctx.actif()) sonder(); }
    }, 2000);
  }

  function brancher() {
    const bv = $('#se-cp-verif', z);
    if (bv) bv.addEventListener('click', () => executer(bv, async () => {
      try {
        const n = await api('/api/v1/security/cutoff/check', { method: 'POST', body: {}, signal: ctx.signal });
        if (!ctx.actif()) return;
        poser(Object.assign({}, n, { en_cours: true }));
        toast(t('cp.lance'));
      } catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
    }));
    const f = $('#se-cp-f', z);
    if (!f || !admin) return;
    const err = $('[data-err]', f);
    const champs = [$('#se-cp-e0', f), $('#se-cp-e1', f)];
    champs.forEach(x => x.addEventListener('input', () => { x.removeAttribute('aria-invalid'); err.textContent = ''; }));
    f.addEventListener('submit', async e => {
      e.preventDefault();
      err.textContent = '';
      const actif = $('#se-cp-actif', f).checked;
      const emails = champs.map(x => x.value.trim()).filter(Boolean);
      const seuil = ($('input[name="se-cp-seuil"]:checked', f) || {}).value || 'haute';
      const invalide = champs.find(x => x.value.trim() && !x.checkValidity());
      if (invalide) { invalide.setAttribute('aria-invalid', 'true'); err.textContent = t('cp.email_ko'); invalide.focus(); return; }
      if (actif && (emails.length !== 2 || emails[0].toLowerCase() === emails[1].toLowerCase())) {
        champs.forEach(x => { if (!x.value.trim() || emails.length === 2) x.setAttribute('aria-invalid', 'true'); });
        err.textContent = t('cp.emails_ko'); (champs.find(x => !x.value.trim()) || champs[1]).focus(); return;
      }
      if (actif && !c.smtp) { err.textContent = t('cp.smtp_ko'); return; }
      if (actif && !c.reglages.actif && !await cpConfirmerActivation(emails)) return;
      if (!actif && c.reglages.actif && !await confirmer(t('cp.desactiver_titre'), t('cp.desactiver_texte'), t('cp.desactiver'))) return;
      await executer($('button[type="submit"]', f), async () => {
        try {
          const n = await avecReauth(x => api('/api/v1/security/cutoff', { method: 'PUT', body: Object.assign({ actif, emails, seuil }, x), signal: ctx.signal }));
          if (!ctx.actif()) return;
          const avant = c.reglages.actif;
          poser(n);
          toast(n.reglages.actif && !avant ? t('cp.active_ok') : !n.reglages.actif && avant ? t('cp.desactive_ok') : t('sec.enregistre'));
        } catch (ex) { if (!estAnnulation(ex) && ctx.actif()) { const zf = $('#se-cp-f [data-err]', z); if (zf) zf.textContent = texteRefus(ex); } }
      });
    });
    const be = $('#se-cp-essai', f);
    if (be) be.addEventListener('click', () => executer(be, async () => {
      try {
        const r = await api('/api/v1/security/cutoff/test-email', { method: 'POST', body: {}, signal: ctx.signal });
        toast(t('cp.essai_ok', { a: (r.destinataires || []).join(', ') }));
      } catch (ex) { if (!estAnnulation(ex)) toast(t('cp.essai_ko', { e: texteRefus(ex) }), true); }
    }));
  }

  (async () => {
    try { c = await api('/api/v1/security/cutoff', { signal: ctx.signal }); }
    catch (ex) { if (!estAnnulation(ex) && ctx.actif()) z.innerHTML = htmlErreur({ message: texteRefus(ex) }); return; }
    if (ctx.actif()) dessiner();
  })();
}

function ecranSecurite(app, ctx) {
  const admin = aLeRole('admin'), operateur = aLeRole('operator');
  app.innerHTML = `${entetePage(t('adm.securite'), operateur ? `<button type="button" class="btn btn-primary" id="se-verif"><span>${esc(t('sec.verifier'))}</span></button>` : '')}
    <div id="se-resume">${htmlChargement()}</div><div id="se-zone"></div>`;
  const p = ctx.params || new URLSearchParams();
  const f = { sev: p.get('sev') || '', statut: p.get('statut') || '', eco: p.get('eco') || '', q: (p.get('q') || '').slice(0, 100) };
  if (!SEC_SEVERITES.includes(f.sev)) f.sev = '';
  if (![...SEC_STATUTS, 'a_traiter'].includes(f.statut)) f.statut = '';
  let d = null, onglet = 'vulnerabilites', sondage = null, montres = SEC_PAGE, tri = { col: 'severite', sens: 1 };
  ctx.surNettoyage(() => clearTimeout(sondage));
  function adresse() {
    const base = (location.hash || '#/security').split('?')[0];
    const u = new URLSearchParams({ onglet });
    ['sev', 'statut', 'eco', 'q'].forEach(k => { if (f[k]) u.set(k, f[k]); });
    const h = `${base}?${u}`;
    if (location.hash !== h) history.replaceState(null, '', location.pathname + location.search + h);
  }
  const constats = () => (d && d.resultat && Array.isArray(d.resultat.constats) ? d.resultat.constats : []);
  /* « 0 » et « aucune CVE » ne valent que pour des paquets réellement comparés à une base ; résultat d'une version d'avant
     (sans « couverture ») : rien ne le prouve, donc non affirmé */
  const couverture = r => { const c = (r && r.couverture) || {}; const total = Number(c.total) || Number(((r || {}).inventaire || {}).total) || 0, n = Number(c.compares) || 0; return { total, n, complete: total > 0 && n >= total }; };
  const compteCve = (r, v) => (v || couverture(r).complete ? nf(v || 0) : '—');

  /* ---------------------------------------------------------------- résumé (au-dessus des onglets) */
  function bouton() {
    const b = $('#se-verif', app);
    if (!b) return;
    b.disabled = !!d.en_cours;
    b.setAttribute('aria-busy', String(!!d.en_cours));
    b.innerHTML = d.en_cours ? `<span class="roue" aria-hidden="true"></span><span>${esc(t('sec.verification'))}</span>` : `<span>${esc(t('sec.verifier'))}</span>`;
  }
  function htmlAccesCoupe() {
    const bases = d.bases || {};
    if (d.reglages.actif) return '';
    const imp = (bases.debian && bases.debian.mode === 'importee') || bases.osv_import;
    return `<div class="note note-warn">${ICA.info}<span>${esc(t(imp ? 'sec.coupe_importee' : 'sec.coupe_rien'))}
      <button type="button" class="lien-btn" data-aller="reglages">${esc(t('sec.aller_reglages'))}</button> · <button type="button" class="lien-btn" data-aller="hors_ligne">${esc(t('sec.aller_hors_ligne'))}</button></span></div>`;
  }
  function htmlErreurs(r) {
    const l = Array.isArray(r.erreurs) ? r.erreurs : [];
    if (!l.length) return '';
    const src = s => (['debian', 'osv', 'vex', 'sbom'].includes(s) ? t('sec.src_' + s) : String(s || ''));
    /* réseau absent : une phrase, pas une liste d'erreurs (un certificat refusé reste une erreur) */
    const muets = l.filter(e => e.cle === 'securite.injoignable' && !/certificate|ssl/i.test(String((e.params || {}).e || '')));
    const sources = [...new Set(muets.map(e => e.source))];
    const autres = l.filter(e => !muets.includes(e) && !(e.cle === 'securite.base_absente' && sources.includes(e.source)));
    const hors = muets.length ? `<div class="note note-warn sec-hors-internet" role="status">${ICA.info}<span>${esc(t('sec.hors_internet', { bases: sources.map(src).join(', ') }))}
      <button type="button" class="lien-btn" data-aller="hors_ligne">${esc(t('sec.aller_hors_ligne'))}</button></span></div>` : '';
    if (!autres.length) return hors;
    return `${hors}<div class="resultat ko sec-erreurs" role="alert">${ICA.alerte}<div><b>${esc(t('sec.erreurs', { n: nf(autres.length) }))}</b>
      <ul>${autres.map(e => `<li><b>${esc(src(e.source))}</b> : ${esc(e.detail || e.cle || '')}</li>`).join('')}</ul></div></div>`;
  }
  function resume() {
    bouton();
    const z = $('#se-resume', app), r = d.resultat;
    let h = d.en_cours ? `<div class="resultat attente sec-attente" role="status">${'<span class="roue" aria-hidden="true"></span>'}<span>${esc(t('sec.en_cours'))}</span></div>` : '';
    if (!r) {
      z.innerHTML = h + `<section class="card"><div class="card-body sec-jamais">${ICA.m_securite}<div><b>${esc(t('sec.jamais'))}</b><p>${esc(ts('sec.jamais_aide'))}</p></div></div></section>${htmlAccesCoupe()}`;
      return;
    }
    const s = r.resume || {}, inv = r.inventaire || {};
    const dec = ['manuel', 'import', 'planifie'].includes(r.declencheur) ? t('sec.dec_' + r.declencheur) : String(r.declencheur || '');
    const tuile = (attr, v, n, lib, cls) => `<button type="button" class="sec-compteur ${cls}${n ? '' : ' zero'}" data-${attr}="${v}" aria-pressed="${f[attr] === v}">
      <span class="n"${!n && !couverture(r).complete ? ` title="${esc(t('sec.non_verifie'))}"` : ''}>${esc(compteCve(r, n))}</span><span class="l">${esc(lib)}</span></button>`;
    h += `<section class="card sec-resume"><div class="card-body">
      <div class="sec-meta"><span>${esc(t('sec.verifie'))} <b>${esc(fmtDateHeure(dateEpoch(r.verifie)))}</b> <span class="faible">(${esc(relatif(dateEpoch(r.verifie)))})</span>${dec ? ` · ${esc(dec)}` : ''}</span>
        <span>${r.en_ligne ? `<span class="pill pill-ok">${esc(t('sec.mode_en_ligne'))}</span>` : `<span class="pill">${esc(t('sec.mode_hors_ligne'))}</span>`}</span></div>
      <div class="sec-compteurs-ligne">
        <div class="sec-groupe"><div class="sec-groupe-titre" id="se-g-sev">${esc(t('sec.g_severite', { n: compteCve(r, s.a_traiter) }))}</div>
          <div class="sec-compteurs" role="group" aria-labelledby="se-g-sev">${SEC_SEVERITES.map(x => tuile('sev', x, s[x], t('sec.s_' + x), 'sev-c-' + x)).join('')}</div></div>
        <div class="sec-groupe"><div class="sec-groupe-titre" id="se-g-st">${esc(t('sec.g_statut'))}</div>
          <div class="sec-compteurs" role="group" aria-labelledby="se-g-st">${SEC_STATUTS.map(x => tuile('statut', x, s[x], t('sec.st_' + x), 'st-c-' + x)).join('')}</div></div>
      </div>
      <div class="sec-inventaire">${esc(t('sec.inventaire'))} <b>${esc(t('sec.inv_debian', { n: nf(inv.debian || 0), r: r.release || '?' }))}</b> · <b>${esc(t('sec.inv_python', { n: nf(inv.python || 0) }))}</b> · <b>${esc(t('sec.inv_autres', { n: nf(inv.autres || 0) }))}</b>
        ${r.vex && r.vex.fourni ? ` · ${esc(t('sec.inv_vex', { n: nf(r.vex.declarations || 0) }))}` : ''}</div>
      </div></section>${htmlErreurs(r)}${htmlAccesCoupe()}`;
    z.innerHTML = h;
  }

  /* ---------------------------------------------------------------- onglets */
  function etats() {
    const pose = (id, html) => { const z = $(`[data-etat="${id}"]`, app); if (z) z.innerHTML = html; };
    const r = d.resultat;
    pose('vulnerabilites', r ? `<span class="onglet-nb">${esc(compteCve(r, (r.resume || {}).a_traiter))}</span>` : '');
    const du = d.durcissement || [];
    const pire = du.some(x => x.etat === 'ko') ? 'ko' : du.some(x => x.etat === 'attention') || (d.socle && ['en_retard', 'ancienne'].includes(d.socle.etat)) ? 'pause' : du.some(x => x.etat === 'ok') ? 'ok' : '';
    pose('durcissement', pire ? `<span class="point ${pire}" aria-hidden="true"></span><span class="sr-only">${esc(t('sec.de_' + (pire === 'pause' ? 'attention' : pire)))}</span>` : '');
    pose('reglages', `<span class="point${d.reglages.actif ? ' ok' : ''}" aria-hidden="true"></span><span class="sr-only">${esc(t(d.reglages.actif ? 'sec.acces_on' : 'sec.acces_off'))}</span>`);
  }
  function choisirOnglet(id) { if (onglets) onglets.choisir(id); }
  let onglets = null;

  /* ---------------------------------------------------------------- Vulnérabilités */
  const corpsVuln = () => `<section class="card"><div class="card-head sec-outils">
      <input class="input input-sm sec-q" id="se-q" type="search" maxlength="100" placeholder="${esc(t('sec.f_recherche'))}" aria-label="${esc(t('sec.f_recherche'))}" value="${esc(f.q)}">
      <select class="input input-sm" id="se-sev" aria-label="${esc(t('sec.c_severite'))}"><option value="">${esc(t('sec.f_sev_toutes'))}</option>${SEC_SEVERITES.map(x => `<option value="${x}">${esc(t('sec.s_' + x))}</option>`).join('')}</select>
      <select class="input input-sm" id="se-statut" aria-label="${esc(t('sec.c_statut'))}"><option value="">${esc(t('sec.f_st_tous'))}</option><option value="a_traiter">${esc(t('sec.f_a_traiter'))}</option>${SEC_STATUTS.map(x => `<option value="${x}">${esc(t('sec.st_' + x))}</option>`).join('')}</select>
      <select class="input input-sm" id="se-eco" aria-label="${esc(t('sec.c_ecosysteme'))}"></select>
      <button type="button" class="btn btn-sm btn-ghost" id="se-effacer">${esc(t('sec.f_effacer'))}</button>
      <span class="sec-compte" id="se-compte" aria-live="polite"></span></div>
    <div class="card-body flush" id="se-liste"></div></section>`;
  function optionsEco() {
    const s = $('#se-eco', app);
    if (!s) return;
    const ecos = [...new Set(constats().map(c => c.ecosysteme))].sort((a, b) => (a === 'debian' ? -1 : b === 'debian' ? 1 : a.localeCompare(b)));
    if (f.eco && !ecos.includes(f.eco)) ecos.push(f.eco);
    s.innerHTML = `<option value="">${esc(t('sec.f_eco_tous'))}</option>` + ecos.map(e => `<option value="${esc(e)}">${esc(secEco(e))}</option>`).join('');
    s.value = f.eco;
    $('#se-sev', app).value = f.sev;
    $('#se-statut', app).value = f.statut;
  }
  function filtres(l) {
    const q = f.q.toLowerCase();
    return l.filter(c => (!f.sev || secSev(c.severite) === f.sev)
      && (!f.statut || (f.statut === 'a_traiter' ? c.statut !== 'non_concerne' : c.statut === f.statut))
      && (!f.eco || c.ecosysteme === f.eco)
      && (!q || [c.id, c.paquet, c.titre, ...(c.alias || []), ...(c.binaires || [])].some(v => String(v || '').toLowerCase().includes(q))));
  }
  function trier(l) {
    const rangSt = c => SEC_STATUTS.indexOf(c.statut);
    const cmp = {
      severite: (a, b) => a.i - b.i,
      id: (a, b) => a.c.id.localeCompare(b.c.id, undefined, { numeric: true }) || a.i - b.i,
      paquet: (a, b) => String(a.c.paquet).localeCompare(String(b.c.paquet)) || a.i - b.i,
      statut: (a, b) => rangSt(a.c) - rangSt(b.c) || a.i - b.i,
    }[tri.col];
    return l.map((c, i) => ({ c, i })).sort((a, b) => cmp(a, b) * tri.sens).map(x => x.c);
  }
  function htmlDetails(c) {
    const out = [];
    (Array.isArray(c.detail) ? c.detail : []).forEach(x => {
      if (x.cle === 'nodsa') {
        const raison = ['postponed', 'ignored'].includes(x.raison) ? t('sec.nodsa_' + x.raison) : (x.raison || '');
        out.push(`<div class="sec-sous"><b>${esc(t('sec.nodsa'))}</b>${raison ? ` · ${esc(raison)}` : ''}${x.texte ? ` — ${esc(x.texte)}` : ''}</div>`);
      } else if (['sans_importance', 'fin_de_support', 'retiree'].includes(x.cle)) out.push(`<div class="sec-sous">${esc(t('sec.det_' + x.cle))}</div>`);
    });
    return out.join('');
  }
  function htmlStatut(c) {
    let h;
    if (c.statut === 'correctif_publie') {
      h = d.maj && d.maj.maj_disponible && d.maj.derniere
        ? `<a class="sec-st sec-st-ok" href="#/updates">${ICA.m_maj}<span>${esc(t('sec.st_maj_dispo', { v: d.maj.derniere }))}</span></a>`
        : `<span class="sec-st sec-st-ok">${ICA.coche}<span>${esc(t('sec.st_correctif_publie'))}</span></span><div class="sec-sous">${esc(ts('sec.st_publie_aide'))}</div>`;
    } else if (c.statut === 'sans_correctif') h = `<span class="sec-st sec-st-warn">${ICA.horloge}<span>${esc(t('sec.st_sans_correctif'))}</span></span>`;
    else h = `<span class="sec-st sec-st-neutre">${ICA.bouclier}<span>${esc(t('sec.st_non_concerne'))}</span></span>`;
    const v = c.vex;
    if (v) {
      const j = secJustif(v.justification);
      if (c.statut !== 'non_concerne' && SEC_ETATS_VEX.includes(v.etat)) h += `<div class="sec-sous">${esc(ts('sec.vex_etat', { e: t('sec.ve_' + v.etat) }))}</div>`;
      if (j) h += `<div class="sec-sous"><b>${esc(j)}</b></div>`;
      if (v.detail) h += `<div class="sec-sous sec-vex">${esc(ts('sec.vex_detail', { d: v.detail }))}</div>`;
    }
    return h + htmlDetails(c);
  }
  function htmlLigne(c) {
    const bin = (c.binaires || []).filter(b => b !== c.paquet);
    return `<tr><td class="sec-c-sev">${secPastille(c.severite, c.score)}</td>
      <td class="sec-c-id">${secLien(c.lien, c.id, 'mono sec-id')}${(c.alias || []).length ? `<div class="sec-alias">${esc(t('sec.alias'))} ${(c.alias || []).map(a => `<span class="mono">${esc(a)}</span>`).join(', ')}</div>` : ''}
        ${c.titre ? `<div class="sec-titre" title="${esc(c.titre)}">${esc(c.titre)}</div>` : ''}</td>
      <td class="sec-c-paq"><span class="mono sec-paquet">${esc(c.paquet)}</span> <span class="sec-eco">${esc([secEco(c.ecosysteme), ...(c.images || []).map(i => t(i === 'socle' ? 'sec.image_socle' : 'sec.image_appli'))].join(' · '))}</span>
        ${bin.length ? `<div class="sec-sous">${esc(t('sec.binaires'))} <span class="mono">${esc(bin.slice(0, 6).join(', '))}</span>${bin.length > 6 ? ` ${esc(t('sec.et_n', { n: nf(bin.length - 6) }))}` : ''}</div>` : ''}
        <div class="sec-ver"><div><span class="k">${esc(t('sec.installee'))}</span> <span class="mono">${esc(c.version || '—')}</span></div>
        <div><span class="k">${esc(t('sec.corrigee'))}</span> ${c.corrigee ? `<span class="mono">${esc(c.corrigee)}</span>` : `<span class="faible">${esc(t('sec.aucune'))}</span>`}</div></div></td>
      <td class="sec-c-st">${htmlStatut(c)}</td></tr>`;
  }
  function liste() {
    const z = $('#se-liste', app);
    if (!z) return;
    const tous = constats(), r = d.resultat;
    $$('.sec-compteur', app).forEach(b => b.setAttribute('aria-pressed', String((b.dataset.sev && b.dataset.sev === f.sev) || (b.dataset.statut && b.dataset.statut === f.statut))));
    const filtre = !!(f.sev || f.statut || f.eco || f.q);
    $('#se-effacer', app).hidden = !filtre;
    if (!r) { z.innerHTML = `<div class="vide">${esc(t('sec.liste_jamais'))}</div>`; $('#se-compte', app).textContent = ''; return; }
    if (!tous.length) {
      $('#se-compte', app).textContent = '';
      const c = couverture(r);
      z.innerHTML = c.complete ? `<div class="resultat ok sec-aucune">${ICA.coche}<span>${esc(t('sec.aucune_cve', { n: nf(c.n) }))}</span></div>`
        : `<div class="resultat attention sec-aucune">${ICA.alerte}<span>${esc(t(c.n ? 'sec.aucune_cve_partiel' : 'sec.aucune_comparaison', { n: nf(c.n), m: nf(c.total - c.n) }))}</span></div>`;
      return;
    }
    const l = trier(filtres(tous));
    $('#se-compte', app).textContent = t('sec.compte', { n: nf(Math.min(montres, l.length)), m: nf(l.length), t: nf(tous.length) });
    if (!l.length) { z.innerHTML = `<div class="vide">${esc(t('sec.aucune_filtre'))} <button type="button" class="lien-btn" data-effacer>${esc(t('sec.f_effacer'))}</button></div>`; return; }
    const th = (col, cle) => {
      const on = tri.col === col;
      const sens = on ? (col === 'severite' ? (tri.sens > 0 ? 'descending' : 'ascending') : (tri.sens > 0 ? 'ascending' : 'descending')) : 'none';
      return `<th aria-sort="${sens}"><button type="button" class="sec-tri" data-tri="${col}">${esc(t(cle))}${on ? `<span class="sens" aria-hidden="true">${sens === 'descending' ? '▼' : '▲'}</span>` : ''}</button></th>`;
    };
    const reste = l.length - montres;
    z.innerHTML = `<div class="tbl-wrap"><table class="tbl sec-tbl"><caption class="sr-only">${esc(t('sec.o_vuln'))}</caption><thead><tr>${th('severite', 'sec.c_severite')}${th('id', 'sec.c_id')}${th('paquet', 'sec.c_paquet')}${th('statut', 'sec.c_statut')}</tr></thead><tbody>${l.slice(0, montres).map(htmlLigne).join('')}</tbody></table></div>
      ${reste > 0 ? `<div class="btn-ligne sec-plus"><button type="button" class="btn btn-sm" data-plus>${esc(t('sec.plus', { n: nf(Math.min(SEC_PAGE, reste)), r: nf(reste) }))}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-tout>${esc(t('sec.tout', { n: nf(l.length) }))}</button></div>` : ''}`;
  }
  function brancherVuln() {
    const zp = $('#se-p-vulnerabilites', app);
    let minuterie = null;
    ctx.surNettoyage(() => clearTimeout(minuterie));
    const appliquer = () => { montres = SEC_PAGE; adresse(); liste(); };
    $('#se-q', app).addEventListener('input', e => { clearTimeout(minuterie); minuterie = setTimeout(() => { f.q = e.target.value.trim().slice(0, 100); appliquer(); }, 250); });
    [['se-sev', 'sev'], ['se-statut', 'statut'], ['se-eco', 'eco']].forEach(([id, k]) => $('#' + id, app).addEventListener('change', e => { f[k] = e.target.value; appliquer(); }));
    const effacer = () => { f.sev = f.statut = f.eco = f.q = ''; $('#se-q', app).value = ''; optionsEco(); appliquer(); };
    $('#se-effacer', app).addEventListener('click', effacer);
    zp.addEventListener('click', e => {
      const b = e.target.closest('[data-tri],[data-plus],[data-tout],[data-effacer]');
      if (!b) return;
      if (b.dataset.tri) {
        tri = tri.col === b.dataset.tri ? { col: tri.col, sens: -tri.sens } : { col: b.dataset.tri, sens: 1 };
        liste();
        const nb = $(`[data-tri="${tri.col}"]`, zp);
        if (nb) nb.focus();
      } else if ('plus' in b.dataset) { montres += SEC_PAGE; liste(); }
      else if ('tout' in b.dataset) { montres = Infinity; liste(); }
      else effacer();
    });
  }

  /* ---------------------------------------------------------------- Durcissement */
  function htmlDurcissement() {
    const L = LANGUE === 'en' ? 'en' : 'fr';
    const icone = { ok: ICA.coche, attention: ICA.alerte, ko: ICA.alerte, non_fourni: ICA.info };
    const ligne = x => {
      const etat = ['ok', 'attention', 'ko', 'non_fourni'].includes(x.etat) ? x.etat : 'non_fourni';
      const titre = SEC_DURCISSEMENT.includes(x.id) ? t('sec.d_' + x.id) : (x['titre_' + L] || x.titre_fr || x.titre_en || x.id);
      const ports = Array.isArray(x.ports) ? x.ports : [];
      let detail = x['detail_' + L] || x.detail_fr || x.detail_en || '';
      if (!detail && x.code === 'ports') detail = t('sec.dc_ports', { n: nf(ports.filter(q => q.portee !== 'local').length), m: nf(ports.filter(q => q.portee === 'local').length) });
      else if (!detail && ['actif', 'inactif', 'https', 'http'].includes(x.code)) detail = t('sec.dc_' + x.code);
      else if (!detail && etat === 'non_fourni') detail = ts('sec.d_non_fourni_aide');
      const groupe = (portee, cle) => { const g = ports.filter(q => (portee === 'local' ? q.portee === 'local' : q.portee !== 'local'));
        return g.length ? `<div class="sec-ports-g"><span class="k">${esc(t(cle))}</span><ul class="sec-ports">${g.map(q => `<li><span class="mono">${esc(q.proto)}/${esc(q.port)}</span>${q.portee === 'autre' ? `<span class="faible"> · ${esc(t('sec.portee_autre'))}</span>` : ''}</li>`).join('')}</ul></div>` : ''; };
      const src = x.source === 'appli' ? ts('sec.source_appli') : x.source === 'socle' ? t('sec.source_socle') : '';
      return `<li class="sec-d sec-d-${etat}"><span class="sec-d-ico" aria-hidden="true">${icone[etat]}</span>
        <div class="sec-d-corps"><div class="sec-d-titre">${esc(titre)}</div>${detail ? `<div class="sec-d-detail">${esc(detail)}</div>` : ''}
          ${ports.length ? groupe('reseau', 'sec.ports_reseau') + groupe('local', 'sec.ports_local') : ''}</div>
        <div class="sec-d-etat"><span class="sec-de sec-de-${etat}">${esc(t('sec.de_' + etat))}</span>${src ? `<span class="sec-d-source">${esc(src)}</span>` : ''}</div></li>`;
    };
    /* ligne « Socle » : version installée du socle du système immuable et dernière publiée (ksocle/admin/securite.py
       etat_socle) ; absente quand l'appli ne la fournit pas (image Docker) */
    const ligneSocle = so => {
      if (!so || typeof so.version !== 'string') return '';
      const e = so.etat === 'a_jour' ? 'ok' : ['en_retard', 'ancienne'].includes(so.etat) ? 'attention' : 'non_fourni';
      const lib = so.etat === 'a_jour' ? t('sec.so_a_jour') : so.etat === 'ancienne' ? t('sec.so_ancienne') : so.etat !== 'en_retard' ? t('sec.so_inconnu')
        : Number.isInteger(so.retard) && so.retard > 0 ? t('sec.so_en_retard_n', { n: nf(so.retard) }) : t('sec.so_en_retard');
      const v = dateEpoch(so.verifie), dt = dateEpoch(so.datee);
      return `<li class="sec-d sec-d-${e}" id="se-socle" data-etat-socle="${esc(so.etat)}"><span class="sec-d-ico" aria-hidden="true">${icone[e]}</span>
        <div class="sec-d-corps"><div class="sec-d-titre">${esc(t('sec.so_titre'))}</div>
          <div class="sec-d-detail">${esc(t('sec.so_installee'))} <b class="mono">${esc(so.version)}</b> · ${esc(t('sec.so_publiee'))} ${so.publiee ? `<b class="mono">${esc(so.publiee)}</b>` : esc(t('sec.so_publiee_inconnue'))}</div>
          <div class="sec-d-detail">${v ? `${esc(t('sec.verifie'))} ${esc(fmtDateHeure(v))} (${esc(relatif(v))})` : esc(t('sec.so_jamais'))}</div>${so.etat === 'ancienne' ? `<div class="sec-d-detail">${esc(t('sec.so_ancienne_aide', { d: dt ? fmtDateHeure(dt) : '?' }))}</div>` : ''}</div>
        <div class="sec-d-etat"><span class="sec-de sec-de-${e}">${esc(lib)}</span></div></li>`;
    };
    const l = d.durcissement || [], hs = ligneSocle(d.socle);
    return `<p class="onglet-intro">${esc(ts('sec.durc_lead'))}</p><section class="card"><div class="card-head">${ICA.bouclier}<span class="card-title">${esc(t('sec.o_durc'))}</span></div>
      <div class="card-body flush">${l.length || hs ? `<ul class="sec-durc">${hs}${l.map(ligne).join('')}</ul>` : `<div class="vide">${esc(t('sec.durc_vide'))}</div>`}</div></section>`;
  }

  /* ---------------------------------------------------------------- Réglages */
  function htmlReglages() {
    const c = d.reglages, df = d.defauts || {}, ro = admin ? '' : ' disabled';
    const url = k => (c[k] && c[k] !== df[k] ? c[k] : '');
    const sl = c.syslog || {};
    return `<p class="onglet-intro">${esc(t('sec.reglages_lead'))}${admin ? '' : ` <b>${esc(t('sec.lecture_seule'))}</b>`}</p><div class="grille grille-2">
      <section class="card"><div class="card-head">${ICA.passerelle}<span class="card-title">${esc(t('sec.acces_titre'))}</span>${pillEtat(c.actif)}</div><div class="card-body">
        <form class="form-pile" id="se-f-acces" novalidate>
          <label class="case case-forte"><input type="checkbox" data-c="actif"${c.actif ? ' checked' : ''}${ro}> ${esc(t('sec.acces_case'))}</label>
          <div class="note sec-envoi">${ICA.info}<div><p><b>${esc(t('sec.acces_envoi'))}</b></p><p>${esc(t('sec.acces_defaut'))}</p></div></div>
          <p class="aide sec-accord">${c.actif && c.consenti_le ? esc(t('sec.accord_par', { u: c.consenti_par || '?', d: fmtDateHeure(dateEpoch(c.consenti_le)) })) : esc(t('sec.accord_aucun'))}</p>
          <div class="champ"><label for="se-u-deb">${esc(t('sec.url_debian'))}</label><input class="input mono" id="se-u-deb" data-c="debian_url" value="${esc(url('debian_url'))}" placeholder="${esc(df.debian_url || '')}" maxlength="500"${ro}>
            <span class="aide">${esc(t('sec.url_defaut'))} <code>${esc(df.debian_url || '')}</code></span></div>
          <div class="champ"><label for="se-u-osv">${esc(t('sec.url_osv'))}</label><input class="input mono" id="se-u-osv" data-c="osv_url" value="${esc(url('osv_url'))}" placeholder="${esc(df.osv_url || '')}" maxlength="500"${ro}>
            <span class="aide">${esc(t('sec.url_defaut'))} <code>${esc(df.osv_url || '')}</code></span></div>
          <div class="form-erreur" role="alert" data-err></div>
          ${admin ? `<div class="btn-ligne"><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div>` : ''}</form></div></section>
      <section class="card"><div class="card-head">${ICA.m_alertes}<span class="card-title">${esc(t('sec.alertes_titre'))}</span></div><div class="card-body">
        <div class="note">${ICA.info}<span>${esc(t('sec.alertes_texte'))}${admin ? ` <a href="#/alerts">${esc(t('sec.alertes_lien'))}</a>` : ''}</span></div>
        <form class="form-pile sec-syslog" id="se-f-syslog" novalidate>
          <label class="case case-forte"><input type="checkbox" data-c="actif"${sl.actif ? ' checked' : ''}${ro}> ${esc(t('sec.syslog_case'))}</label>
          <div class="form-2"><div class="champ"><label for="se-sl-s">${esc(t('sec.syslog_serveur'))}</label><input class="input mono" id="se-sl-s" data-c="serveur" value="${esc(sl.serveur || '')}" placeholder="syslog.exemple.lan" maxlength="253"${ro}></div>
            <div class="champ"><label for="se-sl-p">${esc(t('sec.syslog_port'))}</label><input class="input" id="se-sl-p" type="number" min="1" max="65535" data-c="port" value="${esc(sl.port || 514)}"${ro}><span class="aide">${esc(t('sec.syslog_aide'))}</span></div></div>
          <div class="form-erreur" role="alert" data-err></div>
          ${admin ? `<div class="btn-ligne"><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div>` : ''}</form></div></section></div>`;
  }
  function brancherReglages() {
    if (!admin) return;
    const poser = async (form, corps) => {
      $('[data-err]', form).textContent = '';
      await executer($('button[type="submit"]', form), async () => {
        try {
          const n = await api('/api/v1/security/settings', { method: 'PUT', body: corps, signal: ctx.signal });
          if (!ctx.actif()) return;
          majDonnees(n, true);
          toast(t('sec.enregistre'));
        } catch (ex) { if (!estAnnulation(ex)) $('[data-err]', form).textContent = texteRefus(ex); }
      });
    };
    const fa = $('#se-f-acces', app), fs = $('#se-f-syslog', app);
    fa.addEventListener('submit', e => {
      e.preventDefault();
      poser(fa, { actif: $('[data-c="actif"]', fa).checked, debian_url: $('[data-c="debian_url"]', fa).value.trim(), osv_url: $('[data-c="osv_url"]', fa).value.trim() });
    });
    fs.addEventListener('submit', e => {
      e.preventDefault();
      const port = Number($('[data-c="port"]', fs).value);
      if (!Number.isInteger(port) || port < 1 || port > 65535) { $('[data-err]', fs).textContent = t('sec.syslog_port_ko'); return; }
      poser(fs, { syslog: { actif: $('[data-c="actif"]', fs).checked, serveur: $('[data-c="serveur"]', fs).value.trim(), port } });
    });
  }

  /* ---------------------------------------------------------------- Hors ligne */
  function htmlBases() {
    const b = d.bases || {};
    const li = (k, v) => `<li><span class="k">${esc(t(k))}</span><span class="v">${v}</span></li>`;
    const mode = m => (m === 'en_ligne' ? `<span class="pill pill-ok">${esc(t('sec.b_en_ligne'))}</span>` : m === 'importee' ? `<span class="pill pill-warn">${esc(t('sec.b_importee'))}</span>` : `<span class="pill">${esc(t('sec.b_absente'))}</span>`);
    const deb = b.debian, osv = b.osv, imp = b.osv_import;
    const cDeb = `<ul class="specs">${li('sec.b_mode', mode(deb && deb.mode))}
      ${deb ? li('sec.b_date', quand(deb.date)) : ''}${deb && deb.publiee ? li('sec.b_publiee', esc(deb.publiee)) : ''}
      ${deb && deb.fichier ? li('sec.b_fichier', `<span class="mono v petit">${esc(deb.fichier)}</span>`) : ''}${deb && deb.paquets ? li('sec.b_paquets', esc(nf(deb.paquets))) : ''}
      ${deb && Array.isArray(deb.releases) && deb.releases.length ? li('sec.b_releases', esc(deb.releases.slice(0, 8).join(', '))) : ''}
      ${deb && deb.url ? li('sec.b_url', `<span class="mono v petit">${esc(deb.url)}</span>`) : ''}</ul>
      ${admin && deb && deb.mode === 'importee' ? `<div class="btn-ligne"><button type="button" class="btn btn-sm btn-danger" data-oublier="debian">${ICA.poubelle}${esc(t('sec.oublier'))}</button></div>` : ''}`;
    const cOsv = `<ul class="specs">${li('sec.b_mode', mode(osv && osv.mode))}
      ${osv ? li('sec.b_date', quand(osv.date)) : ''}${osv && osv.url ? li('sec.b_url', `<span class="mono v petit">${esc(osv.url)}</span>`) : ''}</ul>
      <div class="card-sous">${esc(t('sec.b_export'))}</div>
      ${imp ? `<ul class="specs">${li('sec.b_fichier', `<span class="mono v petit">${esc(imp.fichier || '—')}</span>`)}${li('sec.b_date', quand(imp.date))}${li('sec.b_fiches', esc(nf(imp.fiches || 0)))}</ul>
        ${admin ? `<div class="btn-ligne"><button type="button" class="btn btn-sm btn-danger" data-oublier="osv">${ICA.poubelle}${esc(t('sec.oublier'))}</button></div>` : ''}`
      : `<p class="aide">${esc(t('sec.b_export_aucun'))}</p>`}`;
    return `<div class="grille grille-2">
      <section class="card"><div class="card-head">${ICA.serveur}<span class="card-title">${esc(t('sec.b_debian'))}<small>${esc(t('sec.b_debian_sous'))}</small></span></div><div class="card-body">${cDeb}</div></section>
      <section class="card"><div class="card-head">${ICA.serveur}<span class="card-title">${esc(t('sec.b_osv'))}<small>${esc(t('sec.b_osv_sous'))}</small></span></div><div class="card-body">${cOsv}</div></section></div>`;
  }
  function htmlHorsLigne() {
    const exemple = e => `<a href="https://osv-vulnerabilities.storage.googleapis.com/${encodeURIComponent(e)}/all.zip" target="_blank" rel="noopener noreferrer">${esc(e)}</a>`;
    return `<p class="onglet-intro">${esc(t('sec.hl_lead'))}</p><div id="se-bases">${htmlBases()}</div>
      <section class="card"><div class="card-head">${ICA.telecharger}<span class="card-title">${esc(t('sec.import_titre'))}</span></div><div class="card-body">
        <ul class="sec-sources">
          <li><b>${esc(t('sec.b_debian'))}</b> : <a href="https://security-tracker.debian.org/tracker/data/json" target="_blank" rel="noopener noreferrer" class="mono">https://security-tracker.debian.org/tracker/data/json</a> <span class="faible">${esc(t('sec.src_debian_aide'))}</span></li>
          <li><b>${esc(t('sec.b_osv'))}</b> : <code>https://osv-vulnerabilities.storage.googleapis.com/<mark class="a-remplacer">${esc(t('sec.ecosysteme_ph'))}</mark>/all.zip</code>
            <div class="faible">${esc(t('sec.src_osv_aide'))} ${['PyPI', 'crates.io', 'npm', 'Go'].map(exemple).join(', ')}</div></li></ul>
        ${admin ? `<form class="form-ligne sec-import" id="se-f-import" novalidate>
          <div class="champ"><label for="se-fichier">${esc(t('sec.import_fichier'))}</label><input class="input" id="se-fichier" type="file" accept=".json,.gz,.zip,application/json,application/gzip,application/zip" required></div>
          <button type="submit" class="btn btn-primary">${ICA.telecharger}<span>${esc(t('sec.importer'))}</span></button></form>
          <p class="aide">${esc(t('sec.import_aide'))}</p><div class="form-erreur" role="alert" data-err></div>` : `<p class="aide"><b>${esc(t('sec.lecture_seule'))}</b></p>`}
      </div></section>`;
  }
  function brancherHorsLigne() {
    const zp = $('#se-p-hors_ligne', app);
    zp.addEventListener('click', async e => {
      const b = e.target.closest('[data-oublier]');
      if (!b) return;
      const q = b.dataset.oublier, base = t(q === 'debian' ? 'sec.b_debian' : 'sec.b_osv');
      const fich = ((q === 'debian' ? (d.bases || {}).debian : (d.bases || {}).osv_import) || {}).fichier || '—';
      if (!await confirmer(t('sec.oublier_titre', { b: base }), t('sec.oublier_texte', { b: base, f: fich }), t('sec.oublier'))) return;
      try {
        const n = await api(`/api/v1/security/import/${q}`, { method: 'DELETE', signal: ctx.signal });
        if (!ctx.actif()) return;
        majDonnees(n);
        toast(t('sec.oublie', { b: base }));
      } catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
    });
    const fi = $('#se-f-import', app);
    if (!fi) return;
    fi.addEventListener('submit', async e => {
      e.preventDefault();
      const fichier = $('#se-fichier', fi).files[0], err = $('[data-err]', zp);
      err.textContent = '';
      if (!fichier) { err.textContent = t('sec.import_choisir'); $('#se-fichier', fi).focus(); return; }
      const bt = $('button[type="submit"]', fi);
      await executer(bt, async () => {
        $('span', bt).textContent = t('sec.import_en_cours');
        try {
          const r = await envoyerKbak('/api/v1/security/import', fichier);
          if (!ctx.actif()) return;
          toast(r.type === 'debian' ? t('sec.import_ok_debian', { f: r.fichier, n: nf(r.paquets || 0) }) : t('sec.import_ok_osv', { f: r.fichier, n: nf(r.ajoutees || 0), t: nf(r.fiches || 0) }));
          fi.reset();
          await relire();
        } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
        finally { $('span', bt).textContent = t('sec.importer'); }
      });
    });
  }

  /* ---------------------------------------------------------------- données, vérification */
  function majDonnees(n, reglages = false) {
    const avant = d && d.resultat ? d.resultat.verifie : null;
    d = n;
    resume(); etats(); optionsEco(); liste();
    const zd = $('#se-p-durcissement', app);
    if (zd) zd.innerHTML = htmlDurcissement();
    const zb = $('#se-bases', app);
    if (zb) zb.innerHTML = htmlBases();
    if (reglages) { $('#se-p-reglages', app).innerHTML = htmlReglages(); brancherReglages(); }
    if (d.en_cours) sonder();
    return avant;
  }
  async function relire() {
    const n = await api('/api/v1/security', { signal: ctx.signal });
    if (ctx.actif()) majDonnees(n);
    return n;
  }
  function sonder() {
    clearTimeout(sondage);
    sondage = setTimeout(async () => {
      if (!ctx.actif()) return;
      const avant = d.resultat ? d.resultat.verifie : null;
      try {
        const n = await api('/api/v1/security', { signal: ctx.signal });
        if (!ctx.actif()) return;
        majDonnees(n);
        if (!n.en_cours) {
          const r = n.resultat;
          if (r && r.verifie !== avant) toast(!couverture(r).complete ? t('sec.fini_partiel', { n: compteCve(r, (r.resume || {}).a_traiter), m: nf(couverture(r).total - couverture(r).n) }) : (r.erreurs || []).length ? t('sec.fini_erreurs', { n: nf((r.resume || {}).a_traiter || 0) }) : t('sec.fini', { n: nf((r.resume || {}).a_traiter || 0) }), !!(r.erreurs || []).length || !couverture(r).complete);
          else toast(t('sec.fini_sans'), true);
        }
      } catch (ex) { if (!estAnnulation(ex) && ctx.actif()) sonder(); }
    }, 2000);
  }
  const bv = $('#se-verif', app);
  if (bv) bv.addEventListener('click', async () => {
    if (!d || d.en_cours) return;
    bv.disabled = true;
    try {
      await api('/api/v1/security/check', { method: 'POST', body: {}, signal: ctx.signal });
      if (!ctx.actif()) return;
      d.en_cours = true;
      resume(); liste(); sonder();
      toast(t('sec.lance'));
    } catch (ex) { if (!estAnnulation(ex)) { bv.disabled = false; toast(t('commun.refuse', { e: texteRefus(ex) }), true); } }
  });
  $('#se-resume', app).addEventListener('click', e => {
    const a = e.target.closest('[data-aller]');
    if (a) { choisirOnglet(a.dataset.aller); return; }
    const b = e.target.closest('.sec-compteur');
    if (!b) return;
    /* compteurs par sévérité = CVE à traiter : le filtre exclut aussi les non concernés, pour retrouver le même nombre */
    if (b.dataset.sev) { f.sev = f.sev === b.dataset.sev ? '' : b.dataset.sev; if (f.sev && !f.statut) f.statut = 'a_traiter'; }
    if (b.dataset.statut) f.statut = f.statut === b.dataset.statut ? '' : b.dataset.statut;
    montres = SEC_PAGE;
    optionsEco();
    choisirOnglet('vulnerabilites');
    liste(); adresse();
  });

  (async () => {
    try { d = await api('/api/v1/security', { signal: ctx.signal }); }
    catch (ex) { if (!estAnnulation(ex) && ctx.actif()) $('#se-resume', app).innerHTML = htmlErreur({ message: texteRefus(ex) }); return; }
    if (!ctx.actif()) return;
    const demande = p.get('onglet');
    onglet = ONGLETS_SECURITE.some(o => o.id === demande) ? demande : 'vulnerabilites';
    const l = ONGLETS_SECURITE.map(o => ({ id: o.id, titre: t(o.cle) }));
    const corps = { vulnerabilites: corpsVuln, durcissement: htmlDurcissement, reglages: htmlReglages, hors_ligne: htmlHorsLigne, coupure: () => '<div id="se-cp"></div>' };
    $('#se-zone', app).innerHTML = htmlOnglets('se', l, onglet, t('sec.onglets')) + l.map(o => htmlPanneau('se', o.id, onglet, corps[o.id]())).join('');
    onglets = brancherOnglets($('#se-zone', app), id => { onglet = id; adresse(); });
    if (demande !== onglet || f.sev || f.statut || f.eco || f.q) adresse();
    brancherVuln(); brancherReglages(); brancherHorsLigne();
    panneauCoupure($('#se-cp', app), ctx, { admin, operateur, surEtat: html => { const e = $('[data-etat="coupure"]', app); if (e) e.innerHTML = html; } });
    majDonnees(d);
    releve();
  })();
}

/* ================================================================== Configuration (socle § 3.3 point 5) */
function ecranConfiguration(app, ctx) {
  app.innerHTML = `${entetePage(t('adm.config'))}<div class="grille grille-2">
    <section class="card"><div class="card-head">${ICA.telecharger}<span class="card-title">${esc(t('cfg.exporter'))}</span></div><div class="card-body" id="cf-exp">${htmlChargement()}</div></section>
    <section class="card"><div class="card-head">${ICA.m_config}<span class="card-title">${esc(t('cfg.importer'))}</span></div><div class="card-body" id="cf-imp"></div></section></div>
    <section class="card"><div class="card-head">${ICA.horloge}<span class="card-title">${esc(t('cfg.revisions'))}</span></div><div class="card-body flush" id="cf-rev">${htmlChargement()}</div></section>`;
  function telecharger(blob, nom) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = nom;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  const nomFichier = r => ((r.headers.get('content-disposition') || '').match(/filename="([^"]+)"/) || [])[1] || `${SOCLE.appli}-config.yaml`;
  api('/api/v1/config/schema', { signal: ctx.signal }).then(sch => {
    if (!ctx.actif()) return;
    const z = $('#cf-exp');
    z.innerHTML = `<form class="form-pile" novalidate><p>${esc(t('cfg.exp_lead', { l: Object.keys(sch.sections).join(', ') }))}</p>
      <label class="case"><input type="radio" name="cf-s" value="sans" checked> ${esc(t('cfg.exp_sans'))}</label>
      <label class="case"><input type="radio" name="cf-s" value="avec"> ${esc(t('cfg.exp_avec'))}</label>
      <div class="champ" id="cf-ph" hidden><label for="cf-p">${esc(t('cfg.phrase'))}</label><input class="input" id="cf-p" type="password" autocomplete="new-password"></div>
      <div class="form-erreur" role="alert" data-err></div>
      <div class="btn-ligne"><button type="submit" class="btn btn-primary">${ICA.telecharger}${esc(t('cfg.telecharger'))}</button></div></form>`;
    const f = $('form', z);
    f.addEventListener('change', () => { $('#cf-ph', f).hidden = $('input[name="cf-s"]:checked', f).value !== 'avec'; });
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const avec = $('input[name="cf-s"]:checked', f).value === 'avec';
      await executer($('button[type="submit"]', f), async () => {
        try {
          const r = avec ? await avecReauth(x => api('/api/v1/config/export', { method: 'POST', body: Object.assign({ passphrase: $('#cf-p', f).value }, x.confirmation ? { reauth_password: x.confirmation } : {}), brut: true, signal: ctx.signal }))
            : await api('/api/v1/config/export', { brut: true, signal: ctx.signal });
          telecharger(await r.blob(), nomFichier(r));
          $('[data-err]', f).textContent = '';
        } catch (ex) { if (!estAnnulation(ex)) $('[data-err]', f).textContent = texteRefus(ex); }
      });
    });
  }).catch(ex => { if (!estAnnulation(ex) && ctx.actif()) $('#cf-exp').innerHTML = htmlErreur(ex); });

  const zi = $('#cf-imp');
  zi.innerHTML = `<form class="form-pile" novalidate><p>${esc(t('cfg.imp_lead'))}</p>
    <div class="champ"><label for="cf-f">${esc(t('cfg.fichier'))}</label><input class="input" id="cf-f" type="file" accept=".yaml,.yml,text/yaml"></div>
    <div class="champ"><label for="cf-ip">${esc(t('cfg.phrase_imp'))}</label><input class="input" id="cf-ip" type="password" autocomplete="off"></div>
    <div class="form-erreur" role="alert" data-err></div>
    <div class="btn-ligne"><button type="submit" class="btn">${esc(t('cfg.apercu'))}</button></div><div id="cf-diff"></div></form>`;
  const fi = $('form', zi);
  fi.addEventListener('submit', async e => {
    e.preventDefault();
    const err = $('[data-err]', fi), zd = $('#cf-diff', fi);
    err.textContent = ''; zd.innerHTML = '';
    const fichier = $('#cf-f', fi).files[0];
    if (!fichier) { err.textContent = t('cfg.fichier'); return; }
    const yaml = await fichier.text();
    await executer($('button[type="submit"]', fi), async () => {
      try {
        const a = await api('/api/v1/config/preview', { method: 'POST', body: { yaml, passphrase: $('#cf-ip', fi).value || null }, signal: ctx.signal });
        const val = v => `<code>${esc(typeof v === 'string' ? v : JSON.stringify(v))}</code>`;
        zd.innerHTML = (a.differences.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('cfg.d_section'))}</th><th>${esc(t('cfg.d_champ'))}</th><th>${esc(t('cfg.d_avant'))}</th><th>${esc(t('cfg.d_apres'))}</th></tr></thead><tbody>
          ${a.differences.map(d => `<tr><td>${esc(d.section)}</td><td class="mono">${esc(d.champ)}</td><td>${val(d.avant)}</td><td>${val(d.apres)}</td></tr>`).join('')}</tbody></table></div>` : `<div class="vide">${esc(t('cfg.aucune_diff'))}</div>`)
          + (a.secrets.length ? `<p class="aide">${esc(t('cfg.secrets', { l: a.secrets.join(', ') }))}</p>` : '')
          + (a.differences.length || a.secrets.length ? `<div class="btn-ligne"><button type="button" class="btn btn-primary" id="cf-app">${esc(t('cfg.appliquer'))}</button></div>` : '');
        const b = $('#cf-app', zd);
        if (b) b.addEventListener('click', () => executer(b, async () => {
          try {
            const r = await avecReauth(x => api('/api/v1/config/apply', { method: 'POST', body: Object.assign({ id: a.id }, x), signal: ctx.signal }));
            zd.innerHTML = `<div class="resultat ok">${ICA.coche}<span>${esc(t('cfg.applique', { r: r.resume }))}</span></div>`;
            revisions();
          } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
        }));
      } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
    });
  });
  async function revisions() {
    let l;
    try { l = await api('/api/v1/config/revisions', { signal: ctx.signal }); } catch (ex) { if (!estAnnulation(ex) && ctx.actif()) $('#cf-rev').innerHTML = htmlErreur(ex); return; }
    if (!ctx.actif()) return;
    $('#cf-rev').innerHTML = l.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>n°</th><th>${esc(t('cfg.r_date'))}</th><th>${esc(t('cfg.r_auteur'))}</th><th>${esc(t('cfg.r_resume'))}</th><th>${esc(t('cfg.r_etat'))}</th><th class="num"></th></tr></thead><tbody>
      ${l.map(r => `<tr><td>${esc(r.id)}</td><td>${quand(r.ts)}</td><td>${esc(r.auteur)}</td><td>${esc(r.resume)}</td>
        <td>${r.etat === 'appliquee' ? `<span class="pill pill-ok">${esc(t('cfg.e_appliquee'))}</span>` : `<span class="pill">${esc(t('cfg.e_defaite'))}</span>`}</td>
        <td class="num">${r.etat === 'appliquee' ? `<button type="button" class="btn btn-sm" data-defaire="${esc(r.id)}">${esc(t('cfg.defaire'))}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
      : `<div class="vide">${esc(t('cfg.r_vide'))}</div>`;
    releve();
  }
  $('#cf-rev').addEventListener('click', async e => {
    const b = e.target.closest('[data-defaire]');
    if (!b) return;
    const n = b.dataset.defaire;
    if (!await confirmer(t('cfg.defaire_titre', { n }), t('cfg.defaire_titre', { n }) + ' ?', t('cfg.defaire'))) return;
    try { await avecReauth(x => api(`/api/v1/config/revisions/${encodeURIComponent(n)}/revert`, { method: 'POST', body: x, signal: ctx.signal })); toast(t('cfg.defaite_ok', { n })); revisions(); }
    catch (ex) { if (!estAnnulation(ex)) toast(texteRefus(ex), true); }
  });
  revisions();
}

/* ================================================================== Alertes (socle § 3.3 point 6) */
function ecranAlertes(app, ctx) {
  app.innerHTML = `${entetePage(t('adm.alertes'))}
    <section class="card"><div class="card-head">${ICA.m_alertes}<span class="card-title">${esc(t('al.problemes'))}</span></div><div class="card-body flush" id="al-pb">${htmlChargement()}</div></section>
    <div class="grille grille-2">
      <section class="card"><div class="card-head">${ICA.envoyer}<span class="card-title">${esc(t('al.serveur_titre'))}</span><span id="al-etat"></span></div><div class="card-body" id="al-srv"></div></section>
      <div>
        <section class="card"><div class="card-head">${ICA.cle}<span class="card-title" id="al-auth-titre">${esc(t('al.mdp'))}</span></div><div class="card-body" id="al-sec"></div></section>
        <section class="card"><div class="card-head">${ICA.horloge}<span class="card-title">${esc(t('al.rapport'))}</span></div><div class="card-body" id="al-rap"></div></section>
      </div>
    </div>`;
  let cfg = null;
  const L = () => (LANGUE === 'en' ? 'titre_en' : 'titre_fr');
  function problemes(l) {
    const z = $('#al-pb');
    z.innerHTML = l.length ? `<div class="tbl-wrap"><table class="tbl"><tbody>${l.map(p => `<tr><td><span class="pill ${['danger', 'crit', 'error'].includes(p.niveau) ? 'pill-danger' : 'pill-warn'}">${esc(p.niveau)}</span></td>
      <td>${esc(p[L()])}<br><span class="faible">${esc(t('al.depuis', { d: fmtDateHeure(dateEpoch(p.depuis)) }))}${p.envoye ? ' · ' + esc(t('al.envoye')) : ''}</span></td>
      <td class="num">${p.acquitte ? `<span class="faible">${esc(t('al.acquitte', { u: p.acquitte }))}</span>` : `<button type="button" class="btn btn-sm" data-ack="${esc(p.cle)}">${esc(t('al.acquitter'))}</button>`}</td></tr>`).join('')}</tbody></table></div>`
      : `<div class="vide">${esc(t('al.aucun'))}</div>`;
  }
  $('#al-pb').addEventListener('click', async e => {
    const b = e.target.closest('[data-ack]');
    if (!b) return;
    try { problemes(await api(`/api/v1/alerts/problems/${encodeURIComponent(b.dataset.ack)}/ack`, { method: 'POST', body: {}, signal: ctx.signal })); }
    catch (ex) { if (!estAnnulation(ex)) toast(texteRefus(ex), true); }
  });
  async function poser(corps, ok) {
    const avant = cfg.mot_de_passe_defini || cfg.oauth_connecte;
    cfg = await api('/api/v1/alerts', { method: 'PUT', body: corps, signal: ctx.signal });
    if (!ctx.actif()) return;
    tout();
    if (avant && !cfg.mot_de_passe_defini && !cfg.oauth_connecte) toast(t('al.mdp_cible'), true);
    else if (ok) toast(ok);
  }
  function serveur() {
    const c = cfg, z = $('#al-srv');
    const opt = (k, v, lib) => `<option value="${v}"${c[k] === v ? ' selected' : ''}>${esc(lib)}</option>`;
    z.innerHTML = `<form class="form-pile" novalidate>
      <label class="case case-forte"><input type="checkbox" data-c="actif"${c.actif ? ' checked' : ''}> ${esc(t('al.activer'))}</label>
      <div class="champ"><label>${esc(t('al.fournisseur'))}</label><select class="input" data-c="fournisseur">${Object.keys(c.fournisseurs).map(f => opt('fournisseur', f, t(`al.f_${f}`))).join('')}</select></div>
      <div class="form-3"><div class="champ"><label>${esc(t('al.serveur'))}</label><input class="input mono" data-c="serveur" value="${esc(c.serveur)}" placeholder="smtp.exemple.lan"></div>
        <div class="champ"><label>${esc(t('al.port'))}</label><input class="input" type="number" min="1" max="65535" data-c="port" value="${esc(c.port)}"></div>
        <div class="champ"><label>${esc(t('al.securite'))}</label><select class="input" data-c="securite">${['starttls', 'tls', 'aucune'].map(s => opt('securite', s, t(`al.s_${s}`))).join('')}</select></div></div>
      <div class="form-2"><div class="champ"><label>${esc(t('al.auth'))}</label><select class="input" data-c="auth">${['aucune', 'login', 'xoauth2'].map(s => opt('auth', s, t(`al.a_${s}`))).join('')}</select></div>
        <div class="champ"><label>${esc(t('al.utilisateur'))}</label><input class="input mono" data-c="utilisateur" value="${esc(c.utilisateur)}" placeholder="alertes@exemple.lan"></div></div>
      <div class="form-2"><div class="champ"><label>${esc(t('al.expediteur'))}</label><input class="input mono" data-c="expediteur" value="${esc(c.expediteur)}"><span class="aide">${esc(t('al.expediteur_aide'))}</span></div>
        <div class="champ"><label>${esc(t('al.langue'))}</label><select class="input" data-c="langue">${opt('langue', 'fr', 'Français')}${opt('langue', 'en', 'English')}</select></div></div>
      <label class="case"><input type="checkbox" data-c="verifier_tls"${c.verifier_tls ? ' checked' : ''}> ${esc(t('al.verif_tls'))}</label>
      <div class="champ"><label>${esc(t('al.dest'))}</label><div data-j="dest"></div><span class="aide">${esc(t('al.dest_aide'))}</span></div>
      <div class="form-erreur" role="alert" data-err></div>
      <div class="btn-ligne"><button type="button" class="btn" data-essai>${ICA.envoyer}${esc(t('al.essai'))}</button><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div></form>`;
    const f = $('form', z);
    const jd = champJetons({ valeurs: c.destinataires, titre: t('al.dest'), id: 'al-dest', placeholder: 'admin@exemple.lan' });
    $('[data-j="dest"]', f).replaceWith(jd.el);
    const v = k => $(`[data-c="${k}"]`, f);
    v('fournisseur').addEventListener('change', async () => {
      try { await poser({ fournisseur: v('fournisseur').value }); } catch (ex) { if (!estAnnulation(ex)) $('[data-err]', f).textContent = texteRefus(ex); }
    });
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const corps = { actif: v('actif').checked, serveur: v('serveur').value.trim(), port: Number(v('port').value), securite: v('securite').value, auth: v('auth').value,
        utilisateur: v('utilisateur').value.trim(), expediteur: v('expediteur').value.trim(), langue: v('langue').value, verifier_tls: v('verifier_tls').checked, destinataires: jd.valeurs() };
      await executer($('button[type="submit"]', f), async () => {
        try { await poser(corps, t('al.enregistre')); } catch (ex) { if (!estAnnulation(ex)) $('[data-err]', f).textContent = texteRefus(ex); }
      });
    });
    $('[data-essai]', f).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      try { const r = await api('/api/v1/alerts/test', { method: 'POST', body: {}, signal: ctx.signal }); toast(t('al.essai_ok', { d: r.destinataires.join(', ') })); }
      catch (ex) { if (!estAnnulation(ex)) $('[data-err]', f).textContent = texteRefus(ex); }
    }));
    $('#al-etat').innerHTML = pillEtat(c.actif);
  }
  function secret() {
    const c = cfg, z = $('#al-sec');
    if (c.auth === 'xoauth2') {
      $('#al-auth-titre').textContent = t('al.oauth_titre');
      z.innerHTML = `<form class="form-pile" novalidate><p class="aide">${esc(t('al.oauth_aide'))}</p>
        <div class="form-2"><div class="champ"><label>${esc(t('al.tenant'))}</label><input class="input mono" data-c="oauth_tenant" value="${esc(c.oauth_tenant)}"></div>
          <div class="champ"><label>${esc(t('al.client_id'))}</label><input class="input mono" data-c="oauth_client_id" value="${esc(c.oauth_client_id)}" placeholder="00000000-0000-0000-0000-000000000000"></div></div>
        <p>${c.oauth_connecte ? `<span class="pill pill-ok">${esc(t('al.oauth_connecte'))}</span>` : `<span class="pill pill-warn">${esc(t('al.oauth_non'))}</span>`}</p>
        <div data-code></div><div class="form-erreur" role="alert" data-err></div>
        <div class="btn-ligne">${c.oauth_connecte ? `<button type="button" class="btn btn-danger" data-oublier>${esc(t('al.oauth_oublier'))}</button>` : ''}
          <button type="button" class="btn" data-connecter>${esc(t('al.oauth_connecter'))}</button><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div></form>`;
      const f = $('form', z), err = $('[data-err]', f);
      f.addEventListener('submit', async e => { e.preventDefault(); try { await poser({ oauth_tenant: $('[data-c="oauth_tenant"]', f).value.trim(), oauth_client_id: $('[data-c="oauth_client_id"]', f).value.trim() }, t('al.enregistre')); } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); } });
      $('[data-connecter]', f).addEventListener('click', ev => executer(ev.currentTarget, async () => {
        try {
          const r = await api('/api/v1/alerts/oauth/start', { method: 'POST', body: {}, signal: ctx.signal });
          const zc = $('[data-code]', f);
          zc.innerHTML = `<div class="resultat attention">${ICA.info}<span></span></div><div class="btn-ligne"><button type="button" class="btn btn-primary" data-fin>${esc(t('al.oauth_confirmer'))}</button></div>`;
          $('span', zc).innerHTML = esc(t('al.oauth_code', { u: '§U', c: '§C' })).replace('§U', `<a href="${esc(r.verification_uri)}" target="_blank" rel="noopener noreferrer">${esc(r.verification_uri)}</a>`).replace('§C', `<b class="mono">${esc(r.user_code)}</b>`);
          $('[data-fin]', zc).addEventListener('click', ev2 => executer(ev2.currentTarget, async () => {
            try { await api('/api/v1/alerts/oauth/finish', { method: 'POST', body: {}, signal: ctx.signal }); toast(t('al.oauth_ok')); cfg = await api('/api/v1/alerts', { signal: ctx.signal }); tout(); }
            catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
          }));
        } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
      }));
      const o = $('[data-oublier]', f);
      if (o) o.addEventListener('click', async () => { try { cfg = await api('/api/v1/alerts/oauth', { method: 'DELETE', signal: ctx.signal }); tout(); } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); } });
      return;
    }
    $('#al-auth-titre').textContent = t('al.mdp');
    z.innerHTML = `<form class="form-pile" novalidate>${htmlSecret('al-mdp', t('al.mdp'), c.mot_de_passe_defini)}
      ${c.fournisseur === 'gmail' ? `<p class="aide">${esc(t('al.mdp_gmail'))}</p>` : ''}
      <div class="form-erreur" role="alert" data-err></div><div class="btn-ligne"><button type="submit" class="btn btn-primary">${esc(t('al.mdp_enreg'))}</button></div></form>`;
    const f = $('form', z);
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const v = lireSecret(f, 'al-mdp');
      if (v === undefined) return;
      await executer($('button[type="submit"]', f), async () => {
        try { cfg = await api('/api/v1/alerts/secret', { method: 'PUT', body: { password: v }, signal: ctx.signal }); tout(); toast(t('al.mdp_ok')); }
        catch (ex) { if (!estAnnulation(ex)) $('[data-err]', f).textContent = texteRefus(ex); }
      });
    });
  }
  function rapport() {
    const r = cfg.rapport || {}, z = $('#al-rap');
    z.innerHTML = `<form class="form-ligne" novalidate><label class="case"><input type="checkbox" data-c="actif"${r.actif ? ' checked' : ''}> ${esc(t('al.rapport_activer'))}</label>
      <div class="champ"><label for="al-rap-f">${esc(t('al.rapport_frequence'))}</label><select class="input" id="al-rap-f" data-c="frequence">${['jour', 'semaine'].map(x => `<option value="${x}"${(r.frequence || 'jour') === x ? ' selected' : ''}>${esc(t('al.rapport_' + x))}</option>`).join('')}</select></div>
      <div class="champ"><label>${esc(t('al.rapport_heure'))}</label><input class="input" type="time" data-c="heure" value="${esc(r.heure || '08:00')}"></div>
      <button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></form>
      ${cfg.dernier_rapport ? `<p class="aide">${esc(t('al.rapport_dernier', { d: cfg.dernier_rapport }))}</p>` : ''}<div class="form-erreur" role="alert" data-err></div>`;
    const f = $('form', z);
    f.addEventListener('submit', async e => {
      e.preventDefault();
      try { await poser({ rapport: { actif: $('[data-c="actif"]', f).checked, frequence: $('[data-c="frequence"]', f).value, heure: $('[data-c="heure"]', f).value } }, t('al.enregistre')); }
      catch (ex) { if (!estAnnulation(ex)) $('[data-err]', z).textContent = texteRefus(ex); }
    });
  }
  function tout() { problemes(cfg.problemes); serveur(); secret(); rapport(); releve(); }
  api('/api/v1/alerts', { signal: ctx.signal }).then(c => { if (ctx.actif()) { cfg = c; tout(); } })
    .catch(ex => { if (!estAnnulation(ex) && ctx.actif()) $('#al-pb').innerHTML = htmlErreur(ex); });
  ctx.intervalle(() => api('/api/v1/alerts', { signal: ctx.signal }).then(c => { if (ctx.actif()) { cfg.problemes = c.problemes; problemes(c.problemes); } }).catch(() => {}), 60000);
}

/* ================================================================== Journaux (syslog distant, paquet de support) */
function ecranJournaux(app, ctx) {
  app.innerHTML = `${entetePage(t('adm.journaux'))}<div class="grille grille-2">
      <section class="card"><div class="card-head">${ICA.envoyer}<span class="card-title">${esc(t('jo.syslog'))}<small>RFC 5424</small></span><span id="jo-etat"></span></div><div class="card-body" id="jo-syslog">${htmlChargement()}</div></section>
      <section class="card"><div class="card-head">${ICA.telecharger}<span class="card-title">${esc(t('jo.paquet'))}</span></div><div class="card-body"><p class="aide">${esc(t('jo.paquet_aide'))}</p>
        <div class="btn-ligne"><button type="button" class="btn" id="jo-paquet">${ICA.telecharger}${esc(t('jo.telecharger'))}</button></div></div></section></div>`;
  $('#jo-paquet', app).addEventListener('click', ev => executer(ev.currentTarget, async () => {
    try {
      const r = await api('/api/v1/logs/bundle', { brut: true, signal: ctx.signal });
      const m = /filename="([^"]+)"/.exec(r.headers.get('content-disposition') || '');
      const a = document.createElement('a'), u = URL.createObjectURL(await r.blob());
      a.href = u; a.download = m ? m[1] : `${SOCLE.appli}-support.tar.gz`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(u), 10000);
    } catch (ex) { if (!estAnnulation(ex)) toast(texteRefus(ex), true); }
  }));
  function dessiner(r) {
    const c = r.config, z = $('#jo-syslog', app);
    $('#jo-etat', app).innerHTML = pillEtat(c.enabled);
    z.innerHTML = `<form class="form-pile" novalidate>
      ${c.enabled && r.derniere_erreur ? `<div class="note note-warn">${ICA.alerte}<span>${esc(t('jo.erreur', { e: r.derniere_erreur }))}</span></div>` : ''}
      <label class="case case-forte"><input type="checkbox" data-c="enabled"${c.enabled ? ' checked' : ''}> ${esc(t('jo.activer'))}</label>
      <div class="form-3"><div class="champ"><label for="jo-h">${esc(t('al.serveur'))}</label><input class="input mono" id="jo-h" data-c="host" value="${esc(c.host)}" placeholder="syslog.exemple.lan"></div>
        <div class="champ"><label for="jo-p">${esc(t('al.port'))}</label><input class="input" id="jo-p" type="number" min="1" max="65535" data-c="port" value="${esc(c.port)}"></div>
        <div class="champ"><label for="jo-t">${esc(t('jo.protocole'))}</label><select class="input" id="jo-t" data-c="protocol">${['udp', 'tcp', 'tls'].map(x => `<option value="${x}"${c.protocol === x ? ' selected' : ''}>${x.toUpperCase()}</option>`).join('')}</select></div></div>
      <div class="champ" data-ca><label for="jo-ca">${esc(t('ac.a_ca'))}</label><textarea class="input mono" id="jo-ca" data-c="ca_pem" rows="4" spellcheck="false">${esc(c.ca_pem)}</textarea><span class="aide">${esc(t('ac.a_ca_aide'))}</span></div>
      <p class="aide">${esc(t('jo.contenu'))}</p>
      <div class="form-erreur" role="alert" data-err></div>
      <div class="btn-ligne"><button type="button" class="btn" data-essai>${ICA.envoyer}${esc(t('jo.essai'))}</button><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div></form>`;
    const f = $('form', z), v = k => $(`[data-c="${k}"]`, f), err = $('[data-err]', f);
    const tls = () => { $('[data-ca]', f).hidden = v('protocol').value !== 'tls'; };
    v('protocol').addEventListener('change', tls);
    tls();
    f.addEventListener('submit', async e => {
      e.preventDefault();
      await executer($('button[type="submit"]', f), async () => {
        try {
          const n = await api('/api/v1/logs/syslog', { method: 'PUT', body: { enabled: v('enabled').checked, host: v('host').value.trim(), port: Number(v('port').value), protocol: v('protocol').value, ca_pem: v('ca_pem').value }, signal: ctx.signal });
          if (ctx.actif()) { dessiner(n); toast(t('al.enregistre')); }
        } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
      });
    });
    $('[data-essai]', f).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      err.textContent = '';
      try { await api('/api/v1/logs/syslog/test', { method: 'POST', body: {}, signal: ctx.signal }); toast(t('jo.essai_ok')); }
      catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
    }));
  }
  api('/api/v1/logs/syslog', { signal: ctx.signal }).then(r => { if (ctx.actif()) dessiner(r); })
    .catch(ex => { if (!estAnnulation(ex) && ctx.actif()) $('#jo-syslog', app).innerHTML = htmlErreur(ex); });
}

/* ================================================================== Journal d'audit (socle § 3.3 point 8) */
/* objet ou détail écrit par l'appli elle-même (« révision 1 ») dans la langue de l'interface : window.SOCLE.audit =
   { '<action>': (texte, champ) => texte }. Une action qui n'y est pas garde son texte : c'est un nom saisi. */
const texteAudit = (e, champ) => {
  const x = e[champ], f = SOCLE.audit && Object.prototype.hasOwnProperty.call(SOCLE.audit, e.action) ? SOCLE.audit[e.action] : null;
  return typeof f === 'function' && typeof x === 'string' && x ? String(f(x, champ)) : x;
};
function ecranAudit(app, ctx) {
  const filtres = [['', 'au.f_tous'], ['ok', 'au.f_ok'], ['echec', 'au.f_echec'], ['changements', 'au.f_changements'], ['connexions', 'au.f_connexions']];
  let filtre = ctx.params.get('filtre') || '', q = '';
  app.innerHTML = `${entetePage(t('adm.audit'), `<button type="button" class="btn" id="au-verif">${ICA.bouclier}${esc(t('au.verifier'))}</button>`)}
    <div id="au-chaine"></div>
    <section class="card"><div class="card-head"><div class="seg" id="au-f">${filtres.map(([v, k]) => `<button type="button" data-f="${v}"${v === filtre ? ' class="on"' : ''}>${esc(t(k))}</button>`).join('')}</div>
      <div class="card-actions"><input class="input input-sm" id="au-q" type="search" placeholder="${esc(t('au.recherche'))}" maxlength="100"></div></div>
      <div class="card-body flush" id="au-liste">${htmlChargement()}</div></section>`;
  let suivant = null, lignes = [];
  const detail = d => d === null || d === undefined ? '' : `<code class="petit">${esc(typeof d === 'string' ? d : JSON.stringify(d))}</code>`;
  function dessiner() {
    $('#au-liste').innerHTML = lignes.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('au.date'))}</th><th>${esc(t('au.acteur'))}</th><th>${esc(t('au.methode'))}</th><th>${esc(t('au.action'))}</th><th>${esc(t('au.objet'))}</th><th>${esc(t('au.resultat'))}</th><th>${esc(t('au.adresse'))}</th></tr></thead><tbody>
      ${lignes.map(e => `<tr><td class="nowrap">${esc(fmtDateHeure(dateEpoch(e.ts)))}</td><td>${esc(e.acteur)}</td><td>${esc(libMethode(e.methode))}</td><td class="mono">${esc(e.action)}</td>
        <td>${esc(texteAudit(e, 'objet'))} ${detail(texteAudit(e, 'detail'))}</td><td>${e.resultat === 'ok' ? `<span class="pill pill-ok">${esc(t('au.ok'))}</span>` : `<span class="pill pill-danger">${esc(t('au.echec'))}</span>`}</td><td class="mono">${esc(e.adresse)}</td></tr>`).join('')}
      </tbody></table></div>${suivant ? `<div class="btn-ligne"><button type="button" class="btn btn-sm" id="au-plus">${esc(t('au.plus'))}</button></div>` : ''}` : `<div class="vide">${esc(t('au.vide'))}</div>`;
    const p = $('#au-plus');
    if (p) p.addEventListener('click', () => charger(true));
  }
  async function charger(plus = false) {
    const p = new URLSearchParams({ limite: '200' });
    if (filtre) p.set('filtre', filtre);
    if (q) p.set('q', q);
    if (plus && suivant) p.set('avant_id', suivant);
    try {
      const r = await api('/api/v1/audit?' + p, { signal: ctx.signal });
      if (!ctx.actif()) return;
      lignes = plus ? lignes.concat(r.entrees) : r.entrees;
      suivant = r.suivant_avant_id;
      dessiner(); releve();
    } catch (ex) { if (!estAnnulation(ex) && ctx.actif()) $('#au-liste').innerHTML = htmlErreur(ex); }
  }
  $('#au-f').addEventListener('click', e => {
    const b = e.target.closest('[data-f]');
    if (!b) return;
    filtre = b.dataset.f;
    $$('#au-f button').forEach(x => x.classList.toggle('on', x === b));
    charger();
  });
  let minuterie = null;
  $('#au-q').addEventListener('input', e => { clearTimeout(minuterie); minuterie = setTimeout(() => { q = e.target.value.trim(); charger(); }, 300); });
  ctx.surNettoyage(() => clearTimeout(minuterie));
  $('#au-verif').addEventListener('click', ev => executer(ev.currentTarget, async () => {
    const z = $('#au-chaine');
    try {
      const v = await api('/api/v1/audit/verify', { signal: ctx.signal });
      z.innerHTML = v.ok ? `<div class="resultat ok">${ICA.coche}<span>${esc(t('au.chaine_ok', { n: nf(v.entrees) }))}</span></div>`
        : `<div class="resultat ko">${ICA.alerte}<span>${esc(t('au.chaine_ko', { id: v.rupture, d: fmtDateHeure(dateEpoch(v.ts)) }))}</span></div>`;
    } catch (ex) { if (!estAnnulation(ex)) z.innerHTML = htmlErreur(ex); }
  }));
  charger();
}

/* ================================================================== À propos (page, et fenêtre sans session) */
function htmlAPropos(ap) {
  const lien = (url, txt) => url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(txt)}</a>` : '<span class="faible">—</span>';
  return `<div class="apropos">
    <div class="ap-tete">${SOCLE.marque(true)}<span class="ap-version">${esc(t('apropos.version', { v: ap.version }))}</span></div>
    <p class="ap-desc">${esc(t('apropos.desc'))}</p>
    <dl class="ap-infos">
      <dt>${esc(t('apropos.auteurs'))}</dt><dd>${esc((ap.auteurs || []).join(` ${t('apropos.et')} `) || '—')}<q class="ap-slogan">${esc(t('apropos.slogan'))}</q><span class="ap-slogan-detail">${esc(ts('apropos.slogan_detail'))}</span></dd>
      ${ap.ksocle ? `<dt>${esc(t('apropos.ksocle'))}</dt><dd>${lien(ap.url_ksocle, 'ksocle-immuable-app ' + ap.ksocle)}</dd>` : ''}
      <dt>${esc(t('apropos.licence'))}</dt><dd>${lien(ap.url_licence, ap.licence)}</dd>
      <dt>${esc(t('apropos.source'))}</dt><dd>${ap.url_depot ? `<a class="ap-source" href="${esc(ap.url_depot)}" target="_blank" rel="noopener noreferrer">${esc(ap.url_depot.replace(/^https:\/\//, ''))}</a><div class="aide ap-aide">${esc(t('apropos.source_aide'))}</div>` : '<span class="faible">—</span>'}</dd>
      <dt>${esc(t('apropos.releases'))}</dt><dd>${lien(ap.url_releases, t('apropos.releases_lien'))}</dd>
    </dl><div class="ap-maj" data-maj></div></div>`;
}
function remplirMajAPropos(z, ap, signal) {
  if (!pageOfferte('updates')) { z.remove(); return; }      /* mises à jour propres à l'appli (sa page « Mises à jour ») */
  const m = ap.maj || { active: false };
  const v = isoMaj(m.verifie);
  z.innerHTML = `<div class="ap-sous">${esc(t('maj.titre'))}</div>${htmlEtatMaj(m, ap.commande_maj)}
    <div class="ap-pied"><span class="faible">${esc(t('maj.verifie', { d: v ? `${fmtDateHeure(v)} (${relatif(v)})` : t('maj.jamais') }))}</span>
      ${aLeRole('operator') && m.active ? `<button type="button" class="btn btn-sm" data-verifier>${esc(t('maj.rechercher'))}</button>` : ''}</div>`;
  brancherEtatMaj(z, m, ap.commande_maj);
  const b = $('[data-verifier]', z);
  if (b) b.addEventListener('click', () => executer(b, async () => {
    b.textContent = t('maj.verification');
    try { MAJ = await api('/api/v1/updates/check', { method: 'POST', body: {}, signal }); signalMaj(); remplirMajAPropos(z, Object.assign({}, ap, { maj: MAJ }), signal); }
    catch (e) { if (!estAnnulation(e)) { b.textContent = t('maj.rechercher'); toast(t('maj.impossible', { e: e.message }), true); } }
  }));
}
function ecranAPropos(app, ctx) {
  app.innerHTML = `${entetePage(t('adm.apropos'))}<section class="card"><div class="card-body" id="ap-z">${htmlChargement()}</div></section>`;
  api('/api/v1/about', { signal: ctx.signal }).then(ap => {
    if (!ctx.actif()) return;
    MAJ = ap.maj || MAJ; signalMaj();
    $('#ap-z').innerHTML = htmlAPropos(ap);
    remplirMajAPropos($('[data-maj]', $('#ap-z')), ap, ctx.signal);
  }).catch(ex => { if (!estAnnulation(ex) && ctx.actif()) $('#ap-z').innerHTML = htmlErreur(ex); });
}
async function ouvrirAPropos() {
  const dl = dialogue({ titre: ts('apropos.titre') });
  dl.el.parentElement.classList.add('dlg-apropos');
  dl.el.innerHTML = htmlChargement();
  try {
    const ap = await api('/api/v1/about', { publique: true });
    dl.el.innerHTML = htmlAPropos(ap);
    remplirMajAPropos($('[data-maj]', dl.el), ap);
  } catch (e) { dl.el.innerHTML = htmlErreur(e); }
}

/* ================================================================== Mon compte */
async function ouvrirMonCompte() {
  const dl = dialogue({ titre: t('compte.titre') });
  async function rendu() {
    dl.el.innerHTML = htmlChargement();
    let m;
    try { m = await api('/api/v1/me'); } catch (e) { dl.el.innerHTML = htmlErreur(e); return; }
    const local = m.methode === 'local';
    dl.el.innerHTML = `<ul class="specs"><li><span class="k">${esc(t('compte.identifiant'))}</span><span class="v">${esc(m.utilisateur)}</span></li>
        <li><span class="k">${esc(t('compte.role'))}</span><span class="v">${esc(libRole(m.role))}</span></li>
        <li><span class="k">${esc(t('compte.methode'))}</span><span class="v">${esc(libMethode(m.methode))}</span></li></ul>
      ${local ? `${m.doit_changer_mdp ? `<div class="note note-warn">${ICA.alerte}<span>${esc(t('compte.doit_changer'))}</span></div>` : ''}
        <h3 class="dlg-sous">${esc(t('compte.mdp_titre'))}</h3>
        <form class="form-pile" id="mc-mdp" novalidate>
          <div class="champ"><label for="mc-a">${esc(t('compte.mdp_actuel'))}</label><input class="input" id="mc-a" type="password" autocomplete="current-password" required></div>
          <div class="form-2"><div class="champ"><label for="mc-n">${esc(t('compte.mdp_nouveau'))}</label><input class="input" id="mc-n" type="password" autocomplete="new-password" required><span class="aide" id="mc-n-aide">${esc(t('wiz.mdp_min'))}</span></div>
            <div class="champ"><label for="mc-c">${esc(t('wiz.mdp_conf'))}</label><input class="input" id="mc-c" type="password" autocomplete="new-password" required></div></div>
          <div class="form-erreur" role="alert" data-err></div><div class="btn-ligne"><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div></form>
        ${m.totp_propose === false ? '' : `<h3 class="dlg-sous">${esc(t('compte.totp_titre'))} ${m.totp ? `<span class="pill pill-ok">${esc(t('compte.totp_on'))}</span>` : `<span class="pill">${esc(t('compte.totp_off'))}</span>`}</h3>
        <div id="mc-totp"></div>`}`
      : `<div class="note">${ICA.info}<span>${esc(t('compte.externe', { m: libMethode(m.methode) }))}</span></div>`}`;
    if (!local) return;
    const f = $('#mc-mdp', dl.el);
    suiviMdp($('#mc-n', f), $('#mc-n-aide', f));
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const err = $('[data-err]', f);
      const n = $('#mc-n', f).value, c = $('#mc-c', f).value;
      if (n.length < 12) { err.textContent = t('wiz.err_mdp'); return; }
      if (n !== c) { err.textContent = t('wiz.err_conf'); return; }
      await executer($('button[type="submit"]', f), async () => {
        try { const r = await api('/api/v1/me/password', { method: 'POST', body: { current: $('#mc-a', f).value, password: n, confirmation: c } }); toast(r.detail); rendu(); }
        catch (ex) { err.textContent = texteRefus(ex); }
      });
    });
    const z = $('#mc-totp', dl.el);
    if (!z) return;
    const champMdp = `<div class="champ"><label for="mc-tp">${esc(t('compte.mdp_actuel'))}</label><input class="input" id="mc-tp" type="password" autocomplete="current-password" required></div>`;
    if (m.totp) {
      z.innerHTML = `<form class="form-pile" novalidate><div class="form-2">${champMdp}${champCode6('mc-t', 'compte.totp_desac_aide')}</div><div class="form-erreur" role="alert" data-err></div><div class="btn-ligne"><button type="submit" class="btn btn-danger">${esc(t('compte.totp_desactiver'))}</button></div></form>`;
      $('form', z).addEventListener('submit', async e => {
        e.preventDefault();
        try { const r = await api('/api/v1/me/totp/disable', { method: 'POST', body: { code: $('#mc-t', z).value.trim(), password: $('#mc-tp', z).value } }); toast(r.detail); rendu(); }
        catch (ex) { $('[data-err]', z).textContent = texteRefus(ex); }
      });
    } else {
      z.innerHTML = `<form class="form-pile" novalidate>${champMdp}<div class="form-erreur" role="alert" data-err></div><div class="btn-ligne"><button type="submit" class="btn" id="mc-act">${ICA.bouclier}${esc(t('compte.totp_activer'))}</button></div></form>`;
      $('form', z).addEventListener('submit', async ev => {
        ev.preventDefault();
        try {
          const password = $('#mc-tp', z).value;
          const b = await api('/api/v1/me/totp/start', { method: 'POST', body: { password } });
          z.innerHTML = `<form class="form-pile" novalidate>${htmlBlocTotp()}${champCode6('mc-t')}<div class="form-erreur" role="alert" data-err></div>
            <div class="btn-ligne"><button type="submit" class="btn btn-primary">${esc(t('wiz.activer'))}</button></div></form>`;
          const f2 = $('form', z);
          remplirBlocTotp(f2, b);
          focusDiffere($('#mc-t', f2), z);
          f2.addEventListener('submit', async e => {
            e.preventDefault();
            try { const r = await api('/api/v1/me/totp/enable', { method: 'POST', body: { code: $('#mc-t', f2).value.trim(), password } }); toast(r.detail); rendu(); }
            catch (ex) { $('[data-err]', f2).textContent = texteRefus(ex); }
          });
        } catch (ex) { $('[data-err]', z).textContent = texteRefus(ex); }
      });
    }
  }
  rendu();
}

/* ================================================================== menu d'aide (logo et nom de l'appli)
   socle/aide.js (+ aide.css), chargé AVANT ce fichier : le lien .brand de la barre du haut devient le bouton du menu
   d'aide (Site web, Prérequis, Documentation, Base de connaissances). Adresses : clé « aide » de /api/v1/auth/methods
   (ksocle.admin, langue de l'interface), sinon adresses par défaut de KAide ; window.SOCLE.aide surcharge côté page
   ({ entrée: adresse | gabarit {langue}/{appli} | { fr, en } | null pour masquer }), SOCLE.aide === false : pas de menu.
   Branché seul au chargement ; l'appli qui redessine sa barre du haut rappelle socleAide(reponseMethods). */
function socleAide(reponse) {
  if (!window.KAide || (window.SOCLE && SOCLE.aide === false)) return null;
  const barre = document.querySelector('.topbar');
  const el = barre && (barre.querySelector('.ks-aide') || barre.querySelector('.brand'));
  if (!el) return null;
  const lg = KAide.langueDe({ langue: typeof LANGUE === 'string' ? LANGUE : undefined });
  const appli = (window.SOCLE && SOCLE.appli) || document.documentElement.dataset.appli;
  const serveur = reponse && reponse.aide && typeof reponse.aide === 'object' ? reponse.aide[lg] : null;
  const page = window.SOCLE && SOCLE.aide && typeof SOCLE.aide === 'object' ? SOCLE.aide : {};
  const liens = Object.assign({}, serveur && typeof serveur === 'object' ? serveur : KAide.liensDefaut(appli, lg), page);
  const deja = KAide.instance(el);
  if (deja) { deja.maj(liens); return deja; }
  return KAide.monter(el, { appli, langue: lg, liens, defauts: false });
}
function demarrerAide() {
  if (!window.KAide || !document.querySelector('.topbar .brand')) return;
  const lire = typeof api === 'function' ? api('/api/v1/auth/methods', { publique: true }) : Promise.reject(new Error('api'));
  Promise.resolve(lire).then(r => { METHODES = METHODES || r; socleAide(r); }, () => socleAide(null));
}
if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', demarrerAide); else demarrerAide();
}

/* ================================================================== menu utilisateur (socle § 3.2) */
function remplirMenuUtilisateur(menu, moi) {
  const nom = (moi && moi.utilisateur) || '?';
  const methode = moi && moi.methode;
  menu.innerHTML = `<div class="mu-tete"><span class="avatar avatar-lg">${esc(nom.replace(/^.*\\/, '').replace(/@.*/, '').slice(0, 1).toUpperCase() || '?')}</span>
      <span class="mu-ident"><b>${esc(nom)}</b><span>${esc(libRole(moi && moi.role))}${methode ? ' · ' + esc(libMethode(methode)) : ''}</span></span></div>
    <button type="button" class="mu-item" role="menuitem" data-act="compte">${ICA.personne}${esc(t('menu.compte'))}</button>
    <div class="mu-langue"><span class="mu-theme-lib">${esc(t('menu.langue'))}</span>${kyLangue.html()}</div>
    <div class="mu-langue"><span class="mu-theme-lib">${esc(t('theme.titre'))}</span>${kyTheme.html()}</div>
    <button type="button" class="mu-item" role="menuitem" data-act="apropos">${ICA.info}${esc(t('apropos.menu'))}</button>
    ${methode === 'passerelle' || methode === 'dev'
      ? `<div class="mu-note">${esc(t(methode === 'passerelle' ? 'menu.note_passerelle' : 'menu.note_dev'))}</div>`
      : `<button type="button" class="mu-item" role="menuitem" data-act="deconnexion">${ICA.sortir}${esc(t('menu.deconnexion'))}</button>`}`;
  brancherPreferences(menu);
  setTimeout(suivreCoupure, 0);       /* bandeau « coupure prévue » (opérateurs et administrateurs), une fois MOI posé */
  if (typeof suivreAcces === 'function') setTimeout(suivreAcces, 0);       /* appliance : bandeau « accès système ouvert » (immuable.js) */
}
async function deconnecterSocle() {
  try {
    const r = await api('/api/v1/auth/logout', { method: 'POST', body: {}, publique: true });
    location.href = (r && r.redirection) || '/';
  } catch (e) { toast(t('menu.deconnexion_ko', { e: e.message }), true); }
}

/* ================================================================== Sauvegarde de l'application (.kbak)
   Norme commune des applis : le fichier de sauvegarde contient TOUT l'état (bases complètes, comptes, jetons, secrets,
   historique) ; ce n'est pas le fichier de configuration (page Configuration). Page Administration › Sauvegarde de
   l'application, étape « Sauvegarde » de l'assistant, restauration depuis l'assistant, tuile du tableau de bord. */
const SV_TYPES = ['local', 'smb', 'nfs', 'sftp'];
const SV_FP = /SHA256:[A-Za-z0-9+/]{43}/;
/* champs de la destination : un seul champ par nom, montré selon le type (data-pour) */
function formDestination(z, d, mdpDefini, prefixe = 'svd') {
  d = Object.assign({ type: 'local', chemin: '', serveur: '', port: 0, partage: '', export: '', utilisateur: '', domaine: '', empreinte: '' }, d || {});
  const ch = (id, lib, val, pour, extra = '', aide = '') => `<div class="champ" data-pour="${pour}"><label for="${prefixe}-${id}">${esc(lib)}</label>
    <input class="input${/^(serveur|chemin|export|empreinte)$/.test(id) ? ' mono' : ''}" id="${prefixe}-${id}" data-d="${id}" value="${esc(val === 0 ? '' : val)}" ${extra}>${aide ? `<span class="aide">${esc(aide)}</span>` : ''}</div>`;
  z.innerHTML = `<div class="form-pile">
    <div class="champ"><label for="${prefixe}-type">${esc(t('sv.d_type'))}</label><select class="input" id="${prefixe}-type" data-d="type">
      ${SV_TYPES.map(x => `<option value="${x}"${x === d.type ? ' selected' : ''}>${esc(t(x === 'local' && surAppliance() ? 'sv.t_local_appliance' : `sv.t_${x}`))}</option>`).join('')}</select></div>
    <div class="note" data-pour="local">${ICA.info}<span>${esc(t(surAppliance() ? 'sv.aide_local_appliance' : 'sv.aide_local'))}</span></div>
    <div class="note" data-pour="nfs">${ICA.info}<span>${esc(t('sv.aide_nfs'))}</span></div>
    <div class="note" data-pour="sftp">${ICA.info}<span>${esc(t('sv.aide_sftp'))}</span></div>
    ${ch('serveur', t('sv.d_serveur'), d.serveur, 'smb nfs sftp', 'autocomplete="off" spellcheck="false" placeholder="nas01.exemple.lan"')}
    ${ch('partage', t('sv.d_partage'), d.partage, 'smb', 'autocomplete="off" spellcheck="false" placeholder="sauvegardes"')}
    ${ch('export', t('sv.d_export'), d.export, 'nfs', 'autocomplete="off" spellcheck="false" placeholder="/mnt/tank/sauvegardes"')}
    ${ch('chemin', t('sv.d_chemin'), d.chemin, 'smb nfs sftp', 'autocomplete="off" spellcheck="false"', t('sv.d_chemin_aide'))}
    ${ch('chemin-l', t(surAppliance() ? 'sv.d_dossier_local_appliance' : 'sv.d_dossier_local'), d.type === 'local' ? d.chemin : '', 'local', 'autocomplete="off" spellcheck="false" placeholder="/backup"', t('sv.d_dossier_local_aide'))}
    ${ch('utilisateur', t('sv.d_utilisateur'), d.utilisateur, 'smb sftp', 'autocomplete="off" spellcheck="false"')}
    ${ch('domaine', t('sv.d_domaine'), d.domaine, 'smb', 'autocomplete="off" spellcheck="false"', t('sv.d_domaine_aide'))}
    <div class="champ" data-pour="smb sftp"><label for="${prefixe}-mdp">${esc(t('sv.d_mdp'))}</label>
      <input class="input" id="${prefixe}-mdp" type="password" autocomplete="new-password" placeholder="${esc(mdpDefini ? t('sv.inchange') : '')}">
      <span class="aide">${esc(t(mdpDefini ? 'sv.mdp_defini' : 'sv.mdp_jamais'))}</span></div>
    ${ch('port', t('sv.d_port'), d.port, 'smb sftp', 'inputmode="numeric" maxlength="5" placeholder="445 / 22"', t('sv.d_port_aide'))}
    ${ch('empreinte', t('sv.d_empreinte'), d.empreinte, 'sftp', 'autocomplete="off" spellcheck="false" placeholder="SHA256:…"', t('sv.d_empreinte_aide'))}
  </div>`;
  const champ = id => $(`[data-d="${id}"]`, z);
  const montrer = () => { const ty = champ('type').value; z.querySelectorAll('[data-pour]').forEach(el => { el.hidden = !el.dataset.pour.split(' ').includes(ty); }); };
  champ('type').addEventListener('change', montrer);
  montrer();
  return {
    lire() {
      const ty = champ('type').value, port = parseInt(champ('port').value, 10);
      const dest = { type: ty, chemin: (ty === 'local' ? champ('chemin-l') : champ('chemin')).value.trim(), serveur: champ('serveur').value.trim(),
        partage: champ('partage').value.trim(), export: champ('export').value.trim(), utilisateur: champ('utilisateur').value.trim(),
        domaine: champ('domaine').value.trim(), empreinte: champ('empreinte').value.trim(), port: Number.isFinite(port) ? port : 0 };
      const mdp = $(`#${prefixe}-mdp`, z).value;
      return mdp ? { destination: dest, mot_de_passe: mdp } : { destination: dest };
    },
    poserEmpreinte(fp) { champ('empreinte').value = fp; },
  };
}
/* résultat d'un essai de destination ; clé d'hôte SFTP inconnue : bouton pour la reprendre dans le formulaire */
function resultatEssai(zr, ex, form, r) {
  if (!ex) { zr.innerHTML = resultatOk([[t('sv.essai_ok'), esc(r.destination)], [t('sv.essai_fichiers'), esc(nf(r.fichiers))]]); return; }
  const fp = (ex.data && ex.data.empreinte) || ((String(ex.message).match(SV_FP) || [])[0]);
  if (fp && (ex.cle === 'appbackup.empreinte_inconnue' || ex.cle === 'appbackup.empreinte_differente')) {
    zr.innerHTML = `<div class="resultat attention">${ICA.alerte}<span>${esc(texteRefus(ex))}<br><button type="button" class="btn btn-sm" data-fp>${esc(t('sv.accepter_fp'))}</button></span></div>`;
    $('[data-fp]', zr).addEventListener('click', () => { form.poserEmpreinte(fp); zr.innerHTML = `<div class="resultat ok">${ICA.coche}<span>${esc(t('sv.fp_reprise'))}</span></div>`; });
  } else zr.innerHTML = resultatKo(ex);
}
function libelleEtat(e) {
  if (!e) return `<span class="pill">${esc(t('sv.jamais'))}</span>`;
  return e.ok ? `<span class="pill pill-ok">${esc(t('sv.reussie'))}</span>` : `<span class="pill pill-danger">${esc(t('sv.echouee'))}</span>`;
}
/* tuile du tableau de bord (rôle lecture) : <div data-tuile-sauvegarde></div> puis remplirTuileSauvegarde(el) */
function htmlTuileSauvegarde() {
  return `<section class="card" data-tuile-sauvegarde><div class="card-head">${ICA.m_sauvegarde}<span class="card-title">${esc(t('adm.sauvegarde'))}</span></div><div class="card-body">${htmlChargement()}</div></section>`;
}
async function remplirTuileSauvegarde(el, signal) {
  if (!el) return;
  const corps = $('.card-body', el) || el;
  try {
    const s = await api('/api/v1/appbackup/status', { signal });
    const r = s.derniere_reussite;
    corps.innerHTML = `<ul class="specs">
      <li><span class="k">${esc(t('sv.derniere_reussite'))}</span><span class="v">${r ? quand(r.ts) : `<span class="pill pill-warn">${esc(t('sv.aucune'))}</span>`}</span></li>
      <li><span class="k">${esc(t('sv.derniere'))}</span><span class="v">${libelleEtat(s.derniere)}${s.derniere && !s.derniere.ok ? ` <span class="faible">${esc(s.derniere.erreur || '')}</span>` : ''}</span></li>
      <li><span class="k">${esc(t('sv.planif'))}</span><span class="v">${s.planif ? esc(t('sv.planif_tous', { h: s.heure })) + (s.prochaine ? ` · ${esc(t('sv.prochaine'))} ${quand(s.prochaine)}` : '') : `<span class="pill pill-warn">${esc(t('sv.planif_off'))}</span>`}</span></li></ul>
      ${aLeRole('admin') ? `<div class="btn-ligne"><a class="btn btn-sm" href="#/appbackup">${esc(t('sv.ouvrir'))}</a></div>` : ''}`;
  } catch (ex) { if (!estAnnulation(ex)) corps.innerHTML = htmlErreur(ex); }
}
/* envoi d'un fichier .kbak (corps brut) */
async function envoyerKbak(url, fichier, entetes = {}) {
  let r;
  try {
    r = await fetch(url, { method: 'POST', credentials: 'same-origin', body: fichier, headers: Object.assign({
      'X-Requested-With': SOCLE.appli, 'X-Langue': LANGUE, 'Content-Type': 'application/octet-stream', Accept: 'application/json',
      'X-Nom-Fichier': encodeURIComponent(fichier.name || '') }, entetes) });
  } catch (e) { throw new ErreurApi(t('api.injoignable'), 0); }
  let d = null;
  try { d = await r.json(); } catch (e) { d = null; }
  if (!r.ok) throw new ErreurApi((d && typeof d.detail === 'string') ? d.detail : `HTTP ${r.status}`, r.status, d && d.key, d);
  return d;
}
/* attente du redémarrage après une restauration, puis rechargement */
function attenteRedemarrage(z) {
  z.innerHTML = `<div class="resultat attention" role="status">${ICA.horloge}<span>${esc(ts('sv.redemarrage'))}</span></div>`;
  const debut = Date.now();
  let tombe = false;
  const essai = async () => {
    try {
      const r = await fetch('/api/v1/auth/methods', { credentials: 'same-origin', cache: 'no-store' });
      if (r.ok && (tombe || Date.now() - debut > 8000)) { location.href = '/'; return; }
      if (!r.ok) tombe = true;
    } catch (e) { tombe = true; }
    if (Date.now() - debut > 300000) { z.innerHTML = `<div class="resultat ko">${ICA.alerte}<span>${esc(ts('sv.redemarrage_long'))}</span></div>`; return; }
    setTimeout(essai, 2000);
  };
  setTimeout(essai, 2500);
}
/* panneau de restauration (page d'administration et assistant) :
   o.base = '/api/v1/appbackup/restore' ou '/api/v1/setup/restore', o.corps = champs ajoutés (session),
   o.entetes = en-têtes de l'envoi (X-Setup-Session), o.reauth = vrai pour l'administration */
function panneauRestauration(z, o) {
  z.innerHTML = `<div class="form-pile">
    <div class="champ"><label for="${o.id}-f">${esc(t('sv.r_fichier'))}</label><input class="input" id="${o.id}-f" type="file" accept=".kbak,application/octet-stream">
      <span class="aide">${esc(t('sv.r_fichier_aide'))}</span></div>
    <div data-r-entete></div><div class="form-erreur" role="alert" data-r-err></div></div>`;
  const ze = $('[data-r-entete]', z), err = $('[data-r-err]', z);
  let id = null;
  $(`#${o.id}-f`, z).addEventListener('change', async e => {
    const f = e.target.files[0];
    if (!f) return;
    err.textContent = ''; ze.innerHTML = htmlChargement();
    try { montrer(await envoyerKbak(o.base + '/upload', f, o.entetes || {})); }
    catch (ex) { ze.innerHTML = ''; err.textContent = texteRefus(ex); }
  });
  function montrer(r) {
    id = r.id;
    const h = r.entete;
    ze.innerHTML = `<ul class="specs"><li><span class="k">${esc(t('sv.r_nom'))}</span><span class="v mono">${esc(r.nom)}</span></li>
      <li><span class="k">${esc(t('sv.r_appli'))}</span><span class="v">${esc(h.app)} ${esc(h.version)}</span></li>
      <li><span class="k">${esc(t('sv.r_date'))}</span><span class="v">${esc(fmtDateHeure(h.created))}</span></li>
      <li><span class="k">${esc(t('sv.r_hote'))}</span><span class="v mono">${esc(h.host)}</span></li>
      <li><span class="k">${esc(t('sv.r_taille'))}</span><span class="v">${esc(octets(r.taille))}</span></li>
      <li><span class="k">SHA-256</span><span class="v mono petit">${esc(h.sha256)}</span></li></ul>
      ${r.compatible && !r.compatible.ok ? `<div class="resultat ko">${ICA.alerte}<span>${esc(r.compatible.detail)}</span></div>` : `
      <form class="form-pile" novalidate data-r-ph><div class="champ"><label for="${o.id}-p">${esc(t('sv.r_phrase'))}</label><input class="input" id="${o.id}-p" type="password" autocomplete="off" required></div>
        <div class="btn-ligne"><button type="submit" class="btn">${esc(t('sv.r_verifier'))}</button></div></form><div data-r-apercu></div>`}`;
    const f = $('[data-r-ph]', ze);
    if (!f) return;
    focusDiffere($(`#${o.id}-p`, f), ze);
    f.addEventListener('submit', async e => {
      e.preventDefault();
      err.textContent = '';
      const za = $('[data-r-apercu]', ze);
      await executer($('button[type="submit"]', f), async () => {
        za.innerHTML = htmlChargement();
        try { apercu(za, await api(o.base + '/preview', { method: 'POST', body: Object.assign({ id, passphrase: $(`#${o.id}-p`, f).value }, o.corps || {}), publique: !o.reauth })); }
        catch (ex) { za.innerHTML = ''; if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
      });
    });
  }
  function apercu(za, a) {
    const lignes = (a.resume.sauvegarde || []).map((x, i) => { const act = (a.resume.actuel || [])[i]; return `<tr><td>${esc(LANGUE === 'en' ? x[1] : x[0])}</td><td class="num">${esc(nf(x[2]))}</td><td class="num">${act ? esc(nf(act[2])) : '—'}</td></tr>`; }).join('');
    za.innerHTML = `<div class="resultat ok">${ICA.coche}<span>${esc(t('sv.r_integre', { n: nf(a.fichiers.length), o: octets(a.taille) }))}</span></div>
      ${lignes ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('sv.r_element'))}</th><th class="num">${esc(t('sv.r_dans'))}</th><th class="num">${esc(t('sv.r_actuel'))}</th></tr></thead><tbody>${lignes}</tbody></table></div>` : ''}
      <details class="avance"><summary>${esc(t('sv.r_detail'))}</summary><div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('sv.r_base'))}</th><th>${esc(t('sv.r_tables'))}</th></tr></thead><tbody>
        ${a.bases.map(b => `<tr><td class="mono">${esc(b.base)}</td><td><code class="petit">${esc(b.erreur || Object.entries(b.tables).map(([k, v]) => `${k} ${v}`).join(' · '))}</code></td></tr>`).join('')}</tbody></table></div>
        <p class="aide">${esc(a.fichiers.map(f => f.path.replace(/^data\/(files|extra)\//, '')).join(' · '))}</p></details>
      <div class="note note-warn">${ICA.alerte}<span>${esc(ts('sv.r_avert'))}</span></div>
      <div class="btn-ligne"><button type="button" class="btn btn-danger-plein" data-r-go>${esc(t('sv.r_restaurer'))}</button></div>`;
    $('[data-r-go]', za).addEventListener('click', async ev => {
      if (!await confirmer(t('sv.r_restaurer'), ts('sv.r_confirmer', { n: a.nom }), t('sv.r_restaurer'))) return;
      await executer(ev.currentTarget, async () => {
        try {
          const appel = x => api(o.base + '/apply', { method: 'POST', body: Object.assign({ id: a.id }, o.corps || {}, x), publique: !o.reauth });
          await (o.reauth ? avecReauth(appel) : appel({}));
          attenteRedemarrage(z);
        } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
      });
    });
  }
  return { montrer, erreur: ex => { err.textContent = texteRefus(ex); } };
}
/* liste de fichiers (locaux ou sur la destination) */
function htmlListeKbak(l, { telecharger = false, supprimer = false, restaurer = true } = {}) {
  if (!l.length) return `<div class="vide">${esc(t('sv.f_vide'))}</div>`;
  return `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('sv.f_nom'))}</th><th>${esc(t('sv.f_date'))}</th><th class="num">${esc(t('sv.f_taille'))}</th><th class="num"></th></tr></thead><tbody>
    ${l.map(f => `<tr><td class="mono">${esc(f.nom)}</td><td>${f.date ? quand(f.date) : '—'}</td><td class="num">${esc(octets(f.taille))}</td><td class="num nowrap">
      ${telecharger ? `<a class="btn btn-sm" href="/api/v1/appbackup/files/${encodeURIComponent(f.nom)}" download="${esc(f.nom)}">${ICA.telecharger}${esc(t('sv.f_telecharger'))}</a>` : ''}
      ${restaurer && f.appli !== false ? `<button type="button" class="btn btn-sm" data-restaurer="${esc(f.nom)}">${esc(t('sv.f_restaurer'))}</button>` : ''}
      ${supprimer ? `<button type="button" class="btn btn-sm btn-danger" data-supprimer="${esc(f.nom)}" title="${esc(t('sv.f_supprimer'))}">${ICA.poubelle}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`;
}
function champsOptions(schema, valeurs) {
  return Object.entries(schema || {}).map(([k, s]) => s.type === 'booleen'
    ? `<label class="case"><input type="checkbox" data-opt="${esc(k)}"${valeurs[k] ? ' checked' : ''}> ${esc(LANGUE === 'en' ? s.en : s.fr)}</label>`
    : `<div class="champ"><label for="svo-${esc(k)}">${esc(LANGUE === 'en' ? s.en : s.fr)}</label><input class="input" id="svo-${esc(k)}" data-opt="${esc(k)}" inputmode="numeric" value="${esc(valeurs[k])}"></div>`).join('');
}
function lireOptions(z, schema) {
  const o = {};
  z.querySelectorAll('[data-opt]').forEach(el => { const s = schema[el.dataset.opt]; o[el.dataset.opt] = s.type === 'booleen' ? el.checked : parseInt(el.value, 10); });
  return o;
}

function ecranSauvegarde(app, ctx) {
  app.innerHTML = `${entetePage(t('adm.sauvegarde'), `<button type="button" class="btn" id="sv-dl">${ICA.telecharger}${esc(t('sv.creer_dl'))}</button><button type="button" class="btn btn-primary" id="sv-run">${ICA.m_sauvegarde}${esc(t('sv.lancer'))}</button>`)}
    <div class="note">${ICA.info}<span>${esc(ts('sv.intro'))}</span></div>
    <div class="grille grille-2">
      <section class="card"><div class="card-head">${ICA.horloge}<span class="card-title">${esc(t('sv.etat'))}</span></div><div class="card-body" id="sv-etat">${htmlChargement()}</div></section>
      <section class="card"><div class="card-head">${ICA.alerte}<span class="card-title">${esc(t('sv.restaurer'))}</span></div><div class="card-body" id="sv-restau"></div></section></div>
    <section class="card"><div class="card-head">${ICA.m_reglages}<span class="card-title">${esc(t('sv.reglages'))}</span></div><div class="card-body" id="sv-cfg">${htmlChargement()}</div></section>
    <section class="card"><div class="card-head">${ICA.serveur}<span class="card-title">${esc(t('sv.fichiers'))}</span><div class="card-actions"><button type="button" class="btn btn-sm" id="sv-lister">${esc(t('sv.lister_dest'))}</button></div></div>
      <div class="card-body flush" id="sv-locaux">${htmlChargement()}</div><div class="card-body flush" id="sv-distants"></div></section>`;
  const restau = panneauRestauration($('#sv-restau'), { id: 'svr', base: '/api/v1/appbackup/restore', reauth: true });
  let p = null, formD = null;
  async function charger() {
    try { p = await api('/api/v1/appbackup', { signal: ctx.signal }); } catch (ex) { if (!estAnnulation(ex) && ctx.actif()) $('#sv-etat').innerHTML = htmlErreur(ex); return; }
    if (!ctx.actif()) return;
    const e = p.etat || {}, d = e.derniere, r = e.derniere_reussite, rs = e.derniere_restauration;
    $('#sv-etat').innerHTML = `<ul class="specs">
      <li><span class="k">${esc(t('sv.derniere_reussite'))}</span><span class="v">${r ? `${quand(r.ts)} · <span class="mono">${esc(r.nom)}</span> · ${esc(octets(r.taille))}` : `<span class="pill pill-warn">${esc(t('sv.aucune'))}</span>`}</span></li>
      <li><span class="k">${esc(t('sv.derniere'))}</span><span class="v">${libelleEtat(d)}${d ? ` ${quand(d.ts)} · ${esc(t(`sv.decl_${d.declencheur || 'manuel'}`))}${d.ok ? '' : `<br><span class="warn-txt">${esc(d.erreur || '')}</span>`}` : ''}</span></li>
      <li><span class="k">${esc(t('sv.planif'))}</span><span class="v">${p.planif.actif ? `${esc(t('sv.planif_tous', { h: p.planif.heure }))} · ${esc(t('sv.prochaine'))} ${quand(p.prochaine)}` : `<span class="pill pill-warn">${esc(t('sv.planif_off'))}</span>`}</span></li>
      <li><span class="k">${esc(t('sv.destination'))}</span><span class="v mono">${esc(p.destination_libelle)}</span></li>
      <li><span class="k">${esc(t('sv.retention'))}</span><span class="v">${esc(t('sv.retention_n', { n: p.retention }))}</span></li>
      <li><span class="k">${esc(t('sv.phrase'))}</span><span class="v">${p.phrase_definie ? `<span class="pill pill-ok">${esc(t('sv.definie'))}</span>` : `<span class="pill pill-warn">${esc(t('sv.non_definie'))}</span>`}</span></li>
      ${rs ? `<li><span class="k">${esc(t('sv.derniere_restau'))}</span><span class="v">${quand(rs.ts)} · <span class="mono">${esc(rs.fichier || '')}</span> · ${esc(rs.acteur || '')}</span></li>` : ''}</ul>`;
    reglages();
    $('#sv-locaux').innerHTML = `<div class="card-sous">${esc(t('sv.f_locaux'))}</div>` + htmlListeKbak(p.locaux, { telecharger: true, supprimer: true });
    releve();
  }
  function reglages() {
    const z = $('#sv-cfg');
    z.innerHTML = `<form class="form-pile" novalidate>
      <div class="grille grille-2"><div class="form-pile">
        <label class="case case-forte"><input type="checkbox" id="sv-actif"${p.planif.actif ? ' checked' : ''}> ${esc(t('sv.planif_case'))}</label>
        <div class="form-2"><div class="champ"><label for="sv-heure">${esc(t('sv.heure'))}</label><input class="input mono" id="sv-heure" type="time" value="${esc(p.planif.heure)}" required></div>
          <div class="champ"><label for="sv-ret">${esc(t('sv.retention'))}</label><input class="input" id="sv-ret" inputmode="numeric" value="${esc(p.retention)}"><span class="aide">${esc(t('sv.retention_aide'))}</span></div></div>
        <div class="champ"><label for="sv-hote">${esc(t('sv.hote'))}</label><input class="input mono" id="sv-hote" value="${esc(p.hote)}" placeholder="${esc(p.hote_effectif)}" maxlength="63"><span class="aide">${esc(t('sv.hote_aide', { h: p.hote_effectif }))}</span></div>
        <div class="champ"><label for="sv-ph">${esc(t('sv.phrase'))}</label><input class="input" id="sv-ph" type="password" autocomplete="new-password" placeholder="${esc(p.phrase_definie ? t('sv.inchange') : '')}"><span class="aide">${esc(t('sv.phrase_aide'))}</span></div>
        <div class="champ"><label for="sv-ph2">${esc(t('wiz.mdp_conf'))}</label><input class="input" id="sv-ph2" type="password" autocomplete="new-password"></div>
        ${champsOptions(p.options_schema, p.options)}
        <details class="avance"><summary>${esc(t('sv.syslog'))}</summary><div class="form-pile">
          <label class="case"><input type="checkbox" id="sv-sl"${p.syslog.actif ? ' checked' : ''}> ${esc(t('sv.syslog_case'))}</label>
          <div class="form-2"><div class="champ"><label for="sv-sls">${esc(t('sv.d_serveur'))}</label><input class="input mono" id="sv-sls" value="${esc(p.syslog.serveur)}"></div>
            <div class="champ"><label for="sv-slp">${esc(t('sv.d_port'))}</label><input class="input" id="sv-slp" inputmode="numeric" value="${esc(p.syslog.port)}"></div></div></div></details>
      </div><div><div class="card-sous">${esc(t('sv.destination'))}</div><div id="sv-dest"></div></div></div>
      <div data-essai></div><div class="form-erreur" role="alert" data-err></div>
      <div class="btn-ligne"><button type="button" class="btn" id="sv-test">${ICA.test}${esc(t('sv.tester'))}</button><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div></form>`;
    formD = formDestination($('#sv-dest', z), p.destination, p.mot_de_passe_defini, 'svd');
    const f = $('form', z), err = $('[data-err]', f), essai = $('[data-essai]', f);
    $('#sv-test', f).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      essai.innerHTML = htmlChargement();
      try { resultatEssai(essai, null, formD, await api('/api/v1/appbackup/destination/test', { method: 'POST', body: formD.lire(), signal: ctx.signal })); }
      catch (ex) { if (!estAnnulation(ex)) resultatEssai(essai, ex, formD); }
    }));
    f.addEventListener('submit', async e => {
      e.preventDefault();
      err.textContent = '';
      const ph = $('#sv-ph', f).value, ph2 = $('#sv-ph2', f).value;
      if (ph && ph.length < 12) { err.textContent = t('sv.err_phrase'); return; }
      if (ph && ph !== ph2) { err.textContent = t('sv.err_phrase_conf'); return; }
      const corps = Object.assign(formD.lire(), {
        planif: { actif: $('#sv-actif', f).checked, heure: $('#sv-heure', f).value }, retention: parseInt($('#sv-ret', f).value, 10),
        hote: $('#sv-hote', f).value.trim(), options: lireOptions(f, p.options_schema),
        syslog: { actif: $('#sv-sl', f).checked, serveur: $('#sv-sls', f).value.trim(), port: parseInt($('#sv-slp', f).value, 10) || 514 } });
      if (ph) Object.assign(corps, { phrase: ph, phrase_confirmation: ph2 });
      await executer($('button[type="submit"]', f), async () => {
        try { await avecPreuve('/api/v1/appbackup', 'PUT', corps, ctx.signal); toast(t('sv.enregistre')); charger(); }
        catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
      });
    });
  }
  async function choisir(nom, source) {
    const z = $('#sv-restau');
    z.scrollIntoView({ behavior: 'smooth', block: 'start' });
    try { restau.montrer(await api('/api/v1/appbackup/restore/fetch', { method: 'POST', body: { nom, source }, signal: ctx.signal })); }
    catch (ex) { if (!estAnnulation(ex)) restau.erreur(ex); }
  }
  $('#sv-locaux').addEventListener('click', async e => {
    const r = e.target.closest('[data-restaurer]'), s = e.target.closest('[data-supprimer]');
    if (r) choisir(r.dataset.restaurer, 'local');
    if (s) {
      if (!await confirmer(t('sv.f_supprimer'), s.dataset.supprimer, t('sv.f_supprimer'))) return;
      try { await api(`/api/v1/appbackup/files/${encodeURIComponent(s.dataset.supprimer)}`, { method: 'DELETE', signal: ctx.signal }); charger(); }
      catch (ex) { if (!estAnnulation(ex)) toast(texteRefus(ex), true); }
    }
  });
  $('#sv-distants').addEventListener('click', e => { const r = e.target.closest('[data-restaurer]'); if (r) choisir(r.dataset.restaurer, 'destination'); });
  $('#sv-lister').addEventListener('click', ev => executer(ev.currentTarget, async () => {
    const z = $('#sv-distants');
    z.innerHTML = htmlChargement();
    try { const l = await api('/api/v1/appbackup/destination/files', { method: 'POST', body: {}, signal: ctx.signal }); z.innerHTML = `<div class="card-sous">${esc(t('sv.f_distants', { d: p ? p.destination_libelle : '' }))}</div>` + htmlListeKbak(l); }
    catch (ex) { if (!estAnnulation(ex)) z.innerHTML = htmlErreur(ex); }
  }));
  $('#sv-run').addEventListener('click', ev => executer(ev.currentTarget, async () => {
    toast(t('sv.en_cours'));
    try {
      const r = await api('/api/v1/appbackup/run', { method: 'POST', body: {}, signal: ctx.signal });
      if (r.ok) toast(t('sv.run_ok', { n: r.nom, o: octets(r.taille) })); else toast(t('sv.run_ko', { e: r.erreur }), true);
      charger();
    } catch (ex) { if (!estAnnulation(ex)) toast(texteRefus(ex), true); }
  }));
  $('#sv-dl').addEventListener('click', ev => executer(ev.currentTarget, async () => {
    let phrase = null;
    if (!p || !p.phrase_definie) {
      phrase = await new Promise(res => {
        let v = null;
        const dl = dialogue({ titre: t('sv.creer_dl'), surFermer: () => res(v) });
        dl.el.innerHTML = `<form class="form-pile" novalidate><p class="dlg-texte">${esc(t('sv.dl_phrase'))}</p><div class="champ"><label for="sv-dp">${esc(t('sv.phrase'))}</label><input class="input" id="sv-dp" type="password" autocomplete="new-password" minlength="12" required></div>
          <div class="btn-ligne"><button type="submit" class="btn btn-primary">${esc(t('commun.confirmer'))}</button></div></form>`;
        $('form', dl.el).addEventListener('submit', e => { e.preventDefault(); const x = $('#sv-dp', dl.el).value; if (x.length >= 12) { v = x; dl.fermer(); } });
        focusDiffere($('#sv-dp', dl.el), dl.el);
      });
      if (!phrase) return;
    }
    try {
      const r = await avecPreuve('/api/v1/appbackup/create', 'POST', phrase ? { passphrase: phrase } : {}, ctx.signal);
      const a = document.createElement('a');
      a.href = `/api/v1/appbackup/files/${encodeURIComponent(r.nom)}`; a.download = r.nom;
      document.body.appendChild(a); a.click(); a.remove();
      charger();
    } catch (ex) { if (!estAnnulation(ex)) toast(texteRefus(ex), true); }
  }));
  charger();
}
