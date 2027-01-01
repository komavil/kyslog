// SPDX-License-Identifier: AGPL-3.0-or-later
/* ==========================================================================
   Socle — coquille d'une appli : barre du haut (nom, menu d'aide, bouton Setup, utilisateur), menu de gauche, routage par
   ancre, écran plein (connexion, assistant de premier démarrage), session perdue, menu sur téléphone. L'appli ne garde
   que ses écrans. Chargée après socle/langue.js, noyau.js, i18n.js, aide.js, setup.js et socle.js.

   coquille({
     nom: 'kbmc', logo: '/logo.svg', sousTitre: 'cle.i18n',
     menu: [{ titre: 'cle', couleur: 'ico-cyan', entrees: [{ route: '', cle: 'nav.x', ico: '<svg…>', role: 'reader' }] }],
     adminEnPlus: [{ route: 'logs', cle: '…', ico: '<svg…>', role: 'admin', avant: 'audit' }],   // dans « Administration »
     ecrans: { '': { fn: (conteneur, ctx) => …, titre: 'cle', role: 'reader', nav: 'route active' }, … },
     entree: moi => …, sortie: () => …, sansReglages: true,
   })
   ctx = { params, segments, signal, actif(), surNettoyage(fn), intervalle(fn, ms) } : le même que celui des écrans du socle.
   L'adresse « #/bmc/3?onglet=x » donne la route « bmc », segments ['3'], params onglet=x. Un écran de l'appli remplace celui
   du socle de même route ; une page que le serveur n'offre pas (Appli.pages) n'apparaît que si l'appli la donne.
   ========================================================================== */
'use strict';

const COQ = { opts: null, vue: null, seq: 0, lancee: false, expiree: false, ancre: '', compteurs: {} };
const COQ_ICO = {
  menu: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6.5h16M4 12h16M4 17.5h16"/></svg>',
  bas: '<svg class="ico chevron" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9.5l6 6 6-6"/></svg>',
};
const coqAccueil = () => (window.SOCLE && SOCLE.accueil) || '#/';

function coqLire() {
  const [chemin, qs] = (location.hash || '#/').replace(/^#\/?/, '').split('?');
  const seg = chemin.split('/').filter(Boolean).map(x => { try { return decodeURIComponent(x); } catch (e) { return x; } });
  return { nom: seg[0] || '', segments: seg.slice(1), params: new URLSearchParams(qs || '') };
}
function coqRemplacer(a) { history.replaceState(null, '', location.pathname + a); }
function coqEcran(nom) {
  const e = COQ.opts.ecrans;
  if (Object.prototype.hasOwnProperty.call(e, nom)) return e[nom];
  return Object.prototype.hasOwnProperty.call(SOCLE_ECRANS, nom) && pageOfferte(nom) ? SOCLE_ECRANS[nom] : null;
}
function coqDetruire() {
  COQ.seq++;
  const v = COQ.vue;
  COQ.vue = null;
  if (v) v();
}
function coqMarquer(nom) {
  $$('.sidenav .nav-item').forEach(a => {
    const on = a.dataset.route === nom;
    a.classList.toggle('active', on);
    if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
}
function router() {
  if (document.body.classList.contains('mode-plein')) return;
  const { nom, segments, params } = coqLire();
  const e = coqEcran(nom);
  if (!e || !aLeRole(e.role || 'reader')) {
    const a = coqAccueil();
    if (location.hash !== a && coqEcran(a.replace(/^#\/?/, '').split(/[/?]/)[0])) { coqRemplacer(a); router(); }
    return;
  }
  coqDetruire();
  coqFermerNav();
  $$('.voile-detail, .detail').forEach(x => x.remove());
  coqMarquer(e.nav !== undefined ? e.nav : nom);
  const page = document.createElement('div');
  page.className = Object.prototype.hasOwnProperty.call(COQ.opts.ecrans, nom) ? 'page' : 'page socle-page';
  const ctrl = new AbortController(), nettoyages = [];
  let actif = true;
  COQ.vue = () => { actif = false; ctrl.abort(); nettoyages.forEach(fn => { try { fn(); } catch (x) { console.error(x); } }); };
  $('#main').replaceChildren(page);
  document.title = `${t(e.titre)} — ${COQ.opts.nom}`;
  const ctx = {
    params, segments, signal: ctrl.signal, actif: () => actif, surNettoyage: fn => nettoyages.push(fn),
    intervalle: (fn, ms) => { const id = setInterval(() => { if (actif && !document.hidden) fn(); }, ms); nettoyages.push(() => clearInterval(id)); },
  };
  const echec = ex => { if (actif && !estAnnulation(ex) && ex.status !== 401) page.innerHTML = htmlErreur(ex); };
  try { Promise.resolve(e.fn(page, ctx)).catch(echec); } catch (ex) { echec(ex); }
  window.scrollTo(0, 0);
}
/* même écran, relu (après un enregistrement qui change tout) */
function rafraichirEcran() { router(); }

/* compteur à droite d'une entrée du menu : compteurNav('bmcs', 4) ; ton : 'ko' (rouge) | 'att' (à faire) */
function compteurNav(route, n, ton = '') {
  COQ.compteurs[route] = [n, ton];
  const z = $(`.sidenav .nav-item[data-route="${route}"] .nav-count`);
  if (!z) return;
  z.textContent = n ? nf(n) : '';
  z.className = `nav-count${ton && n ? ` nav-count-${ton}` : ''}`;
}
function coqEntrees(l, couleur) {
  return l.filter(m => aLeRole(m.role || 'reader')).map(m => `<a class="nav-item" href="#/${esc(m.route)}" data-route="${esc(m.route)}">${m.ico.replace('class="ico"', `class="ico ${couleur}"`)}<span>${esc(t(m.cle))}</span><span class="nav-count"></span></a>`).join('');
}
function coqMenu() {
  const o = COQ.opts;
  $('#nav-menu').innerHTML = (o.menu || []).map(g => {
    const e = coqEntrees(g.entrees, g.couleur || 'ico-cyan');
    return e ? `<div class="nav-group">${g.titre ? `<div class="nav-group-title">${esc(t(g.titre))}</div>` : ''}${e}</div>` : '';
  }).join('');
  const zone = $('#nav-admin');
  zone.innerHTML = socleNavAdmin({ sansReglages: o.sansReglages !== false });
  for (const m of o.adminEnPlus || []) {
    const html = coqEntrees([m], 'ico-violet');
    if (!html) continue;
    const repere = m.avant && $(`.nav-item[data-route="${m.avant}"]`, zone);
    if (repere) repere.insertAdjacentHTML('beforebegin', html); else zone.insertAdjacentHTML('beforeend', html);
  }
  Object.entries(COQ.compteurs).forEach(([r, v]) => compteurNav(r, ...v));
}
function coqUtilisateur(moi) {
  MOI = moi;
  const nom = (moi && moi.utilisateur) || '?';
  $('#tb-nom').textContent = nom;
  $('#tb-role').textContent = moi ? libRole(moi.role) : '';
  $('#tb-avatar').textContent = nom.replace(/^.*\\/, '').replace(/@.*/, '').slice(0, 1).toUpperCase() || '?';
  $('#tb-user').title = t('tb.connecte', { u: nom });
  coqMenu();
  remplirMenuUtilisateur($('#menu-user'), moi);
}
function coqBasculerMenu(ouvrir) {
  const menu = $('#menu-user'), ouvert = ouvrir === undefined ? menu.hidden : ouvrir;
  menu.hidden = !ouvert;
  $('#tb-user').setAttribute('aria-expanded', String(ouvert));
  if (ouvert) { const p = $('[role="menuitem"]', menu); if (p) p.focus(); }
}
function coqFermerNav() {
  document.body.classList.remove('nav-open');
  $('#nav-scrim').hidden = true;
  $('#nav-toggle').setAttribute('aria-expanded', 'false');
}

function coqEntrer(moi, ancre) {
  if (!moi) { afficherAcces(false, true); return; }
  COQ.expiree = false;
  coqUtilisateur(moi);
  $('#plein').replaceChildren();
  $('#plein').hidden = true;
  document.body.classList.remove('mode-plein');
  if (ancre && ancre !== '#' && ancre !== '#/' && location.hash !== ancre) coqRemplacer(ancre);
  if (!COQ.lancee) {
    COQ.lancee = true;
    window.addEventListener('hashchange', () => { coqBasculerMenu(false); router(); });
    setInterval(() => { if (!COQ.expiree && aLeRole('admin')) coqMaj(); }, 3600000);
  }
  if (aLeRole('admin')) coqMaj();
  if (COQ.opts.entree) COQ.opts.entree(moi);
  router();
}
/* bouton Setup et pastille « mise à jour disponible » ; page Mises à jour propre à l'appli : pas d'appel au socle */
function coqMaj() { if (pageOfferte('updates')) chargerMaj(); else { chargerSetup(); suivreCoupure(); } }
window.sessionPerdue = () => {
  if (COQ.expiree || document.body.classList.contains('mode-plein')) return;
  COQ.expiree = true;
  COQ.ancre = location.hash;
  coqDetruire();
  $('#main').replaceChildren();                 /* rien de la page ne reste lisible derrière l'écran de connexion */
  if (COQ.opts.sortie) COQ.opts.sortie();
  coqBasculerMenu(false);
  $$('.voile-dlg, .dlg').forEach(x => x.remove());
  afficherAcces(true);
};
async function afficherAcces(expiree = false, forcerConnexion = false) {
  document.body.classList.add('mode-plein');
  const plein = $('#plein');
  plein.hidden = false;
  let etat, statut = null;
  try {
    etat = await api('/api/v1/auth/methods', { publique: true });
    METHODES = etat;
    PAGES_OFFERTES = Array.isArray(etat.pages) ? etat.pages : null;
    if (etat.needs_enrollment && !etat.connecte && !forcerConnexion) statut = await api('/api/v1/setup/status', { publique: true });
  } catch (e) {
    plein.innerHTML = `<div class="plein-erreur">${htmlErreur(e)}<button type="button" class="btn btn-primary" id="plein-re">${esc(t('commun.reessayer'))}</button></div>`;
    $('#plein-re').addEventListener('click', () => afficherAcces(expiree));
    return;
  }
  const ancre = COQ.ancre || location.hash;
  COQ.ancre = '';
  $('#nav-foot').textContent = etat.version ? t('nav.version', { v: etat.version }) : '';
  if (etat.connecte) { coqEntrer(etat.connecte, ancre); return; }
  document.title = `${t(statut ? 'wiz.titre_page' : 'cnx.titre')} — ${COQ.opts.nom}`;
  if (statut) ecranAssistant(plein, statut, { methodes: etat, surFin: (moi, vers) => coqEntrer(moi, vers || ancre) });
  else ecranConnexion(plein, etat, { ancre, expiree, surConnecte: moi => coqEntrer(moi, ancre) });
}

function coquille(opts) {
  COQ.opts = Object.assign({ ecrans: {}, menu: [] }, opts);
  if (window.SOCLE) SOCLE.ecrans = Object.assign({}, COQ.opts.ecrans, SOCLE.ecrans);        // mêmes pages dans l'assistant Setup
  document.body.classList.add('mode-plein');
  const gabarit = document.createElement('div');
  gabarit.innerHTML = `<header class="topbar" id="topbar">
      <button class="nav-toggle" id="nav-toggle" type="button" title="${esc(t('tb.menu'))}" aria-label="${esc(t('tb.menu'))}" aria-controls="sidenav" aria-expanded="false">${COQ_ICO.menu}</button>
      <a class="brand" href="${esc(coqAccueil())}" id="tb-brand">${opts.logo ? `<img class="logo-img" src="${esc(opts.logo)}" alt="" width="28" height="28">` : ''}<span class="product">${esc(opts.nom)}</span></a>
      ${opts.sousTitre ? `<span class="host-chip"><span>${esc(t(opts.sousTitre))}</span></span>` : ''}
      <span class="topbar-spacer"></span>
      <div class="tb-app" id="tb-app"></div>
      <div class="tb-user-zone"><button type="button" class="tb-user" id="tb-user" aria-haspopup="menu" aria-expanded="false" aria-controls="menu-user">
        <span class="avatar" id="tb-avatar">?</span><span class="tb-ident"><span id="tb-nom"></span><span class="tb-role" id="tb-role"></span></span>${COQ_ICO.bas}</button>
        <div class="menu-user" id="menu-user" role="menu" hidden></div></div>
    </header>
    <div class="shell" id="shell">
      <nav class="sidenav" id="sidenav" aria-label="${esc(t('nav.aria'))}"><div id="nav-menu"></div><div class="nav-group" id="nav-admin"></div>
        <button type="button" class="nav-maj" id="nav-maj" hidden><span class="pastille-maj"></span><span id="nav-maj-txt"></span></button><div class="nav-foot" id="nav-foot"></div></nav>
      <main class="main" id="main"></main>
    </div>
    <div id="plein" class="plein">${htmlChargement()}</div>
    <div class="nav-scrim" id="nav-scrim" hidden></div>
    <div class="toasts" id="toasts" aria-live="polite"></div>`;
  document.body.prepend(...gabarit.childNodes);
  $('#nav-toggle').addEventListener('click', () => {
    const on = !document.body.classList.contains('nav-open');
    document.body.classList.toggle('nav-open', on);
    $('#nav-scrim').hidden = !on;
    $('#nav-toggle').setAttribute('aria-expanded', String(on));
  });
  $('#nav-scrim').addEventListener('click', coqFermerNav);
  $('#sidenav').addEventListener('click', e => { if (e.target.closest('a.nav-item')) coqFermerNav(); });
  $('#nav-maj').addEventListener('click', () => { location.hash = '#/updates'; });
  $('#tb-user').addEventListener('click', e => { e.stopPropagation(); coqBasculerMenu(); });
  $('#menu-user').addEventListener('click', e => {
    e.stopPropagation();
    const b = e.target.closest('[data-act]');
    if (!b) return;
    coqBasculerMenu(false);
    if (b.dataset.act === 'deconnexion') deconnecterSocle();
    else if (b.dataset.act === 'compte') ouvrirMonCompte();
    else if (b.dataset.act === 'apropos') { if (coqEcran('about')) location.hash = '#/about'; else ouvrirAPropos(); }
  });
  document.addEventListener('click', () => { if (!$('#menu-user').hidden) coqBasculerMenu(false); });
  document.addEventListener('keydown', e => {
    if (e.key !== 'Escape') return;
    if (!$('#menu-user').hidden) { coqBasculerMenu(false); $('#tb-user').focus(); } else if (document.body.classList.contains('nav-open')) { coqFermerNav(); $('#nav-toggle').focus(); }
  });
  const meta = () => { const m = document.querySelector('meta[name="color-scheme"]'); if (m) m.setAttribute('content', kyTheme.actuel() === 'clair' ? 'light' : 'dark'); };
  kyTheme.surChangement(meta);
  meta();
  const erreur = new URLSearchParams(location.search).get('erreur');
  if (erreur !== null) { ERREUR_RETOUR = erreur; history.replaceState(null, '', location.pathname + location.hash); }
  afficherAcces();
}

/* page Ports de l'appli (ports-data.js + socle ports-view.js), redessinée quand le thème change ; ports : les données,
   ou window.PORTS_DATA */
function ecranPortsSocle(page, ctx, ports) {
  const donnees = ports || window.PORTS_DATA;
  page.innerHTML = `${entetePage(t('adm.ports'))}<div class="card ports-vue"></div>`;
  const zone = $('.ports-vue', page);
  const theme = () => (kyTheme.actuel() === 'clair' ? 'light' : 'dark');
  let courant = theme();
  const rendre = () => window.PortsView.render(zone, donnees, LANGUE, courant);
  const obs = new MutationObserver(() => { if (theme() !== courant) { courant = theme(); rendre(); } });
  obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  ctx.surNettoyage(() => obs.disconnect());
  rendre();
}
