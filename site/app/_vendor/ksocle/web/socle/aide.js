/* SPDX-License-Identifier: AGPL-3.0-or-later
   Socle — menu d'aide de la barre du haut, ouvert depuis le logo et le nom de l'appli (suivis d'un chevron).
   Entrées, dans cet ordre : Site web de l'appli, Prérequis, Documentation, Base de connaissances ; chacune s'ouvre dans
   un nouvel onglet. Adresses données par l'appli (clé « aide » de GET /api/v1/auth/methods et /api/v1/about de
   ksocle.admin, ou ksocle.aide côté serveur), sinon adresses par défaut construites ici avec les mêmes règles.

   Motif ARIA « bouton de menu » (menu de liens) : bouton aria-haspopup="menu" aria-expanded aria-controls, liste
   role="menu" de liens role="menuitem" (tabindex roulant). Ouverture :
     - souris : survol (petit délai d'intention), fermeture en quittant la zone après un délai anti-tremblement ;
       un clic ouvre / referme ;
     - tactile ou stylet (pas de survol) : un toucher ouvre, un autre referme ;
     - clavier : Entrée, Espace ou flèche bas ouvrent sur la première entrée, flèche haut sur la dernière ; flèches
       haut / bas, Début / Fin, première lettre entre les entrées ; Échap ferme et rend le focus au bouton ; Tab sort
       et ferme ;
     - clic ou toucher en dehors : ferme.
   Autonome (aucune dépendance au noyau de l'appli ni à socle.js), styles dans aide.css (variables de charte.css).

     const m = KAide.monter(document.querySelector('.topbar .brand'), { appli: 'monappli', langue: 'fr', liens });
     m.maj(liens);           // nouvelles adresses (réponse du serveur) ; aucune entrée = lien d'origine rétabli
     m.detruire();           // lien d'origine rétabli, écouteurs retirés
   `liens` : { site, prerequis, documentation, kb } (adresse https, gabarit {langue} / {appli}, { fr, en } ou null
   pour masquer), ou la forme du serveur { fr: {…}, en: {…} }. Option `defauts: false` : seulement les entrées
   données (forme du serveur, où une entrée absente est masquée). Sans socle.js : <a class="brand" data-ks-aide="monappli">
   (et data-ks-aide-base="https://…" au besoin) est monté seul au chargement de la page. */
'use strict';
(function (racine) {
  const ENTREES = ['site', 'prerequis', 'documentation', 'kb'];
  const BASE_DEFAUT = 'https://github.com/komavil';
  /* sans base réglée : dépôt public de l'appli ; avec une base : une page par langue et par appli (CHEMINS) */
  const CHEMINS_DEPOT = {
    site: { fr: '/{appli}', en: '/{appli}' },
    prerequis: { fr: '/{appli}/blob/main/README.fr.md#installation', en: '/{appli}/blob/main/README.md#installation' },
    documentation: { fr: '/{appli}/blob/main/README.fr.md', en: '/{appli}/blob/main/README.md' },
    kb: { fr: '/{appli}/issues', en: '/{appli}/issues' },
  };
  const CHEMINS = {
    site: { fr: '/fr/{appli}/', en: '/en/{appli}/' },
    prerequis: { fr: '/fr/{appli}/prerequis/', en: '/en/{appli}/requirements/' },
    documentation: { fr: '/fr/manuels/{appli}/', en: '/en/manuals/{appli}/' },
    kb: { fr: '/fr/{appli}/kb/', en: '/en/{appli}/kb/' },
  };
  const TXT = {
    fr: {
      site: 'Site web de {nom}',
      prerequis: 'Prérequis',
      documentation: 'Documentation',
      kb: 'Base de connaissances',
      nouvel_onglet: '(s\'ouvre dans un nouvel onglet)',
      bouton: 'Aide et ressources',
      menu: 'Aide et ressources de {nom}',
    },
    en: {
      site: '{nom} website',
      prerequis: 'Requirements',
      documentation: 'Documentation',
      kb: 'Knowledge base',
      nouvel_onglet: '(opens in a new tab)',
      bouton: 'Help and resources',
      menu: '{nom} help and resources',
    },
  };
  const svg = d => `<svg class="ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false">${d}</svg>`;
  const ICONES = {
    site: svg('<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>'),
    prerequis: svg('<path d="M10 6.5h10M10 12h10M10 17.5h10"/><path d="M3.5 6.5l1.5 1.5 2.5-2.5M3.5 12l1.5 1.5 2.5-2.5M3.5 17.5l1.5 1.5 2.5-2.5"/>'),
    documentation: svg('<path d="M12 6.5C10.5 5 8.3 4.5 4 4.5v13c4.3 0 6.5.5 8 2 1.5-1.5 3.7-2 8-2v-13c-4.3 0-6.5.5-8 2z"/><path d="M12 6.5v13"/>'),
    kb: svg('<path d="M9.5 18h5M10.5 21h3"/><path d="M12 3a6 6 0 0 0-3.6 10.8c.7.5 1.1 1.3 1.1 2.2v2h5v-2c0-.9.4-1.7 1.1-2.2A6 6 0 0 0 12 3z"/>'),
    externe: svg('<path d="M14 4h6v6M20 4l-8.5 8.5"/><path d="M18 14v4.5a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 4 18.5v-11A1.5 1.5 0 0 1 5.5 6H10"/>'),
    chevron: svg('<path d="M6.5 9.5l5.5 5.5 5.5-5.5"/>'),
  };
  const DELAI_OUVERTURE = 120;    /* ms : survol qui ne fait que passer = pas d'ouverture */
  const DELAI_FERMETURE = 350;    /* ms : sortie brève de la zone (tremblement, passage vers le menu) = pas de fermeture */

  const esc = s => String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  function langueDe(o) {
    const l = (o && o.langue) || (typeof document !== 'undefined' && document.documentElement.lang) || 'en';
    return String(l).slice(0, 2).toLowerCase() === 'fr' ? 'fr' : 'en';
  }
  function texte(cle, lg, p) {
    const s = TXT[lg === 'fr' ? 'fr' : 'en'][cle] || TXT.en[cle] || cle;
    return s.replace(/\{(\w+)\}/g, (m, k) => (p && p[k] !== undefined ? String(p[k]) : m));
  }

  /* mêmes règles que ksocle.aide.valider_url : https absolu, nom d'hôte, ni identifiants, ni espace ni guillemet */
  function urlSure(u) {
    if (typeof u !== 'string' || !u || u.length > 2048 || /[\s\x00-\x1f\x7f\\<>"'`]/.test(u)) return null;
    if (!/^https:\/\/[^/?#@\s]+/i.test(u)) return null;     /* autorité non vide, sans identifiants */
    try {
      const p = new URL(u);
      if (p.protocol !== 'https:' || !p.hostname || p.username || p.password) return null;
    } catch (e) { return null; }
    return u;
  }
  const nomSur = a => (typeof a === 'string' && /^[a-z][a-z0-9-]{0,31}$/.test(a) ? a : null);
  /* gabarit {langue} / {appli} ; tout autre gabarit = refusé */
  function resoudre(v, appli, lg) {
    if (v && typeof v === 'object') v = v[lg];
    if (typeof v !== 'string') return null;
    let ok = true;
    const r = v.trim().replace(/\{([^{}]*)\}/g, (m, k) => {
      if (k === 'langue') return lg;
      if (k === 'appli') return appli;
      ok = false; return m;
    });
    return ok ? urlSure(r) : null;
  }
  function liensDefaut(appli, langue, base) {
    const a = nomSur(appli), lg = langueDe({ langue });
    if (!a) return {};
    const b = (urlSure(base || '') || BASE_DEFAUT).replace(/\/+$/, '');
    const chemins = b === BASE_DEFAUT ? CHEMINS_DEPOT : CHEMINS;
    const r = {};
    ENTREES.forEach(e => { r[e] = b + chemins[e][lg].replace('{appli}', a); });
    return r;
  }
  /* liens d'une langue : forme du serveur { fr: {…}, en: {…} } ou forme plate ; défauts complétés sauf defauts: false.
     Rend une liste ordonnée [{ id, url }] (adresses sûres seulement). */
  function normaliser(liens, o) {
    const lg = langueDe(o), appli = nomSur(o && o.appli) || '';
    let l = liens;
    if (l && typeof l === 'object' && (l.fr || l.en) && ENTREES.every(e => !(e in l))) l = l[lg] || {};
    const depart = o && o.defauts === false ? {} : liensDefaut(appli, lg, o && o.base);
    const tout = Object.assign({}, depart, l && typeof l === 'object' ? l : {});
    return ENTREES.map(id => ({ id, url: tout[id] === null || tout[id] === false || tout[id] === '' ? null : resoudre(tout[id], appli, lg) }))
      .filter(x => x.url);
  }
  /* rendu des entrées (pur, testé sous node) */
  function htmlEntrees(liste, lg, nom) {
    return liste.map(x => `<li role="none"><a class="ks-aide-item" role="menuitem" tabindex="-1" href="${esc(x.url)}" target="_blank" rel="noopener noreferrer" data-aide="${esc(x.id)}">`
      + `${ICONES[x.id]}<span class="ks-aide-lib">${esc(texte(x.id, lg, { nom }))}</span>`
      + `<span class="ks-aide-ext">${ICONES.externe}<span class="ks-aide-sr">${esc(texte('nouvel_onglet', lg))}</span></span></a></li>`).join('');
  }

  let compteur = 0;
  const SANS_SURVOL = () => !!(racine.matchMedia && racine.matchMedia('(hover: none), (pointer: coarse)').matches);

  function monter(brand, o = {}) {
    if (!brand) return null;
    if (brand._ksAide) { if (o.liens !== undefined) brand._ksAide.maj(o.liens); return brand._ksAide; }
    const lg = langueDe(o);
    const appli = nomSur(o.appli) || nomSur(document.documentElement.dataset.appli) || '';
    const nom = o.nom || (brand.querySelector('.product') ? brand.querySelector('.product').textContent.trim() : '') || appli;
    const n = ++compteur;
    const idBtn = `ks-aide-btn-${n}`, idMenu = `ks-aide-menu-${n}`;
    const origine = brand;

    const zone = document.createElement('div');
    zone.className = 'ks-aide';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `${origine.className} ks-aide-btn`.trim();
    btn.id = idBtn;
    btn.setAttribute('aria-haspopup', 'menu');
    btn.setAttribute('aria-expanded', 'false');
    btn.setAttribute('aria-controls', idMenu);
    btn.innerHTML = origine.innerHTML + ` <span class="ks-aide-sr">${esc(texte('bouton', lg))}</span><span class="ks-aide-chevron">${ICONES.chevron}</span>`;
    const menu = document.createElement('ul');
    menu.className = 'ks-aide-menu';
    menu.id = idMenu;
    menu.setAttribute('role', 'menu');
    menu.setAttribute('aria-label', texte('menu', lg, { nom }));
    menu.hidden = true;
    zone.append(btn, menu);

    let opts = Object.assign({}, o, { appli, langue: lg });
    let ouvert = false, mode = null, minuteur = null, dernierPointeur = 'mouse', monte = false, tape = '', tapeMinuteur = null;
    const items = () => Array.from(menu.querySelectorAll('[role="menuitem"]'));
    const annuler = () => { if (minuteur) { clearTimeout(minuteur); minuteur = null; } };

    function focaliser(i) {
      const l = items();
      if (!l.length) return;
      const k = (i + l.length) % l.length;
      l.forEach((a, j) => a.setAttribute('tabindex', j === k ? '0' : '-1'));
      l[k].focus();
    }
    function ouvrir(par, focus) {
      annuler();
      if (!items().length) return;
      if (!ouvert) {
        ouvert = true;
        menu.hidden = false;
        btn.setAttribute('aria-expanded', 'true');
        zone.classList.add('ouvert');
        document.addEventListener('pointerdown', dehors, true);
        document.addEventListener('focusin', dehors, true);
      }
      mode = par;
      if (focus === 'premier') focaliser(0);
      else if (focus === 'dernier') focaliser(-1);
    }
    function fermer(rendreFocus) {
      annuler();
      if (!ouvert) return;
      ouvert = false; mode = null;
      menu.hidden = true;
      btn.setAttribute('aria-expanded', 'false');
      zone.classList.remove('ouvert');
      document.removeEventListener('pointerdown', dehors, true);
      document.removeEventListener('focusin', dehors, true);
      if (rendreFocus) btn.focus();
    }
    function dehors(ev) { if (!zone.contains(ev.target)) fermer(false); }

    /* souris : survol */
    function entree(ev) {
      if (ev.pointerType !== 'mouse' || SANS_SURVOL()) return;
      annuler();
      if (!ouvert) minuteur = setTimeout(() => ouvrir('survol'), DELAI_OUVERTURE);
    }
    function sortie(ev) {
      if (ev.pointerType !== 'mouse') return;
      annuler();
      if (!ouvert) return;
      if (mode === 'clavier' && zone.contains(document.activeElement) && document.activeElement !== btn) return;
      minuteur = setTimeout(() => fermer(false), DELAI_FERMETURE);
    }
    function pointeur(ev) { dernierPointeur = ev.pointerType || 'mouse'; }
    function clic(ev) {
      if (ev.detail === 0) return;                         /* Entrée / Espace : traités par le clavier */
      if (dernierPointeur !== 'mouse') { if (ouvert) fermer(false); else ouvrir('toucher'); return; }
      if (ouvert && mode === 'survol') { mode = 'clic'; return; }   /* ouvert par le survol : le clic le garde ouvert */
      if (ouvert) fermer(false); else ouvrir('clic');
    }
    function toucheBouton(ev) {
      const k = ev.key;
      if (k === 'Enter' || k === ' ' || k === 'Spacebar' || k === 'ArrowDown') { ev.preventDefault(); ouvrir('clavier', 'premier'); }
      else if (k === 'ArrowUp') { ev.preventDefault(); ouvrir('clavier', 'dernier'); }
      else if (k === 'Escape' && ouvert) { ev.preventDefault(); fermer(true); }
    }
    function toucheMenu(ev) {
      const l = items(), i = l.indexOf(document.activeElement), k = ev.key;
      if (k === 'ArrowDown') { ev.preventDefault(); focaliser(i + 1); }
      else if (k === 'ArrowUp') { ev.preventDefault(); focaliser(i - 1); }
      else if (k === 'Home' || k === 'PageUp') { ev.preventDefault(); focaliser(0); }
      else if (k === 'End' || k === 'PageDown') { ev.preventDefault(); focaliser(-1); }
      else if (k === 'Escape') { ev.preventDefault(); ev.stopPropagation(); fermer(true); }
      else if (k === 'Tab') {                              /* le focus sort par l'ordre normal, puis le menu se ferme */
        setTimeout(() => { if (!menu.contains(document.activeElement)) fermer(false); }, 0);
      }
      else if (k === ' ' || k === 'Spacebar') { ev.preventDefault(); if (i >= 0) l[i].click(); }
      else if (k.length === 1 && /\S/.test(k) && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
        /* première(s) lettre(s) : entrée suivante qui commence ainsi */
        clearTimeout(tapeMinuteur);
        tape += k.toLowerCase();
        tapeMinuteur = setTimeout(() => { tape = ''; }, 600);
        const libs = l.map(a => a.querySelector('.ks-aide-lib').textContent.toLowerCase());
        for (let d = 1; d <= l.length; d++) {
          const j = (Math.max(i, 0) + (tape.length > 1 ? d - 1 : d)) % l.length;
          if (libs[j].startsWith(tape)) { focaliser(j); break; }
        }
      }
    }
    function choix(ev) {
      if (ev.target.closest('[role="menuitem"]')) setTimeout(() => fermer(false), 0);   /* lien suivi, menu refermé */
    }

    function poser() {
      if (!monte && origine.parentNode) { origine.parentNode.replaceChild(zone, origine); monte = true; }
    }
    function retirer() {
      if (monte && zone.parentNode) { fermer(false); zone.parentNode.replaceChild(origine, zone); monte = false; }
    }
    function maj(liens) {
      if (liens !== undefined) opts.liens = liens;
      const liste = normaliser(opts.liens, opts);
      const focusDedans = ouvert && menu.contains(document.activeElement);
      menu.innerHTML = htmlEntrees(liste, lg, nom);
      if (!liste.length) { retirer(); return []; }        /* aucune entrée : le lien d'origine revient */
      poser();
      if (focusDedans) focaliser(0);
      return liste.map(x => x.id);
    }

    zone.addEventListener('pointerenter', entree);
    zone.addEventListener('pointerleave', sortie);
    btn.addEventListener('pointerdown', pointeur);
    btn.addEventListener('click', clic);
    btn.addEventListener('keydown', toucheBouton);
    menu.addEventListener('keydown', toucheMenu);
    menu.addEventListener('click', choix);

    const instance = {
      el: zone, bouton: btn, menu,
      maj: l => maj(l),
      ouvrir: () => ouvrir('clic'),
      fermer: () => fermer(false),
      estOuvert: () => ouvert,
      detruire() {
        retirer();
        annuler();
        zone.removeEventListener('pointerenter', entree);
        zone.removeEventListener('pointerleave', sortie);
        btn.removeEventListener('pointerdown', pointeur);
        btn.removeEventListener('click', clic);
        btn.removeEventListener('keydown', toucheBouton);
        menu.removeEventListener('keydown', toucheMenu);
        menu.removeEventListener('click', choix);
        delete origine._ksAide; delete zone._ksAide;
      },
    };
    origine._ksAide = instance;
    zone._ksAide = instance;
    maj(o.liens);
    return instance;
  }
  /* instance déjà montée dans une barre du haut (lien d'origine remplacé ou pas encore) */
  function instance(el) {
    if (!el) return null;
    const z = el.closest ? (el.closest('.ks-aide') || el) : el;
    return z._ksAide || (z.querySelector && z.querySelector('.ks-aide') && z.querySelector('.ks-aide')._ksAide) || null;
  }
  /* montage déclaratif, sans socle.js : <a class="brand" data-ks-aide="<appli>" data-ks-aide-base="https://…"> */
  function auto() {
    document.querySelectorAll('[data-ks-aide]').forEach(b => {
      if (!b._ksAide) monter(b, { appli: b.dataset.ksAide, base: b.dataset.ksAideBase || undefined });
    });
  }

  const KAide = { ENTREES, BASE_DEFAUT, CHEMINS_DEPOT, CHEMINS, TXT, ICONES, DELAI_OUVERTURE, DELAI_FERMETURE, texte, langueDe, urlSure, resoudre, liensDefaut, normaliser, htmlEntrees, monter, instance, auto };
  racine.KAide = KAide;
  if (typeof module !== 'undefined' && module.exports) module.exports = KAide;
  if (typeof document !== 'undefined' && document.addEventListener) {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', auto); else auto();
  }
})(typeof window !== 'undefined' ? window : globalThis);
