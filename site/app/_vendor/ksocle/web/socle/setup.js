/* SPDX-License-Identifier: AGPL-3.0-or-later
   Socle — bouton « Setup » de la barre du haut et assistant de configuration de l'appliance (après le premier login).
   Progression tenue par le serveur (ksocle.assistant : GET / PUT /api/v1/setup/progress dans ksocle.admin, ou la
   route équivalente de l'appli) : { total, faits, courant, termine, etapes: [{ id, titre, aide, route, facultative,
   statut, auto, fait }] }.

   - Bouton : halo qui respire (~2,4 s) et pastille « faits/total » tant que l'assistant n'est pas terminé ; halo coupé
     si prefers-reduced-motion (pastille fixe) ; caché une fois terminé (l'assistant reste dans le menu / Paramètres).
   - Assistant : même cadre que l'assistant de premier démarrage (.wiz, .wiz-etapes, .wiz-main de la charte) ;
     s'ouvre sur l'étape laissée (« courant »), chaque étape affiche la page de l'appli qui la configure.
   Autonome (aucune dépendance au noyau de l'appli ni à socle.js) : utilisable par toute appli qui charge la charte.

     const b = KSetup.bouton(document.querySelector('.tb-user-zone'), { ouvrir: () => { location.hash = '#/setup'; } });
     b.maj(etat);
     KSetup.assistant(zone, { lire, poser, rendre: (etape, zone, { signal }) => …, fermer, surEtat: b.maj });
   Textes FR/EN : langue de <html lang> (posée par prefs.js), ou option `langue`. */
'use strict';
(function (racine) {
  const TXT = {
    fr: {
      bouton: 'Setup',
      aria: 'Assistant de configuration : {f} étapes faites sur {n}. Ouvrir l\'assistant.',
      aria_une: 'Assistant de configuration : {f} étape faite sur {n}. Ouvrir l\'assistant.',
      titre: 'Assistant de configuration',
      menu: 'Assistant de configuration',
      frise: 'Étapes de l\'assistant',
      position: 'Étape {i} sur {n}',
      precedent: 'Précédent',
      suivante: 'Suivante',
      terminee: 'Étape terminée',
      pas_besoin: 'Pas besoin',
      plus_tard: 'Plus tard',
      a_refaire: 'À refaire',
      deja: 'Déjà configuré : l\'appliance l\'a détecté.',
      marquee: 'Étape marquée comme faite.',
      ecartee: 'Étape écartée : pas nécessaire ici.',
      ouvrir_page: 'Ouvrir la page',
      sans_page: 'Faites ce réglage, puis cliquez sur « Étape terminée ».',
      fin_titre: 'Configuration terminée',
      fin_lead: 'Toutes les étapes sont faites. L\'assistant reste disponible dans le menu : « Assistant de configuration ».',
      revoir: 'Revoir les étapes',
      fermer: 'Fermer',
      erreur: 'Enregistrement impossible : {e}',
      chargement: 'Chargement…',
    },
    en: {
      bouton: 'Setup',
      aria: 'Setup wizard: {f} of {n} steps done. Open the wizard.',
      aria_une: 'Setup wizard: {f} of {n} steps done. Open the wizard.',
      titre: 'Setup wizard',
      menu: 'Setup wizard',
      frise: 'Setup steps',
      position: 'Step {i} of {n}',
      precedent: 'Previous',
      suivante: 'Next',
      terminee: 'Step done',
      pas_besoin: 'Not needed',
      plus_tard: 'Later',
      a_refaire: 'Redo',
      deja: 'Already configured: detected by the appliance.',
      marquee: 'Step marked as done.',
      ecartee: 'Step skipped: not needed here.',
      ouvrir_page: 'Open the page',
      sans_page: 'Make this setting, then click "Step done".',
      fin_titre: 'Setup complete',
      fin_lead: 'All steps are done. The wizard stays available in the menu: "Setup wizard".',
      revoir: 'Review the steps',
      fermer: 'Close',
      erreur: 'Could not save: {e}',
      chargement: 'Loading…',
    },
  };
  const ICONES = {
    setup: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 20l9.5-9.5M14.5 4.5l1 2.5 2.5 1-2.5 1-1 2.5-1-2.5-2.5-1 2.5-1zM19 13l.6 1.4 1.4.6-1.4.6L19 17l-.6-1.4-1.4-.6 1.4-.6z"/></svg>',
    coche: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>',
    suite: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 5l7 7-7 7"/></svg>',
    retour: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M15 5l-7 7 7 7"/></svg>',
  };

  const esc = s => String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  function langueDe(o) {
    const l = (o && o.langue) || (typeof document !== 'undefined' && document.documentElement.lang) || 'en';
    return String(l).slice(0, 2) === 'fr' ? 'fr' : 'en';
  }
  function texte(cle, lg, p) {
    const s = (TXT[lg === 'fr' ? 'fr' : 'en'][cle]) || TXT.en[cle] || cle;
    return s.replace(/\{(\w+)\}/g, (m, k) => (p && p[k] !== undefined ? String(p[k]) : m));
  }
  /* libellé {fr, en} ou texte déjà traduit par le serveur */
  const lib = (v, lg) => (v && typeof v === 'object' ? (v[lg] || v.en || v.fr || '') : (v || ''));
  const pastille = e => `${Number(e && e.faits) || 0}/${Number(e && e.total) || 0}`;

  /* état d'affichage du bouton (pur, testé sous node) */
  function etatBouton(e, lg) {
    const termine = !e || !!e.termine || !(Number(e.total) > 0);
    return { cache: termine, pulse: !termine && e.pulse !== false, pastille: pastille(e),
             aria: texte(Number(e && e.faits) < 2 ? 'aria_une' : 'aria', lg, { f: Number(e && e.faits) || 0, n: Number(e && e.total) || 0 }), texte: texte('bouton', lg) };
  }

  /* frise des étapes, commune à l'assistant de premier démarrage (socle.js) et à celui-ci :
     etapes = [{ titre, fait }], n = index de l'étape ouverte ; cliquable = boutons de navigation (data-aller = index) */
  function htmlFrise(etapes, n, { cliquable = false, lg = 'en', coche = ICONES.coche } = {}) {
    return etapes.map((e, i) => {
      const fait = e.fait === undefined ? i < n : !!e.fait;
      const cls = `wiz-etape${i === n ? ' cur' : ''}${fait && i !== n ? ' fait' : ''}`;
      const cur = i === n ? ' aria-current="step"' : '';
      const marque = `<span class="n">${fait && i !== n ? coche : i + 1}</span><span class="t">${esc(e.titre)}</span>`;
      if (!cliquable) return `<li class="${cls}"${cur}>${marque}</li>`;
      return `<li class="${cls}"><button type="button" class="wiz-etape-btn" data-aller="${i}"${cur} aria-label="${esc(texte('position', lg, { i: i + 1, n: etapes.length }) + ' · ' + e.titre + (fait ? ' ✓' : ''))}">${marque}</button></li>`;
    }).join('');
  }

  /* ------------------------------------------------------------------ bouton de la barre du haut */
  function bouton(conteneur, o = {}) {
    const lg = langueDe(o);
    let el = conteneur.querySelector('.tb-setup');
    if (!el) {
      el = document.createElement('button');
      el.type = 'button';
      el.className = 'tb-setup';
      el.hidden = true;
      el.innerHTML = `${ICONES.setup}<span class="tb-setup-txt"></span><span class="tb-setup-pastille" aria-hidden="true"></span>`;
      if (o.avant && o.avant.parentNode === conteneur) conteneur.insertBefore(el, o.avant); else conteneur.appendChild(el);
    }
    if (!el.dataset.ksBranche) {
      el.dataset.ksBranche = '1';
      el.addEventListener('click', () => { if (el._ksOuvrir) el._ksOuvrir(); });
    }
    el._ksOuvrir = o.ouvrir;
    function maj(e) {
      const v = etatBouton(e, lg);
      el.hidden = v.cache;
      el.classList.toggle('pulse', v.pulse);
      el.querySelector('.tb-setup-txt').textContent = v.texte;
      el.querySelector('.tb-setup-pastille').textContent = v.pastille;
      el.setAttribute('aria-label', v.aria);
      el.title = v.aria;
      return v;
    }
    return { el, maj };
  }

  /* entrée de menu (Paramètres / Administration) qui relance l'assistant */
  function htmlEntreeMenu(href, o = {}) {
    const lg = langueDe(o);
    return `<a class="${esc(o.classe || 'nav-item')}" href="${esc(href)}" data-route="${esc(o.route || 'setup')}">${ICONES.setup.replace('class="ico"', `class="ico${o.icoClasse ? ' ' + esc(o.icoClasse) : ''}"`)}<span>${esc(texte('menu', lg))}</span></a>`;
  }

  /* ------------------------------------------------------------------ assistant */
  async function assistant(hote, o) {
    const lg = langueDe(o);
    const T = (k, p) => texte(k, lg, p);
    hote.innerHTML = `<div class="wiz ks-setup-wiz"><ol class="wiz-etapes" aria-label="${esc(T('frise'))}"></ol>
      <div class="wiz-main" tabindex="-1"><div class="chargement"><span class="roue"></span>${esc(T('chargement'))}</div></div></div>`;
    const liste = hote.querySelector('.wiz-etapes'), main = hote.querySelector('.wiz-main');
    let etat, n = 0, sous = null, fin = false;
    const signaler = () => { if (o.surEtat) o.surEtat(etat); };
    const etapes = () => (etat && etat.etapes) || [];
    const indexDe = id => Math.max(0, etapes().findIndex(e => e.id === id));

    function quitterEcran() { if (sous) { sous.abort(); sous = null; } }
    function dessinerFrise() {
      liste.innerHTML = htmlFrise(etapes().map(e => ({ titre: lib(e.titre, lg), fait: e.fait })), fin ? -1 : n, { cliquable: true, lg });
      liste.querySelectorAll('[data-aller]').forEach(b => b.addEventListener('click', () => aller(Number(b.dataset.aller))));
    }
    function erreur(ex) {
      const z = main.querySelector('[data-err]');
      if (z) z.textContent = T('erreur', { e: (ex && ex.message) || String(ex) });
    }
    async function poser(corps) {
      try { etat = await o.poser(corps); signaler(); return true; } catch (ex) { erreur(ex); return false; }
    }

    function dessinerFin() {
      quitterEcran();
      fin = true;
      dessinerFrise();
      main.innerHTML = `<h3>${esc(T('fin_titre'))}</h3><p class="wiz-lead">${esc(T('fin_lead'))}</p>
        <div class="resultat ok">${ICONES.coche}<span>${esc(pastille(etat))}</span></div>
        <div class="btn-ligne"><button type="button" class="btn" data-revoir>${esc(T('revoir'))}</button>
        ${o.fermer ? `<button type="button" class="btn btn-primary" data-fermer>${esc(T('fermer'))}</button>` : ''}</div>`;
      main.querySelector('[data-revoir]').addEventListener('click', () => aller(0));
      const f = main.querySelector('[data-fermer]');
      if (f) f.addEventListener('click', () => o.fermer());
      main.focus();
    }

    function dessiner(focus) {
      quitterEcran();
      fin = false;
      dessinerFrise();
      const e = etapes()[n];
      const manuel = e.statut && !e.auto;
      const statut = e.auto ? T('deja') : e.statut === 'ecarte' ? T('ecartee') : e.statut === 'fait' ? T('marquee') : '';
      main.innerHTML = `<p class="ks-setup-pos">${esc(T('position', { i: n + 1, n: etapes().length }))}</p>
        <h3>${esc(lib(e.titre, lg))}</h3>${e.aide ? `<p class="wiz-lead">${esc(lib(e.aide, lg))}</p>` : ''}
        ${statut ? `<div class="resultat ok">${ICONES.coche}<span>${esc(statut)}</span></div>` : ''}
        <div class="ks-setup-ecran"></div>
        <div class="form-erreur" role="alert" data-err></div>
        <div class="btn-ligne ks-setup-actions">
          ${n > 0 ? `<button type="button" class="btn btn-ghost" data-act="precedent">${ICONES.retour}${esc(T('precedent'))}</button>` : ''}
          <span class="ks-setup-espace"></span>
          ${o.fermer ? `<button type="button" class="btn btn-ghost" data-act="plus_tard">${esc(T('plus_tard'))}</button>` : ''}
          ${manuel ? `<button type="button" class="btn" data-act="a_refaire">${esc(T('a_refaire'))}</button>` : ''}
          ${e.facultative && !e.fait ? `<button type="button" class="btn" data-act="pas_besoin">${esc(T('pas_besoin'))}</button>` : ''}
          ${e.fait ? `<button type="button" class="btn btn-primary" data-act="suivante">${esc(T('suivante'))}${ICONES.suite}</button>`
                   : `<button type="button" class="btn btn-primary" data-act="terminee">${ICONES.coche}${esc(T('terminee'))}</button>`}
        </div>`;
      const zone = main.querySelector('.ks-setup-ecran');
      sous = new AbortController();
      let rendu = false;
      if (o.rendre) {
        try { rendu = o.rendre(e, zone, { signal: sous.signal }) !== false; } catch (ex) { console.error(ex); rendu = false; }
      }
      if (!rendu) {
        zone.innerHTML = e.route
          ? `<a class="btn" href="${esc(e.route)}">${esc(T('ouvrir_page'))}${ICONES.suite}</a>`
          : `<p class="aide">${esc(T('sans_page'))}</p>`;
      }
      main.querySelectorAll('[data-act]').forEach(b => b.addEventListener('click', () => action(b.dataset.act, b)));
      if (focus) main.focus();
    }

    async function aller(i, focus = true) {
      n = Math.min(Math.max(0, i), etapes().length - 1);
      dessiner(focus);
      await poser({ aller: etapes()[n].id });
      dessinerFrise();
    }
    function suiteApres() {
      if (etat.termine) return dessinerFin();
      const i = etapes().findIndex(e => e.id === etat.courant);
      n = i >= 0 ? i : Math.min(n + 1, etapes().length - 1);
      dessiner(true);
    }
    async function action(quoi, b) {
      const id = etapes()[n].id;
      b.disabled = true;
      try {
        if (quoi === 'precedent') return await aller(n - 1);
        if (quoi === 'plus_tard') return o.fermer();
        if (quoi === 'suivante') {
          if (n + 1 < etapes().length) return await aller(n + 1);
          return etat.termine ? dessinerFin() : await aller(indexDe(etat.courant));
        }
        const statut = { terminee: 'fait', pas_besoin: 'ecarte', a_refaire: null }[quoi];
        if (await poser({ etape: id, statut })) {
          if (quoi === 'a_refaire') dessiner(true); else suiteApres();
        }
      } finally { b.disabled = false; }
    }

    try { etat = await o.lire(); } catch (ex) {
      main.innerHTML = `<div class="resultat ko"><span>${esc(T('erreur', { e: (ex && ex.message) || String(ex) }))}</span></div>`;
      return null;
    }
    signaler();
    if (!etapes().length) return null;
    if (o.depart) await aller(indexDe(o.depart), false);
    else if (etat.termine) dessinerFin();
    else { n = indexDe(etat.courant); dessiner(false); }
    return { quitter: quitterEcran, etat: () => etat };
  }

  const KSetup = { TXT, ICONES, texte, langueDe, pastille, etatBouton, htmlFrise, bouton, htmlEntreeMenu, assistant };
  racine.KSetup = KSetup;
  if (typeof module !== 'undefined' && module.exports) module.exports = KSetup;
})(typeof window !== 'undefined' ? window : globalThis);
