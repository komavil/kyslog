/* SPDX-License-Identifier: AGPL-3.0-or-later
   Mise en service d'une mise à jour sans vrai redémarrage (page « Système immuable » d'une appliance). Chargé après
   socle.js. Serveur : ksocle/admin/voies.py, qui revérifie tout ; les textes viennent d'i18n.js (« mv.* »).

     const V = panneauVoies(ctx, { surFin: recharger });   // une fois par écran
     … page.querySelector('#im-voies').replaceChildren(V.el); V.alertes(e.alertes); …     // après chaque rendu
     ctx.intervalle(() => { if (!V.enCours()) recharger(); }, 30000);

   V.el reste le même d'un rendu à l'autre : il garde la progression pendant la coupure. Tant que V.enCours() est vrai,
   la page ne doit pas se recharger : le service est peut-être arrêté.
   Options : chemins (etat, decision, activer, redemarrage, reglages), surFin(). */
'use strict';

const MV_VOIES = ['services', 'soft-reboot', 'kexec', 'complet'];
const MV_CHEMINS = { etat: '/api/v1/immuable/voie', decision: '/api/v1/immuable/voie/decision', activer: '/api/v1/immuable/maj/activer',
  redemarrage: '/api/v1/immuable/redemarrage', reglages: '/api/v1/immuable/voie/reglages' };
/* étapes écrites par le socle (bin/socle_voies.py) -> clé de texte ; étape inconnue : affichée telle quelle */
const MV_ETAPES = { 'demandée': 'demandee', 'vérification': 'verification', 'préparation': 'preparation', 'arrêt des services': 'arret',
  'démarrage des services': 'demarrage', 'retour à la version précédente': 'retour', 'sauvegarde': 'sauvegarde',
  'préparation de la nouvelle racine': 'racine', 'bascule': 'bascule', 'chargement du nouveau noyau': 'noyau', 'redémarrage': 'redemarrage' };
const MV_RESULTATS = { reussie: ['ok', 'coche'], repli: ['attention', 'alerte'], retour: ['ko', 'alerte'], annulee: ['attention', 'alerte'] };
/* relevé : toutes les 2 s pendant une opération, sinon 30 s ; sans réponse après 8 s, la machine est tenue pour coupée (une
   machine éteinte ne refuse pas toujours la connexion) */
const MV_RELEVE = 2000, MV_REPOS = 30000, MV_DELAI = 8000, MV_LONG = 600, MV_PERDUE = 960000, MV_REDEM = 180000, MV_REDEM_PERDUE = 45000;
const MV_SANS_REPONSE = Symbol('réponse perdue');

const mvVoie = v => (MV_VOIES.includes(v) ? v : 'complet');
const mvCle = v => mvVoie(v).replace('-', '_');
/* voie réellement prise : un repli est toujours un redémarrage complet */
const mvPrise = x => mvVoie(x.voie_prise || (x.resultat === 'repli' ? 'complet' : x.voie));
const mvCoupee = ex => [0, 502, 504].includes(ex.status || 0) || (ex.status === 503 && !(ex.data && ex.data.detail));
const mvEtape = n => (Object.prototype.hasOwnProperty.call(MV_ETAPES, n) ? t(`mv.e_${MV_ETAPES[n]}`) : MV_RESULTATS[n] ? t(`mv.r_${n}`) : String(n || ''));
const mvPhrase = x => { const s = String(x || '').trim(); return s ? s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? '' : '.') : ''; };
const mvNombre = n => typeof n === 'number' && Number.isFinite(n) && n >= 0;
function mvDuree(s) {
  if (!mvNombre(s)) return '—';
  const n = Math.round(s);
  return n < 60 ? t('mv.sec', { n: nf(n) }) : t('mv.min_sec', { m: nf(Math.floor(n / 60)), s: n % 60 });
}
const mvHeure = s => { const d = dateEpoch(s); return d ? new Date(d).toLocaleTimeString(LANGUE === 'fr' ? 'fr-FR' : 'en-GB') : ''; };
const mvNote = (html, ton = '') => `<div class="note${ton ? ` note-${ton}` : ''}">${ton ? ICA.alerte : ICA.info}<span>${html}</span></div>`;
function mvImage(c) {
  if (!c) return '';
  if (c.couche === 'preuve') return t('mv.c_preuve', { v: c.version });
  if (c.couche === 'liberer') return t('mv.c_liberer', { nom: c.nom, v: c.version });
  return `${c.couche === 'socle' ? t('mv.socle') : c.nom} ${c.de || '?'} → ${c.version}`;
}

/* confirmation : nom de la machine et mot de passe de l'appliance, revérifiés par le moteur root */
const mvChampsPreuve = () => `<div class="champ"><label for="mv-m">${esc(t('mv.machine'))}</label><input class="input mono" id="mv-m" autocomplete="off" spellcheck="false" maxlength="253" required></div>
  <div class="champ"><label for="mv-s">${esc(t('mv.mdp'))}</label><input class="input" id="mv-s" type="password" autocomplete="current-password" maxlength="256" required></div>
  <div class="mv-err" role="alert"></div>`;
/* formulaire d'une fenêtre : envoie preuve() ; l'erreur s'affiche dans la fenêtre, mot de passe vidé */
function mvBrancherPreuve(dl, f, envoyer) {
  let parti = false;
  const non = $('[data-r="non"]', f), annuler = non.textContent;
  non.addEventListener('click', () => dl.fermer());
  f.addEventListener('submit', async ev => {
    ev.preventDefault();
    if (parti) return;
    const err = $('.mv-err', f), machine = $('#mv-m', f).value.trim(), secret = $('#mv-s', f).value;
    const coche = $('input[data-exige]', f);
    err.innerHTML = '';
    if (coche && !coche.checked) { err.innerHTML = mvErreur(coche.dataset.exige); coche.focus(); return; }
    if (!machine || !secret) { err.innerHTML = mvErreur(t('mv.preuve_manque')); $(machine ? '#mv-s' : '#mv-m', f).focus(); return; }
    const bt = $('button[type="submit"]', f);
    // envoyée, la demande ne se reprend pas : fermer la fenêtre ne l'annule pas, et un refus se dit quand même
    parti = true; bt.disabled = true; bt.setAttribute('aria-busy', 'true'); non.textContent = t('mv.fermer_continue');
    try { await envoyer({ machine, secret }); if (document.contains(f)) dl.fermer(); } catch (ex) {
      if (estAnnulation(ex)) return;
      if (!document.contains(f)) { toast(texteRefus(ex), true); return; }
      err.innerHTML = mvErreur(texteRefus(ex));
      $('#mv-s', f).value = ''; $('#mv-s', f).focus();
    } finally { parti = false; bt.disabled = !!$('.mv-fige', f); bt.removeAttribute('aria-busy'); non.textContent = annuler; }
  });
}
const mvErreur = txt => `<div class="resultat ko">${ICA.alerte}<span>${esc(txt)}</span></div>`;

function panneauVoies(ctx, opts = {}) {
  const url = Object.assign({}, MV_CHEMINS, opts.chemins || {});
  const el = document.createElement('div');
  el.className = 'mv';
  el.innerHTML = `<div class="mv-vif" aria-live="polite" tabindex="-1"></div><div class="mv-corps">${htmlChargement()}</div>`;
  const vif = $('.mv-vif', el), corps = $('.mv-corps', el);
  let etat = null, alertes = {}, minuterie = 0, horloge = 0, relances = 0;
  let coupe = 0;                  /* début de l'interruption vue d'ici (0 : le service répond) */
  /* opération suivie d'ici : { t: 'envoi' (demande partie, image en cours de relecture) | 'voie' | 'redem', ts, id : suivi
     d'avant, boot, tombe, perdu : réponse perdue, fait }. Gardée dans l'onglet : l'écran rouvert pendant la coupure la retrouve. */
  let op = lireOp();
  let ecrit = '';                 /* corps affiché */
  let dit = '';                   /* dernier texte annoncé : la zone aria-live ne change que s'il change */

  const suivi = () => (etat && etat.suivi) || null;
  const actif = () => !!((op && !op.fait) || (suivi() && suivi().resultat === 'en_cours'));
  /* réponse perdue : la demande n'est peut-être jamais partie, rien n'est fermé en attendant (le moteur refuse un doublon) */
  const douteuse = () => !!(op && op.t === 'envoi' && op.perdu);
  /* bouton d'origine redessiné ou retiré pendant la fenêtre : le clavier va à la progression, jamais en haut de la page */
  function rendreClavier() {
    if (ctx.actif() && !$('.dlg') && (!document.activeElement || document.activeElement === document.body)) (vif.firstChild ? vif : $('[data-mv="redem"]', corps) || vif).focus({ preventScroll: true });
  }
  function lireOp() {
    try {
      const o = JSON.parse(sessionStorage.getItem(`mv ${url.etat}`));
      return o && ['voie', 'redem'].includes(o.t) && !o.fait && Date.now() - o.ts < 3600000 ? o : null;
    } catch (_) { return null; }
  }
  function poserOp(o) {
    op = o;
    try { if (o && o.t !== 'envoi') sessionStorage.setItem(`mv ${url.etat}`, JSON.stringify(o)); else sessionStorage.removeItem(`mv ${url.etat}`); } catch (_) { /* stockage refusé */ }
  }

  /* -------------------------------------------------------------- relevés */
  function planifier() {
    clearTimeout(minuterie);
    // onglet caché et rien en cours : aucun relevé (il prolongerait la session sans personne devant)
    if (ctx.actif()) minuterie = setTimeout(() => (document.hidden && !actif() ? planifier() : relever()), actif() ? MV_RELEVE : MV_REPOS);
  }
  async function lireEtat(delai) {
    const c = new AbortController(), stop = () => c.abort();
    let tard = false;
    const m = setTimeout(() => { tard = true; stop(); }, delai);
    if (ctx.signal) ctx.signal.addEventListener('abort', stop);
    try { return await api(url.etat, { signal: c.signal }); } catch (ex) {
      if (tard) throw Object.assign(new Error(ts('api.injoignable')), { status: 0 });
      throw ex;
    } finally { clearTimeout(m); if (ctx.signal) ctx.signal.removeEventListener('abort', stop); }
  }
  /* ce que le nouvel état dit de l'opération suivie */
  function avancer(e) {
    const s = e.suivi, t0 = Date.now(), cours = !!(s && s.resultat === 'en_cours');
    if (op && op.t === 'envoi') {
      if (s && s.id !== op.id) poserOp(cours ? { t: 'voie', ts: t0 } : null);
      else if (op.perdu && t0 - op.perdu > MV_PERDUE) { poserOp(null); toast(t('mv.pas_partie'), true); }
    } else if (op && op.t === 'redem') {
      if (op.fait) { if (s && s.id !== op.id) poserOp(null); return; }
      if (op.boot && e.boot_id ? e.boot_id !== op.boot : op.tombe) poserOp(Object.assign({}, op, { fait: true }));
      else if (t0 - op.ts > (op.perdu ? MV_REDEM_PERDUE : MV_REDEM)) { poserOp(null); toast(t('mv.pas_redemarre'), true); }
    } else if (!!op !== cours) poserOp(cours ? { t: 'voie', ts: t0 } : null);
  }
  async function relever() {
    const avant = actif(), n = ++relances;
    try {
      const e = await lireEtat(avant ? MV_DELAI : 60000);
      if (!ctx.actif() || n !== relances) return;
      avancer(e);
      etat = e; coupe = 0;
    } catch (ex) {
      if (!ctx.actif() || n !== relances || estAnnulation(ex) || ex.status === 401) return;
      if (avant && mvCoupee(ex)) {
        coupe = coupe || Date.now();
        if (op && op.t === 'redem' && !op.tombe) poserOp(Object.assign({}, op, { tombe: true }));
        if (!etat) corps.innerHTML = '';
      } else if (!etat) { ecrit = ''; corps.innerHTML = htmlErreur(ex); planifier(); return; }
    }
    dessiner();
    if (avant && !actif() && opts.surFin) opts.surFin();
    planifier();
  }

  /* -------------------------------------------------------------- progression et résultat */
  function dessinerVif() {
    const s = suivi();
    let cle = '', html = '';
    const attente = (titre, texte) => `<div class="resultat attente"><span class="roue"></span><div><b>${esc(t(titre))}</b><p>${esc(t(texte))}</p>${mvTemps()}</div></div>`;
    const recharger = `<div class="btn-ligne gauche"><button type="button" class="btn btn-sm" data-mv="recharger">${esc(t('mv.recharger'))}</button></div>`;
    if (op && op.t === 'redem') {
      cle = `redem-${!!coupe}-${!!op.fait}-${!!op.perdu}`;
      html = op.fait ? `<div class="resultat ok">${ICA.coche}<div><b>${esc(t('mv.redemarree'))}</b>${recharger}</div></div>`
        : attente(op.perdu && !coupe ? 'mv.redem_perdue' : 'mv.redem_cours', coupe ? 'mv.interruption' : op.perdu ? 'mv.verification' : 'mv.redem_attente');
    } else if (op && !(s && s.resultat === 'en_cours')) {
      cle = `${op.t}-${!!coupe}-${!!op.perdu}`;
      html = attente(douteuse() ? 'mv.envoi_perdu' : op.t === 'envoi' ? 'mv.envoyee' : 'mv.cours_seul', coupe ? 'mv.interruption' : douteuse() ? 'mv.verification' : op.t === 'envoi' ? 'mv.relecture_avant' : 'mv.reprise');
    } else if (s && s.resultat === 'en_cours') {
      const l = Array.isArray(s.etapes) ? s.etapes : [];
      cle = `${s.id}-${l.length}-${!!coupe}`;
      html = `<div class="resultat attente"><span class="roue"></span><div><b>${esc(t('mv.cours', { i: mvImage(s.cible) }))}</b>
        <p>${esc(t(`mv.v_${mvCle(s.voie)}`))} ${esc(t('mv.coupure_attendue', { d: t(`mv.d_${mvCle(s.voie)}`) }))}</p>
        <ol class="mv-etapes">${l.map((x, i) => `<li class="${i < l.length - 1 ? 'fait' : 'ici'}"><span>${esc(mvEtape(x.nom))}${i < l.length - 1 ? `<span class="sr-only"> ${esc(t('mv.fait'))}</span>` : ''}</span> <span class="faible">${esc(mvHeure(x.ts))}</span></li>`).join('')}</ol>
        ${coupe ? `<p><b>${esc(t('mv.interruption'))}</b></p>` : ''}${mvTemps()}</div></div>`;
    } else if (s && MV_RESULTATS[s.resultat] && s.fin && Date.now() / 1000 - s.fin < 86400 && !(s.resultat === 'annulee' && etat.demarre_ts > s.fin)) {
      // une annulation d'avant le dernier démarrage ne dit plus rien de la machine
      const libere = s.cible && s.cible.couche === 'liberer' && ['reussie', 'repli'].includes(s.resultat);
      const [ton, ico] = MV_RESULTATS[s.resultat];
      const raison = s.resultat === 'reussie' ? '' : (s.raison || s.repli);
      cle = `${s.id}-${s.resultat}`;
      html = `<div class="resultat ${ton}">${ICA[ico]}<div><b>${esc(libere ? t('mv.libere', { nom: s.cible.nom, v: s.cible.version }) : t(`mv.t_${s.resultat}`, { i: mvImage(s.cible) }))}</b>
        ${raison ? `<p>${esc(mvPhrase(raison))}</p>` : ''}
        <p>${s.resultat === 'annulee' ? '' : esc(t(`mv.p_${mvCle(mvPrise(s))}`))}${mvNombre(s.coupure_s) ? ` ${esc(t('mv.coupure_mesuree', { d: mvDuree(s.coupure_s) }))}` : ''} ${esc(fmtDateHeure(dateEpoch(s.fin)))}</p>
        ${s.resultat === 'reussie' || s.resultat === 'repli' ? recharger : ''}</div></div>`;
    }
    if (cle !== dit) { dit = cle; vif.innerHTML = html; }
    clearInterval(horloge);
    if (coupe) { horloge = setInterval(temps, 1000); temps(); }
  }
  const mvTemps = () => '<p class="mv-temps faible" aria-hidden="true"></p><div class="mv-long"></div>';
  function temps() {
    const z = $('.mv-temps', vif);
    if (!ctx.actif() || !coupe || !z) { clearInterval(horloge); return; }
    const s = (Date.now() - coupe) / 1000, l = $('.mv-long', vif);
    z.textContent = t('mv.depuis', { d: mvDuree(s) });
    if (s > MV_LONG && !l.firstChild) l.innerHTML = mvNote(esc(t('mv.trop_long')), 'warn');
  }

  /* -------------------------------------------------------------- corps */
  function dessiner() {
    dessinerVif();
    if (!etat) return;
    const ouverts = $$('details[open]', corps).map(d => d.dataset.id);
    const e = etat, a = e.attente, occupe = e.occupe || [], bloques = e.bloques || [], ici = actif() && !douteuse();
    const permises = (e.permises || []).filter(v => MV_VOIES.includes(v));
    const retenues = Object.entries(alertes).filter(([c]) => /-maj-retenue$/.test(c)).map(([, x]) => x);
    const texteAl = x => (LANGUE === 'en' && x.message_en) || x.message || '';
    const agir = a && !ici && a.couche !== 'preuve';
    const html = [
      ici ? '' : a && a.couche !== 'preuve' ? `<p class="mv-attente"><b>${esc(mvImage(a))}</b><br><span class="faible">${esc(t(a.couche === 'liberer' ? 'mv.liberer_aide' : 'mv.attente_aide'))}</span></p>`
        : `<p class="faible">${esc(t('mv.rien'))}</p>`,
      retenues.map(x => mvNote(`<b>${esc((LANGUE === 'en' && x.titre_en) || x.titre || '')}</b> ${esc(mvPhrase(texteAl(x)))}`, 'warn')).join(''),
      !ici && occupe.length ? mvNote(`<b>${esc(mvPhrase(occupe.join(', ')))}</b> ${esc(t('mv.occupe_suite'))}`) : '',
      !ici && bloques.length ? mvNote(`<b>${esc(t('mv.bloque', { l: bloques.join(', ') }))}</b> ${esc(t('mv.bloque_suite'))}`, 'warn') : '',
      !ici && e.pause ? mvNote(esc(t('mv.pause'))) : '',
      e.a_prouver ? mvNote(`<b>${esc(t('mv.prouver', { v: e.a_prouver }))}</b> ${esc(t('mv.prouver_suite'))}`) : '',
      `<div class="btn-ligne">${agir ? `<button type="button" class="btn btn-primary" data-mv="voir">${esc(t('mv.voir'))}</button>` : ''}
        <button type="button" class="btn btn-ghost" data-mv="redem">${esc(t('mv.redem'))}</button></div>`,
      htmlReglages(e, permises), htmlHistorique(e.historique || []),
    ].join('');
    if (html === ecrit) return;               // rien de neuf : clavier et cases en cours de choix restent en place
    // cases cochées non enregistrées, replis ouverts et clavier : repris tels quels
    const la = corps.contains(document.activeElement) ? document.activeElement : null;
    const foyer = !la ? '' : la.dataset.mv ? `[data-mv="${la.dataset.mv}"]` : la.dataset.voie ? `[data-voie="${la.dataset.voie}"]`
      : la.tagName === 'SUMMARY' ? `details[data-id="${la.parentNode.dataset.id}"] > summary` : la.type === 'submit' ? 'form button[type="submit"]' : '';
    const cases = ecrit ? $$('input[data-voie]', corps).filter(c => c.checked !== c.defaultChecked).map(c => [c.dataset.voie, c.checked]) : [];
    ecrit = html; corps.innerHTML = html;
    cases.forEach(([v, x]) => { const c = $(`[data-voie="${v}"]:not(:disabled)`, corps); if (c) c.checked = x; });
    $$('details', corps).forEach(d => { d.open = ouverts.includes(d.dataset.id); });
    if (foyer && $(foyer, corps)) $(foyer, corps).focus({ preventScroll: true });
    const f = $('form', corps);
    if (f) f.addEventListener('submit', ev => { ev.preventDefault(); fenetreReglages(f); });
  }
  function htmlReglages(e, permises) {
    const r = e.reglages || {};
    return `<details class="avance" data-id="reglages"><summary>${ICA.suite}${esc(t('mv.reglages'))}</summary><form class="form-pile" novalidate><p class="faible">${esc(t('mv.reglages_aide'))}</p>
      ${MV_VOIES.slice(0, 3).map(v => { const k = mvCle(v), ok = permises.includes(v); return `<div><label class="case case-forte"><input type="checkbox" data-voie="${k}"${ok && r[k] !== false ? ' checked' : ''}${ok ? '' : ' disabled'}> ${esc(t(`mv.n_${k}`))}</label>
        <div class="faible mv-sous">${esc(t(ok ? `mv.v_${k}` : 'mv.non_permise'))}${v === 'kexec' && ok && e.kexec_materiel !== 'ok' ? ` ${esc(t(e.kexec_materiel === 'echec' ? 'mv.kexec_echec' : 'mv.kexec_jamais'))}` : ''}</div></div>`; }).join('')}
      <div class="btn-ligne"><button type="submit" class="btn btn-sm"${permises.length > 1 ? '' : ' disabled'}>${esc(t('commun.enregistrer'))}</button></div></form></details>`;
  }
  function htmlHistorique(h) {
    const pill = r => `<span class="pill pill-${{ reussie: 'ok', retour: 'danger' }[r] || 'warn'}">${esc(MV_RESULTATS[r] ? t(`mv.r_${r}`) : r)}</span>`;
    return `<details class="avance" data-id="historique"><summary>${ICA.suite}${esc(t('mv.historique'))}</summary>${h.length ? `<div class="tbl-wrap" tabindex="0" role="region" aria-label="${esc(t('mv.historique'))}"><table class="tbl"><thead><tr>${['h_date', 'h_image', 'h_voie', 'h_resultat', 'h_coupure'].map(k => `<th scope="col">${esc(t(`mv.${k}`))}</th>`).join('')}</tr></thead>
      <tbody>${[...h].reverse().map(x => `<tr><td>${esc(x.fin ? fmtDateHeure(dateEpoch(x.fin)) : '—')}</td><td>${esc(mvImage(x.cible))}</td><td>${esc(t(`mv.n_${mvCle(mvPrise(x))}`))}</td><td>${pill(x.resultat)}${x.resultat !== 'reussie' && (x.raison || x.repli) ? `<div class="faible">${esc(mvPhrase(x.raison || x.repli))}</div>` : ''}</td><td>${esc(mvDuree(x.coupure_s))}</td></tr>`).join('')}</tbody></table></div>` : `<p class="faible">${esc(t('mv.h_vide'))}</p>`}</details>`;
  }

  /* coupure attendue : estimation, et dernière mesure faite sur cette machine */
  function coupure(v) {
    const m = [...((etat && etat.historique) || [])].reverse().find(x => mvPrise(x) === v && x.resultat === 'reussie' && mvNombre(x.coupure_s));
    return `${t('mv.coupure_attendue', { d: t(`mv.d_${mvCle(v)}`) })} ${m ? t('mv.derniere', { d: mvDuree(m.coupure_s) }) : t('mv.estimation')}`;
  }

  /* -------------------------------------------------------------- fenêtre de mise en service */
  function fenetreVoie() {
    let suivant = 0;
    const dl = dialogue({ titre: t('mv.fenetre'), surFermer: () => { suivant = -1; rendreClavier(); } });
    async function decider(voie) {
      const n = ++suivant;
      dl.el.innerHTML = `<div aria-live="polite">${htmlChargement(t('mv.relecture'))}</div>`;
      try {
        const d = await api(url.decision, { method: 'POST', body: { voie: voie || null }, signal: ctx.signal });
        if (n === suivant) montrer(d, voie);
      } catch (ex) {
        if (n !== suivant || estAnnulation(ex)) return;
        // relecture lancée par une fenêtre fermée depuis, ou par un collègue : attendre son tour
        if (ex.cle === 'voie.lecture_en_cours') { setTimeout(() => { if (n === suivant && ctx.actif()) decider(voie); }, 3000); return; }
        dl.el.innerHTML = `${mvErreur(texteRefus(ex))}<div class="btn-ligne mv-pied"><button type="button" class="btn btn-ghost" data-r="non">${esc(t('commun.fermer'))}</button><button type="button" class="btn" data-r="encore">${esc(t('commun.reessayer'))}</button></div>`;
        $('[data-r="non"]', dl.el).addEventListener('click', () => dl.fermer());
        $('[data-r="encore"]', dl.el).addEventListener('click', () => decider(voie));
        $('[data-r="encore"]', dl.el).focus();
      }
    }
    function montrer(d, demandee) {
      const ec = d.ecartees || [], v = d.voie && mvVoie(d.voie);
      const permises = (etat.permises || []).filter(x => MV_VOIES.includes(x) && (x === 'complet' || (etat.reglages || {})[mvCle(x)] !== false));
      // plus longues que la voie choisie ; kexec aussi quand il n'a jamais servi ici : il ne se prend que sur demande
      const autres = !v && !(demandee && ec.some(x => x.voie === demandee)) ? [] : permises.filter(x => x !== v && (!v || MV_VOIES.indexOf(x) > MV_VOIES.indexOf(v) || (x === 'kexec' && etat.kexec_materiel !== 'ok')));
      const neuf = v === 'kexec' && etat.kexec_materiel !== 'ok';
      dl.el.innerHTML = `<form class="form-pile mv-dlg" novalidate>
        ${v ? `<div class="mv-choix"><b>${esc(t(`mv.v_${mvCle(v)}`))}</b><p>${esc(mvPhrase(d.raison))}</p>
          <p class="faible">${esc(coupure(v))}</p></div>`
          : `<div class="resultat attention" role="status">${ICA.horloge}<div><b>${esc(t(demandee && ec.some(x => x.voie === demandee) ? 'mv.voie_refusee' : 'mv.attendre'))}</b><p>${esc(mvPhrase(d.raison))}</p></div></div>`}
        ${ec.length ? `<details class="avance"><summary>${ICA.suite}${esc(t('mv.pourquoi'))}</summary><ul class="specs mv-ecartees">${ec.map(x => `<li><span class="k">${esc(t(`mv.n_${mvCle(x.voie)}`))}</span><span class="v">${esc(mvPhrase(x.raison))}</span></li>`).join('')}</ul></details>` : ''}
        ${autres.length ? `<details class="avance"><summary>${ICA.suite}${esc(t('mv.autre'))}</summary><div class="champ"><label for="mv-v">${esc(t('mv.autre_voie'))}</label><div class="form-ligne"><select class="input" id="mv-v"><option value="">${esc(t('mv.choisir'))}</option>${autres.map(x => `<option value="${x}">${esc(t(`mv.n_${mvCle(x)}`))}</option>`).join('')}</select>
          <button type="button" class="btn btn-sm" data-r="autre" disabled>${esc(t('mv.verifier_voie'))}</button></div></div></details>` : ''}
        ${neuf ? `${mvNote(`<b>${esc(t(etat.kexec_materiel === 'echec' ? 'mv.kexec_echec' : 'mv.kexec_jamais'))}</b> ${esc(t('mv.kexec_risque'))}`, 'warn')}
          <label class="case case-forte"><input type="checkbox" id="mv-neuf" data-exige="${esc(t('mv.kexec_cocher'))}"> ${esc(t('mv.kexec_console'))}</label>` : ''}
        ${v ? `<div class="form-pile mv-preuve">${mvChampsPreuve()}</div>` : ''}
        <div class="btn-ligne"><button type="button" class="btn btn-ghost" data-r="non">${esc(t(v ? 'commun.annuler' : 'commun.fermer'))}</button>
          ${v ? `<button type="submit" class="btn btn-primary">${esc(t('mv.activer'))}</button>` : `<button type="button" class="btn" data-r="encore">${esc(t('commun.reessayer'))}</button>`}</div></form>`;
      const f = $('form', dl.el), autre = $('[data-r="autre"]', f), encore = $('[data-r="encore"]', f);
      if (autre) {
        autre.addEventListener('click', () => decider($('#mv-v', f).value));
        // une autre voie choisie : rien à envoyer tant qu'elle n'est pas vérifiée (la demande porterait sur la voie d'avant)
        $('#mv-v', f).addEventListener('change', ev => {
          autre.disabled = !ev.target.value;
          $$('.mv-preuve, button[type="submit"]', f).forEach(x => { x.hidden = !!ev.target.value; });
        });
      }
      if (encore) encore.addEventListener('click', () => decider(null));
      if (!v) { $('[data-r="non"]', f).addEventListener('click', () => dl.fermer()); f.addEventListener('submit', ev => ev.preventDefault()); encore.focus(); return; }
      // la voie montrée est celle demandée : si la situation a changé entre-temps, jamais une voie plus courte
      mvBrancherPreuve(dl, f, async p => {
        poserOp({ t: 'envoi', id: (suivi() || {}).id || null, ts: Date.now() });
        dessiner();
        try {
          const s = await envoyer(url.activer, Object.assign({ voie: v }, neuf ? { premiere: true } : {}, p));
          if (s === MV_SANS_REPONSE) { if (op && op.t === 'envoi') op.perdu = Date.now(); } else if (s && s.id) { etat = Object.assign({}, etat, { suivi: s }); poserOp({ t: 'voie', ts: Date.now() }); }
        } catch (ex) { if (op && op.t === 'envoi') poserOp(null); throw ex; } finally { if (ctx.actif()) dessiner(); }
      });
      focusDiffere($(neuf ? '#mv-neuf' : '#mv-m', f), dl.el);
    }
    decider(null);
  }
  /* réponse perdue : les services s'arrêtent peut-être déjà ; le relevé suivant dira ce qu'il en est. Un relevé parti avant la
     réponse ne compte plus : il montrerait l'état d'avant. */
  async function envoyer(chemin, body, method = 'POST') {
    try { return await api(chemin, { method, body }); } catch (ex) {
      if (!mvCoupee(ex)) throw ex;
      toast(t('mv.sans_reponse'), true);
      return MV_SANS_REPONSE;
    } finally { ++relances; clearTimeout(minuterie); minuterie = setTimeout(relever, 300); }
  }

  /* -------------------------------------------------------------- redémarrage complet : possible même si un travail retient la mise à jour */
  async function fenetreRedemarrage() {
    const dl = dialogue({ titre: t('mv.redem'), surFermer: rendreClavier });
    dl.el.innerHTML = htmlChargement();
    try { etat = await api(url.etat, { signal: ctx.signal }); } catch (ex) { if (estAnnulation(ex)) return; }
    if (!document.contains(dl.el)) return;
    // intouchable : dit par le moteur seul, jamais déduit ici
    const e = etat || {}, service = actif() && !douteuse() && op?.t !== 'redem' ? [t('mv.mise_en_service')] : [];
    const figes = e.intouchables || [];
    const encours = [...(e.occupe || []), ...(e.pause || service.length ? [t('mv.mise_en_service')] : [])];
    dl.el.innerHTML = `<form class="form-pile" novalidate><p class="dlg-texte">${esc(t('mv.redem_texte'))}</p>
      ${e.attente && !['preuve', 'liberer'].includes(e.attente.couche) ? mvNote(esc(t('mv.redem_attente_maj', { i: mvImage(e.attente) }))) : ''}
      <p class="faible">${esc(coupure('complet'))}</p>
      <div class="mv-forcer"></div>${mvChampsPreuve()}
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" data-r="non">${esc(t('commun.annuler'))}</button><button type="submit" class="btn btn-danger-plein">${esc(t('mv.redem'))}</button></div></form>`;
    const f = $('form', dl.el);
    const forcer = l => { $('.mv-forcer', f).innerHTML = `${mvNote(`<b>${esc(t('mv.interrompu', { l: l.join(', ') }))}</b>`, 'danger')}
      <label class="case case-forte"><input type="checkbox" id="mv-f" data-exige="${esc(t('mv.forcer_cocher'))}"> ${esc(t('mv.forcer'))}</label>`; };
    const arrete = l => { $('.mv-forcer', f).innerHTML = `<div class="mv-fige">${mvNote(`<b>${esc(t('mv.intouchable', { l: l.join(', ') }))}</b>`, 'danger')}</div>`; $('button[type="submit"]', f).disabled = true; };
    if (figes.length) arrete(figes); else if (encours.length) forcer(encours);
    mvBrancherPreuve(dl, f, async p => {
      const c = $('#mv-f', f);
      let r;
      try { r = await envoyer(url.redemarrage, Object.assign({ forcer: !!(c && c.checked) }, p)); } catch (ex) {
        // travail commencé depuis l'ouverture de la fenêtre : la case apparaît, à cocher en connaissance de cause
        // intouchable : la case disparaît, rien ne l'interrompt
        if (ex.status === 409) {
          const n = await api(url.etat, { signal: ctx.signal }).catch(() => null);
          const l = n ? [...(n.occupe || []), ...(n.pause ? [t('mv.mise_en_service')] : [])] : [];
          if (n && (n.intouchables || []).length) arrete(n.intouchables); else if (l.length && !c) forcer(l);
        }
        throw ex;
      }
      poserOp({ t: 'redem', ts: Date.now(), id: (suivi() || {}).id || null, boot: e.boot_id || '', tombe: false, perdu: r === MV_SANS_REPONSE });
      dessiner();
    });
    focusDiffere($(figes.length ? '[data-r="non"]' : encours.length ? '#mv-f' : '#mv-m', f), dl.el);
  }
  function fenetreReglages(form) {
    const voies = {};
    $$('input[data-voie]', form).forEach(c => { if (!c.disabled) voies[c.dataset.voie] = c.checked; });
    if (!Object.keys(voies).length) return;
    const dl = dialogue({ titre: t('mv.reglages'), surFermer: () => { ecrit = ''; relever(); } });
    dl.el.innerHTML = `<form class="form-pile" novalidate><p class="dlg-texte">${esc(t('mv.reglages_confirmer'))}</p>
      <ul class="specs">${Object.entries(voies).map(([k, x]) => `<li><span class="k">${esc(t(`mv.n_${k}`))}</span><span class="v">${esc(t(x ? 'commun.actif' : 'commun.inactif'))}</span></li>`).join('')}</ul>
      ${mvChampsPreuve()}<div class="btn-ligne"><button type="button" class="btn btn-ghost" data-r="non">${esc(t('commun.annuler'))}</button><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div></form>`;
    mvBrancherPreuve(dl, $('form', dl.el), async p => {
      const r = await envoyer(url.reglages, Object.assign({ voies }, p), 'PUT');
      if (r && r !== MV_SANS_REPONSE && etat) { etat.reglages = r.voies; toast(t('mv.reglages_ok')); }
    });
    focusDiffere($('#mv-m', dl.el), dl.el);
  }

  el.addEventListener('click', ev => {
    const b = ev.target.closest('[data-mv]');
    if (!b) return;
    if (b.dataset.mv === 'voir') fenetreVoie();
    else if (b.dataset.mv === 'redem') fenetreRedemarrage();
    else if (b.dataset.mv === 'recharger') { poserOp(null); location.reload(); }
  });
  ctx.surNettoyage(() => { clearTimeout(minuterie); clearInterval(horloge); });
  relever();
  return { el, enCours: actif, relever, alertes: a => { alertes = a || {}; if (etat) dessiner(); } };
}
