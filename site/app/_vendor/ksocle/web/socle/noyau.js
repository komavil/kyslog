// SPDX-License-Identifier: AGPL-3.0-or-later
/* ==========================================================================
   Socle — noyau attendu par socle.js et par les écrans de l'appli : fonctions globales $, $$, esc, nf, api (erreurs
   ErreurApi {status, cle, data}), toast, copier, champJetons, htmlChargement, htmlErreur, fmtDate, fmtDateHeure, relatif,
   estAnnulation, octets, p2, MOI, aLeRole. Chargé après socle/langue.js (I18N, t, tn, LANGUE, LOCALE).
   Nom de l'appli : attribut data-appli de <html>. La langue part dans l'en-tête X-Langue de chaque appel : le serveur
   rédige ses messages {detail, key} dans cette langue. Session perdue (401 auth.requis) : window.sessionPerdue().
   Une appli qui a déjà son propre noyau ne charge pas ce fichier.
   ========================================================================== */
'use strict';

const APPLI_NOYAU = document.documentElement.dataset.appli || 'appli';

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
let MOI = null;                                   // identité courante, posée par la coquille
const NIVEAUX_ROLE = { reader: 1, operator: 2, admin: 3 };
function aLeRole(role) { return !!(MOI && (NIVEAUX_ROLE[MOI.role] || 0) >= (NIVEAUX_ROLE[role] || 9)); }

function esc(v) {
  return String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function nf(n) { return Number(n).toLocaleString(LOCALE); }
function octets(n) {
  if (n === null || n === undefined) return '—';
  const u = [0, 1, 2, 3, 4].map(i => t(`unite.octet.${i}`));
  let i = 0, v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toLocaleString(LOCALE, { maximumFractionDigits: i === 0 ? 0 : 1 })} ${u[i]}`;
}
const p2 = n => String(n).padStart(2, '0');
function _date(v) {
  if (v === null || v === undefined || v === '') return null;
  const d = typeof v === 'number' ? new Date(v * 1000) : new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}
/* date seule (jj/mm/aaaa ou aaaa-mm-jj) ; accepte une date ISO ou des secondes epoch */
function fmtDate(v) {
  const d = _date(v);
  if (!d) return '—';
  return LANGUE === 'fr' ? `${p2(d.getDate())}/${p2(d.getMonth() + 1)}/${d.getFullYear()}` : `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
}
function fmtDateHeure(v) {
  const d = _date(v);
  if (!d) return '—';
  return `${fmtDate(d.toISOString())} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
}
function relatif(v) {
  const d = _date(v);
  if (!d) return '—';
  const s = Math.round((Date.now() - d.getTime()) / 1000), a = Math.abs(s), j = t('unite.j');
  let txt;
  if (a < 60) txt = `${a} s`;
  else if (a < 3600) txt = `${Math.floor(a / 60)} min`;
  else if (a < 86400) { const h = Math.floor(a / 3600), m = Math.floor((a % 3600) / 60); txt = m && h < 3 ? `${h} h ${m} min` : `${h} h`; }
  else { const nj = Math.floor(a / 86400), h = Math.floor((a % 86400) / 3600); txt = h && nj < 3 ? `${nj} ${j} ${h} h` : `${nj} ${j}`; }
  return t(s < 0 ? 'rel.futur' : 'rel.passe', { d: txt });
}

/* toast : toast(msg) ou toast(msg, true) pour une erreur */
function toast(msg, erreur = false) {
  const zone = $('#toasts');
  if (!zone) return;
  const el = document.createElement('div');
  el.className = 'toast' + (erreur === true || erreur === 'error' ? ' erreur' : '');
  el.setAttribute('role', erreur === true ? 'alert' : 'status');
  el.textContent = msg;
  zone.appendChild(el);
  setTimeout(() => el.remove(), erreur === true ? 8000 : 4000);
}
async function copier(texte) {
  try {
    if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(texte);
    else {
      const ta = document.createElement('textarea');
      ta.value = texte; ta.setAttribute('readonly', ''); ta.className = 'hors-ecran';
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
    }
    toast(t('copie.ok'));
  } catch (e) { toast(t('copie.ko', { e: e.message }), true); }
}
function htmlChargement(txt = t('commun.chargement')) {
  return `<div class="chargement"><span class="roue"></span>${esc(txt)}</div>`;
}
function htmlErreur(e) {
  return `<div class="erreur-carte" role="alert"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5l9.5 16.5h-19z"/><path d="M12 10v4.5M12 17.5h.01"/></svg><span>${esc(e && e.message ? e.message : String(e))}</span></div>`;
}
function estAnnulation(e) { return !!(e && e.name === 'AbortError'); }

/* ------------------------------------------------------------------ API */
class ErreurApi extends Error {
  constructor(msg, status, cle = null, data = null) { super(msg); this.status = status; this.cle = cle; this.data = data; }
}
function texteDetail(data, status) {
  if (data && typeof data === 'object' && data.detail !== undefined) {
    const d = data.detail;
    if (typeof d === 'string') return d;
    if (Array.isArray(d)) return d.map(x => (x && x.msg) ? x.msg : String(x)).join(' ; ');
    return JSON.stringify(d);
  }
  const connus = [400, 401, 403, 404, 409, 413, 422, 429, 500, 502, 503, 504];
  return t('http.erreur', { s: status, lib: t(connus.includes(status) ? `http.${status}` : 'http.autre') });
}
/* Un 401 « auth.requis » (pas ou plus de session) renvoie à la connexion ; les autres 401 (code TOTP faux,
   ré-authentification…) sont des réponses à afficher. opts.publique : route de connexion ou d'assistant ;
   opts.brut : rend la Response (téléchargement) ; opts.corpsBrut : corps envoyé tel quel (fichier). */
async function api(chemin, opts = {}) {
  const methode = (opts.method || 'GET').toUpperCase();
  const o = { method: methode, credentials: 'same-origin', headers: Object.assign({ Accept: 'application/json', 'X-Langue': LANGUE }, opts.headers || {}), signal: opts.signal };
  if (methode !== 'GET') {
    o.headers['X-Requested-With'] = APPLI_NOYAU;
    if (opts.corpsBrut !== undefined) { o.headers['Content-Type'] = 'application/octet-stream'; o.body = opts.corpsBrut; }
    else if (opts.body !== undefined) { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(opts.body); }
  }
  let r;
  try { r = await fetch(chemin, o); }
  catch (e) {
    if (e.name === 'AbortError') throw e;
    throw new ErreurApi(t('api.injoignable'), 0);
  }
  if (opts.brut && r.ok) return r;
  const ct = r.headers.get('content-type') || '';
  let data = null;
  try { data = ct.includes('json') ? await r.json() : await r.text(); } catch (e) { if (e.name === 'AbortError') throw e; data = null; }
  const cle = data && typeof data === 'object' ? data.key || null : null;
  if (r.status === 401 && !opts.publique && (!cle || cle === 'auth.requis')) {
    if (typeof window.sessionPerdue === 'function') window.sessionPerdue();
    throw new ErreurApi(t('api.session'), 401, cle);
  }
  if (!r.ok) throw new ErreurApi(texteDetail(data, r.status), r.status, cle, data);
  return data;
}

/* ------------------------------------------------------------------ champ à jetons (groupes OIDC / AD du socle) */
let _idListe = 0;
function champJetons(opts) {
  const valeurs = [...opts.valeurs];
  const boite = document.createElement('div');
  boite.className = 'jetons';
  boite.title = opts.titre || '';
  let saisie;
  if (opts.choix) {
    saisie = document.createElement('select');
    const o0 = document.createElement('option');
    o0.value = ''; o0.textContent = opts.vide || t('jetons.ajouter');
    saisie.appendChild(o0);
    opts.choix.forEach(c => { const o = document.createElement('option'); o.value = c; o.textContent = c; saisie.appendChild(o); });
    saisie.addEventListener('change', () => { ajouter(saisie.value); saisie.value = ''; });
  } else {
    saisie = document.createElement('input');
    saisie.type = 'text';
    saisie.autocomplete = 'off';
    saisie.spellcheck = false;
    const idl = `liste-jetons-${++_idListe}`;
    saisie.setAttribute('list', idl);
    const dl = document.createElement('datalist');
    dl.id = idl;
    boite.appendChild(dl);
    if (opts.suggestions) opts.suggestions.then(liste => {
      liste.forEach(v => { const o = document.createElement('option'); o.value = v; dl.appendChild(o); });
    });
    saisie.addEventListener('keydown', e => {
      if ((e.key === 'Enter' || e.key === ',') && saisie.value.trim()) { e.preventDefault(); ajouter(saisie.value); saisie.value = ''; }
      else if (e.key === 'Backspace' && !saisie.value && valeurs.length) { valeurs.pop(); dessiner(); if (opts.surChangement) opts.surChangement(); }
    });
    saisie.addEventListener('change', () => { if (saisie.value.trim()) { ajouter(saisie.value); saisie.value = ''; } });
  }
  saisie.setAttribute('aria-label', opts.titre || '');
  if (opts.id) saisie.id = opts.id;
  boite.appendChild(saisie);
  boite.addEventListener('click', e => { if (e.target === boite) saisie.focus(); });

  function ajouter(v) {
    v = String(v || '').trim().replace(/,$/, '');
    if (v && !valeurs.includes(v)) { valeurs.push(v); dessiner(); if (opts.surChangement) opts.surChangement(); }
  }
  function dessiner() {
    $$('.jeton', boite).forEach(j => j.remove());
    valeurs.forEach((v, i) => {
      const j = document.createElement('span');
      j.className = 'jeton';
      const lib = document.createElement('span'); lib.textContent = v; lib.title = v;
      const x = document.createElement('button'); x.type = 'button'; x.textContent = '×'; x.title = t('jetons.retirer', { v });
      x.addEventListener('click', ev => { ev.stopPropagation(); valeurs.splice(i, 1); dessiner(); if (opts.surChangement) opts.surChangement(); });
      j.append(lib, x);
      boite.insertBefore(j, saisie);
    });
  }
  dessiner();
  return {
    el: boite,
    valeurs() { if (saisie.tagName === 'INPUT' && saisie.value.trim()) { ajouter(saisie.value); saisie.value = ''; } return [...valeurs]; },
  };
}
