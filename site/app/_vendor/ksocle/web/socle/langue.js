// SPDX-License-Identifier: AGPL-3.0-or-later
/* Socle — textes de l'interface, première brique chargée : crée LANGUE, LOCALE, I18N, t(), tn() et textes(), avec les
   textes du noyau et de la coquille. Ensuite l'appli ajoute les siens par textes([[clé, français, anglais], …]), puis
   socle/i18n.js ceux de l'administration. Langue : attribut lang de <html>, posé par socle/prefs.js. */
'use strict';

const LANGUE = document.documentElement.lang === 'en' ? 'en' : 'fr';
const LOCALE = LANGUE === 'en' ? 'en-GB' : 'fr-FR';
const I18N = { fr: {}, en: {} };
function t(cle, params) {
  const d = I18N[LANGUE];
  let s = Object.prototype.hasOwnProperty.call(d, cle) ? d[cle] : (Object.prototype.hasOwnProperty.call(I18N.en, cle) ? I18N.en[cle] : cle);
  if (params) s = s.replace(/\{(\w+)\}/g, (m, k) => (params[k] !== undefined && params[k] !== null ? String(params[k]) : m));
  return s;
}
/* pluriel : clé.1 (fr : 0 et 1 ; en : 1) ou clé.n */
function tn(cle, n, params) {
  const un = LANGUE === 'fr' ? Math.abs(n) < 2 : n === 1;
  return t(`${cle}.${un ? '1' : 'n'}`, params);
}
function textes(liste) { for (const [k, fr, en] of liste) { I18N.fr[k] = fr; I18N.en[k] = en; } }

textes([
  ['api.session', 'Session expirée : reconnectez-vous.', 'Session expired: sign in again.'],
  ['copie.ok', 'Copié dans le presse-papiers.', 'Copied to clipboard.'],
  ['copie.ko', 'Copie impossible : {e}', 'Copy failed: {e}'],
  ['unite.j', 'j', 'd'],
  ['rel.passe', 'il y a {d}', '{d} ago'], ['rel.futur', 'dans {d}', 'in {d}'],
  ['unite.octet.0', 'o', 'B'], ['unite.octet.1', 'Ko', 'KB'], ['unite.octet.2', 'Mo', 'MB'], ['unite.octet.3', 'Go', 'GB'], ['unite.octet.4', 'To', 'TB'],
  ['jetons.ajouter', 'Ajouter…', 'Add…'], ['jetons.retirer', 'Retirer {v}', 'Remove {v}'],
  ['tb.menu', 'Menu', 'Menu'], ['tb.connecte', 'Connecté : {u}', 'Signed in: {u}'],
  ['nav.aria', 'Navigation principale', 'Main navigation'], ['nav.version', 'Version {v}', 'Version {v}'],
]);
