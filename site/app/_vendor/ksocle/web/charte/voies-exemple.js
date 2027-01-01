/* SPDX-License-Identifier: AGPL-3.0-or-later
   API simulée et page de l'exemple voies-exemple.html (données fictives). Chargé après socle/voies.js. */
'use strict';
(function () {
  const q = new URLSearchParams(location.search), cas = q.get('cas') || 'attente', en = LANGUE === 'en';
  const l = (fr, an) => (en ? an : fr);
  const T = Date.now() / 1000;
  const appli = { couche: 'appli', nom: 'exemple', de: '1.4.0', version: '1.4.1', paire: '0.0.3:1.4.1' };
  const socle = { couche: 'socle', nom: 'socle', de: '0.0.3', version: '0.0.4', paire: '0.0.4:1.4.0' };
  const noyau = ['noyau', 'premiere', 'complet'].includes(cas);
  const img = noyau ? socle : appli;
  const fini = (voie, resultat, plus) => Object.assign({ id: 'x1', voie, voie_prise: voie, cible: appli, raison: '', resultat, debut: T - 200, fin: T - 120, coupure_s: 12.4, ecartees: [], etapes: [] }, plus);
  const E = {
    attente: cas === 'rien' || ['reussie', 'repli', 'retour'].includes(cas) ? null : img, demarrage: 'complet', a_prouver: cas === 'rien' ? '0.0.3' : null,
    permises: ['services', 'soft-reboot', 'kexec', 'complet'], reglages: { services: true, soft_reboot: true, kexec: true }, kexec_materiel: cas === 'noyau' ? 'ok' : null,
    occupe: cas === 'occupe' ? [l('collecte en cours', 'collection in progress')] : [], intouchables: cas === 'intouchable' ? [l('restauration en cours', 'restore in progress')] : [], bloques: cas === 'bloque' ? [l('collecte en cours', 'collection in progress')] : [], pause: false,
    suivi: { reussie: fini('services', 'reussie'),
      repli: fini('soft-reboot', 'repli', { voie_prise: 'complet', coupure_s: 74, raison: l('voie soft-reboot non aboutie, redémarrage complet à la place', 'soft-reboot path did not complete, full reboot instead') }),
      retour: fini('services', 'retour', { coupure_s: 41, raison: l('la nouvelle version ne répond pas', 'the new version does not answer') }),
      annulee: fini('services', 'annulee', { coupure_s: null, raison: l('l\'appli demande d\'attendre : collecte en cours', 'the application asks to wait: collection in progress') }) }[cas] || null,
    historique: cas === 'rien' ? [] : [
      fini('complet', 'reussie', { cible: Object.assign({}, socle, { de: '0.0.2', version: '0.0.3' }), fin: T - 40 * 86400, coupure_s: 96 }),
      fini('services', 'reussie', { cible: Object.assign({}, appli, { de: '1.3.9', version: '1.4.0' }), fin: T - 21 * 86400, coupure_s: 11.2 })],
  };
  const court = l('le socle change', 'the base changes'), nx = l('le noyau change', 'the kernel changes');
  const DECISION = {
    services: { voie: 'services', raison: l('seuls des fichiers de l\'appli changent', 'only application files change'), ecartees: [] },
    'soft-reboot': { voie: 'soft-reboot', raison: l('le noyau ne change pas', 'the kernel does not change'), ecartees: [{ voie: 'services', raison: l('une voie plus longue a été demandée', 'a longer path was requested') }] },
    kexec: { voie: 'kexec', raison: l('le noyau ou ses modules changent', 'the kernel or its modules change'), ecartees: [{ voie: 'services', raison: court }, { voie: 'soft-reboot', raison: nx }] },
    complet: { voie: 'complet', raison: l('aucune voie plus courte n\'est sûre ici', 'no shorter path is safe here'), ecartees: [{ voie: 'services', raison: court }, { voie: 'soft-reboot', raison: nx },
      { voie: 'kexec', raison: cas === 'premiere' ? l('jamais essayée sur ce matériel : la demander une première fois, console à portée', 'never tried on this hardware: request it a first time, with the console within reach')
        : l('noyau verrouillé, clé de signature du noyau Debian inconnue de lui : il refuse d\'en lancer un autre', 'locked-down kernel, which does not know the Debian kernel signing key: it refuses to launch another one') }] },
  };
  E.boot_id = 'a'; E.demarre_ts = T - 86400;
  let coupe = false;                       /* service arrêté pendant la bascule simulée */
  const attendre = ms => new Promise(r => setTimeout(r, ms));
  const erreur = (msg, status) => Object.assign(new Error(msg), { status });
  const preuve = b => { if (b.machine !== 'exemple-01' || b.secret !== 'exemple') throw erreur(l('confirmation refusée : nom de la machine ou mot de passe de l\'appliance', 'confirmation refused: machine name or appliance password'), 409); };
  const pas = Number(q.get('pas')) || 900;
  async function jouer(s) {
    const etape = n => { s.etapes = [...s.etapes, { nom: n, ts: Date.now() / 1000 }]; E.suivi = Object.assign({}, s); };
    s.etapes = []; s.resultat = 'en_cours'; s.fin = null; s.coupure_s = null;
    etape('demandée'); await attendre(pas); etape('vérification'); await attendre(pas); etape('préparation'); await attendre(pas);
    etape('arrêt des services'); await attendre(300); coupe = true; await attendre(q.get('fige') ? 1e9 : 4 * pas); etape('démarrage des services'); coupe = false; await attendre(2 * pas);
    Object.assign(s, { resultat: 'reussie', fin: Date.now() / 1000, coupure_s: 11.8 }); E.attente = null; E.suivi = Object.assign({}, s); E.historique = [...E.historique, E.suivi];
  }
  if (cas === 'cours') jouer({ id: 'x2', voie: 'services', cible: appli });
  const avant = window.api;
  window.api = async function (chemin, o = {}) {
    if (!chemin.startsWith('/api/v1/immuable')) return avant(chemin, o);
    await attendre(30);
    if (coupe) throw erreur(l('Serveur injoignable', 'Server unreachable'), 0);
    if (chemin.endsWith('/voie')) return JSON.parse(JSON.stringify(E));
    const b = o.body || {};
    if (chemin.endsWith('/decision')) {
      await attendre(400);
      if (cas === 'occupe') return { voie: null, raison: l('l\'appli demande d\'attendre : collecte en cours', 'the application asks to wait: collection in progress'), ecartees: [] };
      const d = DECISION[b.voie || (cas === 'noyau' ? 'kexec' : noyau ? 'complet' : 'services')];
      return cas === 'complet' && b.voie === 'kexec' ? { voie: null, raison: DECISION.complet.ecartees[2].raison, ecartees: DECISION.complet.ecartees } : d;
    }
    preuve(b);
    if (chemin.endsWith('/activer')) { const s = { id: 'x3', voie: b.voie, cible: img }; jouer(s); return Object.assign({}, s); }
    if (chemin.endsWith('/redemarrage')) {
      if (E.intouchables.length) throw erreur(`${E.intouchables.join(', ')}${l(' : attendre la fin, ni extinction ni redémarrage avant (travail figé : redémarrer depuis la console)', ': wait for it to finish, no shutdown or restart before (stuck task: restart from the console)')}`, 409);
      if (E.occupe.length && !b.forcer) throw erreur(`${E.occupe.join(', ')}${l(' : le redémarrage complet l\'interromprait (à confirmer)', ': the full reboot would interrupt it (to be confirmed)')}`, 409);
      setTimeout(() => { coupe = true; }, pas); setTimeout(() => { coupe = false; E.boot_id = 'b'; E.demarre_ts = Date.now() / 1000; E.occupe = []; }, 5 * pas);
      return { resultat: 'redémarrage' };
    }
    if (chemin.endsWith('/reglages')) { Object.assign(E.reglages, b.voies); return { voies: E.reglages }; }
    throw erreur('?', 404);
  };
  SOCLE_MENU.splice(5, 0, { route: 'immuable', cle: 'mv.fenetre', ico: 'bouclier', role: 'admin' });
  SOCLE_ECRANS.immuable = { titre: 'mv.fenetre', role: 'admin', fn(page, ctx) {
    page.innerHTML = `${entetePage(l('Système immuable', 'Immutable system'))}<section class="card"><div class="card-head">${ICA.m_maj}<span class="card-title">${esc(t('mv.fenetre'))}</span></div><div class="card-body" id="im-voies"></div></section>`;
    const V = panneauVoies(ctx, {});
    window.VOIES = V;
    $('#im-voies', page).replaceChildren(V.el);
    if (cas === 'bloque') V.alertes({ 'exemple-maj-retenue': { titre: 'Mise à jour retenue', titre_en: 'Update held back', message: 'mise à jour installée mais retenue depuis plus d\'un jour : si rien d\'utile ne tourne, demander un redémarrage complet', message_en: 'an installed update has been held back for more than a day: if nothing useful is running, ask for a full restart' } });
  } };
})();
