/* SPDX-License-Identifier: AGPL-3.0-or-later
   Exemple du bouton « Setup » et de l'assistant de configuration (setup-exemple.html) : progression simulée en
   mémoire, mêmes règles que ksocle.assistant (étape suivante non faite, étape facultative écartée, fin). */
'use strict';
(function () {
  const q = new URLSearchParams(location.search);
  if (q.get('lang')) document.documentElement.lang = q.get('lang') === 'en' ? 'en' : 'fr';
  const lg = document.documentElement.lang === 'en' ? 'en' : 'fr';
  const L = (fr, en) => ({ fr, en });
  const etapes = [
    ['reseau', L('Réseau', 'Network'), L('Adresse IP, passerelle et carte de management de l\'appliance.', 'IP address, gateway and management interface of the appliance.')],
    ['heure', L('Heure et NTP', 'Time and NTP'), L('Fuseau horaire et serveurs NTP : les codes TOTP et les journaux en dépendent.', 'Time zone and NTP servers: TOTP codes and logs depend on them.')],
    ['dns', L('DNS', 'DNS'), L('Serveurs DNS et domaine de recherche.', 'DNS servers and search domain.')],
    ['acces', L('Accès et TOTP', 'Access and TOTP'), L('Comptes, double authentification (TOTP) et accès centralisé.', 'Accounts, two-factor authentication (TOTP) and central sign-in.')],
    ['sauvegarde', L('Sauvegarde de l\'appli', 'Application backup'), L('Sauvegarde .kbak chiffrée et planifiée vers un partage du réseau.', 'Encrypted, scheduled .kbak backup to a network share.')],
    ['syslog', L('Syslog', 'Syslog'), L('Envoi des journaux vers un serveur syslog.', 'Log forwarding to a syslog server.'), true],
    ['maj', L('Mises à jour', 'Updates'), L('Source des mises à jour et recherche d\'une nouvelle version.', 'Update source and check for a new version.')],
  ];
  const statuts = {};
  const faits = Math.min(Number(q.get('faits') || 3), etapes.length);
  etapes.slice(0, faits).forEach(([id]) => { statuts[id] = 'fait'; });
  let courant = null;
  function etat() {
    const l = etapes.map(([id, titre, aide, fac]) => ({ id, titre: titre[lg], aide: aide[lg], route: '', facultative: !!fac,
      statut: statuts[id] || null, auto: false, fait: !!statuts[id] }));
    const restantes = l.filter(e => !e.fait).map(e => e.id);
    const c = restantes.includes(courant) ? courant : (restantes[0] || null);
    return { total: l.length, faits: l.length - restantes.length, courant: c, termine: !restantes.length, pulse: !!restantes.length, etapes: l };
  }
  const api = {
    lire: async () => etat(),
    poser: async corps => {
      if (corps.aller) { courant = corps.aller; return etat(); }
      if (corps.statut) {
        statuts[corps.etape] = corps.statut;
        const ids = etapes.map(e => e[0]), i = ids.indexOf(corps.etape);
        courant = ids.slice(i + 1).concat(ids.slice(0, i)).find(x => !statuts[x]) || null;
      } else { delete statuts[corps.etape]; courant = corps.etape; }
      return etat();
    },
  };
  const user = document.getElementById('tb-user').parentNode;
  const bouton = KSetup.bouton(user.parentNode, { avant: user, ouvrir: () => ouvrir() });
  bouton.maj(etat());
  document.getElementById('nav').innerHTML = `<div class="nav-group-title">${lg === 'fr' ? 'Administration' : 'Administration'}</div>`
    + `<a class="nav-item" href="#">${lg === 'fr' ? 'Paramètres' : 'Settings'}</a>` + KSetup.htmlEntreeMenu('#setup', { icoClasse: 'ico-violet' });
  const page = document.getElementById('page');
  function accueil() {
    page.innerHTML = `<div class="ph"><div class="ph-txt"><h1>${lg === 'fr' ? 'Tableau de bord' : 'Dashboard'}</h1></div></div>
      <section class="card"><div class="card-body"><p>${lg === 'fr' ? 'Premier login : le bouton Setup de la barre du haut ouvre l\'assistant.' : 'First sign-in: the Setup button in the top bar opens the wizard.'}</p></div></section>`;
  }
  function ouvrir(depart) {
    page.innerHTML = `<div class="ph"><div class="ph-txt"><h1>${KSetup.texte('titre', lg)}</h1></div></div><section class="card"><div id="zone"></div></section>`;
    KSetup.assistant(document.getElementById('zone'), Object.assign({}, api, { depart, surEtat: bouton.maj, fermer: accueil,
      rendre: (e, z) => {
        if (e.id !== 'dns') return false;
        z.innerHTML = `<div class="form-2"><div class="champ"><label for="d1">${lg === 'fr' ? 'Serveur DNS 1' : 'DNS server 1'}</label><input class="input mono" id="d1" value="192.0.2.53"></div>
          <div class="champ"><label for="d2">${lg === 'fr' ? 'Domaine de recherche' : 'Search domain'}</label><input class="input mono" id="d2" value="exemple.lan"></div></div>`;
        return true;
      } }));
  }
  document.querySelector('[data-route="setup"]').addEventListener('click', ev => { ev.preventDefault(); ouvrir(etapes[0][0]); });
  if (q.get('vue') === 'assistant' || q.get('vue') === 'fin') ouvrir(); else accueil();
})();
