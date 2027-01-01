/* SPDX-License-Identifier: AGPL-3.0-or-later
   Administration › Système immuable (appliance .iso / .ova seulement ; même fichier dans les appliances du socle) :
   les deux images signées, socle et appli (version, autre emplacement, essai, refus, paire en service, fenêtre de
   support), intégrité, disques, liaison du disque de données à la machine, alertes,
   configuration signée (versions, différences, retour, renvoi syslog et langue ; clé de signature absente, disque de
   données absent ou refusé, dernier enregistrement en échec), mise à jour par étapes, une image à la
   fois (GitHub, miroir https ou fichiers envoyés), mise en service avec ou sans redémarrage (carte de ksocle, voies.js), bascule d'une image vers son autre emplacement,
   redémarrage « nettoyage », accès système (mot de passe root, shell, SSH, clés), réinitialisation, réinstallation depuis
   l'ISO, mot de passe de l'appliance. Routes /api/v1/immuable/* (ksocle.appliance.page) relayées au moteur root, qui revérifie chaque
   confirmation (nom de la machine + mot de passe de l'appliance).
   Chargé après socle.js et avant app.js : ajoute l'écran « immuable » à SOCLE_ECRANS et l'entrée à SOCLE_MENU ;
   l'entrée est retirée du menu hors appliance (GET /api/v1/immuable → actif: false). */
'use strict';

Object.assign(I18N.fr, {
  'im.titre': 'Système immuable', 'im.inactif': 'Cette page ne sert que sur l\'appliance immuable (.iso, .ova).',
  'im.image': 'Image système', 'im.version': 'Version en service', 'im.vide': 'vide', 'im.essai': 'Démarrage d\'essai à confirmer (contrôle de santé en cours)',
  'im.integrite': 'Intégrité', 'im.integrite_lancer': 'Contrôler maintenant', 'im.integrite_ok': 'Image conforme',
  'im.integrite_ko': 'Écart détecté', 'im.attester': 'Attestation', 'im.disques': 'Intégrité et disques',
  'im.conf': 'Partition de configuration', 'im.donnees': 'Disque de données', 'im.libre': '{l} libres sur {t}',
  'im.alertes': 'Alertes', 'im.aucune_alerte': 'Aucune alerte.', 'im.acquitter': 'Acquitter',
  'im.config': 'Configuration signée', 'im.config_aide': 'Chaque modification (console, page, premier démarrage) crée une version signée ; une version modifiée hors de l\'interface est refusée au démarrage.',
  'im.n': 'Version', 'im.quand': 'Date', 'im.auteur': 'Auteur', 'im.motif': 'Motif', 'im.voir': 'Différences',
  'im.retour': 'Revenir à cette version', 'im.courante': 'en service', 'im.aucune_diff': 'Identique à la version en service.',
  'im.syslog': 'Renvoi des journaux du système (hôte[:port], UDP)', 'im.langue': 'Langue de la console',
  'im.enregistrer': 'Enregistrer', 'im.identite_console': 'Nom, cartes réseau, VLAN, passerelle, DNS, NTP et fuseau se règlent sur la console de la machine (menu après connexion) : un changement de réseau y est un essai annulé seul sans confirmation.',
  'im.maj': 'Mise à jour par image', 'im.source': 'Source', 'im.source_github': 'Releases GitHub publiques',
  'im.source_envoi': 'Fichiers envoyés depuis ce navigateur', 'im.source_miroir': 'Miroir https',
  'im.verifier': 'Rechercher', 'im.a_jour': 'À jour : aucune image à installer.',
  'im.rien_source': 'Aucune image plus récente dans cette source.', 'im.pub_ancienne': 'La liste des versions de cette source date de {n} jours : la source est peut-être figée (miroir arrêté) et des mises à jour de sécurité peuvent manquer.',
  'im.pub_inconnue': 'L\'âge de la liste des versions de cette source est inconnu (liste sans date, ou horloge de la machine en retard) : des mises à jour de sécurité peuvent manquer.',
  'im.envoyer': 'Envoyer des fichiers', 'im.envoyes': 'Fichiers envoyés : {l}',
  'im.vider': 'Vider', 'im.maj_cours': 'Mise à jour en cours…', 'im.maj_journal': 'Journal de la mise à jour',
  'im.maj_aide': 'Le socle et l\'appli se mettent à jour séparément, une image à la fois. L\'image est écrite dans son emplacement libre, puis mise en service depuis la carte « Mise en service », avec ou sans redémarrage ; sans démarrage sain, retour automatique à la version précédente.',
  'im.socle': 'Socle', 'im.col_image': 'Image', 'im.col_autre': 'Autre emplacement', 'im.col_detail': 'Détail', 'im.col_etat': 'État', 'im.col_action': 'Action',
  'im.images_legende': 'Images en service : socle et appli',
  'im.images_aide': 'Deux images signées sont superposées au démarrage : le socle (Debian, noyau, systemd), commun à toutes les appliances, et l\'appli ({a} et la bibliothèque ksocle-immuable-app).',
  'im.bascule_aide': 'Revenir à l\'autre version : pour le socle, la bascule vaut pour un seul démarrage, le suivant reprend la version habituelle ; pour l\'appli, la version reprise reste en service après un démarrage sain.',
  'im.images_absentes': 'État des deux images indisponible.',
  'im.noyau': 'Noyau {v}', 'im.ksocle': 'ksocle-immuable-app {v}', 'im.plage': 'Socle accepté : de {a} à {b}',
  'im.verifiee': 'vérifiée au démarrage', 'im.non_chargee': 'non chargée', 'im.a_confirmer': 'essai à confirmer', 'im.a_essayer': 'à mettre en service',
  'im.essai_refuse': 'version refusée', 'im.en_echec': 'démarrage en échec',
  'im.paire': 'Paire en service', 'im.support': 'Fenêtre de support', 'im.compat': 'Compatibilité',
  'im.compat_ok': 'conforme', 'im.compat_ko': 'non conforme',
  'im.sup_courante': 'courante', 'im.sup_precedente': 'précédente', 'im.sup_ancienne': 'ancienne, à mettre à jour', 'im.sup_inconnue': 'inconnue',
  'im.sup_courante_aide': 'Paire validée la plus récente ; prise en charge.',
  'im.sup_precedente_aide': 'Une paire validée plus récente existe ; celle-ci reste prise en charge.',
  'im.sup_ancienne_aide': 'Cette paire n\'est plus prise en charge : installer la mise à jour.',
  'im.sup_inconnue_aide': 'Cette paire ne figure pas dans la liste signée des paires validées, ou la liste est absente.',
  'im.refus_titre': 'Image de l\'appli refusée au démarrage : {e}.',
  'im.refus_suite': 'La version {v} de {a} est en service.', 'im.refus_seul': 'Aucune image de l\'appli n\'est en service.',
  'im.seul_titre': 'Démarrage sur le socle seul : aucune image de l\'appli n\'a été chargée.',
  'im.seul_suite': '{a} ne fonctionne pas et aucune mise à jour n\'est possible depuis cette page. Démarrer sur l\'image ISO et choisir « Dépanner une machine installée ».',
  'im.att_redem': '{i} : image en attente de mise en service.',
  'im.att_redem_suite': 'La carte « Mise en service » dit comment. Aucune autre mise à jour ni bascule n\'est possible d\'ici là.',
  'im.att_valid': '{i} : image à l\'essai, en attente de validation.',
  'im.att_valid_suite': 'Le contrôle de santé la confirme automatiquement ; sans démarrage sain, la machine revient à la version précédente. Aucune autre mise à jour ni bascule n\'est possible d\'ici là.',
  'im.etapes': 'Mise à jour en {n} étape(s) :', 'im.etape': '{nom} {de} → {vers}',
  'im.installer_etape': 'Installer l\'étape 1 : {i}',
  'im.etape_suite': 'Seule la première étape est installée. L\'étape suivante se lance après la mise en service : revenir sur cette page et rechercher de nouveau.',
  'im.etape_unique': 'Une fois installée, elle se met en service depuis la carte « Mise en service ».',
  'im.verif_echec': 'Recherche impossible : {e}.',
  'im.fichiers': 'Fichiers à envoyer, tels que publiés :', 'im.f_socle': 'Image du socle', 'im.f_appli': 'Image de l\'appli', 'im.f_paires': 'Liste des paires validées (toujours nécessaire)',
  'im.basculer': 'Redémarrer sur la version {v}', 'im.nettoyage': 'Redémarrage « nettoyage »',
  'im.nettoyage_aide': 'Redémarre sur l\'image vérifiée : tout ce qui a été écrit hors du disque de données est effacé.',
  'im.acces': 'Accès système', 'im.acces_aide': 'Compte root de la machine. Son mot de passe ouvre le menu de la console ; le shell et SSH ne s\'ouvrent que pour la durée choisie. Commandes journalisées ; ce qui est changé à la main disparaît au redémarrage.',
  'im.acces_etat': 'Shell et SSH', 'im.acces_ferme': 'fermés', 'im.acces_console': 'shell à la console', 'im.acces_ssh': 'shell à la console et SSH',
  'im.nom_transmis': '{p} (nom non vérifié)', 'im.acces_fin': 'jusqu\'au {f}, ouvert par {p}', 'im.acces_permanent': 'jusqu\'à désactivation, ouvert par {p}', 'im.acces_reseaux': 'Réseaux autorisés en SSH', 'im.acces_tous': 'tous',
  'im.root': 'Mot de passe root', 'im.root_defini': 'défini', 'im.root_absent': 'non défini', 'im.root_definir': 'Définir le mot de passe root', 'im.root_changer': 'Changer le mot de passe root',
  'im.root_exige': 'À définir avant d\'ouvrir l\'accès système.', 'im.root_nouveau': 'Nouveau mot de passe root (12 caractères au moins)', 'im.root_encore': 'Le même, une seconde fois', 'im.root_differents': 'Les deux mots de passe sont différents.',
  'im.root_change': 'Mot de passe root enregistré.', 'im.root_depannage': 'Redéfini depuis le support d\'installation le {d} : si ce n\'est pas vous, le changer.',
  'im.acces_ouvrir': 'Ouvrir l\'accès système', 'im.acces_changer': 'Changer la durée ou SSH', 'im.acces_fermer': 'Fermer maintenant', 'im.acces_fermer_aide': 'Les sessions ouvertes sont fermées.',
  'im.duree': 'Durée', 'im.duree_1h': '1 heure', 'im.duree_8h': '8 heures', 'im.duree_permanent': 'Jusqu\'à désactivation (redémarrages compris)', 'im.avec_ssh': 'Ouvrir aussi SSH (port 22)',
  'im.reseaux': 'Réseaux autorisés en SSH, séparés par des virgules (vide : tous)',
  'im.cles': 'Clés SSH de root', 'im.cles_aucune': 'aucune : mot de passe seulement', 'im.cles_changer': 'Changer les clés SSH', 'im.cles_champ': 'Clés publiques, une par ligne', 'im.cles_aide': 'Cette liste remplace la précédente ; vide, elle retire toutes les clés. Clés ed25519, ecdsa, ou rsa de 3072 bits au moins, sans option.',
  'im.b_acces': 'Accès système ouvert ({q})', 'im.b_ssh_actif': 'SSH actif', 'im.b_voir': 'Voir',
  'im.crt': 'Certificat HTTPS', 'im.crt_aide': 'Certificat présenté par cette interface. Le remplacer relance l\'interface quelques secondes ; un travail en cours n\'est jamais interrompu.',
  'im.crt_sujet': 'Sujet', 'im.crt_emetteur': 'Émetteur', 'im.crt_autosigne': 'autosigné', 'im.crt_noms': 'Noms et adresses', 'im.crt_fin': 'Expire le', 'im.crt_expire': 'expiré', 'im.crt_sha': 'Empreinte SHA-256', 'im.crt_absent': 'illisible',
  'im.crt_importer': 'Importer un certificat', 'im.crt_refaire': 'Refaire un certificat autosigné', 'im.crt_pem': 'Certificat (PEM), suivi des intermédiaires', 'im.crt_cle': 'Clé privée (PEM), sans phrase de passe',
  'im.crt_fait': 'Certificat remplacé : l\'interface redémarre, recharger la page dans quelques secondes.', 'im.crt_meme': 'Ce certificat est déjà en service.',
  'im.eteindre': 'Éteindre la machine', 'im.eteindre_aide': 'L\'interface ne répondra plus : la machine se rallume depuis l\'hyperviseur, sa carte de gestion ou son bouton.', 'im.eteindre_forcer': 'Interrompre ce qui est en cours', 'im.eteindre_lance': 'Extinction demandée : la machine s\'arrête.',
  'im.reinit': 'Réinitialiser l\'appliance', 'im.reinit_aide': 'La configuration est d\'abord sauvegardée, puis la machine redémarre et reprend comme à la première mise en service. Pour retirer aussi les images, réinstaller depuis l\'ISO.',
  'im.reinit_reglages': 'Effacer les réglages', 'im.reinit_reglages_aide': 'Réglages, comptes, certificat et clés d\'accès effacés ; les données de {a} et son journal d\'audit sont gardés.',
  'im.reinit_donnees': 'Effacer réglages et données', 'im.reinit_donnees_aide': 'Tout ce que contient le disque de données de {a} est effacé, sans retour possible.',
  'im.reinit_lance': 'Réinitialisation demandée : la machine redémarre.',
  'im.reinstaller': 'Réinstaller sur un disque', 'im.reinstaller_aide': 'Machine démarrée par « Dépanner une machine installée » de l\'ISO : réécrit le système sur le disque choisi (données gardées).',
  'im.ecart_titre': '{n} réglage(s) en service différent(s) de la version signée {v}.',
  'im.ecart_suite': 'Changés hors de cette interface, vus le {d}. Rien n\'a été enregistré ni corrigé : garder les réglages en service, ou remettre la version signée.',
  'im.ecart_reglage': 'Réglage', 'im.ecart_signe': 'Version signée', 'im.ecart_service': 'En service', 'im.ecart_absent': 'absent', 'im.ecart_reste': '{n} autre(s) différence(s) non affichée(s).',
  'im.ecart_garder': 'Garder les réglages en service', 'im.ecart_remettre': 'Remettre la version signée',
  'im.enregistre_en': 'Enregistré en version {n}.', 'im.remis': 'Version signée {n} remise en service.', 'im.remis_redemarre': 'Version {n} enregistrée : elle sera en service après le redémarrage.',
  'im.dist': 'Versions gardées sur la destination de sauvegarde', 'im.dist_aide': 'Copies chiffrées de la configuration, envoyées à la destination réglée dans la sauvegarde de l\'application.',
  'im.dist_lister': 'Chercher sur la destination', 'im.dist_aucune': 'Aucune version utilisable sur la destination.', 'im.dist_non': 'Aucune destination distante n\'est réglée (sauvegarde de l\'application).',
  'im.dist_refusees': '{n} fichier(s) refusé(s) : illisible(s), ou venant d\'une autre machine.', 'im.dist_panne': 'Destination injoignable : {e}', 'im.dist_reprendre': 'Reprendre cette version', 'im.dist_machine': 'Machine',
  'im.dist_incomplete': 'Destination lente : la liste est incomplète, recommencer.',
  'im.dist_diff': 'Différences avec la version en service',
  'im.mdp': 'Mot de passe de l\'appliance', 'im.mdp_aide': 'Confirme les actions sensibles et ouvre la console. Détenu par le système (jamais par la base de l\'appli ni par une sauvegarde).',
  'im.mdp_nouveau': 'Nouveau mot de passe (12 caractères au moins)', 'im.mdp_change': 'Mot de passe de l\'appliance changé.',
  'im.conf_titre': 'Confirmation', 'im.conf_texte': '{a} : saisir le nom de la machine ({h}) et le mot de passe de l\'appliance.',
  'im.machine': 'Nom de la machine', 'im.mdp_actuel': 'Mot de passe de l\'appliance', 'im.fait': 'Fait.',
  'im.reglages': 'Réglages du système immuable', 'im.reglages_aide': 'Contrôle d\'intégrité, nettoyage planifié, console, délais (JSON). Un réglage qui affaiblit un contrôle demande la confirmation.',
  'im.absent': 'absent : état en RAM', 'im.lie': 'Disque de données lié à la machine', 'im.lie_refuse': 'refusé au démarrage',
  'im.lie_jeton': 'lié par l\'UUID et le jeton de liaison', 'im.lie_uuid': 'lié par l\'UUID seul', 'im.lie_non': 'pas encore lié',
  'im.lie_candidats': '{n} disques candidats',
  'im.lie_refuse_aide': '{d} : jeton de liaison absent ou différent, disque non monté.',
  'im.lie_jeton_aide': 'Seul le disque qui porte l\'étiquette, l\'UUID et le jeton est monté au démarrage ; le jeton n\'est jamais affiché.',
  'im.lie_uuid_aide': 'Le jeton de liaison est posé au prochain démarrage ; d\'ici là, un disque qui recopierait l\'UUID serait accepté.',
  'im.lie_non_aide': 'La liaison se fait au premier démarrage avec un disque de données.',
  'im.refuse_titre': 'Disque de données refusé au démarrage : {d} porte l\'étiquette et l\'UUID du disque lié à cette machine, mais pas son jeton de liaison.',
  'im.refuse_suite': 'Il n\'a pas été monté : l\'état de {a} est en RAM et sera perdu au redémarrage. Si le disque a été remplacé volontairement : ouvrir l\'accès système, lancer « socle lier-donnees --forcer » dans le shell de root, puis redémarrer ; le disque présent est alors lié à la machine.',
  'im.candidats_titre': '{n} disques pouvaient être pris pour le disque de données à ce démarrage.',
  'im.candidats_suite': 'Sans jeton de liaison pour les départager, la liaison n\'est pas scellée ; une machine liée par l\'UUID seul n\'en monte aucun. Retirer le disque en trop puis redémarrer, ou ouvrir l\'accès système et lancer « socle lier-donnees --forcer » dans le shell de root.',
  'im.indispo_titre': 'Disque de données absent ou refusé : la configuration signée ne peut pas être vérifiée.',
  'im.indispo_suite': '{n} version(s) présente(s), aucune appliquée : sans le disque de données, la clé de signature est hors d\'atteinte ; ce ne sont pas des versions modifiées. Voir « Disque de données lié à la machine » dans la carte Intégrité et disques.',
  'im.cle_titre': 'Clé de signature de la configuration absente du disque de données (disque neuf ou remplacé).',
  'im.cle_suite': '{n} version(s) enregistrée(s) ne peuvent plus être vérifiées ; aucune n\'a été réappliquée au démarrage. Restaurer la sauvegarde de l\'application ou reconfigurer la machine. Le prochain enregistrement crée une nouvelle clé : les versions d\'avant resteront refusées.',
  'im.echec_titre': 'Le dernier enregistrement de la configuration a échoué : {e}.',
  'im.echec_suite': 'En échec depuis le {d} ({n} essai(s)). Les changements faits depuis ne sont dans aucune version signée : après un redémarrage, c\'est la version {v} qui serait réappliquée.',
  'im.cle': 'Clé de signature de la configuration', 'im.cle_absente': 'absente du disque de données',
  'im.enreg': 'Dernier enregistrement', 'im.enreg_echec': 'en échec depuis le {d}', 'im.enreg_erreur': 'Erreur d\'enregistrement',
  'im.enreg_essais': '{n} essai(s), dernier le {d}', 'im.erreur_inconnue': 'erreur inconnue',
  'im.signature': 'Signature', 'im.sig_refusee': 'refusée', 'im.sig_inverifiable': 'invérifiable',
});
Object.assign(I18N.en, {
  'im.titre': 'Immutable system', 'im.inactif': 'This page only applies to the immutable appliance (.iso, .ova).',
  'im.image': 'System image', 'im.version': 'Running version', 'im.vide': 'empty', 'im.essai': 'Trial boot to be confirmed (health check in progress)',
  'im.integrite': 'Integrity', 'im.integrite_lancer': 'Check now', 'im.integrite_ok': 'Image matches',
  'im.integrite_ko': 'Difference found', 'im.attester': 'Attestation', 'im.disques': 'Integrity and disks',
  'im.conf': 'Configuration partition', 'im.donnees': 'Data disk', 'im.libre': '{l} free of {t}',
  'im.alertes': 'Alerts', 'im.aucune_alerte': 'No alert.', 'im.acquitter': 'Acknowledge',
  'im.config': 'Signed configuration', 'im.config_aide': 'Every change (console, page, first boot) creates a signed version; a version changed outside the interface is refused at boot.',
  'im.n': 'Version', 'im.quand': 'Date', 'im.auteur': 'Author', 'im.motif': 'Reason', 'im.voir': 'Differences',
  'im.retour': 'Go back to this version', 'im.courante': 'running', 'im.aucune_diff': 'Same as the running version.',
  'im.syslog': 'System log forwarding (host[:port], UDP)', 'im.langue': 'Console language',
  'im.enregistrer': 'Save', 'im.identite_console': 'Name, network cards, VLANs, gateway, DNS, NTP and time zone are set on the machine console (menu after sign-in): a network change there is a trial, rolled back on its own unless confirmed.',
  'im.maj': 'Image update', 'im.source': 'Source', 'im.source_github': 'Public GitHub releases',
  'im.source_envoi': 'Files uploaded from this browser', 'im.source_miroir': 'https mirror',
  'im.verifier': 'Check', 'im.a_jour': 'Up to date: no image to install.',
  'im.rien_source': 'No newer image in this source.', 'im.pub_ancienne': 'The version list of this source is {n} days old: the source may be frozen (stopped mirror) and security updates may be missing.',
  'im.pub_inconnue': 'The age of this source\'s version list is unknown (undated list, or machine clock running late): security updates may be missing.',
  'im.envoyer': 'Upload files', 'im.envoyes': 'Uploaded files: {l}',
  'im.vider': 'Clear', 'im.maj_cours': 'Update in progress…', 'im.maj_journal': 'Update log',
  'im.maj_aide': 'The base and the application are updated separately, one image at a time. The image is written to its free slot, then put into service from the "Putting into service" card, with or without a restart; without a healthy start, the machine goes back to the previous version automatically.',
  'im.socle': 'Base', 'im.col_image': 'Image', 'im.col_autre': 'Other slot', 'im.col_detail': 'Details', 'im.col_etat': 'Status', 'im.col_action': 'Action',
  'im.images_legende': 'Running images: base and application',
  'im.images_aide': 'Two signed images are stacked at boot: the base (Debian, kernel, systemd), shared by all appliances, and the application ({a} and the ksocle-immuable-app library).',
  'im.bascule_aide': 'Going back to the other version: for the base, the switch lasts for a single boot, the next one returns to the usual version; for the application, the restored version stays in service after a healthy boot.',
  'im.images_absentes': 'Status of the two images unavailable.',
  'im.noyau': 'Kernel {v}', 'im.ksocle': 'ksocle-immuable-app {v}', 'im.plage': 'Accepted base: {a} to {b}',
  'im.verifiee': 'verified at boot', 'im.non_chargee': 'not loaded', 'im.a_confirmer': 'trial to be confirmed', 'im.a_essayer': 'to be put into service',
  'im.essai_refuse': 'version rejected', 'im.en_echec': 'boot failed',
  'im.paire': 'Running pair', 'im.support': 'Support window', 'im.compat': 'Compatibility',
  'im.compat_ok': 'compliant', 'im.compat_ko': 'not compliant',
  'im.sup_courante': 'current', 'im.sup_precedente': 'previous', 'im.sup_ancienne': 'old, update required', 'im.sup_inconnue': 'unknown',
  'im.sup_courante_aide': 'Most recent validated pair; supported.',
  'im.sup_precedente_aide': 'A more recent validated pair exists; this one is still supported.',
  'im.sup_ancienne_aide': 'This pair is no longer supported: install the update.',
  'im.sup_inconnue_aide': 'This pair is not in the signed list of validated pairs, or the list is missing.',
  'im.refus_titre': 'Application image rejected at boot: {e}.',
  'im.refus_suite': 'Version {v} of {a} is running.', 'im.refus_seul': 'No application image is running.',
  'im.seul_titre': 'Started on the base only: no application image was loaded.',
  'im.seul_suite': '{a} is not running and no update is possible from this page. Boot from the ISO image and choose “Troubleshoot an installed machine”.',
  'im.att_redem': '{i}: image waiting to be put into service.',
  'im.att_redem_suite': 'The "Putting into service" card tells how. No other update or switch is possible until then.',
  'im.att_valid': '{i}: image on trial, waiting for validation.',
  'im.att_valid_suite': 'The health check confirms it automatically; without a healthy boot, the machine goes back to the previous version. No other update or switch is possible until then.',
  'im.etapes': 'Update in {n} step(s):', 'im.etape': '{nom} {de} → {vers}',
  'im.installer_etape': 'Install step 1: {i}',
  'im.etape_suite': 'Only the first step is installed. The next step starts once it is in service: come back to this page and check again.',
  'im.etape_unique': 'Once installed, it is put into service from the "Putting into service" card.',
  'im.verif_echec': 'Check failed: {e}.',
  'im.fichiers': 'Files to upload, as published:', 'im.f_socle': 'Base image', 'im.f_appli': 'Application image', 'im.f_paires': 'List of validated pairs (always required)',
  'im.basculer': 'Restart on version {v}', 'im.nettoyage': '"Cleanup" restart',
  'im.nettoyage_aide': 'Restarts on the verified image: everything written outside the data disk is wiped.',
  'im.acces': 'System access', 'im.acces_aide': 'The machine\'s root account. Its password opens the console menu; the shell and SSH only open for the chosen time. Commands are logged; manual changes are lost at the next restart.',
  'im.acces_etat': 'Shell and SSH', 'im.acces_ferme': 'closed', 'im.acces_console': 'console shell', 'im.acces_ssh': 'console shell and SSH',
  'im.nom_transmis': '{p} (name not verified)', 'im.acces_fin': 'until {f}, opened by {p}', 'im.acces_permanent': 'until disabled, opened by {p}', 'im.acces_reseaux': 'Networks allowed over SSH', 'im.acces_tous': 'all',
  'im.root': 'Root password', 'im.root_defini': 'set', 'im.root_absent': 'not set', 'im.root_definir': 'Set the root password', 'im.root_changer': 'Change the root password',
  'im.root_exige': 'Needed before system access can be opened.', 'im.root_nouveau': 'New root password (at least 12 characters)', 'im.root_encore': 'The same, once more', 'im.root_differents': 'The two passwords are different.',
  'im.root_change': 'Root password saved.', 'im.root_depannage': 'Set again from the installation medium on {d}: if this was not you, change it.',
  'im.acces_ouvrir': 'Open system access', 'im.acces_changer': 'Change the time or SSH', 'im.acces_fermer': 'Close now', 'im.acces_fermer_aide': 'Open sessions are closed.',
  'im.duree': 'Time', 'im.duree_1h': '1 hour', 'im.duree_8h': '8 hours', 'im.duree_permanent': 'Until disabled (restarts included)', 'im.avec_ssh': 'Also open SSH (port 22)',
  'im.reseaux': 'Networks allowed over SSH, comma-separated (empty: all)',
  'im.cles': 'SSH keys of root', 'im.cles_aucune': 'none: password only', 'im.cles_changer': 'Change the SSH keys', 'im.cles_champ': 'Public keys, one per line', 'im.cles_aide': 'This list replaces the previous one; when empty, it removes every key. Keys: ed25519, ecdsa, or rsa of at least 3072 bits, without options.',
  'im.b_acces': 'System access open ({q})', 'im.b_ssh_actif': 'SSH active', 'im.b_voir': 'View',
  'im.crt': 'HTTPS certificate', 'im.crt_aide': 'Certificate presented by this interface. Replacing it restarts the interface for a few seconds; running work is never interrupted.',
  'im.crt_sujet': 'Subject', 'im.crt_emetteur': 'Issuer', 'im.crt_autosigne': 'self-signed', 'im.crt_noms': 'Names and addresses', 'im.crt_fin': 'Expires on', 'im.crt_expire': 'expired', 'im.crt_sha': 'SHA-256 fingerprint', 'im.crt_absent': 'unreadable',
  'im.crt_importer': 'Import a certificate', 'im.crt_refaire': 'Make a new self-signed certificate', 'im.crt_pem': 'Certificate (PEM), followed by the intermediates', 'im.crt_cle': 'Private key (PEM), without a passphrase',
  'im.crt_fait': 'Certificate replaced: the interface is restarting, reload the page in a few seconds.', 'im.crt_meme': 'This certificate is already in use.',
  'im.eteindre': 'Shut down the machine', 'im.eteindre_aide': 'The interface will stop answering: the machine is turned on again from the hypervisor, its management card or its button.', 'im.eteindre_forcer': 'Interrupt what is running', 'im.eteindre_lance': 'Shutdown requested: the machine is stopping.',
  'im.reinit': 'Reset the appliance', 'im.reinit_aide': 'The configuration is backed up first, then the machine restarts as for its first start. To remove the images as well, reinstall from the ISO.',
  'im.reinit_reglages': 'Erase the settings', 'im.reinit_reglages_aide': 'Settings, accounts, certificate and access keys are erased; the data of {a} and its audit log are kept.',
  'im.reinit_donnees': 'Erase settings and data', 'im.reinit_donnees_aide': 'Everything on the data disk of {a} is erased and cannot be recovered.',
  'im.reinit_lance': 'Reset requested: the machine is restarting.',
  'im.reinstaller': 'Reinstall on a disk', 'im.reinstaller_aide': 'Machine started with “Troubleshoot an installed machine” from the ISO: rewrites the system on the chosen disk (data kept).',
  'im.ecart_titre': '{n} running setting(s) differ from signed version {v}.',
  'im.ecart_suite': 'Changed outside this interface, seen on {d}. Nothing was saved or corrected: keep the running settings, or put the signed version back.',
  'im.ecart_reglage': 'Setting', 'im.ecart_signe': 'Signed version', 'im.ecart_service': 'Running', 'im.ecart_absent': 'missing', 'im.ecart_reste': '{n} more difference(s) not shown.',
  'im.ecart_garder': 'Keep the running settings', 'im.ecart_remettre': 'Put the signed version back',
  'im.enregistre_en': 'Saved as version {n}.', 'im.remis': 'Signed version {n} is running again.', 'im.remis_redemarre': 'Version {n} saved: it will be running after the restart.',
  'im.dist': 'Versions kept on the backup destination', 'im.dist_aide': 'Encrypted copies of the configuration, sent to the destination set in the application backup.',
  'im.dist_lister': 'Search the destination', 'im.dist_aucune': 'No usable version on the destination.', 'im.dist_non': 'No remote destination is set (application backup).',
  'im.dist_refusees': '{n} file(s) rejected: unreadable, or from another machine.', 'im.dist_panne': 'Destination unreachable: {e}', 'im.dist_reprendre': 'Use this version', 'im.dist_machine': 'Machine',
  'im.dist_incomplete': 'Slow destination: the list is incomplete, try again.',
  'im.dist_diff': 'Differences from the running version',
  'im.mdp': 'Appliance password', 'im.mdp_aide': 'Confirms sensitive actions and opens the console. Held by the system (never by the app database nor by a backup).',
  'im.mdp_nouveau': 'New password (at least 12 characters)', 'im.mdp_change': 'Appliance password changed.',
  'im.conf_titre': 'Confirmation', 'im.conf_texte': '{a}: type the machine name ({h}) and the appliance password.',
  'im.machine': 'Machine name', 'im.mdp_actuel': 'Appliance password', 'im.fait': 'Done.',
  'im.reglages': 'Immutable system settings', 'im.reglages_aide': 'Integrity check, scheduled cleanup, console, delays (JSON). A setting that weakens a check asks for confirmation.',
  'im.absent': 'missing: state in RAM', 'im.lie': 'Data disk bound to the machine', 'im.lie_refuse': 'rejected at boot',
  'im.lie_jeton': 'bound by the UUID and the binding token', 'im.lie_uuid': 'bound by the UUID only', 'im.lie_non': 'not bound yet',
  'im.lie_candidats': '{n} candidate disks',
  'im.lie_refuse_aide': '{d}: binding token missing or different, disk not mounted.',
  'im.lie_jeton_aide': 'Only the disk that carries the label, the UUID and the token is mounted at boot; the token is never shown.',
  'im.lie_uuid_aide': 'The binding token is written at the next boot; until then, a disk that copied the UUID would be accepted.',
  'im.lie_non_aide': 'The binding is made at the first boot with a data disk.',
  'im.refuse_titre': 'Data disk rejected at boot: {d} carries the label and the UUID of the disk bound to this machine, but not its binding token.',
  'im.refuse_suite': 'It was not mounted: the state of {a} is in RAM and will be lost at reboot. If the disk was replaced on purpose: open system access, run "socle lier-donnees --forcer" in the root shell, then reboot; the disk present is then bound to the machine.',
  'im.candidats_titre': '{n} disks could be taken for the data disk at this boot.',
  'im.candidats_suite': 'Without a binding token to tell them apart, the binding is not sealed; a machine bound by the UUID only mounts none of them. Remove the extra disk then reboot, or open system access and run "socle lier-donnees --forcer" in the root shell.',
  'im.indispo_titre': 'Data disk missing or rejected: the signed configuration cannot be verified.',
  'im.indispo_suite': '{n} version(s) present, none applied: without the data disk, the signing key is out of reach; these are not modified versions. See "Data disk bound to the machine" in the Integrity and disks card.',
  'im.cle_titre': 'Configuration signing key missing from the data disk (new or replaced disk).',
  'im.cle_suite': '{n} saved version(s) can no longer be verified; none was reapplied at boot. Restore the application backup or configure the machine again. The next save creates a new key: the earlier versions will stay rejected.',
  'im.echec_titre': 'The last save of the configuration failed: {e}.',
  'im.echec_suite': 'Failing since {d} ({n} attempt(s)). The changes made since then are in no signed version: after a reboot, version {v} would be reapplied.',
  'im.cle': 'Configuration signing key', 'im.cle_absente': 'missing from the data disk',
  'im.enreg': 'Last save', 'im.enreg_echec': 'failing since {d}', 'im.enreg_erreur': 'Save error',
  'im.enreg_essais': '{n} attempt(s), last on {d}', 'im.erreur_inconnue': 'unknown error',
  'im.signature': 'Signature', 'im.sig_refusee': 'rejected', 'im.sig_inverifiable': 'cannot be verified',
});

const IMMUABLE = { actif: null, hote: '' };
SOCLE_MENU.splice(SOCLE_MENU.findIndex(m => m.route === 'updates') + 1, 0,
  { route: 'immuable', cle: 'im.titre', ico: 'bouclier', role: 'admin' });
SOCLE_ECRANS.immuable = { fn: (a, c) => ecranImmuable(a, c), titre: 'im.titre', role: 'admin' };

/* entrée de menu retirée hors appliance (vérifié une fois, par un administrateur) */
(function () {
  function appliquer() {
    const nav = document.getElementById('nav-admin');
    const lien = nav && nav.querySelector('[data-route="immuable"]');
    if (!lien) return;
    if (IMMUABLE.actif === false) { lien.remove(); return; }
    if (IMMUABLE.actif === null && typeof aLeRole === 'function' && aLeRole('admin')) {
      IMMUABLE.actif = 'attente';
      api('/api/v1/immuable').then(r => { IMMUABLE.actif = !!r.actif; IMMUABLE.hote = r.hostname || ''; appliquer(); })
        .catch(() => { IMMUABLE.actif = null; });
    }
  }
  new MutationObserver(appliquer).observe(document.documentElement, { childList: true, subtree: true });
})();

/* cartes propres à une appli : { si: e => booléen, html: e => texte, brancher: (zone, charger) => … } (e : GET
   /api/v1/immuable) ; ajoutées par l'appli après ce fichier, jamais en le recopiant */
const IMMUABLE_CARTES = [];

/* réglages en service différents de la version signée : les deux valeurs, et le choix laissé à la personne */
function imEcart(x) {
  if (!x || !(x.ecarts || []).length) return '';
  const v = y => (y === null || y === undefined ? `<i>${esc(t('im.ecart_absent'))}</i>` : esc(String(y)));
  const reste = Number(x.nombre || 0) - x.ecarts.length;
  return `${imAlerte(t('im.ecart_titre', { n: x.nombre || x.ecarts.length, v: x.n }), t('im.ecart_suite', { d: imDate(x.ts) }))}
    <div class="tbl-wrap"><table class="tbl" aria-label="${esc(t('im.ecart_reglage'))}"><thead><tr>${['reglage', 'signe', 'service'].map(k => `<th scope="col">${esc(t(`im.ecart_${k}`))}</th>`).join('')}</tr></thead>
    <tbody>${x.ecarts.map(l => `<tr><th scope="row" class="mono">${esc(l.reglage)}</th><td class="mono">${v(l.avant)}</td><td class="mono">${v(l.apres)}</td></tr>`).join('')}</tbody></table></div>
    ${reste > 0 ? `<div class="faible">${esc(t('im.ecart_reste', { n: reste }))}</div>` : ''}
    <div class="btn-ligne"><button type="button" class="btn" data-ecart="garder">${esc(t('im.ecart_garder'))}</button><button type="button" class="btn btn-danger-plein" data-ecart="remettre">${esc(t('im.ecart_remettre'))}</button></div>`;
}

/* versions gardées sur la destination de sauvegarde : {versions, destination} du socle ; tout texte vient d'ailleurs, esc() */
function imDistantes(r) {
  const d = r.destination || {}, l = r.versions || [], refus = (d.refusees || []).length;
  if (['non réglée', 'non déclarée'].includes(d.etat)) return imNote(t('im.dist_non'));
  if (d.etat === 'injoignable') return imAlerte(t('im.dist_panne', { e: imSansPoint(d.detail) }), '');
  return `${d.etat === 'incomplète' ? imAvis(t('im.dist_incomplete'), '') : ''}${refus ? imAvis(t('im.dist_refusees', { n: refus }), '') : ''}${l.length ? `<div class="tbl-wrap"><table class="tbl" aria-label="${esc(t('im.dist'))}"><thead><tr>${['im.n', 'im.quand', 'im.dist_machine', 'im.motif'].map(k => `<th scope="col">${esc(t(k))}</th>`).join('')}<th></th></tr></thead>
    <tbody>${l.map(x => `<tr><td class="mono">${esc(String(x.n))}</td><td>${imDate(x.ts)}</td><td>${esc(x.hote || '')}</td><td>${esc(x.motif || '')}</td><td><button type="button" class="btn btn-ghost" data-dist="${esc(x.id)}">${esc(t('im.voir'))}</button></td></tr>`).join('')}</tbody></table></div>` : imNote(t('im.dist_aucune'))}`;
}
const imApplique = r => t(r.resultat && r.resultat !== 'appliquée' && r.resultat !== 'inchangée' ? 'im.remis_redemarre' : 'im.remis', { n: r.n });

/* confirmation : nom de la machine + mot de passe de l'appliance (revérifiés par le moteur root) */
function confirmationImmuable(action, champsEnPlus = '') {
  return new Promise(res => {
    let r = null;
    const dl = dialogue({ titre: t('im.conf_titre'), surFermer: () => res(r) });
    dl.el.innerHTML = `<form class="form-pile" novalidate><p class="dlg-texte"></p>${champsEnPlus}
      <div class="champ"><label for="imc-m">${esc(t('im.machine'))}</label><input class="input mono" id="imc-m" autocomplete="off" required></div>
      <div class="champ"><label for="imc-s">${esc(t('im.mdp_actuel'))}</label><input class="input" id="imc-s" type="password" autocomplete="current-password" required></div>
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" data-r="non">${esc(t('commun.annuler'))}</button><button type="submit" class="btn btn-danger-plein">${esc(t('commun.confirmer'))}</button></div></form>`;
    const f = $('form', dl.el);
    $('.dlg-texte', f).textContent = t('im.conf_texte', { a: action, h: IMMUABLE.hote || '?' });
    $('[data-r="non"]', f).addEventListener('click', () => dl.fermer());
    f.addEventListener('submit', e => {
      e.preventDefault();
      const m = $('#imc-m', f).value.trim(), s = $('#imc-s', f).value;
      if (!m || !s) return;
      r = { machine: m, secret: s, form: f };
      dl.fermer();
    });
    focusDiffere($('#imc-m', f), dl.el);
  });
}
async function actionConfirmee(libelle, chemin, corps = {}, methode = 'POST') {
  const c = await confirmationImmuable(libelle);
  if (!c) return null;
  try {
    const r = await api(chemin, { method: methode, body: Object.assign({}, corps, { machine: c.machine, secret: c.secret }) });
    toast(t('im.fait'));
    return r;
  } catch (ex) { toast(texteRefus(ex), true); return null; }
}
const imCarte = (ico, titre, corps, id = '') => `<section class="card"${id ? ` id="${id}"` : ''}><div class="card-head">${ICA[ico] || ICA.info}<span class="card-title">${esc(titre)}</span></div><div class="card-body">${corps}</div></section>`;
const imNote = txt => `<div class="note">${ICA.info}<span>${esc(txt)}</span></div>`;
/* alerte du socle dite en clair en haut de page : phrase en gras puis conséquence et geste ; tout passe par esc()
   (le texte d'erreur d'un enregistrement vient du système : jamais du HTML) */
const imAlerte = (fort, suite) => `<div class="note note-danger">${ICA.alerte}<span><b>${esc(fort)}</b> ${esc(suite)}</span></div>`;
const imAvis = (fort, suite) => `<div class="note note-warn">${ICA.alerte}<span><b>${esc(fort)}</b> ${esc(suite)}</span></div>`;
const imPill = (txt, ton) => `<span class="pill pill-${ton}">${esc(txt)}</span>`;
const imDate = s => (s ? fmtDateHeure(new Date(Number(s) * 1000)) : '—');
/* liaison du disque de données à la machine : UUID et présence du jeton de liaison (booléen : ni le jeton ni son
   empreinte ne sont transmis), disque refusé au démarrage, plusieurs disques candidats */
function imLiaison(d) {
  const etat = d.refuse ? ['lie_refuse', 'danger'] : d.lie && d.jeton ? ['lie_jeton', 'ok'] : d.lie ? ['lie_uuid', 'warn'] : ['lie_non', 'warn'];
  const plusieurs = Number(d.candidats) > 1;
  return `<li><span class="k">${esc(t('im.lie'))}${d.lie ? `<br><span class="mono">UUID ${esc(d.lie)}</span>` : ''}<br><span class="faible">${esc(t(`im.${etat[0]}_aide`, { d: d.refuse || '' }))}</span></span>
    <span class="v">${imPill(t(`im.${etat[0]}`), etat[1])}${plusieurs ? `<br>${imPill(t('im.lie_candidats', { n: Number(d.candidats) }), 'danger')}` : ''}</span></li>`;
}

/* les deux images de l'appliance (deux_images de GET /api/v1/immuable). Les raisons de refus viennent du système :
   toujours par esc(). */
const imNom = i => (i.couche === 'socle' ? t('im.socle') : i.nom || SOCLE.appli);
const imSansPoint = x => String(x || t('im.erreur_inconnue')).replace(/[.\s]+$/, '');
/* image en attente : { version, valider } ; valider = elle tourne déjà (contrôle de santé en cours) ou son essai se
   ferme ; sinon elle attend le redémarrage */
function imAttente(d, i) {
  const prefixe = `${i.couche === 'socle' ? 'socle' : i.nom || 'appli'} `;
  const x = (d.en_attente || []).map(String).find(a => a.startsWith(prefixe));
  if (!x) return null;
  const es = i.essai;
  return { version: x.slice(prefixe.length), valider: i.couche === 'socle' ? !!es : !!es && (es.version === i.version || es.restants === 0) };
}
function imSignale(d) {
  if (!d) return '';
  const images = d.images || [], appli = images.find(i => i.couche === 'appli') || {};
  return [
    d.socle_seul ? imAlerte(t('im.seul_titre'), t('im.seul_suite', { a: SOCLE.appli })) : '',
    appli.refus_demarrage ? imAlerte(t('im.refus_titre', { e: imSansPoint(appli.refus_demarrage) }),
      appli.version ? t('im.refus_suite', { v: appli.version, a: imNom(appli) }) : t('im.refus_seul')) : '',
    ...images.map(i => {
      const a = imAttente(d, i), cle = a && (a.valider ? 'im.att_valid' : 'im.att_redem');
      return a ? imAvis(t(cle, { i: `${imNom(i)} ${a.version}` }), t(`${cle}_suite`)) : '';
    }),
  ].join('');
}
function imImages(e) {
  const d = e.deux_images;
  if (!d) return `${imNote(t('im.images_absentes'))}<ul class="specs"><li><span class="k">${esc(t('im.version'))}</span><span class="v mono">${esc(e.version || '?')}</span></li></ul>`;
  const faible = x => `<div class="faible">${esc(x)}</div>`;
  const rangee = i => {
    const socle = i.couche === 'socle', nom = imNom(i), att = imAttente(d, i);
    const libre = ((socle ? e.emplacements : i.emplacements) || []).find(p => !p.en_service) || {};
    const autre = i.autre_version || (libre.vide ? '' : libre.version) || '';
    const echec = socle && autre && !i.autre_version;      // socle écrit mais plus démarrable : essais épuisés
    const refus = i.refus_demarrage || i.refus;
    const detail = [socle && i.noyau ? t('im.noyau', { v: i.noyau }) : '', !socle && i.ksocle ? t('im.ksocle', { v: i.ksocle }) : '',
      !socle && i.socle_min && i.socle_max ? t('im.plage', { a: i.socle_min, b: i.socle_max }) : ''].filter(Boolean).map(x => `<div>${esc(x)}</div>`).join('');
    const etat = [i.version ? imPill(t('im.verifiee'), 'ok') : imPill(t('im.non_chargee'), 'danger'),
      att && att.valider ? imPill(t('im.a_confirmer'), 'warn') : '',
      refus ? `${imPill(t('im.essai_refuse'), 'danger')}${faible(refus)}` : '',
      echec ? `${imPill(t('im.en_echec'), 'danger')}${e.dernier_echec_verification ? faible(e.dernier_echec_verification) : ''}` : ''].filter(Boolean).map(x => `<div>${x}</div>`).join('');
    const libelle = t('im.basculer', { v: i.autre_version });
    const bloque = (d.en_attente || []).length > 0 || (socle && d.socle_seul);
    return `<tr><th scope="row">${esc(nom)}</th><td class="mono">${esc(i.version || '—')}</td>
      <td><span class="mono">${esc(autre || t('im.vide'))}</span>${att && !att.valider ? `<div>${imPill(t('im.a_essayer'), 'warn')}</div>` : ''}</td>
      <td>${detail || '—'}</td><td>${etat}</td>
      <td>${i.autre_version ? `<button type="button" class="btn btn-sm" data-basc="${esc(i.couche)}" data-v="${esc(i.autre_version)}" aria-label="${esc(`${nom} : ${libelle}`)}"${bloque ? ' disabled' : ''}>${esc(libelle)}</button>` : '—'}</td></tr>`;
  };
  const images = d.images || [], sup = ['courante', 'precedente', 'ancienne'].includes(d.support) ? d.support : 'inconnue';
  const ligne = (k, aide, v) => `<li><span class="k">${esc(t(k))}${aide ? `<br><span class="faible">${esc(aide)}</span>` : ''}</span><span class="v">${v}</span></li>`;
  const compat = d.compatibilite;
  return `${imNote(t('im.images_aide', { a: SOCLE.appli }))}
    <div class="tbl-wrap"><table class="tbl" aria-label="${esc(t('im.images_legende'))}"><thead><tr>${['im.col_image', 'im.version', 'im.col_autre', 'im.col_detail', 'im.col_etat', 'im.col_action'].map(k => `<th scope="col">${esc(t(k))}</th>`).join('')}</tr></thead>
      <tbody>${images.map(rangee).join('')}</tbody></table></div>
    <ul class="specs">${ligne('im.paire', '', images.map(i => `${esc(imNom(i))} <span class="mono">${esc(i.version || '—')}</span>`).join(' + '))}
      ${ligne('im.support', t(`im.sup_${sup}_aide`), imPill(t(`im.sup_${sup}`), { courante: 'ok', precedente: 'ok' }[sup] || 'warn'))}
      ${compat ? ligne('im.compat', compat.ok ? '' : compat.detail, imPill(t(compat.ok ? 'im.compat_ok' : 'im.compat_ko'), compat.ok ? 'ok' : 'danger')) : ''}</ul>
    ${imNote(t('im.bascule_aide'))}`;
}
/* liste signée ancienne ou sans âge connu (miroir figé) : « à jour » ne serait pas prouvé */
function imPublication(p) {
  if (!p || p.etat === 'recente') return '';
  return p.etat === 'ancienne' ? t('im.pub_ancienne', { n: p.jours }) : t('im.pub_inconnue');
}
/* résultat de « Rechercher » : étapes numérotées, un seul bouton pour la première */
function imEtapes(r, bloque) {
  if (r.erreur) return imAlerte(t('im.verif_echec', { e: imSansPoint(r.erreur) }), '');
  const l = r.etapes || [];
  const pub = imPublication(r.publication);
  if (!l.length) return pub ? imAlerte(t('im.rien_source'), pub) : imNote(t('im.a_jour'));
  const nom = x => (x.couche === 'socle' ? t('im.socle') : x.nom || SOCLE.appli);
  return `${pub ? imNote(pub) : ''}<p>${esc(t('im.etapes', { n: l.length }))}</p>
    <ol>${l.map(x => `<li>${esc(t('im.etape', { nom: nom(x), de: x.de, vers: x.vers }))}</li>`).join('')}</ol>
    <div class="form-pile">${imNote(t(l.length > 1 ? 'im.etape_suite' : 'im.etape_unique'))}
    <div class="btn-ligne"><button type="button" class="btn btn-primary" data-inst="1"${bloque ? ' disabled' : ''}>${esc(t('im.installer_etape', { i: `${nom(l[0])} ${l[0].vers}` }))}</button></div></div>`;
}

/* accès système (« acces » de GET /api/v1/immuable) : les formulaires sont dans la fenêtre de confirmation, que le rafraîchissement
   de la page ne touche pas */
/* mot de passe de l'appliance commun : root n'a pas vérifié ce nom, la page le dit en peu de mots */
const imAuteur = v => {
  const m = /^(?:mot de passe de l'appliance confirmé, nom transmis par l'application|appliance password confirmed, name given by the application) ?: (.*)$/.exec(String(v || ''));
  return m ? t('im.nom_transmis', { p: m[1] }) : String(v || '');
};
const imAccesEtat = a => (a.permanent ? t('im.acces_permanent', { p: imAuteur(a.par) || '?' }) : t('im.acces_fin', { f: imDate(a.fin), p: imAuteur(a.par) || '?' }));
function imAcces(a) {
  const ligne = (k, v) => `<li><span class="k">${esc(t(k))}</span><span class="v">${v}</span></li>`;
  const bouton = (geste, cle, ton = '') => `<button type="button" class="btn${ton}" data-acces="${geste}"${geste === 'ouvrir' && !a.mot_de_passe ? ' disabled' : ''}>${esc(t(cle))}</button>`;
  const cles = (a.cles || []).map(c => `<div><span class="mono">${esc(c.type)} ${esc(c.empreinte)}</span>${c.commentaire ? ` <span class="faible">${esc(c.commentaire)}</span>` : ''}</div>`).join('');
  return `${imNote(t('im.acces_aide'))}${a.root_par_depannage ? imAvis(t('im.root'), t('im.root_depannage', { d: imDate(a.root_par_depannage) })) : ''}
    <ul class="specs">${ligne('im.root', `${imPill(t(a.mot_de_passe ? 'im.root_defini' : 'im.root_absent'), a.mot_de_passe ? 'ok' : 'warn')}${a.mot_de_passe ? '' : `<br><span class="faible">${esc(t('im.root_exige'))}</span>`}`)}
      ${ligne('im.acces_etat', a.ouvert ? `${imPill(t(a.ssh ? 'im.acces_ssh' : 'im.acces_console'), 'warn')}<br><span class="faible">${esc(imAccesEtat(a))}</span>` : imPill(t('im.acces_ferme'), 'ok'))}
      ${a.ssh ? ligne('im.acces_reseaux', `<span class="mono">${esc((a.reseaux || []).join(', ') || t('im.acces_tous'))}</span>`) : ''}${ligne('im.cles', cles || esc(t('im.cles_aucune')))}</ul>
    ${a.ouvert ? imNote(t('im.acces_fermer_aide')) : ''}<div class="btn-ligne">${a.ouvert ? bouton('fermer', 'im.acces_fermer', ' btn-primary') : ''}${bouton('ouvrir', a.ouvert ? 'im.acces_changer' : 'im.acces_ouvrir')}
      ${bouton('root', a.mot_de_passe ? 'im.root_changer' : 'im.root_definir')}${bouton('cles', 'im.cles_changer')}</div>`;
}
const imChamp = (id, cle, controle, aide = '') => `<div class="champ"><label for="${id}">${esc(t(cle))}</label>${controle}${aide ? `<span class="faible">${esc(aide)}</span>` : ''}</div>`;
const IM_GESTES = {
  ouvrir: { cle: 'im.acces_ouvrir', chemin: '/api/v1/immuable/acces',
    champs: () => imChamp('ima-duree', 'im.duree', `<select class="input" id="ima-duree">${['1h', '8h', 'permanent'].map(d => `<option value="${d}">${esc(t(`im.duree_${d}`))}</option>`).join('')}</select>`)
      + `<label class="case case-forte"><input type="checkbox" id="ima-ssh"> ${esc(t('im.avec_ssh'))}</label>`
      + imChamp('ima-res', 'im.reseaux', '<input class="input mono" id="ima-res" autocomplete="off">', '192.0.2.0/24, 2001:db8::/64'),
    lire: f => ({ duree: $('#ima-duree', f).value, ssh: $('#ima-ssh', f).checked, reseaux: $('#ima-res', f).value.split(/[\s,;]+/).filter(Boolean) }) },
  root: { cle: 'im.root', chemin: '/api/v1/immuable/acces/root', dit: 'im.root_change',
    champs: () => ['nouveau', 'encore'].map(n => imChamp(`ima-${n}`, `im.root_${n}`, `<input class="input" id="ima-${n}" type="password" autocomplete="new-password" minlength="12">`)).join(''),
    lire: f => {
      const n = $('#ima-nouveau', f).value;
      if (n.length < 12) throw new Error(t('im.root_nouveau'));
      if (n !== $('#ima-encore', f).value) throw new Error(t('im.root_differents'));
      return { nouveau: n };
    } },
  cles: { cle: 'im.cles', chemin: '/api/v1/immuable/acces/cles',
    champs: () => imChamp('ima-cles', 'im.cles_champ', '<textarea class="input mono" id="ima-cles" rows="4" spellcheck="false" placeholder="ssh-ed25519 AAAA…"></textarea>', t('im.cles_aide')),
    lire: f => ({ cles: $('#ima-cles', f).value.split('\n').map(x => x.trim()).filter(Boolean) }) },
};
async function imGesteAcces(geste, b) {
  if (geste === 'fermer') {
    try { await executer(b, () => api('/api/v1/immuable/acces', { method: 'DELETE' })); return true; } catch (ex) { toast(texteRefus(ex), true); return false; }
  }
  const g = IM_GESTES[geste];
  const c = await confirmationImmuable(t(g.cle), g.champs());
  if (!c) return false;
  try {
    await api(g.chemin, { method: 'POST', body: Object.assign(g.lire(c.form), { machine: c.machine, secret: c.secret }) });
    toast(t(g.dit || 'im.fait'));
    return true;
  } catch (ex) { toast(ex.status ? texteRefus(ex) : ex.message, true); return false; }
}

/* bandeau « accès système ouvert » sur toutes les pages, pour les administrateurs : relu toutes les 5 min et après chaque geste ;
   appelé par socle.js une fois la session connue */
let IM_ACCES_SUIVI = null;
async function suivreAcces() {
  clearTimeout(IM_ACCES_SUIVI);
  const barre = document.querySelector('.topbar');
  if (!barre || !aLeRole('admin')) return;
  let a = null;
  if (!document.hidden) {
    try { a = await api('/api/v1/immuable/acces'); } catch (ex) { if ([401, 403, 404].includes(ex && ex.status)) return; }
    if (a && !a.actif) return;
  }
  if (a) {
    let b = document.getElementById('im-acces-bandeau');
    if (!a.ouvert) { if (b) b.remove(); } else {
      if (!b) { b = document.createElement('div'); b.id = 'im-acces-bandeau'; b.className = 'bandeau-erreur'; b.setAttribute('role', 'status'); barre.after(b); }
      b.innerHTML = imBandeauAcces(a);
    }
  }
  clearTimeout(IM_ACCES_SUIVI);
  IM_ACCES_SUIVI = setTimeout(suivreAcces, 300000);
}
function imBandeauAcces(a) {
  return `${ICA.alerte}<span class="txt"><b>${esc(a.ssh ? t('im.b_ssh_actif') : t('im.b_acces', { q: t('im.acces_console') }))}</b> ${esc(imAccesEtat(a))}</span><a class="btn btn-sm" href="#/immuable">${esc(t('im.b_voir'))}</a>`;
}

/* certificat HTTPS présenté par l'interface : {} s'il est illisible */
function imCertificat(c) {
  const l = (k, v) => `<li><span class="k">${esc(t(k))}</span><span class="v">${v}</span></li>`;
  const fin = new Date(String(c.fin || '').replace(' ', 'T')), perime = fin.getTime() < Date.now();
  const corps = c.sha256 ? l('im.crt_sujet', esc(c.sujet)) + l('im.crt_emetteur', c.autosigne ? imPill(t('im.crt_autosigne'), 'warn') : esc(c.emetteur))
    + l('im.crt_noms', (c.noms || []).map(x => `<span class="mono">${esc(x)}</span>`).join('<br>') || '—')
    + l('im.crt_fin', `${esc(isNaN(fin) ? c.fin : fmtDateHeure(fin))}${perime ? ` ${imPill(t('im.crt_expire'), 'danger')}` : ''}`)
    + l('im.crt_sha', `<span class="mono im-sha">${esc(c.sha256).replace(/:/g, ':<wbr>')}</span>`)
    : l('im.crt_sujet', imPill(t('im.crt_absent'), 'danger'));
  return `${imNote(t('im.crt_aide'))}<ul class="specs">${corps}</ul>
    <div class="btn-ligne"><button type="button" class="btn" data-crt="importer">${esc(t('im.crt_importer'))}</button><button type="button" class="btn btn-ghost" data-crt="refaire">${esc(t('im.crt_refaire'))}</button></div>`;
}
async function imGesteCertificat(geste) {
  const importer = geste === 'importer', zone = (id, k) => `<div class="champ"><label for="${id}">${esc(t(k))}</label><textarea class="input mono zone-pem" id="${id}" rows="4" spellcheck="false" autocomplete="off" required></textarea></div>`;
  const c = await confirmationImmuable(t(`im.crt_${geste}`), importer ? zone('im-crt-c', 'im.crt_pem') + zone('im-crt-k', 'im.crt_cle') : '');
  if (!c) return;
  const body = { machine: c.machine, secret: c.secret };
  if (importer) Object.assign(body, { certificat: $('#im-crt-c', c.form).value, cle: $('#im-crt-k', c.form).value });
  try {
    const r = await api(`/api/v1/immuable/certificat${importer ? '' : '/autosigne'}`, { method: 'POST', body });
    toast(t(r.change ? 'im.crt_fait' : 'im.crt_meme'));
  } catch (ex) { toast(texteRefus(ex), true); }
}

async function imEteindre() {
  const e = await api('/api/v1/immuable/voie').catch(() => null);
  if (((e || {}).intouchables || []).length) { toast(t('mv.intouchable', { l: e.intouchables.join(', ') }), true); return; }
  const c = await confirmationImmuable(t('im.eteindre'), `<label class="case"><input type="checkbox" id="im-et-f"> ${esc(t('im.eteindre_forcer'))}</label>`);
  if (!c) return;
  try {
    await api('/api/v1/immuable/eteindre', { method: 'POST', body: { machine: c.machine, secret: c.secret, forcer: $('#im-et-f', c.form).checked } });
    toast(t('im.eteindre_lance'));
  } catch (ex) { toast(texteRefus(ex), true); }
}

/* étape de l'assistant de configuration : la seule carte qu'elle règle, jamais « Éteindre » ni « Réinitialiser » */
const IM_ETAPES = { maj: 'im-c-maj', syslog: 'im-c-config' };
function ecranImmuable(app, ctx) {
  const seule = IM_ETAPES[ctx.etape] || '';
  app.innerHTML = `${seule ? '' : entetePage(t('im.titre'))}<div id="im-zone">${htmlChargement()}</div>`;
  const zone = () => $('#im-zone');
  // source choisie et dernier résultat de « Rechercher » : gardés d'un rafraîchissement à l'autre
  const suivi = { choix: '', miroir: '', source: null, r: null, dist: null };
  let mv = null;                  // carte « Mise en service » (ksocle, voies.js) : gardée d'un rafraîchissement à l'autre
  async function charger() {
    let e;
    try { e = await api('/api/v1/immuable', { signal: ctx.signal }); } catch (ex) { if (!estAnnulation(ex) && ctx.actif()) zone().innerHTML = htmlErreur(ex); return; }
    if (!ctx.actif()) return;
    if (!e.actif) { zone().innerHTML = imNote(t('im.inactif')); return; }
    IMMUABLE.hote = e.hostname || '';
    const [cfg, maj, crt] = await Promise.all([api('/api/v1/immuable/config').catch(() => null), api('/api/v1/immuable/maj').catch(() => ({})), api('/api/v1/immuable/certificat').catch(() => ({}))]);
    if (!ctx.actif()) return;
    rendre(e, cfg, maj, crt || {});
    releve();
  }
  function rendre(e, cfg, maj, crt) {
    const ligne = (k, v) => `<li><span class="k">${esc(t(k))}</span><span class="v">${v}</span></li>`;
    const d2 = e.deux_images || null;
    const bloque = maj.etat === 'active' || !!e.maj_en_cours || !!(d2 && (d2.socle_seul || (d2.en_attente || []).length));
    // après un redémarrage, les étapes calculées pour l'ancienne paire ne valent plus
    if (suivi.r && d2 && suivi.r.courante !== d2.paire) suivi.r = null;
    const part = (k, p) => p ? ligne(k, p.taille ? esc(t('im.libre', { l: octets(p.libre), t: octets(p.taille) })) : esc(p.partition || '—')) : '';
    const don = e.donnees || {}, sig = e.config || {}, ech = sig.echec_enregistrement || null;
    const nRef = (sig.refusees || []).length;
    const signale = [
      don.refuse ? imAlerte(t('im.refuse_titre', { d: don.refuse }), t('im.refuse_suite', { a: SOCLE.appli })) : '',
      Number(don.candidats) > 1 ? imAlerte(t('im.candidats_titre', { n: Number(don.candidats) }), t('im.candidats_suite')) : '',
      sig.indisponible ? imAlerte(t('im.indispo_titre'), t('im.indispo_suite', { n: nRef })) : '',
      sig.cle_absente ? imAlerte(t('im.cle_titre'), t('im.cle_suite', { n: nRef })) : '',
      ech ? imAlerte(t('im.echec_titre', { e: ech.erreur || t('im.erreur_inconnue') }), t('im.echec_suite', { d: imDate(ech.depuis || ech.ts), n: ech.echecs || 1, v: ech.derniere_version || sig.n || '—' })) : '',
    ].join('');
    const ecart = imEcart(sig.ecart);
    const enTete = `${e.essai && !d2 ? imNote(t('im.essai')) : ''}${imSignale(d2)}${signale}`;
    const etatSig = sig.cle_absente || ech ? `<ul class="specs">${sig.cle_absente ? ligne('im.cle', imPill(t('im.cle_absente'), 'danger')) : ''}
      ${ech ? ligne('im.enreg', imPill(t('im.enreg_echec', { d: imDate(ech.depuis || ech.ts) }), 'danger')) + ligne('im.enreg_erreur', `${esc(ech.erreur || t('im.erreur_inconnue'))} · ${esc(t('im.enreg_essais', { n: ech.echecs || 1, d: imDate(ech.ts) }))}`) : ''}</ul>` : '';
    const sigVersion = v => (v.valide ? '' : ['cle_absente', 'indisponible'].includes(v.raison) ? imPill(t('im.sig_inverifiable'), 'warn') : imPill(t('im.sig_refusee'), 'danger'));
    const integ = e.integrite ? `<span class="pill ${e.integrite.ok ? 'pill-ok' : 'pill-danger'}">${esc(t(e.integrite.ok ? 'im.integrite_ok' : 'im.integrite_ko'))}</span> ${quand(e.integrite.ts)}` : '—';
    const al = Object.entries(e.alertes || {});
    const alertes = al.length ? `<ul class="specs">${al.map(([code, a]) => `<li><span class="k">${esc(LANGUE === 'en' ? (a.titre_en || a.titre) : a.titre)}<br><span class="faible">${esc((LANGUE === 'en' && a.message_en) || a.message || '')}</span></span><span class="v"><button type="button" class="btn btn-ghost" data-acq="${esc(code)}"${a.niveau === 'danger' ? ' data-danger="1"' : ''}>${esc(t('im.acquitter'))}</button></span></li>`).join('')}</ul>` : imNote(t('im.aucune_alerte'));
    const versions = cfg ? (cfg.versions || []).slice(0, 20).map(v => `<tr><td class="mono">${esc(String(v.n))}${v.courante ? ` <span class="pill pill-ok">${esc(t('im.courante'))}</span>` : ''}</td><td>${quand(v.ts)}</td><td>${esc(imAuteur(v.auteur))}</td><td>${esc(v.motif || '')}</td><td>${sigVersion(v)}${v.courante || !v.valide ? '' : `<button type="button" class="btn btn-ghost" data-voir="${v.n}">${esc(t('im.voir'))}</button>`}</td></tr>`).join('') : '';
    const c = (cfg && cfg.courante && cfg.courante.config) || {};
    zone().innerHTML = `
      ${enTete ? `<div class="grille">${enTete}</div>` : ''}
      ${imCarte('serveur', t('im.image'), `<div class="form-pile">${imImages(e)}
        <div class="btn-ligne"><button type="button" class="btn btn-ghost" id="im-nett">${esc(t('im.nettoyage'))}</button></div>${imNote(t('im.nettoyage_aide'))}</div>`)}
      ${imCarte('m_maj', t('mv.fenetre'), '<div id="im-voies"></div>')}
      <div class="grille grille-2">
        ${imCarte('bouclier', t('im.disques'), `<ul class="specs">${ligne('im.integrite', integ)}${part('im.conf', e.conf)}${don.partition || don.taille ? part('im.donnees', don) : ligne('im.donnees', imPill(t('im.absent'), 'danger'))}${imLiaison(don)}</ul>
          <div class="btn-ligne"><button type="button" class="btn" id="im-integ">${esc(t('im.integrite_lancer'))}</button></div>`)}
        ${imCarte('alerte', t('im.alertes'), alertes)}
      </div>
      ${imCarte('m_maj', t('im.maj'), `<div class="form-pile">${imNote(t('im.maj_aide'))}
        <div class="champ"><label for="im-src">${esc(t('im.source'))}</label><select class="input" id="im-src">
          ${[['', 'im.source_github'], ['envoi', 'im.source_envoi'], ['miroir', 'im.source_miroir']].map(([v, k]) => `<option value="${v}"${suivi.choix === v ? ' selected' : ''}>${esc(t(k))}</option>`).join('')}</select>
          <input class="input mono" id="im-miroir" aria-label="${esc(t('im.source_miroir'))}" title="https://miroir.exemple.lan/${esc(SOCLE.appli)}/" value="${esc(suivi.miroir)}"${suivi.choix === 'miroir' ? '' : ' hidden'}></div>
        <div id="im-envoi"${suivi.choix === 'envoi' ? '' : ' hidden'}><p>${esc(t('im.fichiers'))}</p>
          <ul class="specs">${[['im.f_socle', 'SHA256SUMS, SHA256SUMS.gpg, socle_*.raw, socle_*.efi'],
    ['im.f_appli', ['.appli.raw', '.appli-verity.raw', '.manifeste', '.manifeste.sig'].map(x => `${SOCLE.appli}_*${x}`).join(', ')],
    ['im.f_paires', `${SOCLE.appli}.paires, ${SOCLE.appli}.paires.sig`]].map(([k, f]) => ligne(k, `<span class="mono">${esc(f)}</span>`)).join('')}</ul>
          <input type="file" id="im-fichiers" multiple aria-label="${esc(t('im.source_envoi'))}"><div class="faible" id="im-envoyes">${esc(t('im.envoyes', { l: (maj.envoyes || []).join(', ') || '—' }))}</div>
          <div class="btn-ligne"><button type="button" class="btn" id="im-env">${esc(t('im.envoyer'))}</button><button type="button" class="btn btn-ghost" id="im-vider">${esc(t('im.vider'))}</button></div></div>
        <div class="btn-ligne"><button type="button" class="btn" id="im-verif">${esc(t('im.verifier'))}</button></div>${maj.etat === 'active' || e.maj_en_cours ? imNote(t('im.maj_cours')) : ''}<div id="im-maj-res" aria-live="polite">${suivi.r ? imEtapes(suivi.r, bloque) : ''}</div>
        ${maj.journal ? `<details><summary>${esc(t('im.maj_journal'))}</summary><pre class="mono">${esc(maj.journal)}</pre></details>` : ''}</div>`, 'im-c-maj')}
      ${imCarte('m_config', t('im.config'), `${imNote(t('im.config_aide'))}${imNote(t('im.identite_console'))}${ecart}${etatSig}
        <form class="form-pile" id="im-cfg" novalidate><div class="grille grille-2">
          <div class="champ"><label for="im-sl">${esc(t('im.syslog'))}</label><input class="input mono" id="im-sl" value="${esc(c.syslog || '')}" title="journal.exemple.lan:514"><span class="faible">journal.exemple.lan:514</span></div>
          <div class="champ"><label for="im-lg">${esc(t('im.langue'))}</label><select class="input" id="im-lg"><option value="fr"${c.langue === 'en' ? '' : ' selected'}>Français</option><option value="en"${c.langue === 'en' ? ' selected' : ''}>English</option></select></div></div>
          <div class="btn-ligne"><button type="submit" class="btn btn-primary">${esc(t('im.enregistrer'))}</button></div></form>
        <div${seule ? ' hidden' : ''}><div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('im.n'))}</th><th>${esc(t('im.quand'))}</th><th>${esc(t('im.auteur'))}</th><th>${esc(t('im.motif'))}</th><th></th></tr></thead><tbody>${versions}</tbody></table></div>
        <h3>${esc(t('im.dist'))}</h3>${imNote(t('im.dist_aide'))}
        <div class="btn-ligne"><button type="button" class="btn" id="im-dist">${esc(t('im.dist_lister'))}</button></div><div id="im-dist-res" aria-live="polite">${suivi.dist ? imDistantes(suivi.dist) : ''}</div></div>`, 'im-c-config')}
      <div class="grille grille-2">
        ${imCarte('cle', t('im.acces'), imAcces(e.acces || {}))}
        ${imCarte('bouclier', t('im.mdp'), `${imNote(t('im.mdp_aide'))}
          <div class="champ"><label for="im-nv">${esc(t('im.mdp_nouveau'))}</label><input class="input" id="im-nv" type="password" autocomplete="new-password" minlength="12"></div>
          <div class="btn-ligne"><button type="button" class="btn" id="im-mdp">${esc(t('im.enregistrer'))}</button></div>`)}
      </div>
      ${imCarte('cle', t('im.crt'), imCertificat(crt))}
      ${IMMUABLE_CARTES.filter(k => k.si(e)).map(k => k.html(e)).join('')}
      ${imCarte('alerte', t('im.eteindre'), `${imNote(t('im.eteindre_aide'))}<div class="btn-ligne"><button type="button" class="btn btn-danger-plein" data-eteindre="1">${esc(t('im.eteindre'))}</button></div>`)}
      ${imCarte('alerte', t('im.reinit'), `${imNote(t('im.reinit_aide'))}<ul class="specs">${['reglages', 'donnees'].map(c => `<li><span class="k">${esc(t(`im.reinit_${c}_aide`, { a: SOCLE.appli }))}</span><span class="v"><button type="button" class="btn btn-danger-plein" data-reinit="${c}">${esc(t(`im.reinit_${c}`))}</button></span></li>`).join('')}</ul>`)}
      ${e.secours ? imCarte('telecharger', t('im.reinstaller'), `${imNote(t('im.reinstaller_aide'))}<div id="im-disques">${htmlChargement()}</div>`) : ''}`;
    if (seule) for (const c of zone().children) c.hidden = c.id !== seule;
    // panneau gardé tel quel : une progression et le clavier survivent au rafraîchissement
    const la = document.activeElement;
    mv = mv || panneauVoies(ctx, { surFin: charger });
    const tenu = mv.el.contains(la);
    $('#im-voies', zone()).replaceChildren(mv.el);
    if (tenu) la.focus();
    mv.alertes(e.alertes);
    brancher(bloque);
    IMMUABLE_CARTES.filter(k => k.si(e)).forEach(k => k.brancher(zone(), charger));
  }
  function brancher(bloque) {
    const z = zone();
    // un seul écouteur : la zone reste en place d'un rafraîchissement à l'autre (addEventListener en empilait un par passe)
    z.onclick = async ev => {
      const b = ev.target.closest('button');
      if (!b) return;
      if (b.dataset.basc) {
        // aria-label : image et version, repris tels quels dans la confirmation
        await actionConfirmee(b.getAttribute('aria-label'), '/api/v1/immuable/basculer', { couche: b.dataset.basc, version: b.dataset.v });
        return;
      }
      if (b.dataset.inst) {
        const et = ((suivi.r && suivi.r.etapes) || [])[0];
        if (et && await actionConfirmee(b.textContent, '/api/v1/immuable/maj', { source: suivi.source, couche: et.couche })) { suivi.r = null; charger(); }
        return;
      }
      if (b.dataset.acq && b.dataset.danger) { await actionConfirmee(t('im.acquitter'), `/api/v1/immuable/alertes/${encodeURIComponent(b.dataset.acq)}/acquitter`); charger(); return; }
      if (b.dataset.acq) { await executer(b, () => api(`/api/v1/immuable/alertes/${encodeURIComponent(b.dataset.acq)}/acquitter`, { method: 'POST', body: {} })).catch(ex => toast(texteRefus(ex), true)); charger(); }
      if (b.dataset.acces) { if (await imGesteAcces(b.dataset.acces, b)) { charger(); suivreAcces(); } return; }
      if (b.dataset.eteindre) { await imEteindre(); return; }
      if (b.dataset.crt) { await imGesteCertificat(b.dataset.crt); return; }
      if (b.dataset.reinit) {
        if (await actionConfirmee(t(`im.reinit_${b.dataset.reinit}`), '/api/v1/immuable/reinitialiser', { choix: b.dataset.reinit })) toast(t('im.reinit_lance'));
        return;
      }
      if (b.dataset.ecart) {
        const garder = b.dataset.ecart === 'garder';
        const r = await actionConfirmee(b.textContent, `/api/v1/immuable/config/${garder ? 'garder' : 'remettre'}`);
        if (r) { toast(garder ? t('im.enregistre_en', { n: r.n }) : imApplique(r)); charger(); }
        return;
      }
      if (b.dataset.dist) {
        const id = b.dataset.dist, chemin = `/api/v1/immuable/config/distantes/${encodeURIComponent(id)}`;
        const r = await executer(b, () => api(chemin)).catch(ex => { toast(texteRefus(ex), true); return null; });
        if (!r) return;
        const dl = dialogue({ titre: t('im.dist_diff'), large: true });
        dl.el.innerHTML = `${r.differences ? `<pre class="mono">${esc(r.differences)}</pre>` : imNote(t('im.aucune_diff'))}<div class="btn-ligne"><button type="button" class="btn btn-danger-plein" id="im-rep">${esc(t('im.dist_reprendre'))}</button></div>`;
        $('#im-rep', dl.el).addEventListener('click', async () => {
          dl.fermer();
          const f = await actionConfirmee(t('im.dist_reprendre'), `${chemin}/reprendre`);
          if (f) { toast(imApplique(f)); charger(); }
        });
        return;
      }
      if (b.dataset.voir) {
        const r = await api(`/api/v1/immuable/config/${b.dataset.voir}`).catch(ex => { toast(texteRefus(ex), true); return null; });
        if (!r) return;
        const dl = dialogue({ titre: `${t('im.n')} ${r.n}`, large: true });
        dl.el.innerHTML = (r.diff || []).length ? `<div class="tbl-wrap"><table class="tbl"><tbody>${r.diff.map(d => `<tr><td class="mono">${esc(d.cle)}</td><td class="mono">${esc(JSON.stringify(d.actuel))}</td><td class="mono">${esc(JSON.stringify(d.version))}</td></tr>`).join('')}</tbody></table></div>` : imNote(t('im.aucune_diff'));
        dl.el.insertAdjacentHTML('beforeend', `<div class="btn-ligne"><button type="button" class="btn btn-danger-plein" id="im-ret">${esc(t('im.retour'))}</button></div>`);
        $('#im-ret', dl.el).addEventListener('click', async () => { dl.fermer(); if (await actionConfirmee(t('im.retour'), `/api/v1/immuable/config/${r.n}/retour`)) charger(); });
      }
    };
    $('#im-integ', z).addEventListener('click', ev => executer(ev.currentTarget, () => api('/api/v1/immuable/integrite', { method: 'POST', body: {} })).then(() => charger()).catch(ex => toast(texteRefus(ex), true)));
    $('#im-dist', z).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      suivi.dist = await api('/api/v1/immuable/config/distantes');
      const cible = $('#im-dist-res', zone());
      if (cible) cible.innerHTML = imDistantes(suivi.dist);
    }).catch(ex => toast(texteRefus(ex), true)));
    $('#im-nett', z).addEventListener('click', () => actionConfirmee(t('im.nettoyage'), '/api/v1/immuable/nettoyage'));
    const src = $('#im-src', z), miroir = $('#im-miroir', z), envoi = $('#im-envoi', z);
    const source = () => src.value === 'miroir' ? miroir.value.trim() : src.value;
    const oublier = () => { suivi.r = null; $('#im-maj-res', z).innerHTML = ''; };       // autre source : étapes à recalculer
    miroir.addEventListener('input', () => { suivi.miroir = miroir.value; oublier(); });
    src.addEventListener('change', () => { suivi.choix = src.value; oublier(); miroir.hidden = src.value !== 'miroir'; envoi.hidden = src.value !== 'envoi'; });
    $('#im-env', z).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      for (const f of $('#im-fichiers', z).files) {
        const r = await fetch(`/api/v1/immuable/maj/envoi/${encodeURIComponent(f.name)}`, { method: 'PUT', body: f, credentials: 'same-origin', headers: { 'X-Requested-With': SOCLE.appli } });
        if (!r.ok) { toast(`${f.name} : HTTP ${r.status}`, true); return; }
      }
      const m = await api('/api/v1/immuable/maj');
      $('#im-envoyes', z).textContent = t('im.envoyes', { l: (m.envoyes || []).join(', ') || '—' });
    }));
    $('#im-vider', z).addEventListener('click', ev => executer(ev.currentTarget, async () => { await api('/api/v1/immuable/maj/envoi', { method: 'DELETE' }); $('#im-envoyes', z).textContent = t('im.envoyes', { l: '—' }); }));
    $('#im-verif', z).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      const res = $('#im-maj-res', z);
      try {
        suivi.r = null;
        suivi.source = source() || null;
        const r = await api('/api/v1/immuable/maj/verifier', { method: 'POST', body: { source: suivi.source } });
        suivi.r = r;
        // un rafraîchissement a pu refaire la page pendant la recherche : zone de résultat relue
        const cible = $('#im-maj-res', zone());
        if (cible) cible.innerHTML = imEtapes(r, bloque || (r.en_attente || []).length > 0);
      } catch (ex) { res.innerHTML = htmlErreur(ex); }
    }));
    $('#im-cfg', z).addEventListener('submit', async ev => {
      ev.preventDefault();
      if (await actionConfirmee(t('im.config'), '/api/v1/immuable/config', { modif: { syslog: $('#im-sl', z).value.trim(), langue: $('#im-lg', z).value } })) charger();
    });
    $('#im-mdp', z).addEventListener('click', async () => {
      const nv = $('#im-nv', z).value;
      if (nv.length < 12) { toast(t('im.mdp_nouveau'), true); return; }
      if (await actionConfirmee(t('im.mdp'), '/api/v1/immuable/mot-de-passe', { nouveau: nv })) { $('#im-nv', z).value = ''; toast(t('im.mdp_change')); charger(); }
    });
    const dz = $('#im-disques', z);
    if (dz) api('/api/v1/immuable/disques').then(l => {
      dz.innerHTML = l.length ? `<ul class="specs">${l.map(d => `<li><span class="k mono">${esc(d.path)}</span><span class="v">${esc(octets(d.size))} ${esc(d.model || '')} <button type="button" class="btn btn-danger-plein" data-disk="${esc(d.path)}">${esc(t('im.reinstaller'))}</button></span></li>`).join('')}</ul>` : '—';
      dz.addEventListener('click', ev => { const b = ev.target.closest('[data-disk]'); if (b) actionConfirmee(`${t('im.reinstaller')} ${b.dataset.disk}`, '/api/v1/immuable/reinstaller', { disk: b.dataset.disk }); });
    }).catch(ex => { dz.innerHTML = htmlErreur(ex); });
  }
  charger();
  ctx.intervalle(() => { if (!document.querySelector('.dlg') && !(mv && mv.enCours())) charger(); }, 30000);
}
