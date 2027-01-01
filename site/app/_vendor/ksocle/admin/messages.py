# SPDX-License-Identifier: AGPL-3.0-or-later
"""Messages du socle commun (clé -> français, anglais), renvoyés par l'API sous la forme
{"detail": "<texte dans la langue de la requête>", "key": "<clé>"} ; l'interface traduit aussi par la clé.

Les clés auth.*, enrol.*, compte.*, totp.*, console.* sont celles de docs/socle-appliances-acces-admin.md § 4 (texte
mot pour mot). Les autres sont propres au socle (accès, jetons, configuration, alertes). `{nom}` = nom de l'appli.
"""
from __future__ import annotations

LANGUES = ("fr", "en")

MESSAGES: dict[str, tuple[str, str]] = {
    # --- socle appliances § 4 (mot pour mot)
    "auth.refus": ("Identifiant, mot de passe ou code refusé.", "Invalid user name, password or code."),
    "auth.totp_requis": ("Saisir le code à 6 chiffres de l'application d'authentification.",
                         "Enter the 6-digit code from the authenticator app."),
    "auth.totp_faux": ("Code incorrect : vérifier l'heure du téléphone, puis réessayer.",
                       "Incorrect code: check the phone's clock, then try again."),
    "auth.trop_essais": ("Trop d'échecs : réessayer dans 5 minutes.", "Too many failed attempts: try again in 5 minutes."),
    "auth.session": ("Session expirée : se reconnecter.", "Session expired: sign in again."),
    "enrol.code_faux": ("Code de premier accès incorrect (affiché par « {ou} »).", "Incorrect first access code (shown by \"{ou}\")."),
    "enrol.deja_fait": ("Le compte administrateur existe déjà.", "The administrator account already exists."),
    "enrol.expire": ("Session de premier démarrage expirée : recommencer.", "First-start session expired: start again."),
    "compte.identifiant": ("Identifiant : 3 à 32 caractères, minuscule en tête, puis minuscules, chiffres, « _ » ou « - ».",
                           "User name: 3 to 32 characters, lowercase letter first, then lowercase letters, digits, \"_\" or \"-\"."),
    "compte.mdp_court": ("Mot de passe : 12 caractères minimum.", "Password: at least 12 characters."),
    "compte.mdp_differents": ("Les deux mots de passe diffèrent.", "The two passwords differ."),
    "compte.mdp_actuel": ("Mot de passe actuel incorrect.", "Current password is incorrect."),
    "compte.mdp_change": ("Mot de passe changé.", "Password changed."),
    "totp.active": ("Double authentification activée.", "Two-factor authentication enabled."),
    "totp.desactive": ("Double authentification désactivée.", "Two-factor authentication disabled."),
    "totp.secret": ("À saisir dans l'application si le QR code ne peut pas être scanné.",
                    "Enter it in the app if the QR code cannot be scanned."),
    "console.reset": ("Compte administrateur réinitialisé ; nouveau code de premier accès : {code}",
                      "Administrator account reset; new first access code: {code}"),
    "console.ovf_refuse": ("Mot de passe du fichier refusé ({raison}) : code de premier accès affiché ci-dessous.",
                           "File password rejected ({raison}): first access code shown below."),
    "auth.acces_modifie": ("Connexion refusée : cet accès a été modifié hors de l'application. Redémarrer la machine remet "
                           "l'accès gardé ; « reset-admin » à la console en crée un nouveau.",
                           "Sign-in refused: this access was changed outside the application. Restarting the machine "
                           "restores the saved one; \"reset-admin\" on the console creates a new one."),
    # --- requêtes
    "auth.requis": ("Non authentifié.", "Not authenticated."),
    "auth.reauth": ("Confirmer avec le mot de passe ou le code TOTP.", "Confirm with your password or TOTP code."),
    "auth.reauth_mdp": ("Confirmer avec le mot de passe : un code ne suffit pas pour ce geste.",
                        "Confirm with your password: a code is not enough for this action."),
    "compte.sans_partition": ("Partition de configuration absente : une action du système se confirme seulement à la console de la "
                              "machine.",
                              "Configuration partition missing: a system action can only be confirmed on the machine console."),
    "compte.non_approuve": ("« {u} » ne peut pas confirmer une action du système : ce compte n'est pas encore approuvé. Un "
                            "administrateur approuvé l'approuve dans Accès & sécurité ; sinon, à la console de la "
                            "machine (sur une appliance : shell de root).",
                            "\"{u}\" cannot confirm a system action: this account is not approved yet. An approved "
                            "administrator can approve it in Access & security; otherwise use the machine console (root shell on "
                            "an appliance)."),
    "compte.dernier_approuve": ("Dernier administrateur approuvé pour les actions du système : approuver un autre compte d'abord.",
                                "Last administrator approved for system actions: approve another account first."),
    "compte.approuve_inutile": ("Ce compte n'a pas besoin d'être approuvé.", "This account does not need approval."),
    "compte.approuve_echec": ("Compte non approuvé : la machine n'a pas répondu, ou trop d'essais de mot de passe. Réessayer dans "
                              "5 minutes.",
                              "Account not approved: the machine did not answer, or too many password attempts. Try again in 5 "
                              "minutes."),
    "compte.approuve_refus": ("Compte non approuvé : le vôtre doit être un compte local déjà approuvé. Sinon, l'approuver à la "
                              "console de la machine (sur une appliance : shell de root).",
                              "Account not approved: yours must be an already approved local account. Otherwise approve it on the "
                              "machine console (root shell on an appliance)."),
    "auth.reauth_oidc": ("Confirmer votre identité chez le fournisseur d'identité, puis recommencer.",
                         "Confirm your identity with the identity provider, then try again."),
    "auth.reauth_oidc_inutile": ("Ré-authentification OIDC réservée à une session ouverte par OIDC.",
                                 "OIDC re-authentication is only for a session opened through OIDC."),
    "auth.reauth_oidc_autre": ("Confirmation faite avec un autre compte que celui de la session : refusée.",
                               "Confirmation made with another account than the session's: rejected."),
    "auth.reauth_oidc_ancienne": ("Le fournisseur n'a pas redemandé la connexion (auth_time absent ou ancien) : "
                                  "confirmation refusée.", "The provider did not ask for a new sign-in (auth_time "
                                  "missing or old): confirmation rejected."),
    "auth.reauth_fini": ("Confirmation d'identité terminée : revenir à l'application. Vous pouvez fermer cette "
                         "fenêtre.", "Identity confirmation finished: go back to the application. You can close this "
                         "window."),
    "auth.humain_requis": ("Geste réservé à une personne : un jeton d'API ne gère ni les comptes, ni les jetons, ni "
                           "l'accès OIDC / AD, ni les sauvegardes de l'application, ni l'import de configuration.",
                           "Action reserved for a person: an API token does not manage accounts, tokens, OIDC / AD "
                           "access, application backups or configuration import."),
    "auth.reauth_passerelle": ("La passerelle d'authentification ne peut pas confirmer l'identité : geste refusé "
                               "(réglage {nom}_REAUTH_PASSERELLE=1 pour le permettre).",
                               "The authentication gateway cannot confirm the identity: action refused (set "
                               "{nom}_REAUTH_PASSERELLE=1 to allow it)."),
    "auth.droit": ("Droit insuffisant (rôle {role} requis).", "Insufficient rights ({role} role required)."),
    "auth.csrf": ("En-tête X-Requested-With: {nom} requis.", "X-Requested-With: {nom} header required."),
    "auth.ticket": ("Étape de connexion expirée : recommencer.", "Sign-in step expired: start again."),
    "auth.ad_groupe": ("Aucun groupe Active Directory autorisé pour {nom} ({groupes}).",
                       "No Active Directory group allowed for {nom} ({groupes})."),
    "auth.oidc_groupe": ("Aucun groupe ou rôle OIDC autorisé pour {nom} ({groupes}).",
                         "No OIDC group or role allowed for {nom} ({groupes})."),
    "auth.oidc_depassement": ("Trop de groupes pour le jeton (Entra ID : « groups overage ») : aucun groupe reçu pour "
                              "{nom}. Chez Entra ID, n'envoyer que les groupes attribués à l'application, ou "
                              "utiliser les rôles d'application (claim roles).",
                              "Too many groups for the token (Entra ID \"groups overage\"): no group received for "
                              "{nom}. In Entra ID, emit only the groups assigned to the application, or use app "
                              "roles (roles claim)."),
    "auth.oidc_inactif": ("La connexion OIDC n'est pas activée.", "OIDC sign-in is not enabled."),
    "auth.oidc_retour": ("Retour du fournisseur OIDC invalide ou expiré : recommencer.",
                         "Invalid or expired OIDC provider callback: start again."),
    "auth.oidc_echange": ("Échange du code refusé par le fournisseur OIDC (HTTP {http}) : vérifier le client et son "
                          "secret.", "Code exchange rejected by the OIDC provider (HTTP {http}): check the client and "
                          "its secret."),
    "auth.oidc_jeton": ("id_token refusé : {e}", "id_token rejected: {e}"),
    "auth.oidc_erreur": ("Fournisseur OIDC : {e}", "OIDC provider: {e}"),
    "auth.trop_cnx": ("Trop de connexions en cours.", "Too many sign-ins in progress."),
    "corps.json": ("Corps JSON (objet) attendu.", "JSON body (object) expected."),
    "champ.texte": ("{champ} : texte de {n} caractères au plus.", "{champ}: text of at most {n} characters."),
    "champ.booleen": ("{champ} : booléen attendu.", "{champ}: boolean expected."),
    "champ.url": ("{champ} : URL http(s) attendue.", "{champ}: http(s) URL expected."),
    "champ.entier": ("{champ} : entier de {min} à {max}.", "{champ}: integer from {min} to {max}."),
    "champ.choix": ("{champ} : valeur parmi {choix}.", "{champ}: one of {choix}."),
    "champ.email": ("{champ} : adresse e-mail invalide : {v}", "{champ}: invalid e-mail address: {v}"),
    # --- mise à jour en Docker par le service ksocle-maj
    "maj.mode": ("Le bouton « Mettre à jour » n'existe qu'en Docker avec le service de mise à jour (mode : {mode}).",
                 "The \"Update\" button only exists in Docker with the update service (mode: {mode})."),
    "maj.service_absent": ("Service de mise à jour non activé : lancer la commande affichée sur l'hôte Docker.",
                           "Update service not enabled: run the command shown on the Docker host."),
    "maj.pas_de_maj": ("Aucune mise à jour vers la version {v} : rechercher les mises à jour d'abord.",
                       "No update to version {v}: check for updates first."),
    "maj.annonce_absente": ("La release {v} n'annonce pas l'empreinte de son image : mise à jour par la commande.",
                            "Release {v} does not announce its image digest: update with the command."),
    "maj.service_erreur": ("Service de mise à jour : {e}", "Update service: {e}"),
    # --- comptes et rôles
    "compte.existe": ("Ce compte local existe déjà.", "This local account already exists."),
    "compte.unique": ("Cette appli n'a qu'un compte administrateur.", "This application has a single administrator account."),
    "logs.serveur": ("Serveur syslog : nom d'hôte ou adresse IP attendu.", "Syslog server: host name or IP address expected."),
    "logs.injoignable": ("Serveur syslog injoignable : {e}", "Syslog server unreachable: {e}"),
    "compte.inconnu": ("Compte local inconnu.", "Unknown local account."),
    "compte.dernier_admin": ("Dernier administrateur local : en créer un autre avant de supprimer ou rétrograder celui-ci.",
                             "Last local administrator: create another one before deleting or demoting this one."),
    "compte.role": ("Rôle : reader, operator ou admin.", "Role: reader, operator or admin."),
    "compte.local_seul": ("Action réservée aux comptes locaux.", "Only for local accounts."),
    "totp.deja": ("La double authentification est déjà activée.", "Two-factor authentication is already enabled."),
    "totp.absente": ("La double authentification n'est pas activée.", "Two-factor authentication is not enabled."),
    "totp.reinit": ("Double authentification réinitialisée pour {u}.", "Two-factor authentication reset for {u}."),
    "acces.fonction_absente": ("Fonction absente de cette application : {f}.",
                               "Feature not offered by this application: {f}."),
    # --- accès centralisé
    "acces.groupes_liste": ("Groupes : liste de 50 noms au plus.", "Groups: list of at most 50 names."),
    "acces.groupe_invalide": ("Nom de groupe invalide : {g}", "Invalid group name: {g}"),
    "acces.un_groupe": ("Au moins un groupe autorisé (administrateur, opérateur ou lecture).",
                        "At least one allowed group (administrator, operator or read-only)."),
    "acces.oidc_requis": ("Émetteur et client obligatoires pour activer la connexion OIDC.",
                          "Issuer and client are required to enable OIDC sign-in."),
    "acces.oidc_secret": ("Secret du client OIDC manquant (client confidentiel).",
                          "OIDC client secret missing (confidential client)."),
    "acces.oidc_emetteur": ("Renseigner l'émetteur et le client puis enregistrer.",
                            "Fill in the issuer and the client, then save."),
    "acces.oidc_injoignable": ("Fournisseur OIDC injoignable : {e}", "OIDC provider unreachable: {e}"),
    "acces.oidc_annonce": ("Émetteur annoncé différent : {e}", "Announced issuer differs: {e}"),
    "acces.oidc_annonce_point": ("Découverte OIDC : {k} absent ou invalide.", "OIDC discovery: {k} missing or invalid."),
    "acces.oidc_modele": ("Émetteur : remplacer les parties entre accolades du modèle ({{hôte}}, {{realm}}…).",
                          "Issuer: replace the parts in braces of the template ({{hôte}}, {{realm}}…)."),
    "acces.oidc_https": ("Émetteur : https:// obligatoire (http seulement vers localhost).",
                         "Issuer: https:// required (http only towards localhost)."),
    "acces.oidc_client": ("Client ID : 1 à 255 caractères visibles, sans espace.",
                          "Client ID: 1 to 255 visible characters, no space."),
    "acces.oidc_portees": ("Portées : séparées par des espaces, « openid » obligatoire.",
                           "Scopes: separated by spaces, \"openid\" required."),
    "acces.oidc_claim": ("{champ} : chemin de claim (lettres, chiffres, « . : _ - / »), 5 au plus séparés par des virgules.",
                         "{champ}: claim path (letters, digits, \". : _ - /\"), at most 5 separated by commas."),
    "acces.oidc_essai": ("Aucun test de connexion en cours : relancer « Tester la connexion ».",
                         "No sign-in test in progress: run \"Test sign-in\" again."),
    "acces.oidc_url_publique": ("URL publique obligatoire pour activer la connexion OIDC (base de la redirect URI, "
                                "jamais déduite des en-têtes de la requête).",
                                "Public URL required to enable OIDC sign-in (base of the redirect URI, never derived "
                                "from the request headers)."),
    "acces.oidc_secret_espaces": ("Secret du client : sans espace au début ni à la fin.",
                                  "Client secret: no space at the start or the end."),
    "acces.groupe_libelle": ("Libellé du groupe {g} : 100 caractères au plus.", "Label of group {g}: at most 100 characters."),
    "acces.ad_serveurs": ("Serveurs : liste (10 au plus).", "Servers: list (10 at most)."),
    "acces.ad_serveur": ("Serveur invalide : {s} (ldaps://dc01.exemple.lan:636)", "Invalid server: {s} (ldaps://dc01.example.lan:636)"),
    "acces.ad_attribut": ("Attribut : sAMAccountName, userPrincipalName, uid ou mail.",
                          "Attribute: sAMAccountName, userPrincipalName, uid or mail."),
    "acces.oidc_pem": ("Autorité du fournisseur : certificats PEM valables attendus, sans clé privée.",
                       "Provider authority: valid PEM certificates expected, without a private key."),
    "acces.oidc_secret_cible": ("Émetteur ou autorité changés : saisir le secret du client.",
                                "Issuer or authority changed: enter the client secret."),
    "acces.ad_pem": ("Certificat de l'autorité : PEM attendu.", "Authority certificate: PEM expected."),
    "acces.ad_requis": ("Serveur, base de recherche et compte de liaison obligatoires pour activer l'AD.",
                        "Server, search base and bind account are required to enable Active Directory."),
    "acces.ad_mdp": ("Mot de passe du compte de liaison manquant.", "Bind account password missing."),
    "acces.ad_mdp_cible": ("Annuaire changé : saisir le mot de passe du compte de liaison.",
                          "Directory changed: enter the bind account password."),
    "acces.ad_liaison": ("Compte de liaison refusé par l'annuaire (DN/UPN ou mot de passe).",
                         "Bind account rejected by the directory (DN/UPN or password)."),
    "acces.ad_injoignable": ("Annuaire injoignable : {e}", "Directory unreachable: {e}"),
    "acces.ad_renseigner": ("Renseigner serveur, base et compte de liaison puis enregistrer.",
                            "Fill in server, base and bind account, then save."),
    "acces.dernier_moyen": ("Dernier moyen d'accès : activer la connexion OIDC ou l'AD avant de supprimer ce compte.",
                            "Last way in: enable OIDC sign-in or Active Directory before deleting this account."),
    # --- jetons
    "jeton.nom": ("Nom du jeton : 1 à 64 caractères.", "Token name: 1 to 64 characters."),
    "jeton.expire": ("Expiration : 1 à 3650 jours, ou vide.", "Expiry: 1 to 3650 days, or empty."),
    "jeton.inconnu": ("Jeton inconnu.", "Unknown token."),
    "jeton.trop": ("Trop de jetons (100 au plus).", "Too many tokens (100 at most)."),
    # --- configuration
    "config.yaml": ("Fichier de configuration illisible : {e}", "Unreadable configuration file: {e}"),
    "config.format": ("Ce n'est pas un fichier de configuration {nom} (clé « {nom}_config » absente).",
                      "This is not a {nom} configuration file (key \"{nom}_config\" missing)."),
    "config.section": ("Section inconnue : {s}", "Unknown section: {s}"),
    "config.phrase": ("Phrase de passe : 12 caractères minimum.", "Passphrase: at least 12 characters."),
    "config.phrase_fausse": ("Phrase de passe incorrecte : secrets illisibles.", "Wrong passphrase: secrets cannot be read."),
    "config.apercu": ("Aperçu expiré ou inconnu : refaire l'aperçu.", "Preview expired or unknown: preview again."),
    "config.revision": ("Révision inconnue ou déjà défaite.", "Unknown or already reverted revision."),
    # --- alertes
    "alertes.serveur": ("Serveur d'envoi : nom d'hôte attendu.", "Sending server: host name expected."),
    "alertes.port": ("Port : 1 à 65535.", "Port: 1 to 65535."),
    "alertes.dest": ("Ajouter au moins un destinataire.", "Add at least one recipient."),
    "alertes.envoi": ("Envoi refusé : {e}", "Sending failed: {e}"),
    "alertes.inactif": ("Alertes par e-mail désactivées.", "E-mail alerts are disabled."),
    "alertes.oauth_cfg": ("OAuth 2.0 : enregistrer d'abord le tenant et l'identifiant d'application.",
                          "OAuth 2.0: save the tenant and application ID first."),
    "alertes.oauth_attente": ("Connexion Microsoft pas encore validée : terminer sur la page Microsoft puis réessayer.",
                              "Microsoft sign-in not confirmed yet: finish on the Microsoft page, then try again."),
    "alertes.oauth_ko": ("OAuth 2.0 refusé par Microsoft : {e}", "OAuth 2.0 rejected by Microsoft: {e}"),
    "alertes.probleme": ("Problème inconnu.", "Unknown problem."),
    # --- sauvegarde de l'application (.kbak)
    "assistant.etape_inconnue": ("Étape de l'assistant inconnue : {etape}.", "Unknown setup step: {etape}."),
    "assistant.statut": ("Statut d'étape invalide : {statut} (fait, ecarte ou null).",
                         "Invalid step status: {statut} (fait, ecarte or null)."),
    "assistant.obligatoire": ("L'étape {etape} est obligatoire : elle ne peut pas être écartée.",
                              "Step {etape} is required: it cannot be skipped for good."),
    "assistant.corps": ("Corps attendu : {{\"etape\": …, \"statut\": …}} ou {{\"aller\": …}}.",
                        "Expected body: {{\"etape\": …, \"statut\": …}} or {{\"aller\": …}}."),
    "appbackup.pas_kbak": ("Ce fichier n'est pas une sauvegarde d'application (.kbak).",
                           "This file is not an application backup (.kbak)."),
    "appbackup.entete": ("En-tête de sauvegarde invalide : {e}", "Invalid backup header: {e}"),
    "appbackup.appli": ("Sauvegarde de l'application « {trouve} », pas de « {attendu} ».",
                        "Backup of application \"{trouve}\", not \"{attendu}\"."),
    "appbackup.trop_recent": ("Sauvegarde faite par la version {v}, plus récente que la version installée ({installee}) : "
                              "mettre l'application à jour d'abord.",
                              "Backup made by version {v}, newer than the installed version ({installee}): update the "
                              "application first."),
    "appbackup.dechiffrement": ("Déchiffrement impossible : phrase de passe fausse ou fichier altéré.",
                                "Cannot decrypt: wrong passphrase or altered file."),
    "appbackup.empreinte": ("Empreinte SHA-256 de l'archive différente de l'en-tête : fichier altéré.",
                            "Archive SHA-256 differs from the header: altered file."),
    "appbackup.archive": ("Archive de sauvegarde illisible : {e}", "Unreadable backup archive: {e}"),
    "appbackup.element": ("Élément « {p} » altéré ou absent (empreinte SHA-256 différente du manifeste).",
                          "Item \"{p}\" altered or missing (SHA-256 differs from the manifest)."),
    "appbackup.trop_gros": ("Sauvegarde refusée : son contenu décompressé dépasse {limite} Mio (limite de taille ou "
                            "place libre insuffisante).",
                            "Backup refused: its uncompressed content exceeds {limite} MiB (size limit or not enough "
                            "free space)."),
    "appbackup.phrase": ("Phrase de passe vide.", "Empty passphrase."),
    "appbackup.phrase_conf": ("La confirmation de la phrase de passe diffère.", "The passphrase confirmation differs."),
    "appbackup.sans_phrase": ("Définir d'abord la phrase de passe des sauvegardes (12 caractères minimum).",
                              "Set the backup passphrase first (at least 12 characters)."),
    "appbackup.heure": ("Heure : HH:MM.", "Time: HH:MM."),
    "appbackup.hote": ("Nom d'hôte : lettres, chiffres, « . », « _ », « - » (63 au plus).",
                       "Host name: letters, digits, \".\", \"_\", \"-\" (63 at most)."),
    "appbackup.occupe": ("Une sauvegarde ou une restauration est déjà en cours.", "A backup or restore is already running."),
    "appbackup.fichier_inconnu": ("Fichier de sauvegarde inconnu.", "Unknown backup file."),
    "appbackup.trop_gros": ("Fichier trop gros.", "File too large."),
    "appbackup.restau_expiree": ("Restauration expirée ou inconnue : recommencer (fichier, phrase de passe, aperçu).",
                                 "Restore expired or unknown: start again (file, passphrase, preview)."),
    "appbackup.dest_chemin": ("Dossier de la destination invalide.", "Invalid destination folder."),
    "appbackup.dest_local": ("Dossier local : chemin absolu attendu (/…).",
                             "Local folder: absolute path expected (/…)."),
    "appbackup.dest_mdp": ("Destination changée : saisir le mot de passe.", "Destination changed: enter the password."),
    "appbackup.dest_serveur": ("Serveur : nom d'hôte ou adresse IP.", "Server: host name or IP address."),
    "appbackup.dest_partage": ("Nom du partage SMB invalide.", "Invalid SMB share name."),
    "appbackup.dest_utilisateur": ("Utilisateur de la destination invalide.", "Invalid destination user."),
    "appbackup.dest_domaine": ("Domaine invalide.", "Invalid domain."),
    "appbackup.dest_export": ("Export NFS : chemin absolu (/mnt/…).", "NFS export: absolute path (/mnt/…)."),
    "appbackup.dest_empreinte": ("Empreinte de clé d'hôte : SHA256:… (43 caractères).",
                                 "Host key fingerprint: SHA256:… (43 characters)."),
    "appbackup.dest_outil": ("Composant absent de l'image : {outil}.", "Component missing from the image: {outil}."),
    "appbackup.dest_erreur": ("Destination : {e}", "Destination: {e}"),
    "appbackup.dest_auth": ("Destination : identifiant ou mot de passe refusé.", "Destination: user name or password rejected."),
    "appbackup.sceau": ("Restauration annulée : la machine n'a pas pu enregistrer sa copie des accès (partition de "
                        "configuration). Rien n'a été modifié.",
                        "Restore cancelled: the machine could not save its copy of the access settings (configuration "
                        "partition). Nothing was changed."),
    "appbackup.empreinte_inconnue": ("Clé d'hôte SFTP à confirmer : {fp}. Vérifier sur le serveur puis enregistrer cette "
                                     "empreinte.", "SFTP host key to confirm: {fp}. Check it on the server, then save "
                                     "this fingerprint."),
    "appbackup.empreinte_differente": ("Clé d'hôte SFTP différente de l'empreinte enregistrée ({attendue}) : {fp}.",
                                       "SFTP host key differs from the saved fingerprint ({attendue}): {fp}."),
    # --- sécurité (CVE des paquets embarqués)
    "coupure.emails": ("Coupure automatique : deux adresses e-mail différentes (deux administrateurs).",
                       "Automatic shut-off: two different e-mail addresses (two administrators)."),
    "coupure.smtp": ("Coupure automatique : régler d'abord le serveur d'envoi dans Alertes.",
                     "Automatic shut-off: set up the sending server in Alerts first."),
    "coupure.verrou": ("Coupure automatique : une CVE est en attente de confirmation, réglages figés jusqu'à la "
                       "coupure ou à son annulation.",
                       "Automatic shut-off: a CVE is awaiting confirmation, settings are locked until the shut-off "
                       "or its cancellation."),
    "coupure.garder": ("Canal machine refusé : « {g} » couvrirait la connexion ou l'administration.",
                       "Machine channel refused: \"{g}\" would cover login or administration."),
    "coupure.racine": ("Coupure automatique : dossier de la console mal réglé ({motif}) ; il doit appartenir à root "
                       "(0700), hors des données de l'appli.",
                       "Automatic shut-off: console folder misconfigured ({motif}); it must be owned by root (0700), "
                       "outside the app data."),
    "coupure.fichier": ("Coupure automatique : dossier d'état illisible ({e}).",
                        "Automatic shut-off: state folder unreadable ({e})."),
    "coupure.nft": ("Règle du pare-feu non appliquée : {e}", "Firewall rule not applied: {e}"),
    "securite.coupure": ("Interface d'administration coupée : remise en service depuis la console.",
                         "Administration interface shut off: turn it back on from the console."),
    "securite.en_cours": ("Vérification des CVE déjà en cours.", "CVE check already in progress."),
    "securite.trop_gros": ("Fichier ou réponse trop gros ({n} Mio au plus).", "File or response too large (at most {n} MiB)."),
    "securite.base_format": ("Base {base} : format non reconnu (JSON du Debian Security Tracker, export OSV en zip ou JSON).",
                             "{base} database: unrecognised format (Debian Security Tracker JSON, OSV export as zip or JSON)."),
    "securite.base_absente": ("Base {base} absente : autoriser l'accès aux bases publiques ou importer un fichier.",
                              "{base} database missing: allow access to the public databases or import a file."),
    "securite.base_inconnue": ("Base inconnue (debian ou osv).", "Unknown database (debian or osv)."),
    "securite.release_inconnue": ("Version de Debian non détectée : paquets Debian non comparés.",
                                  "Debian release not detected: Debian packages not compared."),
    "securite.http": ("{url} : réponse HTTP {code}.", "{url}: HTTP response {code}."),
    "securite.injoignable": ("{url} injoignable : {e}", "{url} unreachable: {e}"),
    "securite.reponse": ("{url} : réponse illisible.", "{url}: unreadable response."),
    "securite.trop_de_failles": ("Plus de {n} failles trouvées : contrôle arrêté.", "More than {n} vulnerabilities found: check stopped."),
    "securite.sbom_format": ("SBOM de l'appli illisible (CycloneDX JSON attendu).", "Application SBOM unreadable (CycloneDX JSON expected)."),
    "securite.vex_format": ("Fichier VEX {f} illisible (CycloneDX ou OpenVEX attendu).",
                            "Unreadable VEX file {f} (CycloneDX or OpenVEX expected)."),
    "securite.vex_cible": ("Fichier VEX {f} : {n} déclaration(s) ignorée(s), cible absente ou sans justification.",
                           "VEX file {f}: {n} statement(s) ignored, missing target or justification."),
    "securite.url": ("{champ} : adresse https attendue (sans identifiants, paramètres ni adresse locale).",
                     "{champ}: https address expected (no credentials, parameters or local address)."),
    "securite.trop_long": ("Téléchargement trop long : arrêté, base précédente conservée.",
                           "Download took too long: stopped, previous database kept."),
    "securite.incomplet": ("{url} : fichier reçu incomplet, base précédente conservée.",
                           "{url}: incomplete file received, previous database kept."),
    "securite.release_absente": ("Debian {release} absente de la base : paquets Debian non comparés.",
                                 "Debian {release} missing from the database: Debian packages not compared."),
    "securite.dpkg_illisible": ("Liste des paquets Debian illisible (dpkg-query) : leurs failles ne sont pas contrôlées.",
                                "List of Debian packages unreadable (dpkg-query): their vulnerabilities are not checked."),
    "securite.inventaire_vide": ("Aucun paquet inventorié : rien n'a été comparé.",
                                 "No package inventoried: nothing was compared."),
    "securite.echec": ("Le contrôle a échoué ({e}) : résultat du contrôle précédent affiché.",
                       "The check failed ({e}): result of the previous check shown."),
    "securite.trop_tot": ("Contrôle manuel déjà lancé il y a peu : réessayer dans {s} s.",
                          "A manual check was started recently: retry in {s} s."),
    "securite.hors_ligne": ("Mode hors ligne : {url} non interrogée, base locale à fournir.",
                            "Offline mode: {url} not queried, a local database is required."),
    "securite.non_couvert": ("{n} paquet(s) sans base de comparaison ({eco}).",
                             "{n} package(s) without a database to compare against ({eco})."),
    # --- mise en service d'une mise à jour (voies.py)
    "voie.corps": ("Corps JSON attendu.", "JSON body expected."),
    "voie.appliance": ("Appliance immuable seulement.", "Immutable appliance only."),
    "voie.inconnue": ("Voie inconnue : services, soft-reboot, kexec ou complet.", "Unknown path: services, soft-reboot, kexec or complet."),
    "voie.confirmation": ("Saisir le nom de la machine et le mot de passe de l'appliance.",
                          "Enter the machine name and the appliance password."),
    "voie.lecture_en_cours": ("L'image est déjà en cours de relecture : attendre qu'elle finisse.",
                              "The image is already being read: wait until it finishes."),
    "voie.kexec_premiere": ("La relance directe du noyau n'a jamais abouti sur ce matériel : confirmer que la console est à portée.",
                            "Direct kernel relaunch has never succeeded on this hardware: confirm that the console is within reach."),
    "voie.reglages": ("Réglages attendus : services, soft_reboot et kexec, vrai ou faux.",
                      "Expected settings: services, soft_reboot and kexec, true or false."),
}


def texte(cle: str, langue: str, **p) -> str:
    fr, en = MESSAGES.get(cle, (cle, cle))
    s = en if langue == "en" else fr
    try:
        return s.format(**p)
    except (KeyError, IndexError):
        return s


def langue_requete(entetes, defaut: str = "en") -> str:
    """Langue choisie par le navigateur : en-tête X-Langue (posé par l'interface depuis localStorage), sinon la
    première langue connue d'Accept-Language, sinon `defaut`."""
    v = (entetes.get("x-langue") or "").strip().lower()[:2]
    if v in LANGUES:
        return v
    for morceau in (entetes.get("accept-language") or "").split(","):
        c = morceau.strip().lower()[:2]
        if c in LANGUES:
            return c
    return defaut if defaut in LANGUES else "en"


class Refus(Exception):
    """Refus d'accès ou paramètre invalide : code HTTP + clé de message (+ paramètres)."""

    def __init__(self, code: int, cle: str, **params):
        super().__init__(texte(cle, "fr", **params))
        self.code = code
        self.cle = cle
        self.params = params
        self.extra: dict = {}

    @property
    def message(self) -> str:
        return texte(self.cle, "fr", **self.params)

    def corps(self, langue: str) -> dict:
        return {"detail": texte(self.cle, langue, **self.params), "key": self.cle, **self.extra}
