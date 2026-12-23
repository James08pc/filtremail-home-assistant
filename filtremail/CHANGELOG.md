# Changelog

## 1.17.0

- **Sécurité** : un mail qui se fait passer pour un expéditeur de la liste blanche (contrôle DMARC en échec, ou SPF
  en échec sans signature DKIM valide) part « En attente » au lieu d'arriver dans la boîte de réception. Si c'est un
  vrai mail, « Autoriser » ou le déplacer à la main le remet dans la boîte.

## 1.16.0

- **Liste noire** : les mails d'un expéditeur bloqué partent directement à la corbeille, sans passer par
  « En attente » (avant, ils y restaient jusqu'à expiration).
- Au démarrage, les demandes encore en attente d'expéditeurs déjà bloqués sont retirées et leurs mails mis à la
  corbeille.

## 1.15.0

- Onglet **En attente** : les boutons **Autoriser ▾** et **Bloquer ▾** proposent « Cette adresse » ou « Tout le domaine ».
  Bloquer un domaine l'inscrit en liste noire (sous-domaines compris) et met à la corbeille ses mails en attente.
  Les messageries grand public (gmail.com, orange.fr…) n'ont que le choix de l'adresse.

## 1.14.1

- Expéditeur « illisible » à tort : quand le nom de l'expéditeur contient une virgule ou un « : » (souvent un nom
  encodé, ex. « Service, DUERP »), Python 3.12 refuse l'en-tête et l'adresse était perdue. Le mail partait en attente
  sans défi, et « Autoriser » répondait « Adresse invalide ». L'adresse est maintenant lue sur l'en-tête brut, avec
  repli sur l'adresse entre < >, puis sur l'en-tête Sender. Les mails déjà en attente sont relus au démarrage.
- Page d'administration : un mail vraiment sans adresse n'affiche plus de boutons inutilisables.

## 1.14.0

- **Application FiltreMail pour PC** (dossier `application-pc` du dépôt) : la page d'administration dans sa propre
  fenêtre, sans navigateur ni Home Assistant. Elle passe par le port **8101**, accessible seulement depuis le réseau
  local ou Tailscale et protégé par une clé (onglet **Application PC** du panneau). La clé est demandée une fois par
  PC ; « Nouvelle clé » déconnecte tous les PC. Après 5 mauvaises clés, l'adresse IP est bloquée 15 minutes.

## 1.13.1

- Doublons : certains logiciels (Foxmail, Thunderbird…) déplacent un mail en le copiant puis en marquant l'original
  « supprimé », sans l'effacer tout de suite. FiltreMail ignorait cette marque et pouvait remettre l'original dans la
  boîte de réception, à côté de la copie. Les mails marqués supprimés sont désormais ignorés partout.

## 1.13.0

- Nouvelle option **`masquer_dossier`** (activée par défaut) : le dossier « En attente » est désabonné, donc masqué
  dans Thunderbird, Outlook, Foxmail et les autres logiciels qui n'affichent que les dossiers abonnés. Le webmail
  et certains téléphones l'affichent toujours. Désactivez l'option pour le rendre de nouveau visible.

## 1.12.0

Le dossier « En attente » peut être manipulé sans risque par toute personne qui consulte la boîte :

- **Répondre** à un mail resté en attente approuve l'expéditeur : ses mails reviennent dans la boîte de réception.
- Un mail **ouvert** dans « En attente » revient **non lu** quand il est libéré, pour ne pas passer inaperçu.
- Un mail **glissé à la main** dans « En attente » n'est jamais supprimé : seuls les mails que FiltreMail y a mis expirent.

## 1.11.1

- Serveurs qui coupent l'attente IDLE au bout d'environ une minute (Orange) : FiltreMail mesure le délai, puis relance l'IDLE (DONE / IDLE) avant la coupure, sur la même connexion. Plus d'avertissement toutes les minutes ni de pause de 15 s pendant laquelle un mail attendait.

## 1.11.0

- Onglet « En attente » : bouton « Supprimer » qui met à la corbeille les mails en attente d'un expéditeur (dans toutes les boîtes) et oublie sa demande, sans l'autoriser ni le bloquer.
- « Bloquer » (et l'ajout à la liste noire) met aussi à la corbeille ses mails déjà en attente.
- La boîte qui a reçu chaque demande est affichée.

## 1.10.0

- Sauvegarde : les mots de passe des boîtes peuvent être inclus, chiffrés avec une phrase secrète choisie à l'export (scrypt + HMAC-SHA256, jamais en clair). Sans phrase, la sauvegarde reste sans mots de passe.
- Import avec la phrase secrète : les boîtes absentes de la configuration sont recréées avec leur mot de passe, puis l'app redémarre seule. Une phrase incorrecte n'importe rien.
- L'app accède à sa propre configuration (`hassio_api`) pour cette restauration.

## 1.9.1

- Serveurs qui rangent les dossiers sous « INBOX. » ou « INBOX/ » (Dovecot, Courier…) : le dossier d'attente est créé au bon endroit (préfixe NAMESPACE, ou essai avec INBOX en secours). Avant, la création échouait et la boîte n'était pas filtrée.
- Échec de création du dossier d'attente signalé en erreur dans le journal.

## 1.9.0

- Page d'administration : cases à cocher (une par une ou « tout cocher » sur les résultats de la recherche) et bouton « Supprimer la sélection ».
- Onglet « Liste noire » : bloquer une adresse ou un domaine depuis la page (et bouton « Bloquer » dans « En attente »). La liste noire de la configuration reste prise en compte.
- Onglet « Sauvegarde » : export complet en .json (listes, domaines, réglages des boîtes, sans les mots de passe), export des listes en .csv pour Excel, et import d'une sauvegarde (ajout sans rien supprimer).

## 1.8.0

- Fournisseurs préréglés pour les boîtes (IONOS, Orange, Gmail, Free, SFR, La Poste, Bbox, Yahoo, iCloud, Outlook, GMX) : choisir le fournisseur suffit, ou « auto » pour le deviner d'après l'adresse. Les serveurs saisis à la main restent prioritaires.
- Une boîte mal renseignée est ignorée (message dans le journal) sans arrêter les autres.
- Mot de passe refusé : le journal rappelle la démarche du fournisseur (mot de passe d'application pour Gmail, Yahoo, iCloud…).
- Formulaire de configuration traduit en français.

## 1.7.0

- Page d'administration, onglet « En attente » : bouton « Renvoyer le défi » qui envoie tout de suite un nouveau mail de confirmation (même mot, même lien), sans attendre `jours_avant_renvoi_defi`.

## 1.6.0

- Page d'administration dans la barre latérale de Home Assistant (Ingress) : liste blanche (recherche, ajout, retrait) et expéditeurs en attente à autoriser en un clic, avec remise immédiate de leurs mails.
- Autoriser un domaine de messagerie grand public (gmail.com, orange.fr…) est refusé.

## 1.5.0

- Le mail de confirmation envoyé aux inconnus est mis en page en HTML (bouton « Confirmer mon adresse », mot de secours encadré). La version texte reste incluse pour les messageries sans HTML.

## 1.4.0

- Page web de validation : le défi contient un lien vers une page où l'expéditeur recopie
  des chiffres (captcha fait maison, sans Google ni Cloudflare). Option `url_publique`.
  La réponse par mot reste possible. Une simple visite du lien ne valide rien.

## 1.3.0

- La réponse au défi part à la corbeille quand elle ne contient que le mot (et des formules
  de politesse ou une signature). Une réponse avec un vrai message reste dans la boîte.

## 1.2.0

- Option `retirer_de_la_liste_blanche` : adresses ou domaines à retirer de la liste blanche apprise.
- Un domaine ou une adresse enlevé de `liste_blanche_domaines` / `liste_blanche_adresses` n'est plus autorisé.
- Le journal affiche la liste blanche complète au démarrage, avec l'origine de chaque entrée.

## 1.1.2

- Journal : chaque mail accepté est noté avec la raison (« vous lui avez déjà écrit »,
  liste blanche, défi réussi, approbation manuelle, votre propre adresse).
- Journal : confirmation que l'écoute IDLE est active, et signalement de chaque nouveau mail.

## 1.1.1

- Simulation : un seul défi affiché par expéditeur, comme en fonctionnement réel.

## 1.1.0

- Réception instantanée (IMAP IDLE) : le serveur prévient l'app dès qu'un mail arrive,
  le tri se fait en 1 à 2 secondes. Option `idle` (activée par défaut).
- Une connexion indépendante par boîte : une boîte en panne ne retarde plus les autres.
- Après une erreur (mot de passe, serveur injoignable), nouvel essai espacé jusqu'à 15 min.

## 1.0.0

- Première version : filtre challenge-réponse IMAP/SMTP, liste blanche automatique
  (mails envoyés, réponses aux défis, approbation manuelle), mode simulation.
