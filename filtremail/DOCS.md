# FiltreMail

L'app trie vos mails : les expéditeurs connus arrivent dans la boîte de réception, les inconnus doivent prouver qu'ils sont humains.

- **Expéditeur connu** : le mail reste dans la boîte de réception.
- **Expéditeur inconnu** : le mail va dans le dossier **« En attente »**. L'expéditeur reçoit un mail lui demandant de répondre avec un mot (ex. `marron`).
- **Bonne réponse** : l'expéditeur est validé définitivement et ses mails reviennent dans la boîte de réception. Si sa réponse ne contient que le mot, elle part à la corbeille.
- **Newsletters, pub, `noreply`, spam signalé par IONOS** : le mail va directement « En attente », **sans défi**.
- **Sans réponse** : le mail part à la corbeille au bout de `jours_conservation` jours.

Les destinataires de vos mails envoyés passent automatiquement en liste blanche. Pour approuver un expéditeur à la main, **déplacez son mail de « En attente » vers la boîte de réception**, dans Thunderbird ou le webmail.

### Si d'autres personnes consultent la boîte

Par défaut (option `masquer_dossier`), le dossier « En attente » est **masqué** dans Thunderbird, Outlook, Foxmail et les autres logiciels qui n'affichent que les dossiers « abonnés ». Le webmail et certains téléphones l'affichent quand même. Les mails en attente se gèrent alors depuis le panneau **FiltreMail** de Home Assistant.

Si un logiciel affiche encore le dossier :
- **Thunderbird** : clic droit sur le compte, *Abonner…*, puis vérifier que « En attente » est décoché. L'option *Paramètres du compte, Paramètres serveur, Avancé, « N'afficher que les dossiers abonnés »* doit être cochée (c'est le réglage par défaut).
- **Outlook** : *Paramètres du compte, Plus de paramètres, Avancé*, cocher « N'afficher que les dossiers abonnés ».
- **Foxmail** : clic droit sur le compte, gestion des abonnements aux dossiers IMAP, puis décocher « En attente ».


Le dossier « En attente » peut être ouvert par tout le monde, sans risque pour le tri :

| Ce que fait la personne | Résultat |
|---|---|
| Lit un mail en attente | Rien ne change. S'il est libéré plus tard, il revient **non lu**. |
| Le déplace vers la boîte de réception | L'expéditeur est approuvé, ses autres mails en attente reviennent aussi. |
| Répond au mail | L'expéditeur est approuvé, ses mails en attente reviennent dans la boîte de réception. |
| Le supprime | Il part à la corbeille, l'expéditeur n'est pas approuvé. |
| Glisse un autre mail dans « En attente » | Il n'est jamais supprimé par FiltreMail. |

Au premier lancement, les mails déjà présents ne sont pas touchés.

## Mise en route

1. Dans **Configuration**, renseignez l'adresse et le mot de passe de chaque boîte. Ajoutez un bloc par boîte dans `comptes`.
2. Complétez `liste_blanche_domaines` avec les services qui vous écrivent automatiquement : banque, fournisseurs, Chorus Pro… Ils ne répondront jamais à un défi.
3. Démarrez l'app en laissant **`simulation: true`**. Le **Journal** montre ce qui serait fait sur vos 50 derniers mails, sans rien déplacer ni envoyer.
4. Si le résultat vous convient, passez `simulation` à `false` et redémarrez l'app.

## Options

| Option | Rôle |
|---|---|
| `simulation` | `true` : aucun mail déplacé ni envoyé, les décisions sont seulement affichées. |
| `idle` | `true` : réception instantanée, le serveur prévient l'app dès qu'un mail arrive (tri en 1 à 2 s). |
| `intervalle_secondes` | Avec `idle` : délai maximal entre deux vérifications complètes (mails envoyés, corbeille). Sans `idle` : fréquence de vérification. |
| `jours_conservation` | Délai avant la mise à la corbeille des mails non validés (0 = jamais). |
| `jours_avant_renvoi_defi` | Un même expéditeur ne reçoit pas plus d'un défi pendant ce délai. |
| `max_defis_par_heure` | Limite qui protège la réputation de votre adresse. |
| `dossier_quarantaine` | Nom du dossier créé dans chaque boîte. |
| `liste_blanche_domaines` | Domaines toujours acceptés (sous-domaines compris), ex. `mabanque.fr`. |
| `liste_blanche_adresses` | Adresses toujours acceptées. |
| `liste_noire` | Adresses ou domaines toujours isolés, sans défi. |
| `url_publique` | Adresse publique de la page de validation, ex. `https://mondomaine.duckdns.org/filtremail`. Vide : défi par mot uniquement. Voir « Page de validation ». |
| `retirer_de_la_liste_blanche` | Adresses (ou domaines, ex. `gmail.com`) à retirer de la liste blanche apprise. Le retrait est fait une fois au redémarrage ; l'adresse peut ensuite être revalidée normalement (défi, nouvel envoi). |
| `comptes[].fournisseur` | Remplit les serveurs IMAP/SMTP tout seuls (voir ci-dessous). |
| `comptes[].imap_serveur` … `smtp_port` | À laisser vides avec un fournisseur ; à remplir avec `autre`. S'ils sont remplis, ils sont prioritaires. |
| `comptes[].alias` | Vos autres adresses qui arrivent dans la même boîte, séparées par des virgules. |

### Fournisseurs préréglés

Pour ajouter une boîte : **Ajouter**, puis le nom, l'adresse, le mot de passe et le fournisseur.
Avec `auto` (ou sans fournisseur), il est deviné d'après l'adresse (`@gmail.com`, `@orange.fr`,
`@wanadoo.fr`, `@free.fr`, `@sfr.fr`, `@neuf.fr`, `@laposte.net`, `@yahoo.fr`, `@icloud.com`,
`@hotmail.fr`, `@outlook.fr`, `@bbox.fr`, `@gmx.fr`…). Pour une adresse à votre nom de domaine,
choisissez l'hébergeur, par exemple `ionos`.

| Fournisseur | IMAP | SMTP | À savoir |
|---|---|---|---|
| `ionos` | imap.ionos.fr:993 | smtp.ionos.fr:465 | Identifiant = adresse complète |
| `orange` | imap.orange.fr:993 | smtp.orange.fr:465 | Mot de passe de la messagerie |
| `gmail` | imap.gmail.com:993 | smtp.gmail.com:465 | **Mot de passe d'application** obligatoire |
| `free` | imap.free.fr:993 | smtp.free.fr:465 | Activer IMAP dans la messagerie Free |
| `sfr` | imap.sfr.fr:993 | smtp.sfr.fr:465 | |
| `laposte` | imap.laposte.net:993 | smtp.laposte.net:465 | Autoriser les logiciels de messagerie |
| `bbox` | imap4.bbox.fr:993 | smtp.bbox.fr:587 | |
| `yahoo` | imap.mail.yahoo.com:993 | smtp.mail.yahoo.com:465 | **Mot de passe d'application** obligatoire |
| `icloud` | imap.mail.me.com:993 | smtp.mail.me.com:587 | **Mot de passe pour app** obligatoire |
| `outlook` | outlook.office365.com:993 | smtp-mail.outlook.com:587 | Microsoft impose souvent OAuth (non géré) |
| `gmx` | imap.gmx.net:993 | mail.gmx.net:587 | Activer IMAP dans la messagerie |

Proton Mail n'est pas pris en charge (pas d'IMAP sans Proton Mail Bridge). Une boîte mal
renseignée est ignorée avec un message dans le **Journal**, les autres continuent de fonctionner.
En cas de mot de passe refusé, le journal rappelle la marche à suivre propre au fournisseur.

Au démarrage, le **Journal** affiche toute la liste blanche avec l'origine de chaque entrée.

La liste blanche apprise (réponses aux défis, mails envoyés, approbations manuelles) est enregistrée dans `/data/filtre_mail.db`. Elle est incluse dans les sauvegardes de Home Assistant.

Un mail d'un expéditeur autorisé est tout de même mis « En attente » si votre messagerie signale une adresse
usurpée (DMARC en échec, ou SPF en échec sans DKIM valide). Si elle n'ajoute pas ces contrôles, rien ne change.

## Page d'administration

Le panneau **FiltreMail** de la barre latérale (ou le bouton **Ouvrir l'interface web**
de l'app) permet, depuis n'importe quel navigateur connecté à Home Assistant :

- **Liste blanche** : rechercher, ajouter une adresse ou un domaine, retirer une entrée.
  Les entrées venant de la configuration se retirent dans la configuration.
- **En attente** : voir les expéditeurs retenus et les **autoriser** en un clic ;
  leurs mails reviennent aussitôt dans la boîte de réception.

- **Liste noire** : bloquer une adresse ou un domaine (ses mails partent directement à la corbeille, sans défi ni passage « En attente »).
- **Sauvegarde** : exporter en .json (listes, domaines, réglages des boîtes) ou en .csv pour Excel,
  et réimporter une sauvegarde. Avec une **phrase secrète**, les mots de passe des boîtes sont inclus,
  chiffrés (scrypt + HMAC-SHA256) ; à l'import, la même phrase recrée les boîtes manquantes avec leur
  mot de passe. La phrase n'est enregistrée nulle part : sans elle, les mots de passe sont perdus.

Dans les listes, cochez des lignes (ou « tout cocher » sur les résultats d'une recherche) puis
**Supprimer la sélection**.

Autoriser tout un domaine de messagerie grand public (gmail.com, orange.fr…) est refusé :
cela laisserait passer n'importe qui.

La page passe uniquement par Home Assistant (Ingress) : elle exige votre connexion
Home Assistant et n'est jamais exposée sur Internet.

## Application FiltreMail pour PC

L'application Windows (dossier `application-pc` du dépôt, compilée avec `srcuild.ps1`) ouvre la page
d'administration dans sa propre fenêtre, sans navigateur ni Home Assistant.

1. Dans le panneau **FiltreMail**, onglet **Application PC**, cliquez sur **Afficher la clé**, puis sur **Copier**.
2. Lancez **FiltreMail** sur le PC. Indiquez l'adresse de Home Assistant sur le réseau local avec le port 8101
   (ex. `http://192.168.1.249:8101`) et collez la clé. Elle est enregistrée chiffrée pour votre session Windows.

Le port 8101 n'accepte que le réseau local et Tailscale, jamais Internet (ne le redirigez pas sur votre box).
Pour changer l'adresse ou la clé, utilisez le raccourci **FiltreMail - paramètres** (ou lancez l'application en
maintenant Maj). **Nouvelle clé** déconnecte tous les PC. Pour fermer complètement cet accès, désactivez le port
8101 dans l'onglet *Réseau* de l'app.

## Page de validation

Avec `url_publique`, le défi contient un lien unique. La page demande de recopier des
chiffres affichés dans une image, générée par l'app elle-même. Une simple visite du lien
ne valide rien : les antivirus et les messageries qui ouvrent les liens tout seuls ne
peuvent pas valider à la place de l'expéditeur. La réponse par mot reste toujours possible.

L'app écoute sur le port interne `8099`, sans port ouvert sur l'hôte. Pour la rendre
accessible depuis Internet avec l'app **NGINX Home Assistant SSL proxy** :

1. Dans la configuration de NGINX, activez `customize` (`active: true`,
   `default: nginx_proxy_default*.conf`).
2. Créez le fichier `/share/nginx_proxy_default_filtremail.conf` :

   ```nginx
   location /filtremail/ {
       proxy_pass http://4b151065-filtremail:8099/;
       proxy_set_header X-Real-IP $remote_addr;
       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
       limit_except GET HEAD POST { deny all; }
       client_max_body_size 8k;
   }
   ```

3. Redémarrez NGINX, puis mettez `url_publique` à `https://votre-domaine/filtremail`.

**Variante plus discrète** : un domaine dédié qui ne sert que la page de validation
(jamais Home Assistant). Ajoutez-le aux domaines de l'app Duck DNS (même compte), puis
créez `/share/nginx_proxy/filtremail.conf` (option `servers: nginx_proxy/*.conf`) :

```nginx
server {
    server_name verif.exemple.duckdns.org;
    listen 443 ssl;
    http2 on;
    ssl_certificate /ssl/fullchain.pem;
    ssl_certificate_key /ssl/privkey.pem;
    client_max_body_size 8k;
    location / {
        resolver 172.30.32.3 valid=30s;
        set $filtremail http://4b151065-filtremail:8099;
        proxy_pass $filtremail;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        limit_except GET HEAD POST { deny all; }
    }
}
```

`url_publique` vaut alors `https://verif.exemple.duckdns.org` (ajoutez `:port` si votre box
redirige un autre port que 443).