# FiltreMail pour Home Assistant

App Home Assistant qui filtre la publicité dans vos boîtes mail par **challenge-réponse** : un expéditeur inconnu doit répondre avec un mot pour que son message vous soit remis.

## Installation

1. **Paramètres → Apps → Boutique d'apps → ⋮ → Dépôts**, puis ajoutez :
   `https://github.com/James08pc/filtremail-home-assistant`
2. Installez **FiltreMail**, remplissez la configuration et démarrez l'app.

La documentation complète est dans [filtremail/DOCS.md](filtremail/DOCS.md).

## Tests

```sh
cd filtremail
python -m unittest test_filtre_mail
```
