#!/usr/bin/env python3
"""
FiltreMail - filtre anti-publicité par « challenge-réponse » pour boîtes IMAP (IONOS, etc.).

Principe :
  * expéditeur connu (liste blanche)  -> le mail reste dans la boîte de réception ;
  * expéditeur inconnu                -> le mail part dans le dossier « En attente »
                                         et l'expéditeur reçoit un mot à renvoyer ;
  * bonne réponse                     -> l'expéditeur passe en liste blanche et
                                         ses mails reviennent dans la boîte de réception ;
  * sans réponse                      -> suppression (corbeille) après N jours.

Les personnes à qui vous écrivez (dossier Envoyés) passent automatiquement en liste blanche.
Si vous déplacez vous-même un mail de « En attente » vers la boîte de réception,
son expéditeur est aussi ajouté à la liste blanche.

Aucune dépendance externe : bibliothèque standard Python 3.9+.
"""
from __future__ import annotations

import argparse
import base64
import email
import email.utils
import hashlib
import imaplib
import json
import logging
import random
import re
import secrets
import select
import smtplib
import sqlite3
import ssl
import sys
import threading
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from email.header import decode_header, make_header
from email.message import EmailMessage, Message
from html import escape
from logging.handlers import RotatingFileHandler
from pathlib import Path

VERSION = "1.17.0"
log = logging.getLogger("filtre_mail")

# Mots sans accents, faciles à taper au téléphone.
MOTS = [
    "abricot", "balcon", "cerise", "dauphin", "etoile", "falaise", "girafe", "horloge",
    "igloo", "jardin", "kiwi", "lavande", "marron", "nuage", "olive", "papillon",
    "quartier", "renard", "sapin", "tomate", "vanille", "wagon", "zebre", "bougie",
    "citron", "domino", "fourmi", "gateau", "hibou", "lapin", "melon", "navire",
    "orage", "poivre", "radis", "soleil", "tulipe", "violon", "bambou", "castor",
]

MODELE_DEFI = """Bonjour,

Vous avez écrit à {adresse_compte}.
Pour bloquer la publicité, cette adresse ne reçoit que les messages
des expéditeurs déjà connus.

Pour que votre message soit remis, répondez à ce mail en écrivant
simplement le mot ci-dessous, en minuscules et sans les espaces :

        {mot_espace}

Vous n'aurez à le faire qu'une seule fois.
Sans réponse, votre message sera supprimé dans {jours} jours.

--
Message automatique.
"""

MODELE_DEFI_LIEN = """Bonjour,

Vous avez écrit à {adresse_compte}.
Pour bloquer la publicité, cette adresse ne reçoit que les messages
des expéditeurs déjà connus.

Pour que votre message soit remis, ouvrez ce lien et recopiez
les chiffres affichés :

    {lien}

Vous pouvez aussi répondre à ce mail en écrivant simplement le mot
ci-dessous, en minuscules et sans les espaces :

        {mot_espace}

Vous n'aurez à le faire qu'une seule fois.
Sans validation, votre message sera supprimé dans {jours} jours.

--
Message automatique.
"""


def html_defi(adresse_compte: str, mot_espace: str, jours: int, lien: str | None = None) -> str:
    """Version HTML du défi : mise en page en tableaux et styles en ligne,
    seule forme lue correctement par Outlook, Gmail et les webmails. Aucune image."""
    a = escape(adresse_compte)
    mot = escape(mot_espace)
    police = "font-family:'Segoe UI',Roboto,Helvetica,Arial,sans-serif;"
    if lien:
        l = escape(lien, quote=True)
        action = f"""
<p style="margin:0 0 24px;{police}font-size:15px;line-height:1.6;color:#374151;">
Pour que votre message soit remis, confirmez votre adresse en un clic&nbsp;:</p>
<table role="presentation" cellpadding="0" cellspacing="0" border="0" align="center" style="margin:0 auto 28px;">
<tr><td align="center" bgcolor="#1d4e89" style="border-radius:6px;">
<a href="{l}" target="_blank" style="display:inline-block;padding:14px 34px;{police}font-size:16px;font-weight:600;color:#ffffff;text-decoration:none;border-radius:6px;">Confirmer mon adresse</a>
</td></tr></table>
<p style="margin:0 0 8px;{police}font-size:13px;line-height:1.6;color:#6b7280;">
Si le bouton ne fonctionne pas, copiez ce lien dans votre navigateur&nbsp;:</p>
<p style="margin:0 0 28px;{police}font-size:13px;line-height:1.5;word-break:break-all;"><a href="{l}" target="_blank" style="color:#1d4e89;">{l}</a></p>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td style="border-top:1px solid #e5e7eb;padding-top:24px;"></td></tr></table>
<p style="margin:0 0 14px;{police}font-size:14px;line-height:1.6;color:#374151;">
<strong>Autre possibilité&nbsp;:</strong> répondez à ce mail en écrivant simplement le mot ci-dessous, en minuscules et sans les espaces.</p>"""
    else:
        action = f"""
<p style="margin:0 0 14px;{police}font-size:15px;line-height:1.6;color:#374151;">
Pour que votre message soit remis, répondez à ce mail en écrivant simplement le mot ci-dessous, en minuscules et sans les espaces&nbsp;:</p>"""
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Confirmation de votre adresse</title></head>
<body style="margin:0;padding:0;background-color:#f3f4f6;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#f3f4f6">
<tr><td align="center" style="padding:32px 12px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;background-color:#ffffff;border-radius:8px;border:1px solid #e5e7eb;">
<tr><td bgcolor="#1d4e89" style="padding:22px 32px;border-radius:8px 8px 0 0;">
<p style="margin:0;{police}font-size:19px;font-weight:600;color:#ffffff;">Confirmation de votre adresse</p>
<p style="margin:4px 0 0;{police}font-size:13px;color:#c7d7ee;">Message envoyé à {a}</p>
</td></tr>
<tr><td style="padding:30px 32px 10px;">
<p style="margin:0 0 16px;{police}font-size:15px;line-height:1.6;color:#111827;">Bonjour,</p>
<p style="margin:0 0 20px;{police}font-size:15px;line-height:1.6;color:#374151;">
Merci pour votre message. Afin de nous protéger des envois publicitaires, cette adresse ne reçoit que les messages des expéditeurs déjà connus.</p>
{action}
<table role="presentation" cellpadding="0" cellspacing="0" border="0" align="center" style="margin:0 auto 26px;">
<tr><td align="center" bgcolor="#f3f6fa" style="padding:14px 28px;border:1px dashed #9db4d3;border-radius:6px;font-family:Consolas,'Courier New',monospace;font-size:22px;font-weight:700;letter-spacing:2px;color:#1d4e89;">{mot}</td></tr></table>
<p style="margin:0 0 26px;{police}font-size:14px;line-height:1.6;color:#374151;">
Cette démarche n'est à faire qu'une seule fois. Sans confirmation, votre message sera supprimé dans {jours}&nbsp;jours.</p>
</td></tr>
<tr><td style="padding:16px 32px 22px;border-top:1px solid #e5e7eb;">
<p style="margin:0;{police}font-size:12px;line-height:1.5;color:#9ca3af;">Ce message a été envoyé automatiquement. Une fois votre adresse confirmée, vos messages nous parviendront directement.</p>
</td></tr>
</table>
</td></tr></table>
</body></html>
"""

DEFAUTS = {
    "intervalle_secondes": 120,
    "jours_conservation": 14,
    "jours_avant_renvoi_defi": 3,
    "max_defis_par_heure": 20,
    "dossier_quarantaine": "En attente",
    "masquer_dossier": True,
    "liste_blanche_domaines": [],
    "liste_blanche_adresses": [],
    "liste_noire": [],
    "simulation": False,
    "idle": True,
    "retirer_de_la_liste_blanche": [],
    "url_publique": "",       # ex. https://mondomaine.duckdns.org/filtremail : active le lien de validation
    "port_web": 8099,
    "port_admin": 8100,    # page d'administration (Ingress de Home Assistant uniquement)
    "port_application": 8101,   # application FiltreMail pour PC (réseau local + clé) ; 0 = désactivée
}

ORIGINES = {"envoyé": "vous lui avez déjà écrit", "config": "liste blanche de la configuration",
            "défi": "a répondu au défi", "lien": "a validé par le lien", "manuel": "approuvé à la main",
            "import": "importé d'une sauvegarde"}
ORIGINES_NOIRE = {"config": "configuration de l'app", "manuel": "ajouté à la main",
                  "import": "importé d'une sauvegarde"}


def normaliser_entree(texte: str) -> str | None:
    """« Jean@Exemple.fr » -> adresse ; « exemple.fr » ou « @exemple.fr » -> « @exemple.fr »."""
    v = (texte or "").strip().lower()
    if re.match(r"^[^@\s<>\"',;]+@[a-z0-9-]+(\.[a-z0-9-]+)+$", v):
        return v
    if re.match(r"^@?[a-z0-9-]+(\.[a-z0-9-]+)+$", v):
        return "@" + v.lstrip("@")
    return None

# --------------------------------------------------------------------------------------
# Outils texte
# --------------------------------------------------------------------------------------

def normaliser(texte: str) -> str:
    """minuscules, sans accents, tout ce qui n'est pas une lettre devient un espace."""
    t = unicodedata.normalize("NFKD", texte or "")
    t = "".join(c for c in t if not unicodedata.combining(c)).lower()
    return re.sub(r"[^a-z]+", " ", t)


def decoder_entete(valeur) -> str:
    if valeur is None:
        return ""
    try:
        return str(make_header(decode_header(str(valeur))))
    except Exception:
        return str(valeur)


ADRESSE_VALIDE = re.compile(r"^[^@\s<>()\[\],;:\"]+@[^@\s<>()\[\],;:\"]+\.[^@\s<>()\[\],;:\"]+$")


def extraire_adresse(valeur) -> str:
    """Adresse d'un en-tête From : « Nom <nom@exemple.fr> », même quand le nom est mal formé."""
    brut = " ".join(str(valeur or "").split())
    # 1. Sur l'en-tête brut : un nom encodé (=?utf-8?...?=) qui contient une virgule ou un « : » une fois
    #    décodé ne trompe pas l'analyse (Python 3.12 refuse ces en-têtes ambigus et ne rend plus rien).
    for _, adr in email.utils.getaddresses([brut]):
        adr = adr.strip().lower()
        if ADRESSE_VALIDE.match(adr):
            return adr
    # 2. Repli : la dernière adresse entre < >, sinon la première adresse visible dans l'en-tête décodé.
    texte = decoder_entete(brut)
    chevrons = re.findall(r"<\s*([^<>\s]+@[^<>\s]+)\s*>", texte)
    candidats = chevrons[::-1] or re.findall(r"[^\s<>()\[\],;:\"']+@[^\s<>()\[\],;:\"']+", texte)
    for adr in candidats:
        adr = adr.strip().strip(".").lower()
        if ADRESSE_VALIDE.match(adr):
            return adr
    return ""


def adresse_expediteur(msg: Message) -> str:
    for entete in ("From", "Sender"):
        for valeur in msg.get_all(entete) or []:
            adr = extraire_adresse(valeur)
            if adr:
                return adr
    return ""


def domaine_de(adresse: str) -> str:
    return adresse.rsplit("@", 1)[-1] if "@" in adresse else ""


def texte_du_message(msg: Message) -> str:
    """Texte de la réponse, sans les lignes citées (« > ... »)."""
    plain, html = [], []
    for part in msg.walk() if msg.is_multipart() else [msg]:
        if part.get_content_maintype() == "multipart":
            continue
        if part.get("Content-Disposition", "").lower().startswith("attachment"):
            continue
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            charset = part.get_content_charset() or "utf-8"
            contenu = part.get_payload(decode=True).decode(charset, errors="replace")
        except Exception:
            continue
        (plain if ctype == "text/plain" else html).append(contenu)
    if plain:
        texte = "\n".join(plain)
    else:
        texte = "\n".join(html)
        texte = re.sub(r"(?is)<blockquote.*?</blockquote>", " ", texte)
        texte = re.sub(r"(?s)<[^>]+>", " ", texte)
    lignes = [l for l in texte.splitlines() if not l.lstrip().startswith(">")]
    return "\n".join(lignes)


def contient_mot(msg: Message, mot: str) -> bool:
    """Le mot attendu figure-t-il (en entier) dans la réponse ou son objet ?
    Le défi affiche le mot lettre par lettre (« M A R R O N ») : la simple citation
    du défi dans la réponse ne suffit donc pas à valider."""
    texte = normaliser(texte_du_message(msg) + " " + decoder_entete(msg.get("Subject")))
    return re.search(rf"\b{re.escape(mot)}\b", texte) is not None


# Début de la partie citée ou de la signature dans une réponse (Gmail, Outlook, Apple, Thunderbird...)
DEBUT_CITATION = re.compile(
    r"^\s*(?:"
    r"-{2,}\s*(?:original|message d.origine|mail d.origine|forwarded)"
    r"|_{5,}"                                                  # séparateur Outlook
    r"|(?:de|from|envoy[ée]|sent|[àa]|to|objet|subject)\s*:\s"  # en-têtes Outlook « De : ... »
    r"|--\s*$"                                                 # signature
    r"|(?:envoy[ée]|sent)\s+(?:de|depuis|from)\s+(?:mon|my)\s"  # « Envoyé de mon iPhone »
    r"|vous avez [ée]crit [àa]\s"                              # le défi cité sans « > »
    r")", re.IGNORECASE)
# « Le lun. 1 déc. 2026 à 12:06, X <x@y> a écrit : » (Gmail coupe parfois sur 2 ou 3 lignes)
LIGNE_DATE = re.compile(r"^\s*(?:le|on)\s.*\b(?:19|20)\d\d\b", re.IGNORECASE)
A_ECRIT = re.compile(r"(?:a\s+)?[ée]crit\s*:|wrote\s*:", re.IGNORECASE)

MOTS_DE_POLITESSE = set("bonjour bonsoir salut merci cordialement bien a vous voici le mot c est ok "
                        "bonne journee soiree hello thanks regards".split())


def reponse_sans_contenu(msg: Message, mot: str) -> bool:
    """La réponse au défi ne contient-elle que le mot (et des formules de politesse) ?
    Si oui, elle n'a pas d'intérêt et peut partir à la corbeille."""
    lignes = texte_du_message(msg).splitlines()
    propre = []
    for i, ligne in enumerate(lignes):
        if DEBUT_CITATION.match(ligne):
            break
        if LIGNE_DATE.match(ligne) and A_ECRIT.search(" ".join(lignes[i:i + 3])):
            break
        propre.append(ligne)
    mots = [m for m in normaliser("\n".join(propre)).split() if m != mot and m not in MOTS_DE_POLITESSE]
    return len(mots) <= 3


def raison_sans_defi(msg: Message, adresse: str) -> str | None:
    """Renvoie une raison de NE PAS envoyer de défi (mail automatique, spam...), sinon None.
    Évite d'envoyer des défis à des robots ou à des adresses usurpées par les spammeurs."""
    if not adresse or "@" not in adresse:
        return "expéditeur illisible"
    local = adresse.split("@")[0]
    if re.search(r"no-?reply|do-?not-?reply|ne-?pas-?repondre|mailer-daemon|postmaster|bounce|"
                 r"newsletter|notification|^news$|^marketing", local):
        return "adresse automatique"
    if msg.get("Return-Path", "").strip() == "<>":
        return "message de service (retour vide)"
    if msg.get("List-Unsubscribe") or msg.get("List-Id"):
        return "envoi en masse (lien de désinscription)"
    if msg.get("Precedence", "").strip().lower() in ("bulk", "list", "junk"):
        return "envoi en masse (Precedence)"
    auto = msg.get("Auto-Submitted", "").strip().lower()
    if auto and auto != "no":
        return "réponse automatique"
    if msg.get("X-FiltreMail"):
        return "défi d'un autre filtre"
    if msg.get("X-Spam-Flag", "").strip().lower() == "yes" or \
       msg.get("X-Spam-Status", "").strip().lower().startswith("yes"):
        return "classé spam"
    ui = msg.get("X-UI-Filterresults", "").lower()            # en-tête anti-spam IONOS
    if re.search(r"(^|[;\s])junk:", ui):
        return "classé spam (IONOS)"
    auth = " ".join(msg.get_all("Authentication-Results") or []).lower()
    if auth and "spf=pass" not in auth and "dkim=pass" not in auth:
        return "expéditeur non authentifié (SPF/DKIM)"
    return None


def usurpation_constatee(msg: Message) -> bool:
    """Le serveur de réception a-t-il jugé l'adresse d'expéditeur fausse (DMARC, ou SPF sans DKIM valide) ?
    Une simple absence de SPF/DKIM ne suffit pas : beaucoup de petits domaines n'en ont pas."""
    entetes = [str(a).lower() for a in msg.get_all("Authentication-Results") or []]
    # Le premier en-tête vient de votre serveur ; ceux d'un autre serveur ont pu être écrits par l'expéditeur.
    auth = " ".join(a for a in entetes if a.split(";")[0].split() == entetes[0].split(";")[0].split())
    if "dmarc=pass" in auth:
        return False
    return "dmarc=fail" in auth or (re.search(r"spf=(soft)?fail", auth) is not None and "dkim=pass" not in auth)


def mot_espace(mot: str) -> str:
    return " ".join(mot.upper())

# --------------------------------------------------------------------------------------
# Noms de dossiers IMAP (UTF-7 modifié)
# --------------------------------------------------------------------------------------

def imap_utf7_decoder(nom: str) -> str:
    def rempl(m):
        bloc = m.group(1)
        if bloc == "":
            return "&"
        b = bloc.replace(",", "/")
        b += "=" * (-len(b) % 4)
        return base64.b64decode(b).decode("utf-16-be")
    return re.sub(r"&([A-Za-z0-9+,]*)-", rempl, nom)


def imap_utf7_encoder(nom: str) -> str:
    res, tampon = [], []

    def vider():
        if tampon:
            b = base64.b64encode("".join(tampon).encode("utf-16-be")).decode().rstrip("=")
            res.append("&" + b.replace("/", ",") + "-")
            tampon.clear()
    for c in nom:
        if 0x20 <= ord(c) <= 0x7E:
            vider()
            res.append("&-" if c == "&" else c)
        else:
            tampon.append(c)
    vider()
    return "".join(res)


def q(nom: str) -> str:
    """Nom de dossier encodé et entre guillemets pour les commandes IMAP."""
    n = imap_utf7_encoder(nom) if not re.search(r"&[A-Za-z0-9+,]*-", nom) else nom
    return '"' + n.replace("\\", "\\\\").replace('"', '\\"') + '"'


LIST_RE = re.compile(r'\((?P<flags>[^)]*)\) (?P<delim>"[^"]*"|NIL) (?P<nom>.+)$')

# --------------------------------------------------------------------------------------
# Base de données locale
# --------------------------------------------------------------------------------------

class Base:
    def __init__(self, chemin: Path, copie_memoire: bool = False):
        self.db = sqlite3.connect(str(chemin), timeout=30)
        if copie_memoire:
            # Simulation : copie en mémoire, la vraie base n'est jamais modifiée.
            memoire = sqlite3.connect(":memory:")
            self.db.backup(memoire)
            self.db.close()
            self.db = memoire
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS liste_blanche (
                valeur TEXT PRIMARY KEY, source TEXT, ajoute_le TEXT);
            CREATE TABLE IF NOT EXISTS defis (
                adresse TEXT PRIMARY KEY, mot TEXT, compte TEXT, envoye_le TEXT, nb_envois INTEGER);
            CREATE TABLE IF NOT EXISTS quarantaine (
                compte TEXT, cle TEXT, adresse TEXT, sujet TEXT, recu_le TEXT,
                PRIMARY KEY (compte, cle));
            CREATE TABLE IF NOT EXISTS etat (
                compte TEXT, cle TEXT, valeur TEXT, PRIMARY KEY (compte, cle));
            CREATE TABLE IF NOT EXISTS liste_noire (
                valeur TEXT PRIMARY KEY, source TEXT, ajoute_le TEXT);
        """)
        colonnes = [r[1] for r in self.db.execute("PRAGMA table_info(defis)")]
        if "jeton" not in colonnes:   # version 1.4 : lien de validation
            self.db.execute("ALTER TABLE defis ADD COLUMN jeton TEXT")
        self.db.commit()

    # -- état (dernier UID traité, etc.)
    def lire(self, compte, cle, defaut=None):
        r = self.db.execute("SELECT valeur FROM etat WHERE compte=? AND cle=?", (compte, cle)).fetchone()
        return r[0] if r else defaut

    def ecrire(self, compte, cle, valeur):
        self.db.execute("INSERT OR REPLACE INTO etat VALUES (?,?,?)", (compte, cle, str(valeur)))
        self.db.commit()

    # -- liste blanche
    def autoriser(self, valeur: str, source: str) -> bool:
        valeur = valeur.strip().lower()
        if not valeur:
            return False
        cur = self.db.execute("INSERT OR IGNORE INTO liste_blanche VALUES (?,?,?)",
                              (valeur, source, maintenant()))
        self.db.commit()
        return cur.rowcount > 0

    def retirer(self, valeur: str) -> bool:
        v = valeur.strip().lower()
        variantes = [v] if "@" in v else [v, "@" + v]   # « gmail.com » = le domaine @gmail.com
        cur = self.db.execute(f"DELETE FROM liste_blanche WHERE valeur IN ({','.join('?' * len(variantes))})",
                              variantes)
        self.db.commit()
        return cur.rowcount > 0

    def synchroniser_config(self, valeurs: set[str]) -> list[str]:
        """Retire les entrées venues de la configuration qui n'y figurent plus."""
        perimees = [r[0] for r in self.db.execute("SELECT valeur FROM liste_blanche WHERE source='config'")
                    if r[0] not in valeurs]
        for v in perimees:
            self.db.execute("DELETE FROM liste_blanche WHERE valeur=?", (v,))
        self.db.commit()
        return perimees

    def est_autorise(self, adresse: str) -> bool:
        return self.pourquoi_autorise(adresse) is not None

    def pourquoi_autorise(self, adresse: str) -> tuple[str, str] | None:
        """(entrée de la liste blanche, origine) qui autorise cette adresse, ou None."""
        dom = domaine_de(adresse)
        candidats = [adresse, "@" + dom]
        parties = dom.split(".")
        candidats += ["@" + ".".join(parties[i:]) for i in range(1, len(parties) - 1)]
        q_ = ",".join("?" * len(candidats))
        return self.db.execute(f"SELECT valeur, source FROM liste_blanche WHERE valeur IN ({q_})",
                               candidats).fetchone()

    def liste(self):
        return self.db.execute("SELECT valeur, source, ajoute_le FROM liste_blanche ORDER BY valeur").fetchall()

    # -- liste noire (configuration + ajouts depuis la page d'administration ou un import)
    def noircir(self, valeur: str, source: str) -> bool:
        cur = self.db.execute("INSERT OR IGNORE INTO liste_noire VALUES (?,?,?)",
                              (valeur.strip().lower(), source, maintenant()))
        self.db.commit()
        return cur.rowcount > 0

    def synchroniser_noire(self, valeurs: set[str]):
        for (v,) in self.db.execute("SELECT valeur FROM liste_noire WHERE source='config'").fetchall():
            if v not in valeurs:
                self.db.execute("DELETE FROM liste_noire WHERE valeur=?", (v,))
        for v in valeurs:
            self.db.execute("INSERT OR IGNORE INTO liste_noire VALUES (?,?,?)", (v, "config", maintenant()))
        self.db.commit()

    def sur_liste_noire(self, adresse: str) -> str | None:
        """Entrée de la liste noire qui couvre cette adresse, ou None."""
        dom = domaine_de(adresse)
        parties = dom.split(".")
        candidats = [adresse] + ["@" + ".".join(parties[i:]) for i in range(len(parties) - 1)]
        r = self.db.execute(f"SELECT valeur FROM liste_noire WHERE valeur IN ({','.join('?' * len(candidats))})",
                            candidats).fetchone()
        return r[0] if r else None

    def liste_noire(self):
        return self.db.execute("SELECT valeur, source, ajoute_le FROM liste_noire ORDER BY valeur").fetchall()

    # -- défis
    def defi(self, adresse):
        return self.db.execute("SELECT mot, envoye_le, nb_envois FROM defis WHERE adresse=?",
                               (adresse,)).fetchone()

    def jeton_du_defi(self, adresse) -> str:
        """Jeton du lien de validation : réutilisé si un défi est déjà en cours."""
        r = self.db.execute("SELECT jeton FROM defis WHERE adresse=?", (adresse,)).fetchone()
        # Hexadécimal : le lien cité dans une réponse ne peut pas contenir par hasard un des mots du défi
        return r[0] if r and r[0] else secrets.token_hex(16)

    def noter_defi(self, adresse, mot, compte, jeton=None):
        ancien = self.defi(adresse)
        nb = (ancien[2] if ancien else 0) + 1
        self.db.execute("INSERT OR REPLACE INTO defis (adresse, mot, compte, envoye_le, nb_envois, jeton) "
                        "VALUES (?,?,?,?,?,?)",
                        (adresse, mot, compte, maintenant(), nb, jeton or self.jeton_du_defi(adresse)))
        self.db.commit()

    def defi_par_jeton(self, jeton):
        """(adresse, compte, envoye_le) du défi correspondant au lien, ou None."""
        return self.db.execute("SELECT adresse, compte, envoye_le FROM defis WHERE jeton=?",
                               (jeton,)).fetchone()

    def supprimer_defi(self, adresse):
        self.db.execute("DELETE FROM defis WHERE adresse=?", (adresse,))
        self.db.commit()

    def defis_derniere_heure(self, compte) -> int:
        limite = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        return self.db.execute("SELECT COUNT(*) FROM defis WHERE compte=? AND envoye_le>?",
                               (compte, limite)).fetchone()[0]

    # -- quarantaine
    def mettre_en_quarantaine(self, compte, cle, adresse, sujet):
        self.db.execute("INSERT OR REPLACE INTO quarantaine VALUES (?,?,?,?,?)",
                        (compte, cle, adresse, sujet, maintenant()))
        self.db.commit()

    def etait_en_quarantaine(self, compte, cle) -> bool:
        return self.db.execute("SELECT 1 FROM quarantaine WHERE compte=? AND cle=?",
                               (compte, cle)).fetchone() is not None

    def cles_en_quarantaine(self, compte) -> set[str]:
        return {r[0] for r in self.db.execute("SELECT cle FROM quarantaine WHERE compte=?", (compte,))}

    def en_quarantaine_chez(self, compte, adresse) -> bool:
        return self.db.execute("SELECT 1 FROM quarantaine WHERE compte=? AND adresse=?",
                               (compte, adresse)).fetchone() is not None

    def cles_illisibles(self, compte) -> set[str]:
        return {r[0] for r in self.db.execute("SELECT cle FROM quarantaine WHERE compte=? AND adresse=''",
                                              (compte,))}

    def corriger_expediteur(self, compte, cle, adresse):
        self.db.execute("UPDATE quarantaine SET adresse=? WHERE compte=? AND cle=?", (adresse, compte, cle))
        self.db.commit()

    def sortir_de_quarantaine(self, compte, adresse):
        self.db.execute("DELETE FROM quarantaine WHERE compte=? AND adresse=?", (compte, adresse))
        self.db.commit()

    def purger(self, jours):
        maintenant_ = datetime.now(timezone.utc)
        # La trace d'un mail en attente survit quelques jours à son expiration : sans elle,
        # FiltreMail ne reconnaîtrait plus ce mail comme le sien et ne le mettrait pas à la corbeille.
        self.db.execute("DELETE FROM quarantaine WHERE recu_le<?",
                        ((maintenant_ - timedelta(days=jours + 3)).isoformat(),))
        self.db.execute("DELETE FROM defis WHERE envoye_le<?",
                        ((maintenant_ - timedelta(days=jours + 1)).isoformat(),))
        self.db.commit()


def maintenant() -> str:
    return datetime.now(timezone.utc).isoformat()


def cle_message(msg: Message) -> str:
    mid = (msg.get("Message-ID") or "").strip()
    if mid:
        return mid
    brut = f"{msg.get('Date')}|{msg.get('From')}|{msg.get('Subject')}"
    return "sans-id:" + hashlib.sha1(brut.encode("utf-8", "replace")).hexdigest()

# --------------------------------------------------------------------------------------
# Traitement d'un compte
# --------------------------------------------------------------------------------------

class IdleCoupe(ConnectionError):
    def __init__(self, message: str, duree: float):
        super().__init__(message)
        self.duree = duree


class Compte:
    def __init__(self, cfg: dict, glob: dict, base: Base, toutes_mes_adresses: set[str]):
        self.cfg, self.glob, self.base = cfg, glob, base
        self.adresse = cfg["adresse"].lower()
        self.nom = cfg.get("nom") or self.adresse
        self.mes_adresses = toutes_mes_adresses
        self.simulation = bool(glob.get("simulation"))
        self.quarantaine_base = glob["dossier_quarantaine"]
        self.quarantaine = self.quarantaine_base   # nom complet, préfixe éventuel compris (voir detecter_dossiers)
        self.imap: imaplib.IMAP4_SSL | None = None
        self.dossier_envoyes = cfg.get("dossier_envoyes")
        self.dossier_corbeille = cfg.get("dossier_corbeille")
        self.quarantaine_existe = False
        self.idle_absent_signale = False
        self.idle_confirme = False
        self.duree_idle = 25 * 60   # durée d'un IDLE avant relance ; réduite si le serveur coupe plus tôt
        self.abonnement_regle = False
        self.illisibles_repris = False
        self.liste_noire_nettoyee = False

    # ---------- connexion
    def ouvrir_imap(self) -> imaplib.IMAP4_SSL:
        ctx = ssl.create_default_context()
        imap = imaplib.IMAP4_SSL(self.cfg.get("imap_serveur", "imap.ionos.fr"),
                                 int(self.cfg.get("imap_port", 993)), ssl_context=ctx, timeout=60)
        imap.login(self.cfg.get("identifiant", self.adresse), self.cfg["mot_de_passe"])
        try:  # les capacités (MOVE, UIDPLUS, IDLE) sont souvent annoncées seulement après connexion
            typ, dat = imap.capability()
            if typ == "OK" and dat and dat[-1]:
                imap.capabilities = tuple(dat[-1].decode().upper().split())
        except Exception:
            pass
        return imap

    def connecter(self):
        self.imap = self.ouvrir_imap()
        self.detecter_dossiers()

    def attendre_nouveaux(self, delai: float) -> bool:
        """Attend qu'un mail arrive dans la boîte de réception (IMAP IDLE : le serveur prévient
        immédiatement). Renvoie True si un mail est arrivé, False si le délai est écoulé."""
        delai = max(5.0, min(float(delai), 25 * 60))   # RFC 2177 : relancer IDLE avant 29 min
        imap = self.ouvrir_imap()
        try:
            if "IDLE" not in imap.capabilities:
                if not self.idle_absent_signale:
                    log.warning("[%s] le serveur ne gère pas IDLE : vérification toutes les %d s",
                                self.nom, delai)
                    self.idle_absent_signale = True
                time.sleep(delai)
                return False
            imap.select("INBOX")
            # Un mail est-il arrivé entre la fin du traitement et maintenant ?
            dernier = int(self.base.lire(self.nom, "inbox_dernier_uid", 0) or 0)
            typ, data = imap.uid("SEARCH", None, f"UID {dernier + 1}:*")
            if typ == "OK" and any(int(x) > dernier for x in (data[0] or b"").split()):
                return True
            tag = imap._new_tag()
            imap.send(tag + b" IDLE\r\n")
            ligne = imap.readline()
            if not ligne.startswith(b"+"):
                raise RuntimeError(f"IDLE refusé par le serveur : {ligne!r}")
            if not self.idle_confirme:
                log.info("[%s] IDLE actif : en écoute des nouveaux mails", self.nom)
                self.idle_confirme = True
            fin = time.monotonic() + delai
            debut_idle = time.monotonic()
            while True:
                maintenant = time.monotonic()
                if maintenant >= fin:
                    return False
                echeance = min(fin, debut_idle + self.duree_idle)
                if not self._donnees_pretes(imap, max(0.5, echeance - maintenant)):
                    if time.monotonic() >= fin:
                        return False
                    # Relance de l'IDLE avant que le serveur ne coupe (certains coupent au bout de ~1 min)
                    imap.sock.settimeout(30)
                    imap.send(b"DONE\r\n")
                    while True:
                        ligne = imap.readline()
                        if not ligne:
                            raise IdleCoupe("connexion fermée pendant la relance de l'IDLE",
                                            time.monotonic() - debut_idle)
                        if re.match(rb"\* \d+ (EXISTS|RECENT)", ligne):
                            return True
                        if ligne.startswith(tag):
                            break
                    tag = imap._new_tag()
                    imap.send(tag + b" IDLE\r\n")
                    if not imap.readline().startswith(b"+"):
                        raise IdleCoupe("relance de l'IDLE refusée", time.monotonic() - debut_idle)
                    debut_idle = time.monotonic()
                    continue
                ligne = imap.readline()
                if not ligne or ligne.startswith(b"* BYE"):
                    duree = time.monotonic() - debut_idle
                    # Le serveur coupe l'IDLE : on le relancera désormais avant cette échéance
                    nouvelle = max(15, int(duree * 0.6))
                    if duree >= 5 and nouvelle < self.duree_idle:
                        self.duree_idle = nouvelle
                        log.info("[%s] le serveur coupe l'attente IDLE au bout de %d s : relance toutes "
                                 "les %d s", self.nom, duree, nouvelle)
                    raise IdleCoupe("connexion IDLE fermée par le serveur", duree)
                if re.match(rb"\* \d+ (EXISTS|RECENT)", ligne):
                    log.info("[%s] IDLE : nouveau mail signalé par le serveur", self.nom)
                    return True
        except TimeoutError:
            return False
        finally:
            try:
                imap.shutdown()
            except Exception:
                pass

    @staticmethod
    def _donnees_pretes(imap, delai: float) -> bool:
        """Attend (au plus « delai » secondes) que le serveur envoie quelque chose."""
        sock = imap.sock
        if getattr(sock, "pending", lambda: 0)():
            return True
        sock.settimeout(None)
        lisibles, _, _ = select.select([sock], [], [], delai)
        sock.settimeout(60)   # la ligne annoncée doit arriver vite ; jamais de blocage sans fin
        return bool(lisibles)

    def fermer(self):
        if self.imap:
            try:
                self.imap.logout()
            except Exception:
                pass
            self.imap = None

    def dossiers(self) -> list[tuple[str, str]]:
        typ, data = self.imap.list()
        res = []
        for ligne in data or []:
            if not ligne:
                continue
            s = ligne.decode("utf-8", "replace") if isinstance(ligne, bytes) else str(ligne)
            m = LIST_RE.match(s)
            if not m:
                continue
            nom = m.group("nom").strip()
            if nom.startswith('"') and nom.endswith('"'):
                nom = nom[1:-1].replace('\\"', '"').replace("\\\\", "\\")
            res.append((m.group("flags").lower(), nom))
        return res

    def detecter_dossiers(self):
        liste = self.dossiers()
        noms = {imap_utf7_decoder(n).lower(): n for _, n in liste}

        def trouver(drapeau, candidats):
            for flags, n in liste:
                if drapeau in flags:
                    return n
            for c in candidats:
                for dec, n in noms.items():
                    if dec == c or dec.endswith("/" + c) or dec.endswith("." + c):
                        return n
            return None
        if not self.dossier_envoyes:
            self.dossier_envoyes = trouver("\\sent", ["éléments envoyés", "envoyés", "sent",
                                                      "sent items", "gesendete objekte"])
        if not self.dossier_corbeille:
            self.dossier_corbeille = trouver("\\trash", ["corbeille", "trash", "éléments supprimés",
                                                         "deleted items", "papierkorb"])
        # Certains serveurs (Dovecot, Courier…) rangent tous les dossiers sous « INBOX. » ou « INBOX/ »
        prefixe = self.prefixe_personnel()
        voulu = self.quarantaine_base.lower()
        existant = None
        for _, n in liste:
            dec = imap_utf7_decoder(n)
            if dec.lower() in (voulu, (prefixe + self.quarantaine_base).lower()):
                existant = dec
                break
        self.quarantaine = existant or prefixe + self.quarantaine_base
        self.quarantaine_existe = existant is not None or not self.simulation
        if not existant:
            if self.simulation:
                log.info("[%s] (simulation) le dossier « %s » serait créé", self.nom, self.quarantaine)
            else:
                typ, data = self.imap.create(q(self.quarantaine))
                if typ != "OK" and not prefixe:
                    # Serveur sans NAMESPACE qui exige malgré tout le préfixe INBOX
                    delim = next((d for _, n, d in self.dossiers_avec_delimiteur() if n.upper() == "INBOX"), "/")
                    essai = "INBOX" + delim + self.quarantaine_base
                    typ2, data2 = self.imap.create(q(essai))
                    if typ2 == "OK":
                        self.quarantaine, typ, data = essai, typ2, data2
                if typ == "OK":
                    log.info("[%s] dossier « %s » créé", self.nom, self.quarantaine)
                else:
                    log.error("[%s] création du dossier « %s » refusée : %s", self.nom, self.quarantaine, data)
        if self.quarantaine_existe and not self.simulation and not self.abonnement_regle:
            self.regler_abonnement()

    def regler_abonnement(self):
        """Masque le dossier « En attente » dans les logiciels de messagerie qui n'affichent que les
        dossiers « abonnés » (Thunderbird, Outlook, Foxmail…), ou le rend visible."""
        masquer = bool(self.glob.get("masquer_dossier", True))
        try:
            if masquer:
                typ, data = self.imap.unsubscribe(q(self.quarantaine))
            else:
                typ, data = self.imap.subscribe(q(self.quarantaine))
        except Exception as e:
            typ, data = "NO", [str(e).encode()]
        self.abonnement_regle = True
        if typ == "OK":
            log.info("[%s] dossier « %s » %s", self.nom, self.quarantaine,
                     "masqué (désabonné) dans les logiciels de messagerie" if masquer else "visible (abonné)")
        else:
            log.warning("[%s] réglage de la visibilité du dossier « %s » refusé : %s", self.nom, self.quarantaine, data)

    def prefixe_personnel(self) -> str:
        """Préfixe des dossiers personnels annoncé par le serveur (NAMESPACE), ex. « INBOX. »."""
        if "NAMESPACE" not in self.imap.capabilities:
            return ""
        try:
            typ, data = self.imap.namespace()
        except Exception:
            return ""
        texte = (data[0].decode("utf-8", "replace") if data and isinstance(data[0], bytes) else str(data and data[0]))
        m = re.match(r'^\s*\(\("([^"]*)"', texte) if typ == "OK" else None
        prefixe = m.group(1) if m else ""
        return prefixe if prefixe.upper().startswith("INBOX") else ""

    def dossiers_avec_delimiteur(self) -> list[tuple[str, str, str]]:
        typ, data = self.imap.list()
        res = []
        for ligne in data or []:
            s = ligne.decode("utf-8", "replace") if isinstance(ligne, bytes) else str(ligne or "")
            m = LIST_RE.match(s)
            if m:
                nom = m.group("nom").strip().strip('"')
                res.append((m.group("flags").lower(), nom, m.group("delim").strip('"') if m.group("delim") != "NIL" else ""))
        return res

    # ---------- primitives IMAP
    def selectionner(self, dossier, lecture_seule=False) -> int | None:
        typ, data = self.imap.select(q(dossier) if dossier != "INBOX" else "INBOX", readonly=lecture_seule)
        if typ != "OK":
            raise RuntimeError(f"impossible d'ouvrir le dossier {dossier}: {data}")
        _, uv = self.imap.response("UIDVALIDITY")
        return int(uv[-1]) if uv and uv[-1] else None

    def uids_apres(self, dernier: int) -> list[int]:
        # UNDELETED : un mail marqué supprimé mais pas encore effacé (déplacement « copie puis
        # suppression » de Foxmail, Thunderbird…) n'est plus là pour personne.
        typ, data = self.imap.uid("SEARCH", None, f"UID {dernier + 1}:*", "UNDELETED")
        uids = [int(x) for x in (data[0] or b"").split()] if typ == "OK" else []
        return sorted(u for u in uids if u > dernier)

    def uid_max(self) -> int:
        typ, data = self.imap.uid("SEARCH", None, "ALL")
        uids = [int(x) for x in (data[0] or b"").split()] if typ == "OK" else []
        return max(uids) if uids else 0

    def lire_message(self, uid: int, complet=False) -> Message | None:
        partie = "BODY.PEEK[]" if complet else "BODY.PEEK[HEADER]"
        typ, data = self.imap.uid("FETCH", str(uid), f"({partie})")
        if typ != "OK":
            return None
        for item in data or []:
            if isinstance(item, tuple) and len(item) >= 2:
                return email.message_from_bytes(item[1])
        return None

    def deplacer(self, uids: list[int], destination: str):
        if not uids:
            return
        if self.simulation:
            log.info("[%s] (simulation) %d mail(s) seraient déplacés vers « %s »",
                     self.nom, len(uids), destination)
            return
        ens = ",".join(str(u) for u in uids)
        dest = q(destination) if destination != "INBOX" else "INBOX"
        if "MOVE" in self.imap.capabilities:
            typ, data = self.imap.uid("MOVE", ens, dest)
            if typ == "OK":
                return
            log.warning("[%s] MOVE refusé (%s), méthode COPY", self.nom, data)
        typ, data = self.imap.uid("COPY", ens, dest)
        if typ != "OK":
            raise RuntimeError(f"copie vers {destination} impossible: {data}")
        self.imap.uid("STORE", ens, "+FLAGS.SILENT", r"(\Deleted)")
        if "UIDPLUS" in self.imap.capabilities:
            self.imap.uid("EXPUNGE", ens)
        else:
            self.imap.expunge()

    # ---------- étapes
    def importer_envoyes(self):
        """Ajoute à la liste blanche tous les destinataires des mails envoyés."""
        if not self.dossier_envoyes:
            log.warning("[%s] dossier des mails envoyés introuvable (paramètre « dossier_envoyes »)", self.nom)
            return
        uv = self.selectionner(self.dossier_envoyes, lecture_seule=True)
        if str(uv) != self.base.lire(self.nom, "envoyes_uidvalidity"):
            self.base.ecrire(self.nom, "envoyes_uidvalidity", uv)
            self.base.ecrire(self.nom, "envoyes_dernier_uid", 0)
        dernier = int(self.base.lire(self.nom, "envoyes_dernier_uid", 0))
        uids = self.uids_apres(dernier)
        ajouts = 0
        nouveaux = set()
        for i in range(0, len(uids), 200):
            lot = uids[i:i + 200]
            typ, data = self.imap.uid("FETCH", ",".join(map(str, lot)),
                                      "(BODY.PEEK[HEADER.FIELDS (TO CC BCC X-FILTREMAIL AUTO-SUBMITTED)])")
            for item in data or []:
                if not (isinstance(item, tuple) and len(item) >= 2):
                    continue
                m = email.message_from_bytes(item[1])
                if m.get("X-FiltreMail") or m.get("Auto-Submitted", "no").lower() != "no":
                    continue
                champs = [decoder_entete(v) for k in ("To", "Cc", "Bcc") for v in (m.get_all(k) or [])]
                for _, adr in email.utils.getaddresses(champs):
                    adr = adr.strip().lower()
                    if "@" in adr and adr not in self.mes_adresses and self.base.autoriser(adr, "envoyé"):
                        ajouts += 1
                        nouveaux.add(adr)
            self.base.ecrire(self.nom, "envoyes_dernier_uid", lot[-1])
        if ajouts:
            log.info("[%s] %d destinataire(s) ajouté(s) à la liste blanche depuis les mails envoyés",
                     self.nom, ajouts)
        # Quelqu'un a répondu à un mail resté en attente : ses mails reviennent dans la boîte de réception.
        for adr in sorted(nouveaux):
            if self.base.en_quarantaine_chez(self.nom, adr):
                self.base.supprimer_defi(adr)
                log.info("[%s] APPROUVÉ (vous lui avez répondu)  %s", self.nom, adr)
                self.liberer(adr)

    def traiter_reception(self):
        uv = self.selectionner("INBOX")
        if str(uv) != self.base.lire(self.nom, "inbox_uidvalidity"):
            self.base.ecrire(self.nom, "inbox_uidvalidity", uv)
            if self.simulation:
                # Simulation : on montre ce qui serait fait sur les 50 derniers mails.
                typ, data = self.imap.uid("SEARCH", None, "ALL")
                tous = sorted(int(x) for x in (data[0] or b"").split()) if typ == "OK" else []
                self.base.ecrire(self.nom, "inbox_dernier_uid", tous[-50] - 1 if len(tous) >= 50 else 0)
                log.info("[%s] (simulation) analyse des %d derniers mails", self.nom, min(50, len(tous)))
            else:
                # Premier lancement (ou boîte réinitialisée) : on ne touche pas aux mails déjà présents.
                self.base.ecrire(self.nom, "inbox_dernier_uid", self.uid_max())
                log.info("[%s] premier passage : les mails déjà présents ne sont pas filtrés", self.nom)
                return
        dernier = int(self.base.lire(self.nom, "inbox_dernier_uid", 0))
        a_isoler, a_jeter, a_liberer, a_bloquer = [], [], set(), []
        uids = self.uids_apres(dernier)
        for uid in uids:
            try:
                action = self.decider(uid)
            except Exception as e:  # un mail illisible ne doit pas bloquer les autres
                log.exception("[%s] erreur sur le mail UID %s : %s", self.nom, uid, e)
                action = ("garder", None)
            if action[0] == "isoler":
                a_isoler.append(uid)
            elif action[0] == "bloquer":
                a_bloquer.append(uid)
            elif action[0] in ("liberer", "liberer_et_jeter"):
                a_liberer.add(action[1])
                if action[0] == "liberer_et_jeter":
                    a_jeter.append(uid)
        self.deplacer(a_isoler, self.quarantaine)
        self.supprimer(a_bloquer)
        if a_jeter and self.dossier_corbeille:
            # La réponse au défi ne contient que le mot : inutile de l'encombrer dans la boîte.
            self.deplacer(a_jeter, self.dossier_corbeille)
            log.info("[%s] %d réponse(s) au défi mise(s) à la corbeille", self.nom, len(a_jeter))
        if uids:
            self.base.ecrire(self.nom, "inbox_dernier_uid", uids[-1])
        for adresse in a_liberer:
            self.liberer(adresse)

    def decider(self, uid: int):
        msg = self.lire_message(uid)
        if msg is None:
            return ("garder", None)
        adresse = adresse_expediteur(msg)
        sujet = decoder_entete(msg.get("Subject"))[:120]
        cle = cle_message(msg)
        g = self.glob

        if self.base.etait_en_quarantaine(self.nom, cle):
            # Vous avez remis ce mail dans la boîte de réception : expéditeur approuvé.
            self.base.autoriser(adresse, "manuel")
            self.base.supprimer_defi(adresse)
            log.info("[%s] APPROUVÉ À LA MAIN  %s", self.nom, adresse)
            return ("liberer", adresse)
        if adresse in self.mes_adresses:
            raison = raison_sans_defi(msg, adresse)
            if raison and ("spam" in raison or "authentifié" in raison):
                # Les spammeurs se font souvent passer pour vous-même.
                log.info("[%s] EN ATTENTE (votre adresse usurpée : %s) — %s", self.nom, raison, sujet)
                self.base.mettre_en_quarantaine(self.nom, cle, adresse, sujet)
                return ("isoler", None)
            log.info("[%s] ACCEPTÉ (votre propre adresse)  %s — %s", self.nom, adresse, sujet)
            return ("garder", None)
        dom = domaine_de(adresse)
        if self.base.sur_liste_noire(adresse) or any(
                adresse == n.lower() or dom == n.lower().lstrip("@") or dom.endswith("." + n.lower().lstrip("@"))
                for n in g["liste_noire"]):
            # Expéditeur bloqué : directement à la corbeille, il n'apparaît jamais « En attente »
            log.info("[%s] LISTE NOIRE (à la corbeille)  %s — %s", self.nom, adresse, sujet)
            return ("bloquer", None)
        motif = self.base.pourquoi_autorise(adresse)
        if motif and usurpation_constatee(msg) and not self.base.lire(self.nom, "remis:" + cle):
            log.warning("[%s] EN ATTENTE (expéditeur autorisé, mais adresse usurpée selon SPF/DKIM/DMARC)  %s — %s",
                        self.nom, adresse, sujet)
            self.base.mettre_en_quarantaine(self.nom, cle, adresse, sujet)
            return ("isoler", None)
        if motif:
            log.info("[%s] ACCEPTÉ (%s : %s)  %s — %s", self.nom, ORIGINES.get(motif[1], motif[1]),
                     motif[0], adresse, sujet)
            return ("garder", None)

        defi = self.base.defi(adresse)
        if defi:
            complet = self.lire_message(uid, complet=True)
            if complet is not None and contient_mot(complet, defi[0]):
                self.base.autoriser(adresse, "défi")
                self.base.supprimer_defi(adresse)
                log.info("[%s] VALIDÉ  %s a renvoyé le bon mot", self.nom, adresse)
                if reponse_sans_contenu(complet, defi[0]):
                    return ("liberer_et_jeter", adresse)
                return ("liberer", adresse)

        self.base.mettre_en_quarantaine(self.nom, cle, adresse, sujet)
        raison = raison_sans_defi(msg, adresse)
        if raison:
            log.info("[%s] EN ATTENTE (sans défi : %s)  %s — %s", self.nom, raison, adresse, sujet)
            return ("isoler", None)
        if defi:
            envoye = datetime.fromisoformat(defi[1])
            if datetime.now(timezone.utc) - envoye < timedelta(days=g["jours_avant_renvoi_defi"]):
                log.info("[%s] EN ATTENTE (défi déjà envoyé)  %s — %s", self.nom, adresse, sujet)
                return ("isoler", None)
        if self.base.defis_derniere_heure(self.nom) >= g["max_defis_par_heure"]:
            log.warning("[%s] EN ATTENTE (limite de défis/heure atteinte)  %s", self.nom, adresse)
            return ("isoler", None)
        self.envoyer_defi(msg, adresse, sujet, defi[0] if defi else random.choice(MOTS))
        return ("isoler", None)

    def envoyer_defi(self, original: Message, adresse: str, sujet: str, mot: str):
        m = EmailMessage()
        m["From"] = email.utils.formataddr((self.cfg.get("nom_affiche", ""), self.adresse))
        m["To"] = adresse
        m["Subject"] = f"Re: {sujet}" if sujet and not sujet.lower().startswith("re:") else (sujet or "Votre message")
        m["Date"] = email.utils.formatdate(localtime=True)
        m["Message-ID"] = email.utils.make_msgid(domain=domaine_de(self.adresse) or None)
        if original.get("Message-ID"):
            m["In-Reply-To"] = original["Message-ID"]
            m["References"] = original["Message-ID"]
        m["Auto-Submitted"] = "auto-replied"
        m["X-Auto-Response-Suppress"] = "All"
        m["X-FiltreMail"] = "defi"
        jeton = self.base.jeton_du_defi(adresse)
        url = (self.glob.get("url_publique") or "").strip().rstrip("/")
        valeurs = dict(adresse_compte=self.adresse, mot_espace=mot_espace(mot),
                       jours=self.glob["jours_conservation"])
        lien = f"{url}/v/{jeton}" if url else None
        if lien:
            m.set_content(MODELE_DEFI_LIEN.format(lien=lien, **valeurs))
        else:
            m.set_content(MODELE_DEFI.format(**valeurs))
        # Version mise en page ; le texte brut reste pour les messageries sans HTML
        m.add_alternative(html_defi(lien=lien, **valeurs), subtype="html")
        if self.simulation:
            log.info("[%s] (simulation) défi « %s » qui serait envoyé à %s", self.nom, mot, adresse)
            self.base.noter_defi(adresse, mot, self.nom, jeton)   # base en mémoire : un seul défi, comme en réel
            return
        ctx = ssl.create_default_context()
        serveur = self.cfg.get("smtp_serveur", "smtp.ionos.fr")
        port = int(self.cfg.get("smtp_port", 465))
        if port == 465:
            smtp = smtplib.SMTP_SSL(serveur, port, context=ctx, timeout=60)
        else:
            smtp = smtplib.SMTP(serveur, port, timeout=60)
            smtp.starttls(context=ctx)
        with smtp:
            smtp.login(self.cfg.get("identifiant", self.adresse), self.cfg["mot_de_passe"])
            smtp.send_message(m, from_addr=self.adresse, to_addrs=[adresse])
        self.base.noter_defi(adresse, mot, self.nom, jeton)
        log.info("[%s] DÉFI ENVOYÉ  %s (mot : %s%s)", self.nom, adresse, mot, ", avec lien" if url else "")

    def _en_attente_de(self, adresse: str) -> list[int]:
        self.selectionner(self.quarantaine)
        # Sans UNDELETED, l'original d'un mail déjà déplacé à la main (copié, puis marqué supprimé)
        # serait remis lui aussi dans la boîte de réception : le mail y apparaîtrait en double.
        typ, data = self.imap.uid("SEARCH", None, "FROM", f'"{adresse}"', "UNDELETED")
        candidats = [int(x) for x in (data[0] or b"").split()] if typ == "OK" else []
        uids = []
        for uid in candidats:
            m = self.lire_message(uid)
            if m is not None and adresse_expediteur(m) == adresse:
                uids.append(uid)
        return uids

    def supprimer(self, uids: list[int]):
        """Met ces mails (dossier sélectionné) à la corbeille, ou les efface s'il n'y en a pas."""
        if not uids:
            return
        if self.dossier_corbeille:
            self.deplacer(uids, self.dossier_corbeille)
        elif not self.simulation:
            self.imap.uid("STORE", ",".join(map(str, uids)), "+FLAGS.SILENT", r"(\Deleted)")
            self.imap.expunge()

    def nettoyer_liste_noire(self):
        """Demandes encore « En attente » d'expéditeurs bloqués depuis (ou par une version précédente) :
        leurs mails partent à la corbeille, une fois par démarrage."""
        if self.liste_noire_nettoyee or not self.quarantaine_existe:
            return
        self.liste_noire_nettoyee = True
        noire = {n.lower().lstrip("@") for n in self.glob["liste_noire"]}
        adresses = [a for (a,) in self.base.db.execute(
                        "SELECT DISTINCT adresse FROM quarantaine WHERE compte=? AND adresse<>''", (self.nom,))
                    if self.base.sur_liste_noire(a) or a in noire
                    or any(domaine_de(a) == n or domaine_de(a).endswith("." + n) for n in noire)]
        total = sum(self.jeter(a) for a in adresses)
        if adresses:
            log.info("[%s] %d expéditeur(s) de la liste noire retiré(s) de « En attente » (%d mail(s) à la corbeille)",
                     self.nom, len(adresses), total)

    def jeter(self, adresse: str) -> int:
        """Met à la corbeille les mails en attente de cet expéditeur. Renvoie leur nombre."""
        uids = self._en_attente_de(adresse) if self.quarantaine_existe else []
        if uids:
            if self.dossier_corbeille:
                self.deplacer(uids, self.dossier_corbeille)
            elif not self.simulation:
                self.imap.uid("STORE", ",".join(map(str, uids)), "+FLAGS.SILENT", r"(\Deleted)")
                self.imap.expunge()
            log.info("[%s] %d mail(s) en attente de %s supprimé(s)", self.nom, len(uids), adresse)
        self.base.sortir_de_quarantaine(self.nom, adresse)
        self.base.supprimer_defi(adresse)
        return len(uids)

    def liberer(self, adresse: str):
        """Ramène dans la boîte de réception les mails en attente de cet expéditeur."""
        if not self.quarantaine_existe:
            return
        a_bouger = self._en_attente_de(adresse)
        if a_bouger and not self.simulation:
            # Lu par quelqu'un dans « En attente » : il revient non lu, pour ne pas passer inaperçu.
            self.imap.uid("STORE", ",".join(map(str, a_bouger)), "-FLAGS.SILENT", r"(\Seen)")
        self.deplacer(a_bouger, "INBOX")
        # Remis par vous : ces mails ne repartent pas en attente à la relecture de la boîte de réception.
        for (cle,) in self.base.db.execute("SELECT cle FROM quarantaine WHERE compte=? AND adresse=?",
                                           (self.nom, adresse)).fetchall():
            self.base.ecrire(self.nom, "remis:" + cle, 1)
        self.base.sortir_de_quarantaine(self.nom, adresse)
        if a_bouger:
            log.info("[%s] %d mail(s) de %s remis dans la boîte de réception", self.nom, len(a_bouger), adresse)

    def expirer(self):
        jours = int(self.glob["jours_conservation"])
        if jours <= 0 or not self.quarantaine_existe:
            return
        self.selectionner(self.quarantaine)
        mois = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        d = datetime.now() - timedelta(days=jours)
        limite = f"{d.day:02d}-{mois[d.month - 1]}-{d.year}"   # indépendant de la langue du système
        typ, data = self.imap.uid("SEARCH", None, "BEFORE", limite, "UNDELETED")
        candidats = [int(x) for x in (data[0] or b"").split()] if typ == "OK" else []
        # Seuls les mails que FiltreMail a lui-même mis en attente expirent : un mail glissé
        # dans ce dossier par quelqu'un n'est jamais supprimé.
        miens = self.base.cles_en_quarantaine(self.nom)
        uids = []
        for i in range(0, len(candidats), 200):
            lot = candidats[i:i + 200]
            typ, data = self.imap.uid("FETCH", ",".join(map(str, lot)), "(UID BODY.PEEK[HEADER])")
            for item in data or []:
                if isinstance(item, tuple) and len(item) >= 2:
                    m = re.search(rb"UID (\d+)", item[0])
                    if m and cle_message(email.message_from_bytes(item[1])) in miens:
                        uids.append(int(m.group(1)))
        if len(uids) < len(candidats):
            log.debug("[%s] %d mail(s) ajouté(s) à la main dans « %s » : jamais supprimés",
                      self.nom, len(candidats) - len(uids), self.quarantaine)
        if not uids:
            return
        if self.dossier_corbeille:
            self.deplacer(uids, self.dossier_corbeille)
            log.info("[%s] %d mail(s) non validé(s) depuis %d jours mis à la corbeille",
                     self.nom, len(uids), jours)
        elif not self.simulation:
            ens = ",".join(map(str, uids))
            self.imap.uid("STORE", ens, "+FLAGS.SILENT", r"(\Deleted)")
            self.imap.expunge()
            log.info("[%s] %d mail(s) non validé(s) depuis %d jours supprimés", self.nom, len(uids), jours)

    def reprendre_illisibles(self):
        """Mails mis en attente avec un expéditeur illisible (versions précédentes) : nouvelle lecture."""
        if self.illisibles_repris or not self.quarantaine_existe:
            return
        self.illisibles_repris = True
        cles = self.base.cles_illisibles(self.nom)
        if not cles:
            return
        self.selectionner(self.quarantaine, lecture_seule=True)
        typ, data = self.imap.uid("SEARCH", None, "ALL", "UNDELETED")
        uids = [x.decode() for x in (data[0] or b"").split()] if typ == "OK" else []
        repris = 0
        for i in range(0, len(uids), 200):
            typ, data = self.imap.uid("FETCH", ",".join(uids[i:i + 200]), "(BODY.PEEK[HEADER])")
            for item in data or []:
                if isinstance(item, tuple) and len(item) >= 2:
                    m = email.message_from_bytes(item[1])
                    cle, adr = cle_message(m), adresse_expediteur(m)
                    if adr and cle in cles:
                        self.base.corriger_expediteur(self.nom, cle, adr)
                        repris += 1
        if repris:
            log.info("[%s] %d mail(s) en attente : expéditeur relu correctement", self.nom, repris)

    def cycle(self):
        self.connecter()
        try:
            self.importer_envoyes()
            self.traiter_reception()
            self.reprendre_illisibles()
            self.nettoyer_liste_noire()
            self.expirer()
        finally:
            self.fermer()

# --------------------------------------------------------------------------------------
# Programme principal
# --------------------------------------------------------------------------------------

# Préréglages des fournisseurs : (serveur IMAP, port, serveur SMTP, port, conseil si la connexion est refusée)
# Port SMTP 465 = SSL direct ; 587 = STARTTLS.
FOURNISSEURS = {
    "ionos": ("imap.ionos.fr", 993, "smtp.ionos.fr", 465,
              "IONOS : l'identifiant est l'adresse complète, avec le mot de passe de la boîte."),
    "orange": ("imap.orange.fr", 993, "smtp.orange.fr", 465,
               "Orange : utilisez le mot de passe de la messagerie Orange (pas celui de l'espace client "
               "s'il est différent)."),
    "gmail": ("imap.gmail.com", 993, "smtp.gmail.com", 465,
              "Gmail refuse le mot de passe habituel : activez la validation en deux étapes, puis créez "
              "un « mot de passe d'application » sur myaccount.google.com/apppasswords."),
    "free": ("imap.free.fr", 993, "smtp.free.fr", 465,
             "Free : vérifiez que l'accès IMAP est activé dans les paramètres de la messagerie Free."),
    "sfr": ("imap.sfr.fr", 993, "smtp.sfr.fr", 465,
            "SFR : utilisez le mot de passe de la messagerie SFR."),
    "laposte": ("imap.laposte.net", 993, "smtp.laposte.net", 465,
                "La Poste : autorisez les logiciels de messagerie (IMAP) dans les paramètres du compte."),
    "yahoo": ("imap.mail.yahoo.com", 993, "smtp.mail.yahoo.com", 465,
              "Yahoo refuse le mot de passe habituel : créez un « mot de passe d'application » "
              "dans la sécurité du compte."),
    "icloud": ("imap.mail.me.com", 993, "smtp.mail.me.com", 587,
               "iCloud refuse le mot de passe habituel : créez un « mot de passe pour app » sur "
               "account.apple.com."),
    "outlook": ("outlook.office365.com", 993, "smtp-mail.outlook.com", 587,
                "Outlook / Hotmail : Microsoft impose de plus en plus une connexion OAuth, que FiltreMail "
                "ne gère pas. Essayez un mot de passe d'application (validation en deux étapes activée)."),
    "bbox": ("imap4.bbox.fr", 993, "smtp.bbox.fr", 587,
             "Bbox : utilisez le mot de passe de la messagerie Bouygues Telecom."),
    "gmx": ("imap.gmx.net", 993, "mail.gmx.net", 587,
            "GMX : activez l'accès POP3/IMAP dans les paramètres de la messagerie."),
}
DOMAINES_FOURNISSEURS = {
    "gmail.com": "gmail", "googlemail.com": "gmail",
    "orange.fr": "orange", "wanadoo.fr": "orange",
    "free.fr": "free",
    "sfr.fr": "sfr", "neuf.fr": "sfr", "cegetel.net": "sfr", "club-internet.fr": "sfr",
    "laposte.net": "laposte",
    "yahoo.fr": "yahoo", "yahoo.com": "yahoo", "ymail.com": "yahoo",
    "icloud.com": "icloud", "me.com": "icloud", "mac.com": "icloud",
    "outlook.fr": "outlook", "outlook.com": "outlook", "hotmail.fr": "outlook", "hotmail.com": "outlook",
    "live.fr": "outlook", "live.com": "outlook", "msn.com": "outlook",
    "bbox.fr": "bbox",
    "gmx.fr": "gmx", "gmx.com": "gmx", "gmx.net": "gmx", "gmx.de": "gmx",
}


def appliquer_fournisseur(c: dict) -> str | None:
    """Complète les serveurs d'un compte d'après son fournisseur (choisi, ou deviné d'après
    l'adresse). Les serveurs saisis à la main restent prioritaires. Renvoie une erreur ou None."""
    choix = (c.get("fournisseur") or "auto").strip().lower()
    dom = domaine_de(c["adresse"].lower())
    if dom in ("proton.me", "protonmail.com", "pm.me"):
        return "Proton Mail n'offre pas d'accès IMAP direct (il faut Proton Mail Bridge, non pris en charge)."
    if choix == "auto":
        choix = DOMAINES_FOURNISSEURS.get(dom, "")
    pre = FOURNISSEURS.get(choix)
    if pre:
        c["fournisseur"] = choix
        for cle, val in zip(("imap_serveur", "imap_port", "smtp_serveur", "smtp_port"), pre[:4]):
            if not c.get(cle):
                c[cle] = val
    if not c.get("imap_serveur") or not c.get("smtp_serveur"):
        return (f"fournisseur inconnu pour {dom} : choisissez-le dans « fournisseur » "
                "(ionos pour un domaine hébergé chez IONOS), ou remplissez les serveurs IMAP et SMTP.")
    c.setdefault("imap_port", 993)
    c.setdefault("smtp_port", 465)
    return None


def conseil_connexion(cfg_compte: dict) -> str | None:
    pre = FOURNISSEURS.get(cfg_compte.get("fournisseur") or "")
    return pre[4] if pre else None


def charger_config(chemin: Path) -> dict:
    with open(chemin, encoding="utf-8") as f:
        cfg = json.load(f)
    for k, v in DEFAUTS.items():
        cfg.setdefault(k, v)
    if not cfg.get("comptes"):
        raise SystemExit("La configuration ne contient aucun compte (« comptes »).")
    cfg["_avertissements"] = []
    valides = []
    for c in cfg["comptes"]:
        nom = c.get("nom") or c.get("adresse") or "?"
        if not c.get("adresse") or not c.get("mot_de_passe"):
            cfg["_avertissements"].append(f"compte « {nom} » ignoré : l'adresse et le mot de passe sont obligatoires.")
            continue
        # Les champs vides du formulaire arrivent parfois comme "" ou 0
        for cle in ("imap_serveur", "imap_port", "smtp_serveur", "smtp_port", "fournisseur"):
            if not c.get(cle):
                c.pop(cle, None)
        erreur = appliquer_fournisseur(c)
        if erreur:
            cfg["_avertissements"].append(f"compte « {nom} » ignoré : {erreur}")
            continue
        # Home Assistant fournit les alias sous forme de texte « a@x.fr, b@y.fr »
        if isinstance(c.get("alias"), str):
            c["alias"] = [a.strip() for a in c["alias"].split(",") if a.strip()]
        valides.append(c)
    if not valides:
        raise SystemExit("Aucun compte utilisable :\n  " + "\n  ".join(cfg["_avertissements"]))
    cfg["comptes"] = valides
    for cle in ("liste_blanche_domaines", "liste_blanche_adresses", "liste_noire", "retirer_de_la_liste_blanche"):
        cfg[cle] = [v.strip() for v in cfg.get(cle) or [] if v and v.strip()]
    return cfg


def configurer_journal(dossier: Path, verbeux: bool):
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%Y-%m-%d %H:%M:%S")
    log.setLevel(logging.DEBUG if verbeux else logging.INFO)
    fichier = RotatingFileHandler(dossier / "filtre_mail.log", maxBytes=2_000_000, backupCount=3,
                                  encoding="utf-8")
    fichier.setFormatter(fmt)
    log.addHandler(fichier)
    if sys.stdout is not None:
        console = logging.StreamHandler(sys.stdout)
        console.setFormatter(fmt)
        log.addHandler(console)


def main(argv=None):
    ici = Path(__file__).resolve().parent
    p = argparse.ArgumentParser(description="Filtre anti-pub par challenge-réponse (IMAP/SMTP).")
    p.add_argument("--config", type=Path, default=ici / "config.json")
    p.add_argument("--donnees", type=Path, default=None,
                   help="dossier de la base et du journal (défaut : à côté de la config)")
    p.add_argument("--une-fois", action="store_true", help="un seul passage puis quitter")
    p.add_argument("--simulation", action="store_true",
                   help="n'envoie rien et ne déplace rien, affiche seulement les décisions")
    p.add_argument("--test", action="store_true", help="teste la connexion et affiche les dossiers")
    p.add_argument("--autoriser", metavar="ADRESSE_OU_@DOMAINE", nargs="+")
    p.add_argument("--retirer", metavar="ADRESSE_OU_@DOMAINE", nargs="+")
    p.add_argument("--liste", action="store_true", help="affiche la liste blanche")
    p.add_argument("-v", "--verbeux", action="store_true")
    a = p.parse_args(argv)

    cfg = charger_config(a.config)
    if a.simulation:
        cfg["simulation"] = True
    donnees = a.donnees or a.config.resolve().parent
    donnees.mkdir(parents=True, exist_ok=True)
    configurer_journal(donnees, a.verbeux)
    for avertissement in cfg["_avertissements"]:
        log.error(avertissement)
    for c in cfg["comptes"]:
        log.info("[%s] %s : IMAP %s:%s, SMTP %s:%s", c.get("nom") or c["adresse"], c.get("fournisseur") or "serveurs saisis",
                 c["imap_serveur"], c["imap_port"], c["smtp_serveur"], c["smtp_port"])
    base = Base(donnees / "filtre_mail.db")

    depuis_config = {v.lower() for v in cfg["liste_blanche_adresses"]} | \
                    {"@" + d.lower().lstrip("@") for d in cfg["liste_blanche_domaines"]}
    for v in base.synchroniser_config(depuis_config):
        log.info("liste blanche : %s retiré (n'est plus dans la configuration)", v)
    for v in depuis_config:
        base.autoriser(v, "config")
    base.synchroniser_noire({n for n in map(normaliser_entree, cfg["liste_noire"]) if n})
    # Retraits demandés dans la configuration : appliqués une seule fois par valeur, pour ne pas
    # annuler à chaque redémarrage une validation obtenue ensuite (défi réussi, nouvel envoi...).
    a_retirer = {v.lower() for v in cfg["retirer_de_la_liste_blanche"]}
    for (cle,) in base.db.execute("SELECT cle FROM etat WHERE compte='_retraits'").fetchall():
        if cle not in a_retirer:
            base.db.execute("DELETE FROM etat WHERE compte='_retraits' AND cle=?", (cle,))
    base.db.commit()
    for v in sorted(a_retirer):
        if v in depuis_config or "@" + v.lstrip("@") in depuis_config:
            log.warning("liste blanche : %s est aussi dans liste_blanche_adresses / liste_blanche_domaines, "
                        "retirez-le de là", v)
        elif base.lire("_retraits", v) is None:
            log.info("liste blanche : %s %s", v, "retiré" if base.retirer(v) else "n'y figurait pas")
            base.ecrire("_retraits", v, maintenant())

    if a.autoriser or a.retirer or a.liste:
        for v in a.autoriser or []:
            print(("ajouté : " if base.autoriser(v, "manuel") else "déjà présent : ") + v)
        for v in a.retirer or []:
            print(("retiré : " if base.retirer(v) else "absent : ") + v)
        if a.liste:
            for valeur, source, date in base.liste():
                print(f"{valeur:45} {source:8} {date[:10]}")
        return

    entrees = base.liste()
    log.info("liste blanche : %d entrée(s)", len(entrees))
    for valeur, source, date in entrees:
        log.info("    %-45s %s (%s)", valeur, ORIGINES.get(source, source), date[:10])

    mes_adresses = set()
    for c in cfg["comptes"]:
        mes_adresses.add(c["adresse"].lower())
        mes_adresses.update(x.lower() for x in c.get("alias", []))
    comptes = [Compte(c, cfg, base, mes_adresses) for c in cfg["comptes"]]

    if a.test:
        for c in comptes:
            c.simulation = True
            try:
                c.connecter()
                print(f"[{c.nom}] connexion OK")
                for flags, nom in c.dossiers():
                    print(f"    {imap_utf7_decoder(nom):40} {flags}")
                print(f"    -> envoyés : {c.dossier_envoyes} | corbeille : {c.dossier_corbeille}"
                      f" | IDLE : {'oui' if 'IDLE' in c.imap.capabilities else 'non'}")
                c.fermer()
                ctx = ssl.create_default_context()
                port = int(c.cfg.get("smtp_port", 465))
                srv = c.cfg.get("smtp_serveur", "smtp.ionos.fr")
                s = smtplib.SMTP_SSL(srv, port, context=ctx, timeout=30) if port == 465 else smtplib.SMTP(srv, port, timeout=30)
                if port != 465:
                    s.starttls(context=ctx)
                s.login(c.cfg.get("identifiant", c.adresse), c.cfg["mot_de_passe"])
                s.quit()
                print(f"[{c.nom}] envoi SMTP OK")
            except Exception as e:
                print(f"[{c.nom}] ÉCHEC : {e}")
        return

    base.db.close()
    log.info("FiltreMail %s démarré (%d compte(s), %s%s)", VERSION, len(comptes),
             "réception instantanée IDLE" if cfg["idle"] else f"vérification toutes les {cfg['intervalle_secondes']} s",
             ", SIMULATION" if cfg["simulation"] else "")
    if cfg["url_publique"] and not a.une_fois:
        if cfg["simulation"]:
            log.info("page de validation non démarrée en simulation (les défis contiendront quand même le lien)")
        else:
            demarrer_page_validation(cfg, donnees, mes_adresses)
    if not a.une_fois and cfg.get("admin", True):
        try:
            demarrer_page_admin(cfg, donnees, mes_adresses)
        except OSError as e:
            log.error("page d'administration non démarrée : %s", e)
        if int(cfg.get("port_application") or 0):
            try:
                demarrer_application(cfg, donnees, mes_adresses)
            except OSError as e:
                log.error("accès de l'application PC non démarré : %s", e)
    fils = [threading.Thread(target=boucle_compte, name=c["adresse"], daemon=True,
                             args=(c, cfg, donnees / "filtre_mail.db", mes_adresses, a.une_fois))
            for c in cfg["comptes"]]
    for f in fils:
        f.start()
    try:
        while any(f.is_alive() for f in fils):
            for f in fils:
                f.join(1)
    except KeyboardInterrupt:
        log.info("arrêt demandé")


def correspond(adresse: str, valeur: str) -> bool:
    """L'entrée de liste blanche « valeur » (adresse ou @domaine) couvre-t-elle cette adresse ?"""
    if not valeur.startswith("@"):
        return adresse == valeur
    dom = domaine_de(adresse)
    return dom == valeur[1:] or dom.endswith("." + valeur[1:])


def autoriser_et_liberer(cfg: dict, chemin_db: Path, mes_adresses: set[str], valeur: str, source: str) -> int:
    """Ajoute une adresse ou un @domaine à la liste blanche, puis remet dans la boîte de
    réception les mails en attente qu'elle couvre. Renvoie le nombre d'expéditeurs remis."""
    par_nom = {(c.get("nom") or c["adresse"].lower()): c for c in cfg["comptes"]}
    base = Base(chemin_db)
    try:
        base.autoriser(valeur, source)
        a_remettre = [(a, c) for a, c in
                      base.db.execute("SELECT DISTINCT adresse, compte FROM quarantaine").fetchall()
                      if correspond(a, valeur)]
        for adresse, _ in a_remettre:
            base.supprimer_defi(adresse)
        if not valeur.startswith("@"):
            base.supprimer_defi(valeur)
        remis = 0
        for nom_compte in sorted({c for _, c in a_remettre}):
            cfg_compte = par_nom.get(nom_compte)
            if not cfg_compte:
                continue
            c = Compte(cfg_compte, cfg, base, mes_adresses)
            try:
                c.connecter()
                for adresse, compte in a_remettre:
                    if compte == nom_compte:
                        c.liberer(adresse)
                        remis += 1
            except Exception as e:
                log.error("[%s] remise des mails de %s impossible : %s", nom_compte, valeur, e)
            finally:
                c.fermer()
        return remis
    finally:
        base.db.close()


def supprimer_en_attente(cfg: dict, chemin_db: Path, mes_adresses: set[str], valeur: str) -> int:
    """Met à la corbeille les mails en attente couverts par « valeur » (adresse ou @domaine),
    dans toutes les boîtes. Renvoie le nombre de mails supprimés."""
    par_nom = {(c.get("nom") or c["adresse"].lower()): c for c in cfg["comptes"]}
    base = Base(chemin_db)
    try:
        cibles = [(a, c) for a, c in base.db.execute("SELECT DISTINCT adresse, compte FROM quarantaine").fetchall()
                  if correspond(a, valeur)]
        total = 0
        for nom_compte in sorted({c for _, c in cibles}):
            adresses = [a for a, c in cibles if c == nom_compte]
            if nom_compte not in par_nom:   # boîte retirée de la configuration : on oublie l'entrée
                for a in adresses:
                    base.sortir_de_quarantaine(nom_compte, a)
                continue
            c = Compte(par_nom[nom_compte], cfg, base, mes_adresses)
            try:
                c.connecter()
                for a in adresses:
                    total += c.jeter(a)
            finally:
                c.fermer()
        return total
    finally:
        base.db.close()


def renvoyer_defi(cfg: dict, chemin_db: Path, mes_adresses: set[str], adresse: str) -> str | None:
    """Renvoie tout de suite un défi à un expéditeur en attente (sans attendre
    jours_avant_renvoi_defi). Renvoie un message d'erreur, ou None si c'est envoyé."""
    par_nom = {(c.get("nom") or c["adresse"].lower()): c for c in cfg["comptes"]}
    base = Base(chemin_db)
    try:
        r = base.db.execute("SELECT compte, sujet FROM quarantaine WHERE adresse=? "
                            "ORDER BY recu_le DESC LIMIT 1", (adresse,)).fetchone()
        if not r or r[0] not in par_nom:
            return f"{adresse} n'a aucun mail en attente."
        if base.est_autorise(adresse):
            return f"{adresse} est déjà dans la liste blanche."
        defi = base.defi(adresse)
        c = Compte(par_nom[r[0]], cfg, base, mes_adresses)
        c.envoyer_defi(EmailMessage(), adresse, r[1] or "", defi[0] if defi else random.choice(MOTS))
        return None
    finally:
        base.db.close()


def config_exportable(cfg: dict) -> dict:
    """Configuration à inclure dans une sauvegarde : jamais les mots de passe."""
    champs = ("nom", "adresse", "fournisseur", "imap_serveur", "imap_port", "smtp_serveur", "smtp_port", "alias")
    return {
        "liste_blanche_domaines": list(cfg["liste_blanche_domaines"]),
        "liste_blanche_adresses": list(cfg["liste_blanche_adresses"]),
        "liste_noire": list(cfg["liste_noire"]),
        "comptes": [{k: (", ".join(c[k]) if k == "alias" and isinstance(c.get(k), list) else c[k])
                     for k in champs if c.get(k)} for c in cfg["comptes"]],
    }


CHAMPS_COMPTE = ("nom", "adresse", "mot_de_passe", "fournisseur", "imap_serveur", "imap_port",
                 "smtp_serveur", "smtp_port", "alias")
FOURNISSEURS_FORMULAIRE = {"auto", "autre", *FOURNISSEURS}


def supervisor(methode: str, chemin: str, corps: dict | None = None) -> dict:
    """Appel à l'API Supervisor de Home Assistant (réservé à l'app : jeton SUPERVISOR_TOKEN)."""
    import os
    import urllib.request
    jeton = os.environ.get("SUPERVISOR_TOKEN")
    if not jeton:
        raise RuntimeError("API Home Assistant indisponible (FiltreMail ne tourne pas comme app)")
    req = urllib.request.Request(f"http://supervisor{chemin}", method=methode,
                                 data=json.dumps(corps).encode() if corps is not None else None,
                                 headers={"Authorization": f"Bearer {jeton}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or b"{}")


def restaurer_comptes(comptes: list[dict]) -> tuple[list[str], list[str]]:
    """Ajoute à la configuration de l'app les boîtes absentes (mot de passe compris), puis
    redémarre l'app. Renvoie (ajoutées, déjà présentes)."""
    options = supervisor("GET", "/addons/self/info")["data"]["options"]
    presentes = {(c.get("adresse") or "").lower() for c in options.get("comptes") or []}
    ajoutees, deja = [], []
    for c in comptes:
        adresse = (c.get("adresse") or "").strip().lower()
        if not adresse or not c.get("mot_de_passe"):
            continue
        if adresse in presentes:
            deja.append(adresse)
            continue
        nouveau = {k: c[k] for k in CHAMPS_COMPTE if c.get(k) not in (None, "")}
        nouveau["nom"] = nouveau.get("nom") or adresse
        nouveau["adresse"] = adresse
        if nouveau.get("fournisseur") not in FOURNISSEURS_FORMULAIRE:
            nouveau.pop("fournisseur", None)
        for port in ("imap_port", "smtp_port"):
            if port in nouveau:
                nouveau[port] = int(nouveau[port])
        options.setdefault("comptes", []).append(nouveau)
        presentes.add(adresse)
        ajoutees.append(adresse)
    if ajoutees:
        supervisor("POST", "/addons/self/options", {"options": options})
        log.info("sauvegarde : %d boîte(s) ajoutée(s) à la configuration (%s), redémarrage de l'app",
                 len(ajoutees), ", ".join(ajoutees))

        def redemarrer():
            time.sleep(3)   # laisse partir la réponse à la page avant le redémarrage
            try:
                supervisor("POST", "/addons/self/restart")
            except Exception as e:
                log.error("redémarrage de l'app impossible : %s", e)
        threading.Thread(target=redemarrer, daemon=True).start()
    return ajoutees, deja


def _admin(cfg: dict, donnees: Path, mes_adresses: set[str]):
    import admin_web
    chemin_db = donnees / "filtre_mail.db"
    return admin_web.Admin(lambda: Base(chemin_db),
                            lambda v: autoriser_et_liberer(cfg, chemin_db, mes_adresses, v, "manuel"),
                            ORIGINES,
                            lambda a: renvoyer_defi(cfg, chemin_db, mes_adresses, a),
                            lambda: config_exportable(cfg), ORIGINES_NOIRE,
                            lambda: {c["adresse"].lower(): c["mot_de_passe"] for c in cfg["comptes"]},
                            restaurer_comptes,
                            lambda v: supprimer_en_attente(cfg, chemin_db, mes_adresses, v))


def demarrer_page_admin(cfg: dict, donnees: Path, mes_adresses: set[str], port: int | None = None,
                        hote: str = "0.0.0.0", ips_autorisees: set[str] | None = None):
    """Démarre la page d'administration (panneau Ingress de Home Assistant)."""
    import admin_web
    return admin_web.demarrer(_admin(cfg, donnees, mes_adresses), cfg["port_admin"] if port is None else port,
                              hote, ips_autorisees, cle_app=admin_web.CleApplication(donnees / "cle_application.txt"))


def demarrer_application(cfg: dict, donnees: Path, mes_adresses: set[str], port: int | None = None,
                         hote: str = "0.0.0.0"):
    """Démarre l'accès de l'application PC : réseau local uniquement, clé obligatoire."""
    import admin_web
    return admin_web.demarrer(_admin(cfg, donnees, mes_adresses),
                              int(cfg["port_application"]) if port is None else port, hote,
                              cle_app=admin_web.CleApplication(donnees / "cle_application.txt"), application=True)


def demarrer_page_validation(cfg: dict, donnees: Path, mes_adresses: set[str], port: int | None = None):
    """Démarre la page web de validation (lien envoyé dans les défis)."""
    import validation_web
    chemin_db = donnees / "filtre_mail.db"
    par_nom = {(c.get("nom") or c["adresse"].lower()): c for c in cfg["comptes"]}

    def valider(adresse: str, nom_compte: str):
        log.info("[%s] VALIDÉ  %s par le lien", nom_compte, adresse)
        autoriser_et_liberer(cfg, chemin_db, mes_adresses, adresse, "lien")

    validation = validation_web.Validation(
        donnees, lambda: Base(chemin_db),
        lambda nom: (par_nom.get(nom) or {}).get("adresse"),
        valider, int(cfg["jours_conservation"]) or 30)
    return validation_web.demarrer(validation, cfg["port_web"] if port is None else port)


def boucle_compte(cfg_compte: dict, cfg: dict, chemin_db: Path, mes_adresses: set[str], une_fois: bool):
    """Un fil par boîte : traitement complet, puis attente du prochain mail (IDLE) ou du délai."""
    base = Base(chemin_db, copie_memoire=bool(cfg["simulation"]))
    try:
        _boucle(Compte(cfg_compte, cfg, base, mes_adresses), base, cfg, une_fois)
    finally:
        base.db.close()


def _boucle(c: "Compte", base: Base, cfg: dict, une_fois: bool):
    echecs = 0
    while True:
        try:
            c.cycle()
            echecs = 0
        except Exception as e:
            echecs += 1
            log.error("[%s] cycle interrompu : %s", c.nom, e)
            texte = str(e).upper()
            if echecs == 1 and isinstance(e, (imaplib.IMAP4.error, smtplib.SMTPAuthenticationError)) and \
                    any(m in texte for m in ("AUTH", "LOGIN", "CREDENTIALS", "PASSWORD", "535")):
                log.error("[%s] connexion refusée : vérifiez l'adresse et le mot de passe. %s",
                          c.nom, conseil_connexion(c.cfg) or "")
            c.fermer()
        base.purger(int(cfg["jours_conservation"]))
        if une_fois:
            return
        if echecs:   # serveur injoignable, mauvais mot de passe... : on espace les essais
            time.sleep(min(30 * 2 ** (echecs - 1), 900))
            continue
        if not cfg["idle"]:
            time.sleep(int(cfg["intervalle_secondes"]))
            continue
        try:
            c.attendre_nouveaux(int(cfg["intervalle_secondes"]))
        except IdleCoupe as e:
            # Coupure normale chez certains fournisseurs : on reprend tout de suite (sauf coupure immédiate)
            log.debug("[%s] %s après %d s", c.nom, e, e.duree)
            if e.duree < 5:
                time.sleep(15)
        except Exception as e:
            log.warning("[%s] attente IDLE interrompue (%s), nouvel essai", c.nom, e)
            time.sleep(15)


if __name__ == "__main__":
    main()
