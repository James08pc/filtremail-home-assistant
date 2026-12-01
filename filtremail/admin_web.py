"""
Page d'administration de FiltreMail (panneau « FiltreMail » de la barre latérale de Home Assistant).

Servie par Ingress : Home Assistant authentifie l'utilisateur puis relaie les requêtes depuis
172.30.32.2. Le serveur refuse toute autre provenance ; il n'est jamais exposé sur Internet
(le proxy NGINX ne relaie que la page de validation, sur un autre port).

Toutes les adresses de la page sont relatives : elle fonctionne derrière le préfixe
/api/hassio_ingress/<jeton>/ sans le connaître.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import re
import secrets
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

import coffre

log = logging.getLogger("filtre_mail")

IP_INGRESS = {"172.30.32.2"}
ADRESSE_RE = re.compile(r"^[^@\s<>\"',;]+@[a-z0-9-]+(\.[a-z0-9-]+)+$")
DOMAINE_RE = re.compile(r"^@?[a-z0-9-]+(\.[a-z0-9-]+)+$")
TAILLE_MAX = 1 << 20            # requêtes ordinaires (une suppression groupée tient largement)
TAILLE_MAX_IMPORT = 20 << 20    # fichier de sauvegarde
# Messageries grand public : autoriser le domaine entier ouvrirait la porte à n'importe qui
MESSAGERIES_PUBLIQUES = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.fr", "hotmail.com", "hotmail.fr", "outlook.com",
    "outlook.fr", "live.com", "live.fr", "msn.com", "icloud.com", "me.com", "aol.com", "gmx.com", "gmx.fr",
    "proton.me", "protonmail.com", "orange.fr", "wanadoo.fr", "free.fr", "sfr.fr", "neuf.fr", "laposte.net",
    "bbox.fr", "numericable.fr", "club-internet.fr", "aliceadsl.fr", "mail.com", "yandex.com", "zoho.com",
}
SOURCES_APPRISES = {"envoyé", "défi", "lien", "manuel", "import"}
TABLES = {"blanche": "liste_blanche", "noire": "liste_noire"}


def normaliser_entree(texte: str) -> str | None:
    """« Jean@Exemple.fr » -> adresse ; « exemple.fr » ou « @exemple.fr » -> « @exemple.fr »."""
    v = (texte or "").strip().lower()
    if ADRESSE_RE.match(v):
        return v
    if DOMAINE_RE.match(v):
        return "@" + v.lstrip("@")
    return None


def domaine_public(v: str) -> bool:
    return v.startswith("@") and v[1:] in MESSAGERIES_PUBLIQUES


def maintenant() -> str:
    return datetime.now(timezone.utc).isoformat()


class Admin:
    """Logique de la page, indépendante du serveur HTTP (testable directement)."""

    def __init__(self, ouvrir_base: Callable, autoriser_et_liberer: Callable[[str], int],
                 origines: dict[str, str], renvoyer_defi: Callable[[str], str | None] | None = None,
                 config_export: Callable[[], dict] | None = None, origines_noire: dict[str, str] | None = None,
                 mots_de_passe: Callable[[], dict[str, str]] | None = None,
                 restaurer_comptes: Callable[[list[dict]], tuple[list[str], list[str]]] | None = None,
                 supprimer_en_attente: Callable[[str], int] | None = None):
        self.supprimer_en_attente = supprimer_en_attente   # (adresse ou @domaine) -> nb de mails supprimés
        self.mots_de_passe = mots_de_passe          # () -> {adresse: mot de passe}
        self.restaurer_comptes = restaurer_comptes  # (comptes avec mot de passe) -> (ajoutées, déjà présentes)
        self.ouvrir_base = ouvrir_base                    # () -> Base
        self.autoriser_et_liberer = autoriser_et_liberer  # (valeur) -> nb d'expéditeurs remis
        self.origines = origines
        self.renvoyer_defi = renvoyer_defi                # (adresse) -> erreur ou None
        self.config_export = config_export or (lambda: {})
        self.origines_noire = origines_noire or {}

    # ---------- lecture
    def _lignes(self, base, liste: str):
        return base.db.execute(f"SELECT valeur, source, ajoute_le FROM {TABLES[liste]} ORDER BY valeur").fetchall()

    def etat(self) -> dict:
        base = self.ouvrir_base()
        try:
            blanche = [{"valeur": v, "source": s, "origine": self.origines.get(s, s), "date": d}
                       for v, s, d in self._lignes(base, "blanche")]
            noire = [{"valeur": v, "source": s, "origine": self.origines_noire.get(s, s), "date": d}
                     for v, s, d in self._lignes(base, "noire")]
            lignes = base.db.execute(
                "SELECT q.adresse, q.compte, COUNT(*), MAX(q.recu_le), "
                "  (SELECT sujet FROM quarantaine q2 WHERE q2.adresse=q.adresse AND q2.compte=q.compte "
                "   ORDER BY recu_le DESC LIMIT 1), "
                "  d.envoye_le, d.nb_envois "
                "FROM quarantaine q LEFT JOIN defis d ON d.adresse=q.adresse "
                "GROUP BY q.adresse, q.compte ORDER BY MAX(q.recu_le) DESC").fetchall()
        finally:
            base.db.close()
        attente = [{"adresse": a, "compte": c, "nb": n, "recu_le": r, "sujet": s or "",
                    "defi_le": de, "nb_defis": nd or 0} for a, c, n, r, s, de, nd in lignes]
        return {"liste_blanche": blanche, "liste_noire": noire, "en_attente": attente}

    # ---------- liste blanche
    def autoriser(self, texte: str) -> tuple[int, dict]:
        v = normaliser_entree(texte)
        if not v:
            return 400, {"erreur": "Saisissez une adresse (nom@exemple.fr) ou un domaine (exemple.fr)."}
        if domaine_public(v):
            return 400, {"erreur": f"{v[1:]} est une messagerie grand public : autoriser tout le domaine "
                                   "laisserait passer n'importe qui. Ajoutez plutôt l'adresse précise."}
        nb = self.autoriser_et_liberer(v)
        log.info("administration : %s ajouté à la liste blanche (mails de %d expéditeur(s) remis)", v, nb)
        return 200, {"message": f"{v} ajouté à la liste blanche"
                                + (f" ; les mails en attente de {nb} expéditeur(s) sont remis dans la "
                                   "boîte de réception." if nb else ".")}

    # ---------- liste noire
    def bloquer(self, texte: str) -> tuple[int, dict]:
        v = normaliser_entree(texte)
        if not v:
            return 400, {"erreur": "Saisissez une adresse (nom@exemple.fr) ou un domaine (exemple.fr)."}
        if domaine_public(v):
            return 400, {"erreur": f"{v[1:]} est une messagerie grand public : bloquer tout le domaine "
                                   "bloquerait aussi vos contacts. Bloquez plutôt l'adresse précise."}
        base = self.ouvrir_base()
        try:
            nouveau = base.noircir(v, "manuel")
            # Une adresse bloquée ne reste pas en liste blanche (sauf si elle vient de la configuration)
            base.db.execute("DELETE FROM liste_blanche WHERE valeur=? AND source<>'config'", (v,))
            base.db.commit()
        finally:
            base.db.close()
        log.info("administration : %s ajouté à la liste noire", v)
        msg = (f"{v} ajouté à la liste noire : ses prochains mails iront directement en attente, sans défi."
               if nouveau else f"{v} est déjà dans la liste noire.")
        # Ses demandes en attente sont supprimées dans la foulée
        if self.supprimer_en_attente:
            try:
                nb = self.supprimer_en_attente(v)
            except Exception as e:
                log.error("administration : suppression des mails en attente de %s impossible : %s", v, e)
                msg += f" Ses mails en attente n'ont pas pu être supprimés ({e})."
            else:
                if nb:
                    msg += f" {nb} mail(s) en attente mis à la corbeille."
        return 200, {"message": msg}

    def supprimer(self, texte: str) -> tuple[int, dict]:
        """Supprime une demande en attente : ses mails vont à la corbeille, sans autoriser ni bloquer."""
        adresse = (texte or "").strip().lower()
        if not ADRESSE_RE.match(adresse) or not self.supprimer_en_attente:
            return 400, {"erreur": "Adresse invalide."}
        try:
            nb = self.supprimer_en_attente(adresse)
        except Exception as e:
            log.error("administration : suppression des mails en attente de %s impossible : %s", adresse, e)
            return 502, {"erreur": f"Suppression impossible : {e}"}
        log.info("administration : demande de %s supprimée (%d mail(s) à la corbeille)", adresse, nb)
        return 200, {"message": f"Demande de {adresse} supprimée : {nb} mail(s) mis à la corbeille. "
                                "S'il écrit de nouveau, il recevra un nouveau défi."}

    # ---------- retrait (une ou plusieurs entrées)
    def retirer(self, valeurs, liste: str = "blanche") -> tuple[int, dict]:
        if liste not in TABLES:
            return 400, {"erreur": "Liste inconnue."}
        if isinstance(valeurs, str):
            valeurs = [valeurs]
        valeurs = sorted({str(v).strip().lower() for v in valeurs or [] if str(v).strip()})
        if not valeurs:
            return 400, {"erreur": "Rien de sélectionné."}
        table = TABLES[liste]
        retirees, config, absentes = [], [], []
        base = self.ouvrir_base()
        try:
            for v in valeurs:
                r = base.db.execute(f"SELECT source FROM {table} WHERE valeur=?", (v,)).fetchone()
                if not r:
                    absentes.append(v)
                elif r[0] == "config":
                    config.append(v)
                else:
                    base.db.execute(f"DELETE FROM {table} WHERE valeur=?", (v,))
                    retirees.append(v)
            base.db.commit()
        finally:
            base.db.close()
        nom = "liste blanche" if liste == "blanche" else "liste noire"
        if retirees:
            log.info("administration : %d entrée(s) retirée(s) de la %s : %s", len(retirees), nom,
                     ", ".join(retirees[:20]) + (" …" if len(retirees) > 20 else ""))
        if not retirees:
            if config:
                return 409, {"erreur": f"{', '.join(config)} vient de la configuration de l'app : retirez-le "
                                       "dans la configuration, sinon il reviendra au prochain démarrage."}
            return 404, {"erreur": f"{', '.join(absentes)} n'est pas dans la {nom}."}
        msg = (f"{retirees[0]} retiré de la {nom}." if len(retirees) == 1
               else f"{len(retirees)} entrées retirées de la {nom}.")
        if config:
            msg += f" {len(config)} entrée(s) de la configuration conservée(s) : retirez-les dans la configuration."
        return 200, {"message": msg}

    # ---------- défi
    def renvoyer(self, texte: str) -> tuple[int, dict]:
        adresse = (texte or "").strip().lower()
        if not ADRESSE_RE.match(adresse) or not self.renvoyer_defi:
            return 400, {"erreur": "Adresse invalide."}
        erreur = self.renvoyer_defi(adresse)
        if erreur:
            return 409, {"erreur": erreur}
        log.info("administration : défi renvoyé à %s", adresse)
        return 200, {"message": f"Nouveau mail de confirmation envoyé à {adresse}."}

    # ---------- sauvegarde
    def exporter(self, phrase: str = "") -> dict:
        """Sauvegarde complète. Avec une phrase secrète, les mots de passe sont inclus, chiffrés."""
        etat = self.etat()
        garder = ("valeur", "source", "date")
        sauvegarde = {
            "format": "filtremail", "version": 1, "exporte_le": maintenant(),
            "note": "Mots de passe absents de cette sauvegarde.",
            "liste_blanche": [{k: e[k] for k in garder} for e in etat["liste_blanche"]],
            "liste_noire": [{k: e[k] for k in garder} for e in etat["liste_noire"]],
            "configuration": self.config_export(),
        }
        if phrase and self.mots_de_passe:
            clair = json.dumps(self.mots_de_passe(), ensure_ascii=False).encode()
            sauvegarde["mots_de_passe_chiffres"] = coffre.chiffrer(clair, phrase)
            sauvegarde["note"] = ("Mots de passe des boîtes chiffrés avec votre phrase secrète "
                                  "(scrypt + HMAC-SHA256). Sans elle, ils sont illisibles.")
        return sauvegarde

    def exporter_csv(self) -> bytes:
        etat = self.etat()
        sortie = io.StringIO()
        w = csv.writer(sortie, delimiter=";", lineterminator="\r\n")
        w.writerow(["liste", "adresse ou domaine", "origine", "ajouté le"])
        for nom, cle in (("blanche", "liste_blanche"), ("noire", "liste_noire")):
            for e in etat[cle]:
                w.writerow([nom, e["valeur"], e["origine"], (e["date"] or "")[:10]])
        return ("﻿" + sortie.getvalue()).encode("utf-8")   # BOM : Excel lit les accents

    def importer(self, donnees, phrase: str = "") -> tuple[int, dict]:
        if not isinstance(donnees, dict) or not any(
                k in donnees for k in ("liste_blanche", "liste_noire", "configuration")):
            return 400, {"erreur": "Ce fichier n'est pas une sauvegarde FiltreMail."}
        conf = donnees.get("configuration") if isinstance(donnees.get("configuration"), dict) else {}
        # Mots de passe : vérifiés AVANT toute modification, pour qu'une erreur de phrase ne laisse
        # pas un import à moitié fait
        mots = None
        bloc = donnees.get("mots_de_passe_chiffres")
        if isinstance(bloc, dict) and phrase:
            try:
                mots = json.loads(coffre.dechiffrer(bloc, phrase))
            except coffre.PhraseIncorrecte as e:
                return 400, {"erreur": str(e) + " Rien n'a été importé."}
            except ValueError as e:
                return 400, {"erreur": str(e)}

        def entrees(liste, extra_config):
            for e in liste if isinstance(liste, list) else []:
                if isinstance(e, dict):
                    yield str(e.get("valeur", "")), str(e.get("source", "")), e.get("date")
                elif isinstance(e, str):
                    yield e, "", None
            for e in extra_config if isinstance(extra_config, list) else []:
                yield str(e), "config", None

        compte = {"blanche": [0, 0], "noire": [0, 0]}   # [ajoutées, déjà présentes]
        refusees = 0
        base = self.ouvrir_base()
        try:
            sources = [("blanche", entrees(donnees.get("liste_blanche"),
                                           list(conf.get("liste_blanche_domaines") or [])
                                           + list(conf.get("liste_blanche_adresses") or []))),
                       ("noire", entrees(donnees.get("liste_noire"), conf.get("liste_noire")))]
            for liste, gen in sources:
                for valeur, source, date in gen:
                    v = normaliser_entree(valeur)
                    if not v or domaine_public(v):
                        refusees += 1
                        continue
                    if source not in SOURCES_APPRISES or (liste == "noire" and source != "manuel"):
                        source = "import"   # une entrée « config » d'ailleurs n'est pas dans cette configuration
                    if not isinstance(date, str) or not date:
                        date = maintenant()
                    cur = base.db.execute(f"INSERT OR IGNORE INTO {TABLES[liste]} VALUES (?,?,?)",
                                          (v, source, date))
                    compte[liste][0 if cur.rowcount > 0 else 1] += 1
            base.db.commit()
        finally:
            base.db.close()
        comptes = [c for c in conf.get("comptes") or [] if isinstance(c, dict) and c.get("adresse")]
        msg = (f"Import terminé : {compte['blanche'][0]} entrée(s) ajoutée(s) à la liste blanche "
               f"({compte['blanche'][1]} déjà présente(s)), {compte['noire'][0]} à la liste noire "
               f"({compte['noire'][1]} déjà présente(s)).")
        if refusees:
            msg += f" {refusees} entrée(s) ignorée(s) (invalides ou domaine de messagerie grand public)."
        if comptes and isinstance(mots, dict) and self.restaurer_comptes:
            avec_mdp = [{**c, "mot_de_passe": mots.get(str(c["adresse"]).lower())} for c in comptes]
            try:
                ajoutees, deja = self.restaurer_comptes([c for c in avec_mdp if c["mot_de_passe"]])
            except Exception as e:
                log.error("administration : restauration des boîtes impossible : %s", e)
                msg += f" Boîtes non restaurées : {e}."
            else:
                if ajoutees:
                    msg += (f" {len(ajoutees)} boîte(s) ajoutée(s) à la configuration avec leur mot de passe "
                            f"({', '.join(ajoutees)}) : l'app redémarre, rechargez la page dans une minute.")
                if deja:
                    msg += f" {len(deja)} boîte(s) déjà configurée(s), laissée(s) telle(s) quelle(s)."
        elif comptes:
            noms = ", ".join(str(c["adresse"]) for c in comptes)
            if isinstance(bloc, dict):
                msg += (f" Boîtes ({noms}) non restaurées : indiquez la phrase secrète de la sauvegarde "
                        "pour les recréer avec leur mot de passe.")
            else:
                msg += (f" Boîtes présentes dans la sauvegarde : {noms} — sauvegarde sans mots de passe, "
                        "à recréer dans la configuration de l'app si besoin.")
        log.info("administration : %s", msg)
        return 200, {"message": msg}


STYLE = """
:root{--fond:#f3f4f6;--carte:#fff;--texte:#111827;--doux:#6b7280;--bord:#e5e7eb;--accent:#1d4e89;
--accent2:#e8eef7;--rouge:#b42318;--vert:#127a3a;--surbrillance:#f5f8fc}
@media(prefers-color-scheme:dark){:root{--fond:#111418;--carte:#1b1f24;--texte:#e6e8eb;--doux:#9aa3ad;
--bord:#2c323a;--accent:#7fb0ff;--accent2:#22303f;--rouge:#ff8a80;--vert:#7ddc9a;--surbrillance:#1f2731}}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--fond);
color:var(--texte);font-size:15px}
header{background:#1d4e89;color:#fff;padding:16px 24px}
header h1{margin:0;font-size:1.25rem;font-weight:600}header p{margin:2px 0 0;opacity:.8;font-size:.85rem}
main{max-width:1000px;margin:0 auto;padding:20px 16px 40px}
nav{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px}
nav button{border:1px solid var(--bord);background:var(--carte);color:var(--texte);padding:9px 16px;
border-radius:8px;cursor:pointer;font-size:.95rem}
nav button.actif{background:var(--accent);border-color:var(--accent);color:#fff}
@media(prefers-color-scheme:dark){nav button.actif{color:#111418}}
.compte{display:inline-block;min-width:22px;padding:0 6px;margin-left:6px;border-radius:10px;
background:var(--accent2);color:var(--texte);font-size:.8rem}
.carte{background:var(--carte);border:1px solid var(--bord);border-radius:10px;padding:16px}
.outils{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px;align-items:center}
input[type=text],input[type=search],input[type=password]{flex:1;min-width:200px;padding:9px 12px;border:1px solid var(--bord);
border-radius:8px;background:var(--carte);color:var(--texte);font-size:.95rem}
input[type=checkbox]{width:18px;height:18px;cursor:pointer;accent-color:var(--accent)}
button.action{padding:9px 14px;border:0;border-radius:8px;background:var(--accent);color:#fff;
cursor:pointer;font-size:.9rem;white-space:nowrap}
@media(prefers-color-scheme:dark){button.action{color:#111418}}
button.second{background:transparent;color:var(--accent);border:1px solid var(--accent)}
button.danger{background:transparent;color:var(--rouge);border:1px solid var(--rouge)}
button:disabled{opacity:.4;cursor:default}
table{width:100%;border-collapse:collapse}
th{text-align:left;font-size:.78rem;text-transform:uppercase;letter-spacing:.04em;color:var(--doux);
padding:8px;border-bottom:1px solid var(--bord)}
td{padding:9px 8px;border-bottom:1px solid var(--bord);vertical-align:middle}
th.case,td.case{width:34px;padding-right:0}
tr.choisi td{background:var(--surbrillance)}
td.val{font-weight:500;word-break:break-all}td.petit{color:var(--doux);font-size:.85rem}
td.boutons{text-align:right;white-space:nowrap}td.boutons button{margin-left:6px}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:.78rem;background:var(--accent2)}
.vide{color:var(--doux);text-align:center;padding:24px}
.selection{color:var(--doux);font-size:.9rem}
#message{min-height:22px;margin:0 0 12px;font-weight:500}
#message.ok{color:var(--vert)}#message.err{color:var(--rouge)}
.cache{display:none}
h2{font-size:1.05rem;margin:4px 0 8px}p.aide{color:var(--doux);margin:0 0 14px;line-height:1.5}
.bloc{padding:4px 0 18px;border-bottom:1px solid var(--bord);margin-bottom:18px}.bloc:last-child{border:0;margin:0}
a.action{display:inline-block;text-decoration:none;padding:9px 14px;border-radius:8px;background:var(--accent);
color:#fff;font-size:.9rem;margin:0 8px 8px 0}
@media(prefers-color-scheme:dark){a.action{color:#111418}}
a.action.second{background:transparent;color:var(--accent);border:1px solid var(--accent)}
@media(max-width:640px){td.petit.opt,th.opt{display:none}
#p-attente thead{display:none}#p-attente tr{display:block;border-bottom:1px solid var(--bord);padding:8px 0}
#p-attente td{display:block;border:0;padding:3px 4px}
td.boutons{text-align:left;white-space:normal}td.boutons button{margin:6px 6px 0 0}}
"""

SCRIPT = r"""
const $ = s => document.querySelector(s);
let donnees = {liste_blanche: [], liste_noire: [], en_attente: []};
const choix = {blanche: new Set(), noire: new Set()};

function date(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d)) return "";
  return d.toLocaleDateString("fr-FR") + " " + d.toLocaleTimeString("fr-FR", {hour: "2-digit", minute: "2-digit"});
}
function cellule(tr, texte, classe) {
  const td = document.createElement("td");
  td.textContent = texte;
  if (classe) td.className = classe;
  tr.appendChild(td);
  return td;
}
function bouton(parent, texte, classe, action, titre) {
  const b = document.createElement("button");
  b.textContent = texte;
  b.className = "action " + (classe || "");
  if (titre) b.title = titre;
  if (action) b.onclick = action; else b.disabled = true;
  parent.appendChild(b);
  return b;
}
function message(texte, ok) {
  const m = $("#message");
  m.textContent = texte;
  m.className = ok ? "ok" : "err";
}
async function appeler(chemin, corps) {
  try {
    const r = await fetch(chemin, {method: "POST", credentials: "same-origin",
      headers: {"Content-Type": "application/json", "X-FiltreMail": "admin"},
      body: JSON.stringify(corps)});
    const j = await r.json();
    message(j.message || j.erreur, r.ok);
  } catch (e) { message("Erreur de communication avec FiltreMail.", false); }
  await charger();
}
async function charger() {
  try {
    const r = await fetch("api/etat", {credentials: "same-origin"});
    donnees = await r.json();
  } catch (e) { message("Impossible de lire les données de FiltreMail.", false); return; }
  $("#nb-blanche").textContent = donnees.liste_blanche.length;
  $("#nb-noire").textContent = donnees.liste_noire.length;
  $("#nb-attente").textContent = donnees.en_attente.length;
  for (const liste of ["blanche", "noire"]) {
    const presentes = new Set(donnees["liste_" + liste].map(e => e.valeur));
    for (const v of [...choix[liste]]) if (!presentes.has(v)) choix[liste].delete(v);
    afficherListe(liste);
  }
  afficherAttente();
}
function libelle(v) { return v.startsWith("@") ? "Tout le domaine " + v.slice(1) : v; }
function visibles(liste) {
  const filtre = $("#recherche-" + liste).value.trim().toLowerCase();
  return donnees["liste_" + liste].filter(e => !filtre || e.valeur.includes(filtre) || e.origine.toLowerCase().includes(filtre));
}
function majSelection(liste) {
  const n = choix[liste].size;
  $("#suppr-" + liste).disabled = n === 0;
  $("#suppr-" + liste).textContent = n ? "Supprimer la sélection (" + n + ")" : "Supprimer la sélection";
  const cochables = visibles(liste).filter(e => e.source !== "config");
  const tout = $("#tout-" + liste);
  const nbCoches = cochables.filter(e => choix[liste].has(e.valeur)).length;
  tout.checked = cochables.length > 0 && nbCoches === cochables.length;
  tout.indeterminate = nbCoches > 0 && nbCoches < cochables.length;
  tout.disabled = cochables.length === 0;
}
function afficherListe(liste) {
  const corps = $("#t-" + liste);
  corps.textContent = "";
  const lignes = visibles(liste);
  const fragment = document.createDocumentFragment();
  for (const e of lignes) {
    const tr = document.createElement("tr");
    const tdc = cellule(tr, "", "case");
    const c = document.createElement("input");
    c.type = "checkbox";
    c.setAttribute("aria-label", "Sélectionner " + e.valeur);
    if (e.source === "config") { c.disabled = true; c.title = "Défini dans la configuration de l'app : retirez-le là-bas"; }
    c.checked = choix[liste].has(e.valeur);
    if (c.checked) tr.className = "choisi";
    c.onchange = () => {
      if (c.checked) choix[liste].add(e.valeur); else choix[liste].delete(e.valeur);
      tr.className = c.checked ? "choisi" : "";
      majSelection(liste);
    };
    tdc.appendChild(c);
    cellule(tr, libelle(e.valeur), "val");
    const o = cellule(tr, "", "");
    const b = document.createElement("span"); b.className = "badge"; b.textContent = e.origine; o.appendChild(b);
    cellule(tr, date(e.date), "petit opt");
    fragment.appendChild(tr);
  }
  corps.appendChild(fragment);
  if (!lignes.length) {
    const tr = document.createElement("tr");
    const td = cellule(tr, $("#recherche-" + liste).value ? "Aucun résultat." : "La liste est vide.", "vide");
    td.colSpan = 4; corps.appendChild(tr);
  }
  majSelection(liste);
}
function toutCocher(liste) {
  const coche = $("#tout-" + liste).checked;
  for (const e of visibles(liste)) {
    if (e.source === "config") continue;
    if (coche) choix[liste].add(e.valeur); else choix[liste].delete(e.valeur);
  }
  afficherListe(liste);
}
function supprimerSelection(liste) {
  const valeurs = [...choix[liste]];
  if (!valeurs.length) return;
  const nom = liste === "blanche" ? "la liste blanche" : "la liste noire";
  const apercu = valeurs.slice(0, 8).join("\n") + (valeurs.length > 8 ? "\n… et " + (valeurs.length - 8) + " autre(s)" : "");
  if (!confirm("Retirer " + valeurs.length + " entrée(s) de " + nom + " ?\n\n" + apercu)) return;
  choix[liste].clear();
  appeler("api/retirer", {valeurs, liste});
}
function afficherAttente() {
  const corps = $("#t-attente");
  corps.textContent = "";
  for (const e of donnees.en_attente) {
    const tr = document.createElement("tr");
    const td0 = cellule(tr, e.adresse, "val");
    const s = document.createElement("div"); s.className = "petit"; s.style.fontWeight = "400";
    s.style.color = "var(--doux)"; s.textContent = (e.nb > 1 ? e.nb + " mails — dernier : " : "") + e.sujet;
    td0.appendChild(s);
    const tdd = cellule(tr, date(e.recu_le), "petit opt");
    const bx = document.createElement("div"); bx.textContent = "→ " + e.compte; tdd.appendChild(bx);
    cellule(tr, e.defi_le ? "Défi envoyé le " + date(e.defi_le) : "Pas de défi (pub, robot…)", "petit opt");
    const td = cellule(tr, "", "boutons");
    const dom = e.adresse.split("@")[1] || "";
    bouton(td, "Autoriser", "", () => appeler("api/autoriser", {valeur: e.adresse}), "Ajoute l'adresse et remet ses mails dans la boîte de réception");
    bouton(td, "Renvoyer le défi", "second", () => { if (confirm("Envoyer maintenant un nouveau mail de confirmation à " + e.adresse + " ?")) appeler("api/renvoyer", {valeur: e.adresse}); }, "Envoie tout de suite un nouveau mail de confirmation");
    if (dom && !PUBLIQUES.has(dom)) bouton(td, "Tout " + dom, "second", () => { if (confirm("Autoriser toutes les adresses de " + dom + " ?")) appeler("api/autoriser", {valeur: dom}); }, "Autorise tout le domaine");
    bouton(td, "Bloquer", "danger", () => { if (confirm("Mettre " + e.adresse + " en liste noire ?\nSes mails en attente vont à la corbeille et ses prochains mails seront écartés sans défi.")) appeler("api/bloquer", {valeur: e.adresse}); }, "Liste noire + mails en attente à la corbeille");
    bouton(td, "Supprimer", "danger", () => { if (confirm("Supprimer la demande de " + e.adresse + " ?\nSes mails en attente (toutes boîtes) vont à la corbeille. S'il réécrit, il recevra un nouveau défi.")) appeler("api/supprimer", {valeur: e.adresse}); }, "Mails en attente à la corbeille, sans bloquer");
    corps.appendChild(tr);
  }
  if (!donnees.en_attente.length) {
    const tr = document.createElement("tr");
    const td = cellule(tr, "Aucun mail en attente.", "vide");
    td.colSpan = 4; corps.appendChild(tr);
  }
}
const ONGLETS = ["blanche", "noire", "attente", "sauvegarde"];
function onglet(nom) {
  for (const n of ONGLETS) {
    $("#o-" + n).classList.toggle("actif", n === nom);
    $("#p-" + n).classList.toggle("cache", n !== nom);
  }
  message("", true);
}
for (const n of ONGLETS) $("#o-" + n).onclick = () => onglet(n);
for (const liste of ["blanche", "noire"]) {
  $("#recherche-" + liste).oninput = () => afficherListe(liste);
  $("#tout-" + liste).onchange = () => toutCocher(liste);
  $("#suppr-" + liste).onclick = () => supprimerSelection(liste);
}
$("#f-blanche").onsubmit = ev => {
  ev.preventDefault();
  const v = $("#ajout-blanche").value.trim();
  if (v) { appeler("api/autoriser", {valeur: v}); $("#ajout-blanche").value = ""; }
};
$("#f-noire").onsubmit = ev => {
  ev.preventDefault();
  const v = $("#ajout-noire").value.trim();
  if (v) { appeler("api/bloquer", {valeur: v}); $("#ajout-noire").value = ""; }
};
$("#f-import").onsubmit = async ev => {
  ev.preventDefault();
  const f = $("#fichier").files[0];
  if (!f) { message("Choisissez d'abord un fichier de sauvegarde (.json).", false); return; }
  let contenu;
  try { contenu = JSON.parse(await f.text()); }
  catch (e) { message("Ce fichier n'est pas une sauvegarde FiltreMail (JSON illisible).", false); return; }
  const phrase = $("#phrase-import").value;
  if (contenu.mots_de_passe_chiffres && !phrase &&
      !confirm("Cette sauvegarde contient des mots de passe chiffrés, mais aucune phrase secrète n'est saisie : les boîtes ne seront pas recréées.\nContinuer quand même ?")) return;
  if (!confirm("Importer « " + f.name + " » ?\nLes entrées sont ajoutées à vos listes ; rien n'est supprimé.")) return;
  message("Import en cours…", true);
  await appeler("api/import", {donnees: contenu, phrase});
  $("#fichier").value = "";
  $("#phrase-import").value = "";
};
$("#f-export").onsubmit = async ev => {
  ev.preventDefault();
  const phrase = $("#phrase-export").value;
  if (phrase !== $("#phrase-export2").value) { message("Les deux phrases secrètes ne sont pas identiques.", false); return; }
  if (phrase && phrase.length < 8) { message("La phrase secrète doit contenir au moins 8 caractères.", false); return; }
  if (!phrase && !confirm("Aucune phrase secrète : la sauvegarde ne contiendra pas les mots de passe des boîtes.\nContinuer ?")) return;
  message("Préparation de la sauvegarde…", true);
  try {
    const r = await fetch("api/export", {method: "POST", credentials: "same-origin",
      headers: {"Content-Type": "application/json", "X-FiltreMail": "admin"}, body: JSON.stringify({phrase})});
    if (!r.ok) { const j = await r.json(); message(j.erreur || "Export impossible.", false); return; }
    const blob = await r.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "filtremail-" + new Date().toISOString().slice(0, 10) + ".json";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    message(phrase ? "Sauvegarde téléchargée, mots de passe chiffrés. Conservez bien votre phrase secrète."
                   : "Sauvegarde téléchargée (sans mots de passe).", true);
    $("#phrase-export").value = ""; $("#phrase-export2").value = "";
  } catch (e) { message("Erreur pendant l'export.", false); }
};
charger();
"""


def page_admin(nonce: str) -> bytes:
    def liste(nom: str, titre_ajout: str, bouton_ajout: str) -> str:
        return f"""
<section id="p-{nom}" class="carte{' cache' if nom != 'blanche' else ''}">
<form id="f-{nom}" class="outils"><input id="ajout-{nom}" type="text" placeholder="{titre_ajout}" autocomplete="off">
<button class="action" type="submit">{bouton_ajout}</button></form>
<div class="outils"><input id="recherche-{nom}" type="search" placeholder="Rechercher…" autocomplete="off">
<button id="suppr-{nom}" class="action danger" type="button" disabled>Supprimer la sélection</button></div>
<table><thead><tr><th class="case"><input type="checkbox" id="tout-{nom}" title="Tout cocher (résultats affichés)" aria-label="Tout cocher"></th>
<th>Adresse ou domaine</th><th>Origine</th><th class="opt">Ajouté le</th></tr></thead>
<tbody id="t-{nom}"></tbody></table>
</section>"""

    jour = datetime.now().strftime("%Y-%m-%d")
    return f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>FiltreMail</title>
<style>{STYLE}</style></head><body>
<header><h1>FiltreMail</h1><p>Expéditeurs autorisés, bloqués et mails en attente de validation</p></header>
<main>
<nav><button id="o-blanche" class="actif">Liste blanche<span class="compte" id="nb-blanche">…</span></button>
<button id="o-noire">Liste noire<span class="compte" id="nb-noire">…</span></button>
<button id="o-attente">En attente<span class="compte" id="nb-attente">…</span></button>
<button id="o-sauvegarde">Sauvegarde</button></nav>
<p id="message"></p>
{liste("blanche", "Autoriser une adresse (nom@exemple.fr) ou un domaine (exemple.fr)", "Ajouter")}
{liste("noire", "Bloquer une adresse (nom@exemple.fr) ou un domaine (exemple.fr)", "Bloquer")}
<section id="p-attente" class="carte cache">
<table><thead><tr><th>Expéditeur</th><th class="opt">Reçu le / boîte</th><th class="opt">Statut</th><th></th></tr></thead>
<tbody id="t-attente"></tbody></table>
</section>
<section id="p-sauvegarde" class="carte cache">
<div class="bloc"><h2>Exporter</h2>
<p class="aide">La sauvegarde complète contient la liste blanche, la liste noire, les domaines et adresses
de la configuration et le réglage de vos boîtes. Pour y inclure les <b>mots de passe des boîtes</b>,
choisissez une phrase secrète (8 caractères minimum, une petite phrase est idéale) : ils sont alors
<b>chiffrés</b> et illisibles sans elle. Laissez vide pour une sauvegarde sans mots de passe.
<b>Notez la phrase</b> : elle n'est enregistrée nulle part, sans elle les mots de passe sont perdus.</p>
<form id="f-export" class="outils" autocomplete="off">
<input id="phrase-export" type="password" placeholder="Phrase secrète (facultative)" autocomplete="new-password">
<input id="phrase-export2" type="password" placeholder="Répétez la phrase secrète" autocomplete="new-password">
<button class="action" type="submit">Sauvegarde complète (.json)</button></form>
<a class="action second" href="api/export.csv" download="filtremail-listes-{jour}.csv">Listes pour Excel (.csv)</a></div>
<div class="bloc"><h2>Importer</h2>
<p class="aide">Ajoute les entrées d'une sauvegarde .json à vos listes. Rien n'est supprimé, les entrées déjà
présentes sont conservées. Avec la phrase secrète de la sauvegarde, les boîtes absentes de la configuration
sont recréées avec leur mot de passe (l'app redémarre alors toute seule).</p>
<form id="f-import" class="outils" autocomplete="off"><input id="fichier" type="file" accept=".json,application/json">
<input id="phrase-import" type="password" placeholder="Phrase secrète de la sauvegarde (si elle en a une)" autocomplete="off">
<button class="action" type="submit">Importer</button></form></div>
</section>
</main>
<script nonce="{nonce}">const PUBLIQUES = new Set({json.dumps(sorted(MESSAGERIES_PUBLIQUES))});{SCRIPT}</script></body></html>""".encode()


def creer_gestionnaire(admin: Admin, ips_autorisees: set[str]):
    class Gestionnaire(BaseHTTPRequestHandler):
        server_version = "FiltreMail"
        sys_version = ""

        def log_message(self, fmt, *args):
            log.debug("admin %s - %s", self.client_address[0], fmt % args)

        def autorise(self) -> bool:
            if self.client_address[0] in ips_autorisees:
                return True
            log.warning("administration : accès refusé depuis %s", self.client_address[0])
            self.envoyer(403, b"Acces refuse", "text/plain; charset=utf-8")
            return False

        def envoyer(self, statut: int, corps: bytes, type_: str, nonce: str = "", fichier: str = ""):
            self.send_response(statut)
            self.send_header("Content-Type", type_)
            self.send_header("Content-Length", str(len(corps)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if fichier:
                self.send_header("Content-Disposition", f'attachment; filename="{fichier}"')
            self.send_header("Content-Security-Policy",
                             f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; img-src 'self'; frame-ancestors 'self'; "
                             "base-uri 'none'; form-action 'none'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(corps)

        def json(self, statut: int, donnees: dict, fichier: str = ""):
            self.envoyer(statut, json.dumps(donnees, ensure_ascii=False, indent=1 if fichier else None).encode(),
                         "application/json; charset=utf-8", fichier=fichier)

        def chemin(self) -> str:
            return "/" + self.path.split("?")[0].strip("/")

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            if not self.autorise():
                return
            jour = datetime.now().strftime("%Y-%m-%d")
            try:
                if self.chemin() == "/":
                    nonce = secrets.token_urlsafe(16)
                    return self.envoyer(200, page_admin(nonce), "text/html; charset=utf-8", nonce)
                if self.chemin() == "/api/etat":
                    return self.json(200, admin.etat())
                if self.chemin() == "/api/export":
                    log.info("administration : sauvegarde exportée")
                    return self.json(200, admin.exporter(), fichier=f"filtremail-{jour}.json")
                if self.chemin() == "/api/export.csv":
                    return self.envoyer(200, admin.exporter_csv(), "text/csv; charset=utf-8",
                                        fichier=f"filtremail-listes-{jour}.csv")
                self.envoyer(404, b"Introuvable", "text/plain; charset=utf-8")
            except Exception:
                log.exception("administration : erreur")
                self.json(500, {"erreur": "Erreur interne, voir le journal de l'app."})

        def do_POST(self):
            if not self.autorise():
                return
            longueur = int(self.headers.get("Content-Length") or 0)
            limite = TAILLE_MAX_IMPORT if self.chemin() == "/api/import" else TAILLE_MAX
            if longueur > limite:
                self.close_connection = True
                return self.json(413, {"erreur": "Fichier trop gros."})
            brut = self.rfile.read(longueur)
            # En-tête personnalisé + JSON : un formulaire d'un autre site ne peut pas forger la requête
            if (self.headers.get("X-FiltreMail") != "admin"
                    or not (self.headers.get("Content-Type") or "").startswith("application/json")):
                return self.json(400, {"erreur": "Requête refusée."})
            try:
                corps = json.loads(brut or b"{}")
                if not isinstance(corps, dict):
                    return self.json(400, {"erreur": "Requête refusée."})
                valeur = str(corps.get("valeur", ""))
                phrase = str(corps.get("phrase") or "")
                if self.chemin() == "/api/export":
                    if phrase and len(phrase) < coffre.LONGUEUR_MIN:
                        return self.json(400, {"erreur": f"La phrase secrète doit contenir au moins "
                                                         f"{coffre.LONGUEUR_MIN} caractères."})
                    log.info("administration : sauvegarde exportée (%s)",
                             "mots de passe chiffrés" if phrase else "sans mots de passe")
                    return self.json(200, admin.exporter(phrase),
                                     fichier=f"filtremail-{datetime.now():%Y-%m-%d}.json")
                actions = {
                    "/api/autoriser": lambda: admin.autoriser(valeur),
                    "/api/bloquer": lambda: admin.bloquer(valeur),
                    "/api/retirer": lambda: admin.retirer(corps.get("valeurs") or valeur,
                                                          str(corps.get("liste") or "blanche")),
                    "/api/renvoyer": lambda: admin.renvoyer(valeur),
                    "/api/supprimer": lambda: admin.supprimer(valeur),
                    "/api/import": lambda: admin.importer(corps.get("donnees"), phrase),
                }
                action = actions.get(self.chemin())
                if not action:
                    return self.json(404, {"erreur": "Action inconnue."})
                self.json(*action())
            except json.JSONDecodeError:
                self.json(400, {"erreur": "Données illisibles."})
            except Exception:
                log.exception("administration : erreur")
                self.json(500, {"erreur": "Erreur interne, voir le journal de l'app."})

    return Gestionnaire


def demarrer(admin: Admin, port: int, hote: str = "0.0.0.0", ips_autorisees: set[str] | None = None):
    serveur = ThreadingHTTPServer((hote, port), creer_gestionnaire(admin, ips_autorisees or IP_INGRESS))
    serveur.daemon_threads = True
    threading.Thread(target=serveur.serve_forever, name="page-admin", daemon=True).start()
    log.info("page d'administration en écoute sur le port %d (panneau FiltreMail de Home Assistant)",
             serveur.server_address[1])
    return serveur
