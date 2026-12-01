"""
Page d'administration de FiltreMail (panneau « FiltreMail » de la barre latérale de Home Assistant).

Servie par Ingress : Home Assistant authentifie l'utilisateur puis relaie les requêtes depuis
172.30.32.2. Le serveur refuse toute autre provenance ; il n'est jamais exposé sur Internet
(le proxy NGINX ne relaie que la page de validation, sur un autre port).

Toutes les adresses de la page sont relatives : elle fonctionne derrière le préfixe
/api/hassio_ingress/<jeton>/ sans le connaître.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

log = logging.getLogger("filtre_mail")

IP_INGRESS = {"172.30.32.2"}
ADRESSE_RE = re.compile(r"^[^@\s<>\"']+@[a-z0-9-]+(\.[a-z0-9-]+)+$")
DOMAINE_RE = re.compile(r"^@?[a-z0-9-]+(\.[a-z0-9-]+)+$")
# Messageries grand public : autoriser le domaine entier ouvrirait la porte à n'importe qui
MESSAGERIES_PUBLIQUES = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.fr", "hotmail.com", "hotmail.fr", "outlook.com",
    "outlook.fr", "live.com", "live.fr", "msn.com", "icloud.com", "me.com", "aol.com", "gmx.com", "gmx.fr",
    "proton.me", "protonmail.com", "orange.fr", "wanadoo.fr", "free.fr", "sfr.fr", "neuf.fr", "laposte.net",
    "bbox.fr", "numericable.fr", "club-internet.fr", "aliceadsl.fr", "mail.com", "yandex.com", "zoho.com",
}


def normaliser_entree(texte: str) -> str | None:
    """« Jean@Exemple.fr » -> adresse ; « exemple.fr » ou « @exemple.fr » -> « @exemple.fr »."""
    v = (texte or "").strip().lower()
    if ADRESSE_RE.match(v):
        return v
    if DOMAINE_RE.match(v):
        return "@" + v.lstrip("@")
    return None


class Admin:
    """Logique de la page, indépendante du serveur HTTP (testable directement)."""

    def __init__(self, ouvrir_base: Callable, autoriser_et_liberer: Callable[[str], int],
                 origines: dict[str, str], renvoyer_defi: Callable[[str], str | None] | None = None):
        self.ouvrir_base = ouvrir_base                    # () -> Base
        self.autoriser_et_liberer = autoriser_et_liberer  # (valeur) -> nb de mails remis
        self.origines = origines
        self.renvoyer_defi = renvoyer_defi                # (adresse) -> erreur ou None

    def renvoyer(self, texte: str) -> tuple[int, dict]:
        adresse = (texte or "").strip().lower()
        if not ADRESSE_RE.match(adresse) or not self.renvoyer_defi:
            return 400, {"erreur": "Adresse invalide."}
        erreur = self.renvoyer_defi(adresse)
        if erreur:
            return 409, {"erreur": erreur}
        log.info("administration : défi renvoyé à %s", adresse)
        return 200, {"message": f"Nouveau mail de confirmation envoyé à {adresse}."}

    def etat(self) -> dict:
        base = self.ouvrir_base()
        try:
            blanche = [{"valeur": v, "source": s, "origine": self.origines.get(s, s), "date": d}
                       for v, s, d in base.liste()]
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
        return {"liste_blanche": blanche, "en_attente": attente}

    def autoriser(self, texte: str) -> tuple[int, dict]:
        v = normaliser_entree(texte)
        if not v:
            return 400, {"erreur": "Saisissez une adresse (nom@exemple.fr) ou un domaine (exemple.fr)."}
        if v.startswith("@") and v[1:] in MESSAGERIES_PUBLIQUES:
            return 400, {"erreur": f"{v[1:]} est une messagerie grand public : autoriser tout le domaine "
                                   "laisserait passer n'importe qui. Ajoutez plutôt l'adresse précise."}
        nb = self.autoriser_et_liberer(v)
        log.info("administration : %s ajouté à la liste blanche (mails de %d expéditeur(s) remis)", v, nb)
        return 200, {"message": f"{v} ajouté à la liste blanche"
                                + (f" ; les mails en attente de {nb} expéditeur(s) sont remis dans la "
                                   "boîte de réception." if nb else ".")}

    def retirer(self, texte: str) -> tuple[int, dict]:
        v = (texte or "").strip().lower()
        base = self.ouvrir_base()
        try:
            r = base.db.execute("SELECT source FROM liste_blanche WHERE valeur=?", (v,)).fetchone()
            if not r:
                return 404, {"erreur": f"{v} n'est pas dans la liste blanche."}
            if r[0] == "config":
                return 409, {"erreur": f"{v} vient de la configuration de l'app : retirez-le de "
                                       "liste_blanche_adresses / liste_blanche_domaines, sinon il "
                                       "reviendra au prochain démarrage."}
            base.db.execute("DELETE FROM liste_blanche WHERE valeur=?", (v,))
            base.db.commit()
        finally:
            base.db.close()
        log.info("administration : %s retiré de la liste blanche", v)
        return 200, {"message": f"{v} retiré de la liste blanche."}


STYLE = """
:root{--fond:#f3f4f6;--carte:#fff;--texte:#111827;--doux:#6b7280;--bord:#e5e7eb;--accent:#1d4e89;
--accent2:#e8eef7;--rouge:#b42318;--vert:#127a3a}
@media(prefers-color-scheme:dark){:root{--fond:#111418;--carte:#1b1f24;--texte:#e6e8eb;--doux:#9aa3ad;
--bord:#2c323a;--accent:#7fb0ff;--accent2:#22303f;--rouge:#ff8a80;--vert:#7ddc9a}}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--fond);
color:var(--texte);font-size:15px}
header{background:var(--accent);color:#fff;padding:16px 24px}
@media(prefers-color-scheme:dark){header{background:#1d4e89}}
header h1{margin:0;font-size:1.25rem;font-weight:600}header p{margin:2px 0 0;opacity:.8;font-size:.85rem}
main{max-width:1000px;margin:0 auto;padding:20px 16px 40px}
nav{display:flex;gap:8px;margin-bottom:16px}
nav button{border:1px solid var(--bord);background:var(--carte);color:var(--texte);padding:9px 16px;
border-radius:8px;cursor:pointer;font-size:.95rem}
nav button.actif{background:var(--accent);border-color:var(--accent);color:#fff}
@media(prefers-color-scheme:dark){nav button.actif{color:#111418}}
.compte{display:inline-block;min-width:22px;padding:0 6px;margin-left:6px;border-radius:10px;
background:var(--accent2);color:var(--texte);font-size:.8rem}
.carte{background:var(--carte);border:1px solid var(--bord);border-radius:10px;padding:16px}
.outils{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}
input{flex:1;min-width:200px;padding:9px 12px;border:1px solid var(--bord);border-radius:8px;
background:var(--carte);color:var(--texte);font-size:.95rem}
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
td.val{font-weight:500;word-break:break-all}td.petit{color:var(--doux);font-size:.85rem}
td.boutons{text-align:right;white-space:nowrap}td.boutons button{margin-left:6px}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:.78rem;background:var(--accent2)}
.vide{color:var(--doux);text-align:center;padding:24px}
#message{min-height:22px;margin:0 0 12px;font-weight:500}
#message.ok{color:var(--vert)}#message.err{color:var(--rouge)}
.cache{display:none}
@media(max-width:640px){td.petit.opt,th.opt,thead{display:none}
tr{display:block;border-bottom:1px solid var(--bord);padding:8px 0}td{display:block;border:0;padding:3px 4px}
td.boutons{text-align:left}td.boutons button{margin:6px 6px 0 0}}
"""

SCRIPT = r"""
const $ = s => document.querySelector(s);
let donnees = {liste_blanche: [], en_attente: []};

function date(iso) {
  if (!iso) return "";
  const d = new Date(iso);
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
}
function message(texte, ok) {
  const m = $("#message");
  m.textContent = texte;
  m.className = ok ? "ok" : "err";
}
async function appeler(chemin, valeur) {
  try {
    const r = await fetch(chemin, {method: "POST", credentials: "same-origin",
      headers: {"Content-Type": "application/json", "X-FiltreMail": "admin"},
      body: JSON.stringify({valeur})});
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
  $("#nb-attente").textContent = donnees.en_attente.length;
  afficherBlanche();
  afficherAttente();
}
function afficherBlanche() {
  const filtre = $("#recherche").value.trim().toLowerCase();
  const corps = $("#t-blanche");
  corps.textContent = "";
  const lignes = donnees.liste_blanche.filter(e => !filtre || e.valeur.includes(filtre) || e.origine.toLowerCase().includes(filtre));
  for (const e of lignes) {
    const tr = document.createElement("tr");
    cellule(tr, e.valeur.startsWith("@") ? "Tout le domaine " + e.valeur.slice(1) : e.valeur, "val");
    const o = cellule(tr, "", "");
    const b = document.createElement("span"); b.className = "badge"; b.textContent = e.origine; o.appendChild(b);
    cellule(tr, date(e.date), "petit opt");
    const td = cellule(tr, "", "boutons");
    if (e.source === "config")
      bouton(td, "Retirer", "danger", null, "Défini dans la configuration de l'app : retirez-le là-bas");
    else
      bouton(td, "Retirer", "danger", () => { if (confirm("Retirer " + e.valeur + " de la liste blanche ?\nSes prochains mails devront de nouveau être validés.")) appeler("api/retirer", e.valeur); });
    corps.appendChild(tr);
  }
  if (!lignes.length) {
    const tr = document.createElement("tr");
    const td = cellule(tr, filtre ? "Aucun résultat." : "La liste blanche est vide.", "vide");
    td.colSpan = 4; corps.appendChild(tr);
  }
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
    cellule(tr, date(e.recu_le), "petit opt");
    cellule(tr, e.defi_le ? "Défi envoyé le " + date(e.defi_le) : "Pas de défi (pub, robot…)", "petit opt");
    const td = cellule(tr, "", "boutons");
    const dom = e.adresse.split("@")[1] || "";
    bouton(td, "Autoriser", "", () => appeler("api/autoriser", e.adresse), "Ajoute l'adresse et remet ses mails dans la boîte de réception");
    bouton(td, "Renvoyer le défi", "second", () => { if (confirm("Envoyer maintenant un nouveau mail de confirmation à " + e.adresse + " ?")) appeler("api/renvoyer", e.adresse); }, "Envoie tout de suite un nouveau mail de confirmation");
    if (dom && !PUBLIQUES.has(dom)) bouton(td,"Tout " + dom, "second", () => { if (confirm("Autoriser toutes les adresses de " + dom + " ?")) appeler("api/autoriser", dom); }, "Autorise tout le domaine");
    corps.appendChild(tr);
  }
  if (!donnees.en_attente.length) {
    const tr = document.createElement("tr");
    const td = cellule(tr, "Aucun mail en attente.", "vide");
    td.colSpan = 4; corps.appendChild(tr);
  }
}
function onglet(nom) {
  for (const n of ["blanche", "attente"]) {
    $("#o-" + n).classList.toggle("actif", n === nom);
    $("#p-" + n).classList.toggle("cache", n !== nom);
  }
  message("", true);
}
$("#o-blanche").onclick = () => onglet("blanche");
$("#o-attente").onclick = () => onglet("attente");
$("#recherche").oninput = afficherBlanche;
$("#f-ajout").onsubmit = ev => {
  ev.preventDefault();
  const v = $("#ajout").value.trim();
  if (v) { appeler("api/autoriser", v); $("#ajout").value = ""; }
};
charger();
"""


def page_admin(nonce: str) -> bytes:
    return f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>FiltreMail</title>
<style>{STYLE}</style></head><body>
<header><h1>FiltreMail</h1><p>Expéditeurs autorisés et mails en attente de validation</p></header>
<main>
<nav><button id="o-blanche" class="actif">Liste blanche<span class="compte" id="nb-blanche">…</span></button>
<button id="o-attente">En attente<span class="compte" id="nb-attente">…</span></button></nav>
<p id="message"></p>
<section id="p-blanche" class="carte">
<form id="f-ajout" class="outils"><input id="ajout" placeholder="Ajouter une adresse (nom@exemple.fr) ou un domaine (exemple.fr)" autocomplete="off">
<button class="action" type="submit">Ajouter</button></form>
<div class="outils"><input id="recherche" type="search" placeholder="Rechercher…" autocomplete="off"></div>
<table><thead><tr><th>Adresse ou domaine</th><th>Origine</th><th class="opt">Ajouté le</th><th></th></tr></thead>
<tbody id="t-blanche"></tbody></table>
</section>
<section id="p-attente" class="carte cache">
<table><thead><tr><th>Expéditeur</th><th class="opt">Reçu le</th><th class="opt">Statut</th><th></th></tr></thead>
<tbody id="t-attente"></tbody></table>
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

        def envoyer(self, statut: int, corps: bytes, type_: str, nonce: str = ""):
            self.send_response(statut)
            self.send_header("Content-Type", type_)
            self.send_header("Content-Length", str(len(corps)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; img-src 'self'; frame-ancestors 'self'; "
                             "base-uri 'none'; form-action 'none'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(corps)

        def json(self, statut: int, donnees: dict):
            self.envoyer(statut, json.dumps(donnees, ensure_ascii=False).encode(), "application/json; charset=utf-8")

        def chemin(self) -> str:
            return "/" + self.path.split("?")[0].strip("/")

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            if not self.autorise():
                return
            try:
                if self.chemin() == "/":
                    nonce = secrets.token_urlsafe(16)
                    return self.envoyer(200, page_admin(nonce), "text/html; charset=utf-8", nonce)
                if self.chemin() == "/api/etat":
                    return self.json(200, admin.etat())
                self.envoyer(404, b"Introuvable", "text/plain; charset=utf-8")
            except Exception:
                log.exception("administration : erreur")
                self.json(500, {"erreur": "Erreur interne, voir le journal de l'app."})

        def do_POST(self):
            if not self.autorise():
                return
            longueur = int(self.headers.get("Content-Length") or 0)
            # En-tête personnalisé + JSON : un formulaire d'un autre site ne peut pas forger la requête
            if (self.headers.get("X-FiltreMail") != "admin" or longueur > 4096
                    or not (self.headers.get("Content-Type") or "").startswith("application/json")):
                return self.json(400, {"erreur": "Requête refusée."})
            try:
                valeur = str(json.loads(self.rfile.read(longueur) or b"{}").get("valeur", ""))
                actions = {"/api/autoriser": admin.autoriser, "/api/retirer": admin.retirer,
                           "/api/renvoyer": admin.renvoyer}
                action = actions.get(self.chemin())
                if not action:
                    return self.json(404, {"erreur": "Action inconnue."})
                self.json(*action(valeur))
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
