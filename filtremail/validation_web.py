"""
Page web de validation de FiltreMail.

Le mail de défi contient un lien unique  <url_publique>/v/<jeton>.  La page demande de
recopier des chiffres affichés dans une image (captcha fait maison : PNG généré ici,
sans Google ni Cloudflare). Une simple visite ne valide rien : les antivirus et les
messageries qui ouvrent les liens tout seuls ne peuvent donc pas valider à la place
de l'expéditeur.

Aucune dépendance externe. Le serveur écoute en HTTP sur le réseau interne ; le HTTPS
et l'exposition sur Internet sont assurés par le proxy NGINX de Home Assistant.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import logging
import math
import random
import re
import secrets
import struct
import threading
import time
import zlib
from base64 import b64encode
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qs

log = logging.getLogger("filtre_mail")

DUREE_CAPTCHA = 15 * 60        # secondes pour remplir le formulaire
DELAI_MINIMUM = 2              # un humain met au moins 2 s ; un robot répond instantanément
MAX_ESSAIS_IP = 15             # essais par adresse IP ...
FENETRE_ESSAIS = 10 * 60       # ... sur 10 minutes
JETON_RE = re.compile(r"^/v/([A-Za-z0-9_-]{16,64})/?$")

# --------------------------------------------------------------------------------------
# Captcha : image PNG de chiffres déformés, générée sans bibliothèque
# --------------------------------------------------------------------------------------

POLICE = {  # chiffres 5 x 7
    "0": ["01110", "10001", "10011", "10101", "11001", "10001", "01110"],
    "1": ["00100", "01100", "00100", "00100", "00100", "00100", "01110"],
    "2": ["01110", "10001", "00001", "00010", "00100", "01000", "11111"],
    "3": ["11111", "00010", "00100", "00010", "00001", "10001", "01110"],
    "4": ["00010", "00110", "01010", "10010", "11111", "00010", "00010"],
    "5": ["11111", "10000", "11110", "00001", "00001", "10001", "01110"],
    "6": ["00110", "01000", "10000", "11110", "10001", "10001", "01110"],
    "7": ["11111", "00001", "00010", "00100", "01000", "01000", "01000"],
    "8": ["01110", "10001", "10001", "01110", "10001", "10001", "01110"],
    "9": ["01110", "10001", "10001", "01111", "00001", "00010", "01100"],
}


HAUTEUR_CAPTCHA = 84


def LARGEUR_CAPTCHA(n: int) -> int:
    return 30 + 44 * n


def nouveau_code(longueur: int = 5) -> str:
    return "".join(secrets.choice("0123456789") for _ in range(longueur))


def _png(largeur: int, hauteur: int, pixels: bytearray) -> bytes:
    def bloc(type_, donnees):
        return (struct.pack(">I", len(donnees)) + type_ + donnees
                + struct.pack(">I", zlib.crc32(type_ + donnees) & 0xFFFFFFFF))
    ligne = largeur * 3
    brut = b"".join(b"\x00" + bytes(pixels[y * ligne:(y + 1) * ligne]) for y in range(hauteur))
    return (b"\x89PNG\r\n\x1a\n"
            + bloc(b"IHDR", struct.pack(">IIBBBBB", largeur, hauteur, 8, 2, 0, 0, 0))
            + bloc(b"IDAT", zlib.compress(brut, 9))
            + bloc(b"IEND", b""))


def image_captcha(code: str) -> bytes:
    alea = random.Random(secrets.randbits(64))
    echelle, larg, haut = 6, LARGEUR_CAPTCHA(len(code)), HAUTEUR_CAPTCHA
    pix = bytearray([246, 244, 238] * larg * haut)

    def point(x, y, couleur):
        if 0 <= x < larg and 0 <= y < haut:
            i = (y * larg + x) * 3
            pix[i:i + 3] = bytes(couleur)

    # bruit de fond
    for _ in range(larg * haut // 9):
        c = alea.randint(170, 225)
        point(alea.randrange(larg), alea.randrange(haut), (c, c - 5, c + 5 if c < 250 else c))
    # chiffres : position, hauteur, inclinaison et couleur aléatoires
    for n, chiffre in enumerate(code):
        x0 = 20 + n * 44 + alea.randint(-3, 3)
        y0 = 10 + alea.randint(0, 22)
        pente = alea.uniform(-0.3, 0.3)
        couleur = (alea.randint(10, 70), alea.randint(10, 70), alea.randint(50, 120))
        for r, rangee in enumerate(POLICE[chiffre]):
            for c, bit in enumerate(rangee):
                if bit == "1":
                    dx = int((3 - r) * pente * echelle)
                    for yy in range(echelle):
                        for xx in range(echelle):
                            point(x0 + c * echelle + xx + dx, y0 + r * echelle + yy, couleur)
    # traits parasites qui traversent les chiffres
    for _ in range(4):
        x1, y1 = 0, alea.randrange(haut)
        x2, y2 = larg - 1, alea.randrange(haut)
        couleur = (alea.randint(60, 150),) * 3
        pas = max(abs(x2 - x1), abs(y2 - y1))
        for k in range(pas + 1):
            x = x1 + (x2 - x1) * k // pas
            y = y1 + (y2 - y1) * k // pas + int(3 * math.sin(k / 9))
            point(x, y, couleur)
            point(x, y + 1, couleur)
    return _png(larg, haut, pix)

# --------------------------------------------------------------------------------------
# Signature du formulaire (pas d'état côté serveur)
# --------------------------------------------------------------------------------------

def charger_secret(dossier: Path) -> bytes:
    chemin = dossier / "secret_web.key"
    if chemin.exists():
        return chemin.read_bytes()
    cle = secrets.token_bytes(32)
    chemin.write_bytes(cle)
    return cle


def signer(secret: bytes, jeton: str, code: str, t: int) -> str:
    return hmac.new(secret, f"{jeton}|{code}|{t}".encode(), hashlib.sha256).hexdigest()

# --------------------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------------------

STYLE = """
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#f4f2ec;color:#1d1d1f;
margin:0;padding:24px;display:flex;justify-content:center}
main{background:#fff;max-width:460px;width:100%;border-radius:14px;padding:28px;
box-shadow:0 2px 12px rgba(0,0,0,.08)}
h1{font-size:1.35rem;margin:0 0 12px}p{line-height:1.5}
img{display:block;margin:18px auto;border-radius:8px;border:1px solid #ddd;max-width:100%}
input[type=text]{font-size:1.6rem;letter-spacing:.3em;text-align:center;width:100%;box-sizing:border-box;
padding:10px;border:2px solid #bbb;border-radius:10px}
button{margin-top:16px;width:100%;font-size:1.1rem;padding:12px;border:0;border-radius:10px;
background:#2b5fd9;color:#fff;cursor:pointer}
.err{color:#b00020;font-weight:600}.ok{color:#11752f}.pot{position:absolute;left:-9999px}
small{color:#666}
"""


def page(titre: str, corps: str) -> bytes:
    return f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>{html.escape(titre)}</title>
<style>{STYLE}</style></head><body><main><h1>{html.escape(titre)}</h1>{corps}</main></body></html>""".encode()


def page_formulaire(secret: bytes, jeton: str, destinataire: str, erreur: str = "") -> bytes:
    code = nouveau_code()
    t = int(time.time())
    img = b64encode(image_captcha(code)).decode()
    err = f'<p class="err">{html.escape(erreur)}</p>' if erreur else ""
    return page("Validation de votre adresse", f"""
<p>Vous avez écrit à <b>{html.escape(destinataire)}</b>. Pour que votre message soit remis,
recopiez les chiffres ci-dessous.</p>{err}
<form method="post" autocomplete="off">
<img src="data:image/png;base64,{img}" alt="Chiffres à recopier" width="{LARGEUR_CAPTCHA(len(code))}" height="{HAUTEUR_CAPTCHA}">
<input type="text" name="code" inputmode="numeric" pattern="[0-9 ]*" maxlength="10" required autofocus
 aria-label="Chiffres affichés dans l'image">
<input type="hidden" name="t" value="{t}"><input type="hidden" name="s" value="{signer(secret, jeton, code, t)}">
<div class="pot"><label>Ne pas remplir <input type="text" name="site" tabindex="-1"></label></div>
<button type="submit">Valider</button>
</form>
<p><small>Chiffres illisibles ? Rechargez la page. Vous pouvez aussi simplement répondre
au mail reçu avec le mot indiqué.</small></p>""")

# --------------------------------------------------------------------------------------
# Serveur
# --------------------------------------------------------------------------------------

class Validation:
    """Logique de la page, indépendante du serveur HTTP (testable directement)."""

    def __init__(self, dossier: Path, ouvrir_base: Callable, adresse_du_compte: Callable[[str], str | None],
                 valider: Callable[[str, str], None], jours_validite: int):
        self.secret = charger_secret(dossier)
        self.ouvrir_base = ouvrir_base          # () -> Base (une connexion SQLite par requête)
        self.adresse_du_compte = adresse_du_compte
        self.valider = valider                  # (adresse, nom_du_compte) -> None
        self.jours_validite = jours_validite
        self.essais: dict[str, list[float]] = {}
        self.verrou = threading.Lock()

    def trop_d_essais(self, ip: str) -> bool:
        maintenant = time.time()
        with self.verrou:
            liste = [t for t in self.essais.get(ip, []) if maintenant - t < FENETRE_ESSAIS]
            liste.append(maintenant)
            self.essais[ip] = liste
            if len(self.essais) > 5000:   # mémoire bornée
                self.essais = {k: v for k, v in self.essais.items() if v and maintenant - v[-1] < FENETRE_ESSAIS}
            return len(liste) > MAX_ESSAIS_IP

    def defi_valide(self, jeton: str):
        base = self.ouvrir_base()
        try:
            d = base.defi_par_jeton(jeton)
        finally:
            base.db.close()
        if not d:
            return None
        envoye = datetime.fromisoformat(d[2])
        if datetime.now(timezone.utc) - envoye > timedelta(days=self.jours_validite):
            return None
        return d

    def get(self, jeton: str) -> tuple[int, bytes]:
        d = self.defi_valide(jeton)
        if not d:
            return 404, page_lien_invalide()
        return 200, page_formulaire(self.secret, jeton, self.adresse_du_compte(d[1]) or "")

    def post(self, jeton: str, champs: dict[str, str], ip: str) -> tuple[int, bytes]:
        if self.trop_d_essais(ip):
            log.warning("page de validation : trop d'essais depuis %s", ip)
            return 429, page("Trop d'essais", "<p>Merci de réessayer dans quelques minutes.</p>")
        d = self.defi_valide(jeton)
        if not d:
            return 404, page_lien_invalide()
        adresse, compte, _ = d
        destinataire = self.adresse_du_compte(compte) or ""
        if champs.get("site"):                                   # champ piège rempli : robot
            return 400, page_formulaire(self.secret, jeton, destinataire, "Validation refusée.")
        try:
            t = int(champs.get("t", "0"))
        except ValueError:
            t = 0
        age = time.time() - t
        if age > DUREE_CAPTCHA:
            return 200, page_formulaire(self.secret, jeton, destinataire,
                                        "Le délai est dépassé, voici de nouveaux chiffres.")
        if age < DELAI_MINIMUM:
            return 200, page_formulaire(self.secret, jeton, destinataire, "Merci de recopier les chiffres.")
        saisie = re.sub(r"\D", "", champs.get("code", ""))
        if not hmac.compare_digest(signer(self.secret, jeton, saisie, t), champs.get("s", "")):
            return 200, page_formulaire(self.secret, jeton, destinataire,
                                        "Les chiffres ne correspondent pas, réessayez.")
        self.valider(adresse, compte)
        return 200, page("Adresse validée", f"""
<p class="ok"><b>Merci !</b> Votre adresse <b>{html.escape(adresse)}</b> est validée.</p>
<p>Votre message a été remis à {html.escape(destinataire)}, ainsi que les suivants.
Vous n'aurez plus à le refaire.</p>""")


def page_lien_invalide() -> bytes:
    return page("Lien expiré", "<p>Ce lien n'est plus valable : l'adresse a déjà été validée, "
                               "ou le délai est dépassé.</p><p>Si votre message n'a pas été remis, "
                               "vous pouvez simplement renvoyer votre mail.</p>")


def creer_gestionnaire(validation: Validation):
    class Gestionnaire(BaseHTTPRequestHandler):
        server_version = "FiltreMail"
        sys_version = ""

        def log_message(self, fmt, *args):
            log.debug("web %s - %s", self.ip(), fmt % args)

        def ip(self) -> str:
            # Derrière le proxy NGINX : la vraie adresse est dans X-Forwarded-For / X-Real-IP
            return (self.headers.get("X-Real-IP") or
                    (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip() or
                    self.client_address[0])

        def repondre(self, statut: int, corps: bytes, type_="text/html; charset=utf-8"):
            self.send_response(statut)
            self.send_header("Content-Type", type_)
            self.send_header("Content-Length", str(len(corps)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; img-src data:; style-src 'unsafe-inline'; "
                             "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(corps)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            if self.path.split("?")[0] in ("/sante", "/sante/"):
                return self.repondre(200, b"ok", "text/plain; charset=utf-8")
            m = JETON_RE.match(self.path.split("?")[0])
            if not m:
                return self.repondre(404, page("Page introuvable", "<p>Cette page n'existe pas.</p>"))
            try:
                self.repondre(*validation.get(m.group(1)))
            except Exception:
                log.exception("page de validation : erreur")
                self.repondre(500, page("Erreur", "<p>Une erreur est survenue, réessayez plus tard.</p>"))

        def do_POST(self):
            m = JETON_RE.match(self.path.split("?")[0])
            longueur = int(self.headers.get("Content-Length") or 0)
            if not m or longueur > 4096:
                return self.repondre(404, page("Page introuvable", "<p>Cette page n'existe pas.</p>"))
            champs = {k: v[0] for k, v in parse_qs(self.rfile.read(longueur).decode("utf-8", "replace")).items()}
            try:
                self.repondre(*validation.post(m.group(1), champs, self.ip()))
            except Exception:
                log.exception("page de validation : erreur")
                self.repondre(500, page("Erreur", "<p>Une erreur est survenue, réessayez plus tard.</p>"))

    return Gestionnaire


def demarrer(validation: Validation, port: int, hote: str = "0.0.0.0") -> ThreadingHTTPServer:
    serveur = ThreadingHTTPServer((hote, port), creer_gestionnaire(validation))
    serveur.daemon_threads = True
    threading.Thread(target=serveur.serve_forever, name="page-validation", daemon=True).start()
    log.info("page de validation en écoute sur le port %d", serveur.server_address[1])
    return serveur
