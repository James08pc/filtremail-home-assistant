"""
Chiffrement des mots de passe dans les sauvegardes FiltreMail, sans dépendance externe.

- Clé dérivée de la phrase secrète par scrypt (N=2^15, r=8, p=1 : coûteux à attaquer par force brute).
- Chiffrement : flux pseudo-aléatoire HMAC-SHA256 en mode compteur (PRF-CTR).
- Authentification : HMAC-SHA256 sur l'ensemble (chiffrer puis authentifier).
  Une mauvaise phrase ou un fichier modifié est détecté avant tout déchiffrement.

Format (JSON) : {"algo": "scrypt+hmac-sha256-ctr", "v": 1, "n", "r", "p", "sel", "nonce", "donnees", "tag"}
(valeurs binaires en base64).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import unicodedata
from base64 import b64decode, b64encode

ALGO = "scrypt+hmac-sha256-ctr"
N, R, P = 2 ** 15, 8, 1
LONGUEUR_MIN = 8


class PhraseIncorrecte(ValueError):
    pass


def _cles(phrase: str, sel: bytes, n: int, r: int, p: int) -> tuple[bytes, bytes]:
    brute = unicodedata.normalize("NFC", phrase).encode("utf-8")
    cle = hashlib.scrypt(brute, salt=sel, n=n, r=r, p=p, maxmem=256 * 1024 * 1024, dklen=64)
    return cle[:32], cle[32:]


def _flux(cle: bytes, nonce: bytes, longueur: int) -> bytes:
    blocs = []
    for compteur in range((longueur + 31) // 32):
        blocs.append(hmac.new(cle, nonce + compteur.to_bytes(8, "big"), hashlib.sha256).digest())
    return b"".join(blocs)[:longueur]


def _tag(cle: bytes, sel: bytes, nonce: bytes, donnees: bytes) -> bytes:
    return hmac.new(cle, b"filtremail-v1" + sel + nonce + donnees, hashlib.sha256).digest()


def chiffrer(clair: bytes, phrase: str) -> dict:
    if len(phrase or "") < LONGUEUR_MIN:
        raise ValueError(f"La phrase secrète doit contenir au moins {LONGUEUR_MIN} caractères.")
    sel, nonce = secrets.token_bytes(16), secrets.token_bytes(16)
    k_chiffre, k_mac = _cles(phrase, sel, N, R, P)
    donnees = bytes(a ^ b for a, b in zip(clair, _flux(k_chiffre, nonce, len(clair))))
    e = lambda b: b64encode(b).decode()
    return {"algo": ALGO, "v": 1, "n": N, "r": R, "p": P, "sel": e(sel), "nonce": e(nonce),
            "donnees": e(donnees), "tag": e(_tag(k_mac, sel, nonce, donnees))}


def dechiffrer(bloc: dict, phrase: str) -> bytes:
    try:
        if bloc.get("algo") != ALGO or bloc.get("v") != 1:
            raise ValueError
        n, r, p = int(bloc["n"]), int(bloc["r"]), int(bloc["p"])
        if not (2 ** 10 <= n <= 2 ** 20 and 1 <= r <= 16 and 1 <= p <= 4):   # pas de paramètres abusifs
            raise ValueError
        sel, nonce = b64decode(bloc["sel"]), b64decode(bloc["nonce"])
        donnees, tag = b64decode(bloc["donnees"]), b64decode(bloc["tag"])
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError("Bloc chiffré illisible ou d'un format inconnu.") from None
    k_chiffre, k_mac = _cles(phrase or "", sel, n, r, p)
    if not hmac.compare_digest(_tag(k_mac, sel, nonce, donnees), tag):
        raise PhraseIncorrecte("Phrase secrète incorrecte (ou fichier modifié).")
    return bytes(a ^ b for a, b in zip(donnees, _flux(k_chiffre, nonce, len(donnees))))
