"""Tests de FiltreMail avec un faux serveur IMAP/SMTP (aucune connexion réelle)."""
import email
import re
import tempfile
import unittest
from datetime import datetime, timedelta
from email.message import EmailMessage
from pathlib import Path
from unittest import mock

import filtre_mail as fm

MOI = "moi@mondomaine.fr"


def fabriquer(de, sujet="Bonjour", corps="Salut", entetes=None, mid=None):
    m = EmailMessage()
    m["From"] = de
    m["To"] = MOI
    m["Subject"] = sujet
    m["Message-ID"] = mid or email.utils.make_msgid()
    for k, v in (entetes or {}).items():
        m[k] = v
    m.set_content(corps)
    return m.as_bytes()


class FauxServeur:
    def __init__(self):
        self.dossiers = {"INBOX": [], "Gesendete Objekte": [], "Corbeille": []}
        self.flags = {"Gesendete Objekte": "\\Sent", "Corbeille": "\\Trash"}
        self.prochain = 1
        self.envoyes_smtp = []
        self.idle = True              # le serveur annonce-t-il IDLE ?
        self.lignes_idle = []         # ce que le serveur enverra pendant IDLE
        self.commandes = []
        self.prefixe = ""             # ex. « INBOX. » : le serveur refuse les dossiers hors de ce préfixe
        self.annonce_namespace = False
        self.abonnes = set()

    def ajouter(self, dossier, brut, date=None, lu=False):
        uid = self.prochain
        self.prochain += 1
        self.dossiers[dossier].append({"uid": uid, "brut": brut, "date": date or datetime.now(), "lu": lu})
        return uid

    def sujets(self, dossier):
        return [fm.decoder_entete(email.message_from_bytes(m["brut"])["Subject"])
                for m in self.dossiers[dossier]]


class FauxIMAP:
    def __init__(self, serveur):
        self.s = serveur
        self.capabilities = ("IMAP4REV1",)
        self.courant = None

    @staticmethod
    def _nom(n):
        return n[1:-1] if n.startswith('"') else n

    def login(self, u, p): return "OK", [b"ok"]
    def logout(self): return "BYE", [b""]
    def capability(self):
        return "OK", [b"IMAP4rev1 MOVE UIDPLUS" + (b" IDLE" if self.s.idle else b"")
                      + (b" NAMESPACE" if self.s.annonce_namespace else b"")]

    def namespace(self):
        p = self.s.prefixe
        return "OK", [f'(("{p}" "{p[-1:] or "/"}")) NIL NIL'.encode()]

    # --- ce qu'utilise IDLE
    sock = mock.Mock()
    def _new_tag(self): return b"T1"
    def send(self, data):
        self.s.commandes.append(data)
        self.s.a_acquitter = data
    def shutdown(self): pass

    def readline(self):
        a, self.s.a_acquitter = getattr(self.s, "a_acquitter", None), None
        if a and a.endswith(b"IDLE\r\n"):
            return b"+ idling\r\n"
        if a == b"DONE\r\n":
            return b"T1 OK IDLE terminated\r\n"
        if not self.s.lignes_idle:
            raise TimeoutError()
        return self.s.lignes_idle.pop(0)

    def list(self):
        lignes = []
        for n in self.s.dossiers:
            f = self.s.flags.get(n, "")
            lignes.append(f'(\\HasNoChildren{" " + f if f else ""}) "/" "{n}"'.encode())
        return "OK", lignes

    def create(self, n):
        if self.s.prefixe and not self._nom(n).startswith(self.s.prefixe):
            return "NO", [b"Client tried to access nonexistent namespace."]
        self.s.dossiers.setdefault(self._nom(n), [])
        return "OK", [b""]

    def subscribe(self, n):
        self.s.abonnes.add(self._nom(n))
        return "OK", [b""]

    def unsubscribe(self, n):
        self.s.abonnes.discard(self._nom(n))
        return "OK", [b""]

    def select(self, n, readonly=False):
        n = self._nom(n)
        if n not in self.s.dossiers:
            return "NO", [b"inexistant"]
        self.courant = n
        return "OK", [str(len(self.s.dossiers[n])).encode()]

    def response(self, code): return code, [b"42"]

    def expunge(self): return "OK", []

    def _ens(self, uids):
        return {int(x) for x in uids.split(",")}

    def uid(self, cmd, *args):
        boite = self.s.dossiers[self.courant]
        cmd = cmd.upper()
        if cmd == "SEARCH":
            crit = [a for a in args if a is not None]
            res = [m for m in boite if not m.get("supprime")] if "UNDELETED" in crit else list(boite)
            boite = res
            if crit[0].startswith("UID "):
                debut = int(crit[0][4:].split(":")[0])
                res = [m for m in boite if m["uid"] >= debut] or boite[-1:]
            elif crit[0] == "FROM":
                cible = crit[1].strip('"')
                res = [m for m in boite if cible in (email.message_from_bytes(m["brut"])["From"] or "")]
            elif crit[0] == "BEFORE":
                limite = datetime.strptime(crit[1], "%d-%b-%Y")
                res = [m for m in boite if m["date"] < limite]
            return "OK", [" ".join(str(m["uid"]) for m in res).encode()]
        if cmd == "FETCH":
            voulus = self._ens(args[0])
            data = []
            for m in boite:
                if m["uid"] in voulus:
                    brut = m["brut"]
                    if "HEADER" in args[1]:
                        brut = brut.split(b"\n\n", 1)[0] + b"\n\n"
                    data += [(f"1 (UID {m['uid']} BODY[] {{{len(brut)}}}".encode(), brut), b")"]
            return "OK", data
        if cmd == "MOVE":
            voulus, dest = self._ens(args[0]), self._nom(args[1])
            for m in [m for m in boite if m["uid"] in voulus]:
                boite.remove(m)
                self.s.ajouter(dest, m["brut"], m["date"], m.get("lu", False))
            return "OK", [b""]
        if cmd == "STORE":
            if "Deleted" in args[2]:
                for m in boite:
                    if m["uid"] in self._ens(args[0]):
                        m["supprime"] = args[1].startswith("+")
            if "Seen" in args[2]:
                for m in boite:
                    if m["uid"] in self._ens(args[0]):
                        m["lu"] = args[1].startswith("+")
            return "OK", [b""]
        raise AssertionError(f"commande inattendue {cmd}")


class FauxSMTP:
    def __init__(self, serveur): self.s = serveur
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def login(self, u, p): pass
    def send_message(self, m, from_addr=None, to_addrs=None): self.s.envoyes_smtp.append(m)


class AvecFauxServeur(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.serveur = FauxServeur()
        self.base = fm.Base(Path(self.tmp.name) / "t.db")
        self.cfg = dict(fm.DEFAUTS)
        self.cfg["comptes"] = [{"adresse": MOI, "mot_de_passe": "x"}]
        self.patchs = [
            mock.patch.object(fm.imaplib, "IMAP4_SSL", lambda *a, **k: FauxIMAP(self.serveur)),
            mock.patch.object(fm.smtplib, "SMTP_SSL", lambda *a, **k: FauxSMTP(self.serveur)),
        ]
        for p in self.patchs:
            p.start()

    def tearDown(self):
        for p in self.patchs:
            p.stop()
        self.base.db.close()
        self.tmp.cleanup()

    def cycle(self):
        c = fm.Compte(self.cfg["comptes"][0], self.cfg, self.base, {MOI})
        c.cycle()
        return c


class TestFiltre(AvecFauxServeur):
    def test_scenario_complet(self):
        s = self.serveur
        s.ajouter("INBOX", fabriquer("ancien@pub.com", "Mail déjà là"))
        s.ajouter("Gesendete Objekte", fabriquer(MOI, "Mon envoi").replace(
            f"To: {MOI}".encode(), b"To: Ami <ami@exemple.fr>"))
        self.cycle()  # premier passage : rien ne bouge
        self.assertEqual(s.sujets("INBOX"), ["Mail déjà là"])
        self.assertIn("En attente", s.dossiers)
        self.assertTrue(self.base.est_autorise("ami@exemple.fr"))

        with self.assertLogs("filtre_mail", "INFO") as journal:
            s.ajouter("INBOX", fabriquer("Ami <ami@exemple.fr>", "De l'ami"))
            self.cycle()
        self.assertTrue(any("ACCEPTÉ (vous lui avez déjà écrit" in l for l in journal.output), journal.output)
        s.ajouter("INBOX", fabriquer("Inconnu <inconnu@ailleurs.fr>", "Devis"))
        s.ajouter("INBOX", fabriquer("Promo <promo@shop.com>", "-50%",
                                     entetes={"List-Unsubscribe": "<mailto:u@shop.com>"}))
        s.ajouter("INBOX", fabriquer("Robot <no-reply@site.fr>", "Alerte"))
        self.cycle()
        self.assertEqual(s.sujets("INBOX"), ["Mail déjà là", "De l'ami"])
        self.assertEqual(sorted(s.sujets("En attente")), ["-50%", "Alerte", "Devis"])
        self.assertEqual(len(s.envoyes_smtp), 1, "un seul défi : pas aux robots ni à la pub")
        defi = s.envoyes_smtp[0]
        self.assertEqual(defi["To"], "inconnu@ailleurs.fr")
        mot = self.base.defi("inconnu@ailleurs.fr")[0]
        texte_defi = defi.get_body(('plain',)).get_content()
        self.assertIn(fm.mot_espace(mot), texte_defi)

        # Réponse qui cite seulement le défi (sans « > » façon Outlook) : ne valide pas
        s.ajouter("INBOX", fabriquer("inconnu@ailleurs.fr", "RE: Devis", "Ok ?\n\n" + texte_defi))
        self.cycle()
        self.assertFalse(self.base.est_autorise("inconnu@ailleurs.fr"))
        self.assertEqual(len(s.envoyes_smtp), 1, "pas de nouveau défi avant 3 jours")

        # Bonne réponse : validé, ses mails reviennent
        s.ajouter("INBOX", fabriquer("inconnu@ailleurs.fr", "Re: Devis",
                                     f"{mot.capitalize()} !\n\n> " + texte_defi.replace("\n", "\n> ")))
        self.cycle()
        self.assertTrue(self.base.est_autorise("inconnu@ailleurs.fr"))
        self.assertIn("Devis", s.sujets("INBOX"))
        self.assertIn("RE: Devis", s.sujets("INBOX"))
        self.assertNotIn("Re: Devis", s.sujets("INBOX"), "la réponse « mot seul » ne reste pas dans la boîte")
        self.assertEqual(s.sujets("Corbeille"), ["Re: Devis"])
        self.assertEqual(sorted(s.sujets("En attente")), ["-50%", "Alerte"])

        # Approbation manuelle : on remet « Alerte » dans la boîte de réception
        c = FauxIMAP(s)
        c.select('"En attente"')
        uid = [m["uid"] for m in s.dossiers["En attente"]
               if email.message_from_bytes(m["brut"])["Subject"] == "Alerte"][0]
        c.uid("MOVE", str(uid), "INBOX")
        self.cycle()
        self.assertTrue(self.base.est_autorise("no-reply@site.fr"))
        self.assertIn("Alerte", s.sujets("INBOX"))

        # Expiration : un mail mis en attente il y a 20 jours part à la corbeille
        vieux = fabriquer("vieux@spam.ru", "Vieux")
        s.ajouter("En attente", vieux, datetime.now() - timedelta(days=20))
        self.base.mettre_en_quarantaine(MOI, fm.cle_message(email.message_from_bytes(vieux)),
                                        "vieux@spam.ru", "Vieux")
        self.cycle()
        self.assertEqual(s.sujets("Corbeille"), ["Re: Devis", "Vieux"])
        self.assertEqual(s.sujets("En attente"), ["-50%"])

    def test_dossiers_sous_inbox(self):
        for prefixe, annonce in (("INBOX.", True), ("INBOX/", False)):
            with self.subTest(prefixe=prefixe, namespace=annonce):
                s = self.serveur = FauxServeur()
                s.prefixe, s.annonce_namespace = prefixe, annonce
                c = self.cycle()
                attendu = prefixe + "En attente"
                self.assertEqual(c.quarantaine, attendu)
                self.assertIn(attendu, s.dossiers)
                s.ajouter("INBOX", fabriquer("inconnu@ailleurs.fr", "Devis"))
                self.cycle()
                self.assertEqual(s.sujets(attendu), ["Devis"], "le dossier existant est retrouvé")
                self.base.db.execute("DELETE FROM defis")
                self.base.db.execute("DELETE FROM etat")
                self.base.db.commit()

    def test_employes_dans_le_dossier_en_attente(self):
        s = self.serveur
        self.cycle()
        s.ajouter("INBOX", fabriquer("client@neuf.fr", "Commande"))
        self.cycle()
        self.assertEqual(s.sujets("En attente"), ["Commande"])
        # Un employé l'ouvre (lu) dans « En attente », puis l'expéditeur valide le lien : il revient NON lu
        s.dossiers["En attente"][0]["lu"] = True
        n = fm.autoriser_et_liberer(self.cfg, Path(self.tmp.name) / "t.db", {MOI}, "client@neuf.fr", "lien")
        self.assertEqual(n, 1)
        self.assertEqual(s.sujets("INBOX"), ["Commande"])
        self.assertFalse(s.dossiers["INBOX"][0]["lu"])

        # Un employé y glisse un vieux mail à lui : il n'est jamais supprimé
        s.ajouter("En attente", fabriquer("fournisseur@bois.fr", "Archive 2025"), datetime.now() - timedelta(days=90))
        # Un employé répond à un mail resté en attente : l'expéditeur est approuvé, ses mails reviennent
        s.ajouter("INBOX", fabriquer("archi@cabinet.fr", "Plans"))
        s.ajouter("INBOX", fabriquer("archi@cabinet.fr", "Plans v2"))
        self.cycle()
        self.assertEqual(sorted(s.sujets("En attente")), ["Archive 2025", "Plans", "Plans v2"])
        s.ajouter("Gesendete Objekte", fabriquer(MOI, "Re: Plans").replace(
            f"To: {MOI}".encode(), b"To: archi@cabinet.fr"))
        with self.assertLogs("filtre_mail", "INFO") as journal:
            self.cycle()
        self.assertTrue(any("vous lui avez répondu" in l for l in journal.output), journal.output)
        self.assertEqual(s.sujets("En attente"), ["Archive 2025"])
        self.assertEqual(sorted(s.sujets("INBOX")), ["Commande", "Plans", "Plans v2"])
        self.assertIsNone(self.base.defi("archi@cabinet.fr"))
        self.assertNotIn("Archive 2025", s.sujets("Corbeille"))

    def test_deplacement_par_copie_sans_doublon(self):
        # Foxmail / Thunderbird déplacent parfois en copiant puis en marquant l'original « supprimé »,
        # sans l'effacer tout de suite. L'original ne doit pas revenir en double.
        s = self.serveur
        self.cycle()
        s.ajouter("INBOX", fabriquer("client@neuf.fr", "Devis 1"))
        s.ajouter("INBOX", fabriquer("client@neuf.fr", "Devis 2"))
        self.cycle()
        self.assertEqual(sorted(s.sujets("En attente")), ["Devis 1", "Devis 2"])
        original = s.dossiers["En attente"][0]
        s.ajouter("INBOX", original["brut"])
        original["supprime"] = True
        self.cycle()
        self.assertEqual(sorted(s.sujets("INBOX")), ["Devis 1", "Devis 2"], "chaque mail une seule fois")
        self.assertEqual(s.sujets("En attente"), ["Devis 1"], "l'original marqué supprimé n'a pas bougé")

    def test_expediteur_au_nom_mal_forme(self):
        for entete, attendu in [
                ("=?utf-8?q?Dupont=2C_Jean?= <Jean@Dupont.fr>", "jean@dupont.fr"),
                ("Dupont, Jean <jean@dupont.fr>", "jean@dupont.fr"),
                ("=?UTF-8?B?Vm90cmUgZG9jdW1lbnQgdW5pcXVlIDogRFVFUlA=?= <info@duerp.fr>", "info@duerp.fr"),
                ("Votre document unique", ""), ("<>", ""), ("Nom <x@local>", "")]:
            self.assertEqual(fm.extraire_adresse(entete), attendu, entete)
        brut = fabriquer("x@x.fr", "Sans From").replace(b"From: x@x.fr", b"From: Votre document unique")
        self.assertEqual(fm.adresse_expediteur(email.message_from_bytes(
            brut.replace(b"Subject:", b"Sender: envoi@duerp.fr\nSubject:"))), "envoi@duerp.fr")

    def test_reprise_des_expediteurs_illisibles(self):
        s = self.serveur
        self.cycle()
        brut = fabriquer("=?utf-8?q?Service=2C_DUERP?= <contact@duerp.fr>", "Votre document unique")
        s.ajouter("En attente", brut)
        cle = fm.cle_message(email.message_from_bytes(brut))
        self.base.mettre_en_quarantaine(MOI, cle, "", "Votre document unique")   # lu par une ancienne version
        with self.assertLogs("filtre_mail", "INFO") as journal:
            self.cycle()
        self.assertTrue(any("relu correctement" in l for l in journal.output), journal.output)
        self.assertEqual(self.base.db.execute("SELECT adresse FROM quarantaine WHERE cle=?", (cle,)).fetchone()[0],
                         "contact@duerp.fr")

    def test_anciennes_demandes_de_la_liste_noire(self):
        s = self.serveur
        self.cycle()
        s.ajouter("INBOX", fabriquer("news@pub.fr", "Promo"))
        s.ajouter("INBOX", fabriquer("client@neuf.fr", "Devis"))
        self.cycle()
        self.assertEqual(sorted(s.sujets("En attente")), ["Devis", "Promo"])
        self.base.noircir("@pub.fr", "manuel")     # bloqué après coup (ou par une version précédente)
        self.cycle()
        self.assertEqual(s.sujets("En attente"), ["Devis"])
        self.assertIn("Promo", s.sujets("Corbeille"))
        self.assertFalse(self.base.en_quarantaine_chez(MOI, "news@pub.fr"))

    def test_masquer_le_dossier(self):
        s = self.serveur
        s.abonnes.add("En attente")
        with self.assertLogs("filtre_mail", "INFO") as journal:
            self.cycle()
        self.assertNotIn("En attente", s.abonnes, "masqué par défaut")
        self.assertEqual(sum("masqué" in l for l in journal.output), 1)
        self.cfg["masquer_dossier"] = False
        self.cycle()
        self.assertIn("En attente", s.abonnes)
        self.cfg["simulation"] = True
        self.cfg["masquer_dossier"] = True
        self.cycle()
        self.assertIn("En attente", s.abonnes, "la simulation ne touche à rien")

    def test_usurpation_de_mon_adresse(self):
        s = self.serveur
        self.cycle()
        s.ajouter("INBOX", fabriquer(MOI, "Payez la rançon", entetes={"X-UI-Filterresults": "junk:10;"}))
        s.ajouter("INBOX", fabriquer(MOI, "Note pour moi"))
        self.cycle()
        self.assertEqual(s.sujets("INBOX"), ["Note pour moi"])
        self.assertEqual(s.envoyes_smtp, [])

    def test_usurpation_d_un_expediteur_autorise(self):
        s = self.serveur
        self.cycle()
        self.base.autoriser("@impots.gouv.fr", "config")
        faux = {"Authentication-Results": "mx.ionos.fr; spf=pass smtp.mailfrom=pirate.ru; dmarc=fail"}
        s.ajouter("INBOX", fabriquer("a@impots.gouv.fr", "Remboursement", entetes=faux))
        s.ajouter("INBOX", fabriquer("a@impots.gouv.fr", "Avis", entetes={
            "Authentication-Results": "mx.ionos.fr; spf=pass; dkim=pass; dmarc=pass"}))
        s.ajouter("INBOX", fabriquer("a@impots.gouv.fr", "Sans contrôle"))
        self.cycle()
        self.assertEqual(s.sujets("INBOX"), ["Avis", "Sans contrôle"])
        self.assertEqual(s.sujets("En attente"), ["Remboursement"])
        self.assertEqual(s.envoyes_smtp, [])
        # Remis depuis la page d'administration : il reste dans la boîte aux cycles suivants
        fm.autoriser_et_liberer(self.cfg, Path(self.tmp.name) / "t.db", {MOI}, "a@impots.gouv.fr", "manuel")
        self.cycle()
        self.cycle()
        self.assertIn("Remboursement", s.sujets("INBOX"))
        self.assertEqual(s.sujets("En attente"), [])

    def test_verdict_d_usurpation(self):
        for entetes, attendu in [
                (["mx.fr; spf=fail; dkim=none"], True), (["mx.fr; spf=softfail"], True),
                (["mx.fr; spf=fail; dkim=pass"], False), (["mx.fr; spf=none; dkim=none"], False),
                (["mx.fr; spf=fail; dmarc=pass"], False), ([], False),
                (["mx.fr; spf=fail", "mx.fr; dkim=pass"], False),
                (["mx.fr; spf=fail", "pirate.ru; dkim=pass; dmarc=pass"], True)]:
            m = email.message.Message()
            for e in entetes:
                m["Authentication-Results"] = e
            self.assertEqual(fm.usurpation_constatee(m), attendu, entetes)

    def test_simulation_ne_touche_rien(self):
        s = self.serveur
        s.ajouter("INBOX", fabriquer("inconnu@ailleurs.fr", "Devis"))
        s.ajouter("INBOX", fabriquer("inconnu@ailleurs.fr", "Devis bis"))
        self.cfg["simulation"] = True
        with self.assertLogs("filtre_mail", "INFO") as journal:
            self.cycle()
        self.assertEqual(s.sujets("INBOX"), ["Devis", "Devis bis"])
        self.assertNotIn("En attente", s.dossiers)
        self.assertEqual(sum("(simulation) défi" in l for l in journal.output), 1,
                         "un seul défi par expéditeur, comme en réel")
        self.assertEqual(s.envoyes_smtp, [])


class TestRetraits(AvecFauxServeur):
    def lancer(self, **options):
        import json
        cfg = {"comptes": [{"adresse": MOI, "mot_de_passe": "x", "fournisseur": "ionos"}], **options}
        chemin = Path(self.tmp.name) / "config.json"
        chemin.write_text(json.dumps(cfg), encoding="utf-8")
        try:
            fm.main(["--config", str(chemin), "--donnees", self.tmp.name, "--une-fois"])
        finally:
            for h in list(fm.log.handlers):
                fm.log.removeHandler(h)
                h.close()

    def test_retrait_et_synchronisation(self):
        self.base.db.close()
        self.base = fm.Base(Path(self.tmp.name) / "filtre_mail.db")   # la base qu'utilise main()
        self.base.autoriser("ami@x.fr", "envoyé")
        self.base.autoriser("@vieux.fr", "config")
        self.base.autoriser("@gmail.com", "manuel")
        self.lancer(liste_blanche_domaines=["neuf.fr"],
                    retirer_de_la_liste_blanche=["ami@x.fr", "gmail.com", "neuf.fr"])
        self.assertFalse(self.base.est_autorise("ami@x.fr"))
        self.assertFalse(self.base.est_autorise("a@vieux.fr"), "plus dans la configuration")
        self.assertFalse(self.base.est_autorise("a@gmail.com"), "« gmail.com » = le domaine")
        self.assertTrue(self.base.est_autorise("a@neuf.fr"), "la configuration l'emporte")

        # Retrait appliqué une seule fois : une validation ultérieure n'est pas annulée
        self.base.autoriser("ami@x.fr", "défi")
        self.lancer(liste_blanche_domaines=["neuf.fr"], retirer_de_la_liste_blanche=["ami@x.fr"])
        self.assertTrue(self.base.est_autorise("ami@x.fr"))


class TestPageWeb(AvecFauxServeur):
    def setUp(self):
        super().setUp()
        import validation_web
        self.vw = validation_web
        self.base.db.close()
        self.base = fm.Base(Path(self.tmp.name) / "filtre_mail.db")   # la base de la page web
        self.cfg["url_publique"] = "https://exemple.duckdns.org/filtremail/"
        self.serveur_web = fm.demarrer_page_validation(self.cfg, Path(self.tmp.name), {MOI}, port=0)
        self.racine = f"http://127.0.0.1:{self.serveur_web.server_address[1]}"
        self.patchs_web = [mock.patch.object(validation_web, "nouveau_code", lambda longueur=5: "12345")]
        for p in self.patchs_web:
            p.start()
        # Un inconnu écrit : son mail part en attente et il reçoit un défi avec lien
        self.cycle()
        self.serveur.ajouter("INBOX", fabriquer("Inconnu <inconnu@ailleurs.fr>", "Devis"))
        self.cycle()
        texte = self.serveur.envoyes_smtp[0].get_body(('plain',)).get_content()
        m = re.search(r"https://exemple\.duckdns\.org/filtremail/v/([A-Za-z0-9_-]+)", texte)
        self.assertIsNotNone(m, texte)
        self.assertIn(fm.mot_espace(self.base.defi("inconnu@ailleurs.fr")[0]), texte, "le mot reste en secours")
        self.jeton = m.group(1)

    def tearDown(self):
        self.serveur_web.shutdown()
        self.serveur_web.server_close()
        for p in self.patchs_web:
            p.stop()
        super().tearDown()

    def requete(self, chemin, champs=None):
        import urllib.error
        import urllib.parse
        import urllib.request
        donnees = urllib.parse.urlencode(champs).encode() if champs is not None else None
        try:
            with urllib.request.urlopen(self.racine + chemin, data=donnees, timeout=10) as r:
                return r.status, r.read().decode(), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), dict(e.headers)

    def formulaire(self):
        statut, corps, entetes = self.requete(f"/v/{self.jeton}")
        self.assertEqual(statut, 200)
        self.assertIn("default-src 'none'", entetes["Content-Security-Policy"])
        t = re.search(r'name="t" value="(\d+)"', corps).group(1)
        s = re.search(r'name="s" value="([0-9a-f]+)"', corps).group(1)
        return corps, t, s

    def test_visite_seule_ne_valide_pas(self):
        corps, _, _ = self.formulaire()          # ce que fait un antivirus qui ouvre le lien
        self.requete(f"/v/{self.jeton}")
        self.assertIn(MOI, corps)
        self.assertIn("data:image/png;base64,", corps)
        self.assertFalse(self.base.est_autorise("inconnu@ailleurs.fr"))

    def test_mauvais_code_robot_et_piege(self):
        _, t, s = self.formulaire()
        vieux = str(int(t) - 10)
        _, corps, _ = self.requete(f"/v/{self.jeton}", {"code": "99999", "t": vieux, "s": s})
        self.assertIn("ne correspondent pas", corps)
        _, corps, _ = self.requete(f"/v/{self.jeton}", {"code": "12345", "t": t, "s": s})
        self.assertIn("Merci de recopier", corps, "réponse instantanée = robot")
        statut, _, _ = self.requete(f"/v/{self.jeton}", {"code": "12345", "t": t, "s": s, "site": "x"})
        self.assertEqual(statut, 400)
        self.assertFalse(self.base.est_autorise("inconnu@ailleurs.fr"))

    def test_bonne_reponse(self):
        _, t, s = self.formulaire()
        with mock.patch.object(self.vw, "DELAI_MINIMUM", 0):
            statut, corps, _ = self.requete(f"/v/{self.jeton}", {"code": " 123 45 ", "t": t, "s": s})
        self.assertEqual(statut, 200, corps)
        self.assertIn("Adresse validée", corps)
        self.assertEqual(self.base.pourquoi_autorise("inconnu@ailleurs.fr")[1], "lien")
        self.assertIn("Devis", self.serveur.sujets("INBOX"), "son mail est remis")
        self.assertEqual(self.serveur.sujets("En attente"), [])
        statut, corps, _ = self.requete(f"/v/{self.jeton}")
        self.assertEqual(statut, 404, "lien à usage unique")
        self.assertIn("plus valable", corps)

    def test_liens_inconnus_et_sante(self):
        self.assertEqual(self.requete("/v/inexistant-mais-assez-long")[0], 404)
        self.assertEqual(self.requete("/")[0], 404)
        self.assertEqual(self.requete("/sante")[:2], (200, "ok"))

    def test_image_png_valide(self):
        img = self.vw.image_captcha("40721")
        self.assertTrue(img.startswith(b"\x89PNG\r\n\x1a\n"))
        largeur, hauteur = __import__("struct").unpack(">II", img[16:24])
        idat = img[img.index(b"IDAT") + 4: img.index(b"IEND") - 8]
        self.assertEqual(len(__import__("zlib").decompress(idat)), hauteur * (1 + largeur * 3))


class TestAdmin(AvecFauxServeur):
    def setUp(self):
        super().setUp()
        self.base.db.close()
        self.base = fm.Base(Path(self.tmp.name) / "filtre_mail.db")
        self.base.autoriser("@partenaire.fr", "config")
        self.serveurs = []
        self.racine = self.demarrer({"127.0.0.1"})
        # Deux inconnus du même domaine écrivent : leurs mails partent en attente
        self.cycle()
        self.serveur.ajouter("INBOX", fabriquer("Jean <jean@fournisseur.fr>", "Devis 1"))
        self.serveur.ajouter("INBOX", fabriquer("paul@fournisseur.fr", "Devis 2"))
        self.serveur.ajouter("INBOX", fabriquer("x@gmail.com", "Bonjour"))
        self.cycle()

    def demarrer(self, ips):
        s = fm.demarrer_page_admin(self.cfg, Path(self.tmp.name), {MOI}, port=0, hote="127.0.0.1",
                                   ips_autorisees=ips)
        self.serveurs.append(s)
        return f"http://127.0.0.1:{s.server_address[1]}"

    def tearDown(self):
        for s in self.serveurs:
            s.shutdown()
            s.server_close()
        super().tearDown()

    def requete(self, chemin, valeur=None, entetes=None, racine=None):
        import json
        import urllib.error
        import urllib.request
        h = {"Content-Type": "application/json", "X-FiltreMail": "admin"} if valeur is not None else {}
        h.update(entetes or {})
        req = urllib.request.Request((racine or self.racine) + chemin, headers=h,
                                     data=json.dumps({"valeur": valeur}).encode() if valeur is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                corps, statut, hd = r.read().decode(), r.status, dict(r.headers)
        except urllib.error.HTTPError as e:
            corps, statut, hd = e.read().decode(), e.code, dict(e.headers)
        if hd.get("Content-Type", "").startswith("application/json"):
            corps = json.loads(corps)
        return statut, corps, hd

    def test_page_et_etat(self):
        statut, corps, h = self.requete("/")
        self.assertEqual(statut, 200)
        nonce = re.search(r'<script nonce="([^"]+)"', corps).group(1)
        self.assertIn(f"'nonce-{nonce}'", h["Content-Security-Policy"])
        _, etat, _ = self.requete("/api/etat")
        self.assertIn("@partenaire.fr", [e["valeur"] for e in etat["liste_blanche"]])
        attente = {e["adresse"]: e for e in etat["en_attente"]}
        self.assertEqual(set(attente), {"jean@fournisseur.fr", "paul@fournisseur.fr", "x@gmail.com"})
        self.assertTrue(attente["jean@fournisseur.fr"]["defi_le"])
        self.assertEqual(attente["jean@fournisseur.fr"]["sujet"], "Devis 1")

    def test_autoriser_un_domaine_remet_les_mails(self):
        statut, r, _ = self.requete("/api/autoriser", "Fournisseur.FR")
        self.assertEqual(statut, 200, r)
        self.assertIn("de 2 expéditeur(s) sont remis", r["message"])
        self.assertEqual(sorted(self.serveur.sujets("INBOX")), ["Devis 1", "Devis 2"])
        self.assertEqual(self.serveur.sujets("En attente"), ["Bonjour"])
        self.assertEqual(self.base.pourquoi_autorise("jean@fournisseur.fr"), ("@fournisseur.fr", "manuel"))
        self.assertIsNone(self.base.defi("jean@fournisseur.fr"), "défi en cours annulé")
        _, etat, _ = self.requete("/api/etat")
        self.assertEqual([e["adresse"] for e in etat["en_attente"]], ["x@gmail.com"])

    def test_refus(self):
        self.assertEqual(self.requete("/api/autoriser", "pas une adresse")[0], 400)
        statut, r, _ = self.requete("/api/autoriser", "gmail.com")
        self.assertEqual(statut, 400, "pas de domaine de messagerie grand public")
        self.assertIn("grand public", r["erreur"])
        self.assertEqual(self.requete("/api/autoriser", "x@gmail.com")[0], 200, "l'adresse précise, oui")
        self.assertEqual(self.requete("/api/retirer", "@partenaire.fr")[0], 409, "vient de la configuration")
        self.assertEqual(self.requete("/api/retirer", "x@gmail.com")[0], 200)
        self.assertFalse(self.base.est_autorise("x@gmail.com"))
        self.assertEqual(self.requete("/api/retirer", "x@gmail.com")[0], 404)
        # Sans l'en-tête personnalisé (formulaire d'un autre site) : refusé
        statut, _, _ = self.requete("/api/autoriser", "a@b.fr", {"X-FiltreMail": "autre"})
        self.assertEqual(statut, 400)
        self.assertFalse(self.base.est_autorise("a@b.fr"))

    def test_renvoyer_le_defi(self):
        envoyes = len(self.serveur.envoyes_smtp)
        mot = self.base.defi("jean@fournisseur.fr")[0]
        statut, r, _ = self.requete("/api/renvoyer", "jean@fournisseur.fr")
        self.assertEqual(statut, 200, r)
        self.assertEqual(len(self.serveur.envoyes_smtp), envoyes + 1, "envoyé sans attendre 3 jours")
        m = self.serveur.envoyes_smtp[-1]
        self.assertEqual(m["To"], "jean@fournisseur.fr")
        self.assertIn(fm.mot_espace(mot), m.get_body(("plain",)).get_content(), "même mot qu'avant")
        self.assertEqual(self.base.defi("jean@fournisseur.fr")[2], 2)
        self.assertEqual(self.requete("/api/renvoyer", "inconnu@nulle-part.fr")[0], 409)
        self.requete("/api/autoriser", "jean@fournisseur.fr")
        self.assertEqual(self.requete("/api/renvoyer", "jean@fournisseur.fr")[0], 409)

    def post(self, chemin, corps):
        import json
        import urllib.error
        import urllib.request
        req = urllib.request.Request(self.racine + chemin, data=json.dumps(corps).encode(),
                                     headers={"Content-Type": "application/json", "X-FiltreMail": "admin"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_suppression_groupee(self):
        for v in ("a@x.fr", "b@x.fr", "c@x.fr"):
            self.base.autoriser(v, "envoyé")
        statut, r = self.post("/api/retirer", {"valeurs": ["a@x.fr", "b@x.fr", "@partenaire.fr"], "liste": "blanche"})
        self.assertEqual(statut, 200, r)
        self.assertIn("2 entrées retirées", r["message"])
        self.assertIn("configuration conservée", r["message"])
        self.assertFalse(self.base.est_autorise("a@x.fr"))
        self.assertTrue(self.base.est_autorise("c@x.fr"))
        self.assertTrue(self.base.est_autorise("z@partenaire.fr"), "l'entrée de la configuration reste")

    def test_liste_noire(self):
        self.base.autoriser("pub@promo.fr", "manuel")
        statut, r = self.post("/api/bloquer", {"valeur": "promo.fr"})
        self.assertEqual(statut, 200, r)
        statut, r = self.post("/api/bloquer", {"valeur": "pub@promo.fr"})
        self.assertFalse(self.base.est_autorise("pub@promo.fr"), "bloquer retire de la liste blanche")
        self.assertEqual(self.post("/api/bloquer", {"valeur": "orange.fr"})[0], 400, "domaine grand public")
        _, etat, _ = self.requete("/api/etat")
        self.assertEqual({e["valeur"] for e in etat["liste_noire"]}, {"@promo.fr", "pub@promo.fr"})
        # Un mail d'un domaine bloqué part directement à la corbeille, sans défi ni passage « En attente »
        envoyes = len(self.serveur.envoyes_smtp)
        self.serveur.ajouter("INBOX", fabriquer("x@news.promo.fr", "Soldes"))
        self.cycle()
        self.assertIn("Soldes", self.serveur.sujets("Corbeille"))
        self.assertNotIn("Soldes", self.serveur.sujets("En attente"))
        self.assertNotIn("x@news.promo.fr", [e["adresse"] for e in self.requete("/api/etat")[1]["en_attente"]])
        self.assertEqual(len(self.serveur.envoyes_smtp), envoyes)
        statut, r = self.post("/api/retirer", {"valeurs": ["@promo.fr", "pub@promo.fr"], "liste": "noire"})
        self.assertEqual(statut, 200, r)
        self.assertIsNone(self.base.sur_liste_noire("x@news.promo.fr"))

    def test_export_import(self):
        import json
        self.base.autoriser("ami@exemple.fr", "envoyé")
        self.base.noircir("@spam.fr", "manuel")
        statut, export, h = self.requete("/api/export")
        self.assertEqual(statut, 200)
        self.assertIn("attachment", h["Content-Disposition"])
        self.assertNotIn("mot_de_passe", json.dumps(export), "jamais de mot de passe")
        self.assertEqual(export["configuration"]["comptes"][0]["adresse"], MOI)
        statut, csv_, _ = self.requete("/api/export.csv")
        self.assertIn("blanche;ami@exemple.fr", csv_)
        self.assertIn("noire;@spam.fr", csv_)
        # Réimport dans une base vide
        self.base.db.execute("DELETE FROM liste_blanche")
        self.base.db.execute("DELETE FROM liste_noire")
        self.base.db.commit()
        export["liste_blanche"].append({"valeur": "@gmail.com", "source": "manuel"})   # refusé
        export["liste_blanche"].append("Nouveau@Exemple.fr")                          # simple texte accepté
        statut, r = self.post("/api/import", {"donnees": export})
        self.assertEqual(statut, 200, r)
        self.assertEqual(self.base.pourquoi_autorise("ami@exemple.fr"), ("ami@exemple.fr", "envoyé"))
        self.assertEqual(self.base.pourquoi_autorise("y@partenaire.fr")[1], "import",
                         "une entrée « config » importée devient « import »")
        self.assertTrue(self.base.est_autorise("nouveau@exemple.fr"))
        self.assertFalse(self.base.est_autorise("quelquun@gmail.com"))
        self.assertEqual(self.base.sur_liste_noire("a@spam.fr"), "@spam.fr")
        self.assertIn("1 entrée(s) ignorée(s)", r["message"])
        self.assertIn(MOI, r["message"], "rappelle les boîtes à recréer")
        statut, r = self.post("/api/import", {"donnees": export})
        self.assertIn("0 entrée(s) ajoutée(s) à la liste blanche", r["message"], "réimport sans doublon")
        self.assertEqual(self.post("/api/import", {"donnees": {"autre": 1}})[0], 400)

    def test_sauvegarde_avec_mots_de_passe_chiffres(self):
        import json
        phrase = "ma petite phrase secrète"
        statut, r = self.post("/api/export", {"phrase": "court"})
        self.assertEqual(statut, 400, "phrase trop courte")
        statut, export = self.post("/api/export", {"phrase": phrase})
        self.assertEqual(statut, 200)
        texte = json.dumps(export)
        self.assertIn("mots_de_passe_chiffres", export)
        self.assertNotIn('"x"', texte.replace('"x@gmail.com"', ""), "mot de passe absent en clair")
        self.assertNotIn("mot_de_passe\"", texte)
        # Restauration : la configuration actuelle (vue par l'API Supervisor) n'a qu'une boîte
        appels = []
        options = {"comptes": [{"nom": "Autre", "adresse": "autre@exemple.fr", "mot_de_passe": "y"}]}

        def faux_supervisor(methode, chemin, corps=None):
            appels.append((methode, chemin, corps))
            return {"data": {"options": json.loads(json.dumps(options))}} if methode == "GET" else {}
        with mock.patch.object(fm, "supervisor", faux_supervisor), mock.patch.object(fm.time, "sleep"):
            statut, r = self.post("/api/import", {"donnees": export, "phrase": "mauvaise phrase !"})
            self.assertEqual(statut, 400)
            self.assertIn("incorrecte", r["erreur"])
            self.assertEqual(appels, [], "rien n'est touché avec une mauvaise phrase")
            statut, r = self.post("/api/import", {"donnees": export, "phrase": phrase})
            self.assertEqual(statut, 200, r)
            self.assertIn("1 boîte(s) ajoutée(s)", r["message"])
            import time as t
            t.sleep(0.2)   # fil de redémarrage
        post = [c for c in appels if c[1] == "/addons/self/options"][0][2]["options"]
        ajoutee = post["comptes"][-1]
        self.assertEqual((ajoutee["adresse"], ajoutee["mot_de_passe"]), (MOI, "x"))
        self.assertEqual(post["comptes"][0]["adresse"], "autre@exemple.fr", "boîte existante conservée")
        self.assertIn(("POST", "/addons/self/restart", None), appels)
        # Sans phrase : les listes sont importées, les boîtes non
        with mock.patch.object(fm, "supervisor", faux_supervisor):
            statut, r = self.post("/api/import", {"donnees": export})
        self.assertIn("indiquez la phrase secrète", r["message"])

    def test_supprimer_et_bloquer_jettent_les_mails(self):
        statut, r = self.post("/api/supprimer", {"valeur": "jean@fournisseur.fr"})
        self.assertEqual(statut, 200, r)
        self.assertIn("1 mail(s) mis à la corbeille", r["message"])
        self.assertIn("Devis 1", self.serveur.sujets("Corbeille"))
        self.assertNotIn("Devis 1", self.serveur.sujets("En attente"))
        self.assertIsNone(self.base.defi("jean@fournisseur.fr"), "défi oublié : nouveau défi s'il réécrit")
        self.assertFalse(self.base.est_autorise("jean@fournisseur.fr"), "ni autorisé…")
        self.assertIsNone(self.base.sur_liste_noire("jean@fournisseur.fr"), "… ni bloqué")
        # Bloquer un domaine : ses autres mails en attente partent aussi à la corbeille
        statut, r = self.post("/api/bloquer", {"valeur": "fournisseur.fr"})
        self.assertEqual(statut, 200, r)
        self.assertIn("1 mail(s) en attente mis à la corbeille", r["message"])
        self.assertEqual(self.serveur.sujets("En attente"), ["Bonjour"])
        _, etat, _ = self.requete("/api/etat")
        self.assertEqual([e["adresse"] for e in etat["en_attente"]], ["x@gmail.com"])
        self.assertEqual(self.post("/api/supprimer", {"valeur": "pas-une-adresse"})[0], 400)

    def test_hors_ingress_refuse(self):
        racine = self.demarrer({"172.30.32.2"})
        self.assertEqual(self.requete("/", racine=racine)[0], 403)
        self.assertEqual(self.requete("/api/autoriser", "a@b.fr", racine=racine)[0], 403)
        self.assertFalse(self.base.est_autorise("a@b.fr"))


    def test_application_pc(self):
        import json
        import urllib.error
        import urllib.request
        import admin_web as aw
        s = fm.demarrer_application(self.cfg, Path(self.tmp.name), {MOI}, port=0, hote="127.0.0.1")
        self.serveurs.append(s)
        app = f"http://127.0.0.1:{s.server_address[1]}"

        def appel(chemin, corps=None, cookie=None):
            h = {"Content-Type": "application/json", "X-FiltreMail": "admin"} if corps is not None else {}
            if cookie:
                h["Cookie"] = cookie
            req = urllib.request.Request(app + chemin, headers=h,
                                         data=json.dumps(corps).encode() if corps is not None else None)
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, r.read().decode(), dict(r.headers)
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode(), dict(e.headers)

        # Sans clé : page de connexion, données inaccessibles
        statut, corps, _ = appel("/")
        self.assertEqual(statut, 200)
        self.assertIn("Clé de l'application", corps)
        self.assertEqual(appel("/api/etat")[0], 401)
        self.assertEqual(appel("/api/autoriser", {"valeur": "a@b.fr"})[0], 401)
        self.assertFalse(self.base.est_autorise("a@b.fr"))

        # La clé s'obtient dans le panneau Home Assistant, jamais par l'application
        _, j = self.post("/api/cle", {})
        cle = j["cle"]
        self.assertRegex(cle, r"^[A-Z2-9]{5}(-[A-Z2-9]{5}){3}$")
        self.assertEqual(self.post("/api/cle", {})[1]["cle"], cle, "clé stable")
        self.assertEqual(appel("/api/cle", {}, cookie="x")[0], 401)

        # Mauvaise clé, puis bonne clé (saisie en minuscules, sans tirets)
        self.assertEqual(appel("/connexion", {"cle": "AAAAA-BBBBB-CCCCC-DDDDD"})[0], 403)
        statut, _, h = appel("/connexion", {"cle": cle.lower().replace("-", " ")})
        self.assertEqual(statut, 200)
        self.assertIn("HttpOnly", h["Set-Cookie"])
        cookie = h["Set-Cookie"].split(";")[0]
        statut, corps, _ = appel("/", cookie=cookie)
        self.assertIn("Se déconnecter", corps)
        self.assertNotIn("Afficher la clé", corps, "pas d'onglet clé dans l'application")
        self.assertEqual(appel("/api/cle", {}, cookie=cookie)[0], 404)
        statut, corps, _ = appel("/api/autoriser", {"valeur": "a@b.fr"}, cookie=cookie)
        self.assertEqual(statut, 200, corps)
        self.assertTrue(self.base.est_autorise("a@b.fr"))

        # Nouvelle clé : l'ancien cookie ne vaut plus rien
        self.assertNotEqual(self.post("/api/cle", {"nouvelle": True})[1]["cle"], cle)
        self.assertEqual(appel("/api/etat", cookie=cookie)[0], 401)

        # Trop d'essais : blocage
        for _ in range(aw.ESSAIS_MAX):
            appel("/connexion", {"cle": "faux"})
        self.assertEqual(appel("/connexion", {"cle": cle})[0], 429)

    def test_reseau_local_seulement(self):
        import admin_web as aw
        for ip in ("192.168.1.20", "10.0.0.5", "172.30.32.1", "127.0.0.1", "100.101.102.103", "::ffff:192.168.1.5"):
            self.assertTrue(aw.ip_locale(ip), ip)
        for ip in ("195.101.103.219", "8.8.8.8", "2a01:cb00::1", "pas-une-ip"):
            self.assertFalse(aw.ip_locale(ip), ip)


class TestIdle(AvecFauxServeur):
    def setUp(self):
        super().setUp()
        # Horloge simulée : attendre « delai » secondes sans données fait avancer le temps d'autant
        self.horloge = [1000.0]

        def pretes(imap, delai):
            if self.serveur.lignes_idle:
                return True
            self.horloge[0] += delai
            return False
        self.patchs_idle = [mock.patch.object(fm.Compte, "_donnees_pretes", staticmethod(pretes)),
                            mock.patch.object(fm.time, "monotonic", lambda: self.horloge[0])]
        for p in self.patchs_idle:
            p.start()

    def tearDown(self):
        for p in self.patchs_idle:
            p.stop()
        super().tearDown()

    def test_relance_avant_la_coupure(self):
        c = self.cycle()
        self.serveur.lignes_idle = [b""]              # le serveur coupe (fin de connexion)
        self.horloge[0] += 0                          # coupure « immédiate » ignorée pour l'apprentissage
        with self.assertRaises(fm.IdleCoupe):
            c.attendre_nouveaux(120)
        self.assertEqual(c.duree_idle, 25 * 60)
        # Coupure au bout de 50 s : la durée d'IDLE est ramenée à 30 s
        def coupe_apres_50s(imap, delai):
            if delai >= 50:
                self.horloge[0] += 50
                self.serveur.lignes_idle = [b""]
                return True
            self.horloge[0] += delai
            return False
        with mock.patch.object(fm.Compte, "_donnees_pretes", staticmethod(coupe_apres_50s)):
            with self.assertRaises(fm.IdleCoupe):
                c.attendre_nouveaux(120)
        self.assertEqual(c.duree_idle, 30)
        # Ensuite : relance DONE / IDLE toutes les 30 s, sans coupure, jusqu'au délai
        self.serveur.commandes.clear()
        with mock.patch.object(fm.Compte, "_donnees_pretes", staticmethod(coupe_apres_50s)):
            self.assertFalse(c.attendre_nouveaux(120))
        self.assertEqual(self.serveur.commandes.count(b"DONE\r\n"), 3)
        self.assertEqual(self.serveur.commandes.count(b"T1 IDLE\r\n"), 4)

    def test_nouveau_mail_signale(self):
        c = self.cycle()   # premier passage : mémorise le dernier mail traité
        self.serveur.lignes_idle = [b"* 3 EXISTS\r\n"]
        self.assertTrue(c.attendre_nouveaux(60))
        self.assertIn(b"T1 IDLE\r\n", self.serveur.commandes)

    def test_delai_ecoule(self):
        c = self.cycle()
        self.assertFalse(c.attendre_nouveaux(60))
        self.assertIn(b"T1 IDLE\r\n", self.serveur.commandes)

    def test_mail_arrive_avant_idle(self):
        c = self.cycle()
        self.serveur.ajouter("INBOX", fabriquer("x@y.fr"))
        self.assertTrue(c.attendre_nouveaux(60))
        self.assertEqual(self.serveur.commandes, [], "pas besoin d'IDLE : le mail est déjà là")

    def test_connexion_coupee(self):
        c = self.cycle()
        self.serveur.lignes_idle = [b"* BYE au revoir\r\n"]
        with self.assertRaises(ConnectionError):
            c.attendre_nouveaux(60)

    def test_serveur_sans_idle(self):
        c = self.cycle()
        self.serveur.idle = False
        with mock.patch.object(fm.time, "sleep") as dodo:
            self.assertFalse(c.attendre_nouveaux(60))
        dodo.assert_called_once_with(60.0)

    def test_boucle_d_une_boite(self):
        self.serveur.ajouter("INBOX", fabriquer("ancien@pub.com", "Déjà là"))
        fm.boucle_compte(self.cfg["comptes"][0], self.cfg, Path(self.tmp.name) / "t.db", {MOI}, True)
        self.assertEqual(self.base.lire(MOI, "inbox_dernier_uid"), "1")
        self.assertIn("En attente", self.serveur.dossiers)


class TestOutils(unittest.TestCase):
    def test_modele_ne_contient_aucun_mot(self):
        texte = fm.normaliser(fm.MODELE_DEFI.format(adresse_compte=MOI, mot_espace="X Y", jours=14) +
                              fm.MODELE_DEFI_LIEN.format(adresse_compte=MOI, mot_espace="X Y", jours=14,
                                                         lien="https://a.duckdns.org/filtremail/v/" + "0f" * 16))
        for mot in fm.MOTS:
            self.assertIsNone(re.search(rf"\b{mot}\b", texte), mot)

    def test_coffre(self):
        import coffre
        bloc = coffre.chiffrer("mot de passe é#%".encode(), "phrase secrète")
        self.assertEqual(coffre.dechiffrer(bloc, "phrase secrète").decode(), "mot de passe é#%")
        self.assertNotEqual(coffre.chiffrer(b"a", "phrase secrete")["sel"],
                            coffre.chiffrer(b"a", "phrase secrete")["sel"], "sel aléatoire")
        with self.assertRaises(coffre.PhraseIncorrecte):
            coffre.dechiffrer(bloc, "Phrase secrète")
        modifie = dict(bloc, donnees=bloc["donnees"][:-4] + "AAA=")
        with self.assertRaises(coffre.PhraseIncorrecte):
            coffre.dechiffrer(modifie, "phrase secrète")
        with self.assertRaises(ValueError):
            coffre.dechiffrer(dict(bloc, n=2 ** 30), "phrase secrète")
        with self.assertRaises(ValueError):
            coffre.chiffrer(b"a", "court")

    def test_fournisseurs(self):
        def compte(**k):
            c = {"adresse": "x@exemple.fr", "mot_de_passe": "p", **k}
            return c, fm.appliquer_fournisseur(c)
        c, err = compte(adresse="Jean@Orange.fr")                      # deviné d'après l'adresse
        self.assertIsNone(err)
        self.assertEqual((c["imap_serveur"], c["smtp_serveur"], c["smtp_port"]),
                         ("imap.orange.fr", "smtp.orange.fr", 465))
        c, err = compte(fournisseur="ionos")                            # domaine d'entreprise
        self.assertEqual((err, c["imap_serveur"]), (None, "imap.ionos.fr"))
        c, err = compte(adresse="a@icloud.com", fournisseur="auto")
        self.assertEqual((c["smtp_serveur"], c["smtp_port"]), ("smtp.mail.me.com", 587))
        c, err = compte(fournisseur="gmail", imap_serveur="imap.perso.fr")  # saisie manuelle prioritaire
        self.assertEqual((c["imap_serveur"], c["smtp_serveur"]), ("imap.perso.fr", "smtp.gmail.com"))
        c, err = compte(imap_serveur="imap.x.fr", smtp_serveur="smtp.x.fr", fournisseur="autre")
        self.assertEqual((err, c["imap_port"], c["smtp_port"]), (None, 993, 465))
        self.assertIn("fournisseur inconnu", compte()[1])
        self.assertIn("Bridge", compte(adresse="a@proton.me")[1])
        self.assertIn("mot de passe d'application", fm.conseil_connexion({"fournisseur": "gmail"}))

    def test_compte_incomplet_ignore(self):
        import json
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.json"
            p.write_text(json.dumps({"comptes": [
                {"nom": "Bon", "adresse": "a@free.fr", "mot_de_passe": "x", "imap_port": 0, "smtp_serveur": ""},
                {"nom": "Inconnu", "adresse": "b@societe.fr", "mot_de_passe": "x"}]}), encoding="utf-8")
            cfg = fm.charger_config(p)
            self.assertEqual([c["nom"] for c in cfg["comptes"]], ["Bon"])
            self.assertEqual(cfg["comptes"][0]["smtp_serveur"], "smtp.free.fr", "champ vide = préréglage")
            self.assertIn("Inconnu", cfg["_avertissements"][0])

    def test_version_html(self):
        lien = "https://a.duckdns.org/filtremail/v/" + "0f" * 16
        for l in (lien, None):
            page = fm.html_defi(MOI + '<"x>', fm.mot_espace("lavande"), 14, l)
            self.assertIn("L A V A N D E", page)
            self.assertNotIn('<"x>', page, "valeurs échappées")
            texte = fm.normaliser(re.sub(r"<[^>]+>", " ", page))   # ce que lit le filtre si on cite le HTML
            for mot in fm.MOTS:
                self.assertIsNone(re.search(rf"\b{mot}\b", texte), mot)
            self.assertEqual(l is not None, lien in page)

    def test_mot_avec_accents_et_majuscules(self):
        m = email.message_from_bytes(fabriquer("a@b.fr", "Re: x", "Voici : ZÈBRE"))
        self.assertTrue(fm.contient_mot(m, "zebre"))
        m = email.message_from_bytes(fabriquer("a@b.fr", "Re: x", "> zebre\nmerci"))
        self.assertFalse(fm.contient_mot(m, "zebre"))

    def test_reponse_sans_contenu(self):
        def rep(corps):
            return fm.reponse_sans_contenu(email.message_from_bytes(fabriquer("a@b.fr", "Re: x", corps)), "lavande")
        defi = fm.MODELE_DEFI.format(adresse_compte=MOI, mot_espace="L A V A N D E", jours=14)
        # Gmail (en-tête de citation coupé sur deux lignes)
        self.assertTrue(rep("lavande\n\nLe lun. 1 déc. 2026 à 12:06, Direction <\n"
                            "direction@x.fr> a écrit :\n\n> " + defi.replace("\n", "\n> ")))
        # Outlook (citation sans « > », avec signature)
        self.assertTrue(rep("Lavande\n\nCordialement\nJean Dupont\n\n________________________________\n"
                            "De : Direction <direction@x.fr>\nEnvoyé : lundi\n\n" + defi))
        self.assertTrue(rep("Bonjour, voici le mot : LAVANDE. Merci !\n\nEnvoyé de mon iPhone"))
        # Vrais messages : on garde
        self.assertFalse(rep("Bonjour, lavande. Je vous envoie le devis pour le chantier de Sedan, rappelez-moi."))
        self.assertFalse(rep("lavande\nDe plus, pouvez-vous me rappeler demain pour le devis ?"))
        self.assertFalse(rep("lavande\nLe chantier de 2026 commence lundi, rappelez-moi vite svp"))

    def test_utf7(self):
        for nom in ["Éléments envoyés", "En attente", "A&B", "Corbeille"]:
            self.assertEqual(fm.imap_utf7_decoder(fm.imap_utf7_encoder(nom)), nom)
        self.assertEqual(fm.imap_utf7_encoder("Éléments"), "&AMk-l&AOk-ments")

    def test_domaines(self):
        with tempfile.TemporaryDirectory() as d:
            b = fm.Base(Path(d) / "x.db")
            b.autoriser("@mabanque.fr", "test")
            self.assertTrue(b.est_autorise("info@alertes.mabanque.fr"))
            self.assertFalse(b.est_autorise("x@pasmabanque.fr"))
            b.db.close()

    def test_raisons(self):
        m = email.message_from_bytes(fabriquer("x@y.fr", entetes={
            "Authentication-Results": "mx.ionos.fr; spf=fail; dkim=none"}))
        self.assertIn("authentifié", fm.raison_sans_defi(m, "x@y.fr"))
        m = email.message_from_bytes(fabriquer("x@y.fr", entetes={
            "Authentication-Results": "mx.ionos.fr; spf=pass"}))
        self.assertIsNone(fm.raison_sans_defi(m, "x@y.fr"))


if __name__ == "__main__":
    unittest.main()
