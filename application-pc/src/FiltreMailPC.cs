// FiltreMail pour PC : ouvre la page d'administration de FiltreMail (Home Assistant) dans sa propre
// fenêtre (Microsoft Edge en mode application), sans passer par le navigateur ni par Home Assistant.
// Compilé avec le csc .NET 4 de Windows (C# 5) : voir build.ps1.
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

static class Programme
{
    const string Titre = "FiltreMail";
    const string AdresseParDefaut = "http://192.168.1.249:8101";

    static string DossierConfig
    {
        get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FiltreMail"); }
    }
    static string FichierConfig { get { return Path.Combine(DossierConfig, "config.txt"); } }

    [STAThread]
    static void Main(string[] args)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        ServicePointManager.Expect100Continue = false;

        bool parametres = (Control.ModifierKeys & Keys.Shift) == Keys.Shift;
        foreach (string a in args)
            if (a.Equals("/parametres", StringComparison.OrdinalIgnoreCase)) parametres = true;

        string adresse, cle;
        bool lu = LireConfig(out adresse, out cle);
        string erreur = null;
        while (true)
        {
            if (!lu || parametres || erreur != null)
            {
                if (!DemanderParametres(ref adresse, ref cle, erreur)) return;
                EcrireConfig(adresse, cle);
                lu = true; parametres = false;
            }
            erreur = Verifier(adresse, cle);
            if (erreur == null) break;
        }
        if (!OuvrirFenetre(adresse, cle))
            MessageBox.Show("Microsoft Edge est introuvable sur ce PC : il sert à afficher la fenêtre de FiltreMail.",
                Titre, MessageBoxButtons.OK, MessageBoxIcon.Error);
    }

    // ---------- configuration (la clé est chiffrée pour l'utilisateur Windows, avec DPAPI)
    static bool LireConfig(out string adresse, out string cle)
    {
        adresse = AdresseParDefaut; cle = "";
        try
        {
            string[] l = File.ReadAllLines(FichierConfig);
            if (l.Length < 2) return false;
            adresse = l[0].Trim();
            byte[] b = ProtectedData.Unprotect(Convert.FromBase64String(l[1].Trim()), null, DataProtectionScope.CurrentUser);
            cle = Encoding.UTF8.GetString(b);
            return adresse.Length > 0 && cle.Length > 0;
        }
        catch { return false; }
    }

    static void EcrireConfig(string adresse, string cle)
    {
        Directory.CreateDirectory(DossierConfig);
        byte[] b = ProtectedData.Protect(Encoding.UTF8.GetBytes(cle), null, DataProtectionScope.CurrentUser);
        File.WriteAllLines(FichierConfig, new[] { adresse, Convert.ToBase64String(b) });
    }

    static string Normaliser(string adresse)
    {
        adresse = (adresse ?? "").Trim().TrimEnd('/');
        if (adresse.Length == 0) return AdresseParDefaut;
        if (!adresse.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !adresse.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            adresse = "http://" + adresse;
        Uri u;
        if (Uri.TryCreate(adresse, UriKind.Absolute, out u) && u.IsDefaultPort && u.AbsolutePath == "/" && adresse.Split(':').Length == 2)
            adresse += ":8101";   // « 192.168.1.249 » suffit
        return adresse;
    }

    // ---------- vérification : FiltreMail répond-il, et la clé est-elle la bonne ?
    static string Verifier(string adresse, string cle)
    {
        try
        {
            var req = (HttpWebRequest)WebRequest.Create(adresse + "/connexion");
            req.Method = "POST";
            req.Timeout = 8000;
            req.ContentType = "application/json";
            req.Headers.Add("X-FiltreMail", "admin");
            string json = "{\"cle\":\"" + cle.Replace("\\", "").Replace("\"", "") + "\"}";
            byte[] corps = Encoding.UTF8.GetBytes(json);
            req.ContentLength = corps.Length;
            using (Stream s = req.GetRequestStream()) s.Write(corps, 0, corps.Length);
            using (var r = (HttpWebResponse)req.GetResponse()) { }
            return null;
        }
        catch (WebException e)
        {
            var r = e.Response as HttpWebResponse;
            if (r == null)
                return "FiltreMail ne répond pas à l'adresse " + adresse + ".\n\nCe PC doit être sur le réseau local "
                     + "(ou connecté par Tailscale), et l'app FiltreMail démarrée dans Home Assistant.";
            int code = (int)r.StatusCode;
            if (code == 403) return "Clé incorrecte. Recopiez-la depuis Home Assistant : panneau FiltreMail, onglet « Application PC ».";
            if (code == 429) return "Trop d'essais avec une mauvaise clé : réessayez dans 15 minutes.";
            if (code == 404) return "Cette adresse ne correspond pas à FiltreMail (vérifiez le port : 8101).";
            return "Réponse inattendue de FiltreMail (" + code + ").";
        }
        catch (Exception e)
        {
            return "Adresse invalide : " + e.Message;
        }
    }

    // ---------- fenêtre de réglages
    static bool DemanderParametres(ref string adresse, ref string cle, string erreur)
    {
        var f = new Form
        {
            Text = Titre + " - paramètres",
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false, MinimizeBox = false,
            StartPosition = FormStartPosition.CenterScreen,
            AutoScaleMode = AutoScaleMode.Dpi, AutoScaleDimensions = new SizeF(96F, 96F),
            ClientSize = new Size(470, erreur == null ? 250 : 320),
            Font = new Font("Segoe UI", 9.5F),
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath)
        };
        int y = 16;
        var intro = new Label
        {
            Text = "La clé s'affiche dans Home Assistant : panneau FiltreMail, onglet « Application PC ».",
            Location = new Point(16, y), Size = new Size(438, 40)
        };
        f.Controls.Add(intro); y += 46;
        if (erreur != null)
        {
            var err = new Label { Text = erreur, ForeColor = Color.Firebrick, Location = new Point(16, y), Size = new Size(438, 64) };
            f.Controls.Add(err); y += 70;
        }
        f.Controls.Add(new Label { Text = "Adresse de FiltreMail", Location = new Point(16, y), AutoSize = true }); y += 22;
        var tAdresse = new TextBox { Text = adresse, Location = new Point(16, y), Width = 438 }; f.Controls.Add(tAdresse); y += 36;
        f.Controls.Add(new Label { Text = "Clé de l'application", Location = new Point(16, y), AutoSize = true }); y += 22;
        var tCle = new TextBox { Text = cle, Location = new Point(16, y), Width = 438, UseSystemPasswordChar = true }; f.Controls.Add(tCle); y += 44;
        var ok = new Button { Text = "Se connecter", DialogResult = DialogResult.OK, Location = new Point(248, y), Size = new Size(110, 30) };
        var annuler = new Button { Text = "Annuler", DialogResult = DialogResult.Cancel, Location = new Point(366, y), Size = new Size(88, 30) };
        f.Controls.Add(ok); f.Controls.Add(annuler);
        f.AcceptButton = ok; f.CancelButton = annuler;
        f.Shown += delegate { if (tCle.Text.Length == 0) tCle.Focus(); };
        if (f.ShowDialog() != DialogResult.OK) return false;
        adresse = Normaliser(tAdresse.Text);
        cle = tCle.Text.Trim();
        return true;
    }

    // ---------- ouverture de la fenêtre (Edge en mode application, profil séparé)
    static string TrouverEdge()
    {
        string[] candidats =
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Microsoft\Edge\Application\msedge.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Microsoft\Edge\Application\msedge.exe"),
        };
        foreach (string c in candidats) if (File.Exists(c)) return c;
        foreach (RegistryKey racine in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            using (RegistryKey k = racine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe"))
            {
                string v = k == null ? null : k.GetValue("") as string;
                if (!string.IsNullOrEmpty(v) && File.Exists(v)) return v;
            }
        }
        return null;
    }

    static bool OuvrirFenetre(string adresse, string cle)
    {
        string edge = TrouverEdge();
        if (edge == null) return false;
        string profil = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"FiltreMail\Fenetre");
        // La clé passe après « # » : la page la lit, elle n'est jamais envoyée dans l'adresse demandée au serveur.
        string url = adresse + "/connexion#cle=" + Uri.EscapeDataString(cle);
        var psi = new ProcessStartInfo(edge,
            "--app=\"" + url + "\" --user-data-dir=\"" + profil + "\" --window-size=1180,860 " +
            "--no-first-run --no-default-browser-check --disable-sync");
        psi.UseShellExecute = false;
        Process.Start(psi);
        return true;
    }
}
