# Compile FiltreMail.exe (application FiltreMail pour PC) avec le compilateur C# fourni par Windows (.NET Framework 4)
$ErrorActionPreference = "Stop"
$src  = $PSScriptRoot
$out  = Split-Path $src
$net  = "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319"
$wpf  = "$net\WPF"

# --- Icône (enveloppe blanche + coche verte sur fond bleu FiltreMail), ICO contenant un PNG 256x256
Add-Type -AssemblyName System.Drawing
$ico = Join-Path $src "app.ico"
$bmp = New-Object System.Drawing.Bitmap 256, 256
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = "AntiAlias"
$path = New-Object System.Drawing.Drawing2D.GraphicsPath
$r = 48; $path.AddArc(8,8,$r,$r,180,90); $path.AddArc(248-$r,8,$r,$r,270,90); $path.AddArc(248-$r,248-$r,$r,$r,0,90); $path.AddArc(8,248-$r,$r,$r,90,90); $path.CloseFigure()
$g.FillPath((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(29,78,137))), $path)
$white = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)
$g.FillRectangle($white, 40, 70, 176, 120)
$pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(29,78,137)), 10
$g.DrawLines($pen, [System.Drawing.Point[]]@((New-Object System.Drawing.Point 44,74), (New-Object System.Drawing.Point 128,140), (New-Object System.Drawing.Point 212,74)))
$g.FillEllipse((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(16,160,60))), 150, 140, 96, 96)
$pen2 = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), 14
$pen2.StartCap = "Round"; $pen2.EndCap = "Round"; $pen2.LineJoin = "Round"
$g.DrawLines($pen2, [System.Drawing.Point[]]@((New-Object System.Drawing.Point 174,190), (New-Object System.Drawing.Point 192,208), (New-Object System.Drawing.Point 224,170)))
$g.Dispose()
$ms = New-Object System.IO.MemoryStream
$bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
$png = $ms.ToArray()
$fs = [System.IO.File]::Create($ico); $bw = New-Object System.IO.BinaryWriter $fs
$bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt16]1)
$bw.Write([byte]0); $bw.Write([byte]0); $bw.Write([byte]0); $bw.Write([byte]0)
$bw.Write([UInt16]1); $bw.Write([UInt16]32); $bw.Write([UInt32]$png.Length); $bw.Write([UInt32]22)
$bw.Write($png); $bw.Close()

# --- Manifeste (affichage net sur écran haute résolution)
$manifest = Join-Path $src "app.manifest"
@'
<?xml version="1.0" encoding="utf-8"?>
<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1">
  <assemblyIdentity version="1.0.0.0" name="FiltreMail"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">
    <security><requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">
      <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
    </requestedPrivileges></security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings><dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware></windowsSettings>
  </application>
</assembly>
'@ | Set-Content $manifest -Encoding UTF8

& "$net\csc.exe" /nologo /target:winexe /optimize+ /codepage:65001 `
    "/out:$out\FiltreMail.exe" "/win32icon:$ico" "/win32manifest:$manifest" `
    /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Security.dll `
    "$src\FiltreMailPC.cs"
if ($LASTEXITCODE -ne 0) { throw "Échec de la compilation" }

# --- Raccourcis : bureau + menu Démarrer (« FiltreMail » et « FiltreMail - paramètres »)
$sh = New-Object -ComObject WScript.Shell
$demarrer = Join-Path ([Environment]::GetFolderPath("Programs")) "FiltreMail"
New-Item -ItemType Directory -Force $demarrer | Out-Null
foreach ($cible in @(
    @{ Lnk = (Join-Path ([Environment]::GetFolderPath("Desktop")) "FiltreMail.lnk"); Args = "" },
    @{ Lnk = (Join-Path $demarrer "FiltreMail.lnk"); Args = "" },
    @{ Lnk = (Join-Path $demarrer "FiltreMail - paramètres.lnk"); Args = "/parametres" })) {
    $l = $sh.CreateShortcut($cible.Lnk)
    $l.TargetPath = "$out\FiltreMail.exe"; $l.Arguments = $cible.Args
    $l.WorkingDirectory = $out; $l.IconLocation = "$out\FiltreMail.exe,0"
    $l.Description = "Gérer FiltreMail (listes blanche et noire, mails en attente)"
    $l.Save()
}
"OK : $out\FiltreMail.exe"
