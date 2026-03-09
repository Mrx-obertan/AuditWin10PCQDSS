# =========================================
# PCI DSS WINDOWS AUDIT REPORT
# =========================================

$Equipo = $env:COMPUTERNAME
$Fecha = Get-Date -Format "yyyy-MM-dd_HH-mm"

$BasePath = "$env:USERPROFILE\Desktop\PCI_AUDIT_$Equipo`_$Fecha"
New-Item -ItemType Directory -Path $BasePath -Force | Out-Null

$HtmlFile = "$BasePath\Reporte_PCI_Auditoria.html"
$PdfFile = "$BasePath\Reporte_PCI_Auditoria.pdf"

# =========================================
# FIREWALL
# =========================================

$Firewall = Get-NetFirewallProfile | Select Name, Enabled

# =========================================
# PUERTOS ABIERTOS
# =========================================

$Puertos = Get-NetTCPConnection -State Listen | Select LocalAddress,LocalPort

# =========================================
# SERVICIOS
# =========================================

$Servicios = Get-Service | Where {$_.Status -eq "Running"} | Select Name,DisplayName

# =========================================
# USUARIOS LOCALES
# =========================================

$Usuarios = Get-LocalUser | Select Name,Enabled

# =========================================
# ADMINISTRADORES
# =========================================

$AdminGroupSID = "S-1-5-32-544"
$AdminGroup = Get-LocalGroup | Where-Object {$_.SID -eq $AdminGroupSID}

if ($AdminGroup) {
    $Admins = Get-LocalGroupMember -Group $AdminGroup.Name | Select Name,ObjectClass
} else {
    $Admins = "No se pudo identificar el grupo de administradores"
}

# =========================================
# POLITICA DE CONTRASEÑAS
# =========================================

$PasswordPolicy = net accounts

# =========================================
# EVENTOS DE SEGURIDAD
# =========================================

$Eventos = Get-EventLog -LogName Security -Newest 20 | Select TimeGenerated,EventID,Message

# =========================================
# PARCHES INSTALADOS
# =========================================

$Updates = Get-HotFix | Select HotFixID,InstalledOn

# =========================================
# ANTIVIRUS
# =========================================

$Antivirus = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | Select displayName

# =========================================
# HTML REPORT
# =========================================

$style = @"
<style>
body { font-family: Arial; background:#f4f6f7; margin:40px }
h1 { color:#1a5276 }
h2 { background:#1a5276;color:white;padding:5px }
table { border-collapse: collapse; width:100% }
th,td { border:1px solid #ccc;padding:6px;text-align:left }
th { background:#2e86c1;color:white }
</style>
"@

$html = @"
<html>
<head>
$style
</head>

<body>

<h1>PCI DSS Security Audit</h1>

<b>Equipo:</b> $Equipo <br>
<b>Fecha:</b> $Fecha <br><br>

<h2>Firewall y red</h2>
$( $Firewall | ConvertTo-Html -Fragment )

<h3>Puertos abiertos</h3>
$( $Puertos | ConvertTo-Html -Fragment )

<h2>Configuración segura</h2>

<h3>Servicios activos</h3>
$( $Servicios | ConvertTo-Html -Fragment )

<h2>Control de acceso</h2>

<h3>Usuarios locales</h3>
$( $Usuarios | ConvertTo-Html -Fragment )

<h3>Administradores</h3>
$( $Admins | ConvertTo-Html -Fragment )

<h3>Políticas de contraseña</h3>
<pre>$PasswordPolicy</pre>

<h2>Logging y monitoreo</h2>

<h3>Eventos recientes</h3>
$( $Eventos | ConvertTo-Html -Fragment )

<h2>Vulnerabilidades</h2>

<h3>Parches instalados</h3>
$( $Updates | ConvertTo-Html -Fragment )

<h3>Antivirus</h3>
$( $Antivirus | ConvertTo-Html -Fragment )

</body>
</html>
"@

$html | Out-File $HtmlFile -Encoding utf8

# =========================================
# CONVERTIR HTML A PDF
# =========================================

$Edge = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

Start-Process $Edge -ArgumentList "--headless --disable-gpu --print-to-pdf=$PdfFile $HtmlFile" -Wait

Write-Host ""
Write-Host "Reporte generado en:"
Write-Host $PdfFile
