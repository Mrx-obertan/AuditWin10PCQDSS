# ==========================================
# PCI DSS WINDOWS SECURITY AUDIT REPORT
# Compatible: Windows 10 / Windows Server
# ==========================================

$ErrorActionPreference="SilentlyContinue"

$HostName=$env:COMPUTERNAME
$Date=Get-Date -Format "yyyy-MM-dd_HH-mm"
$Base="$env:USERPROFILE\Desktop\PCI_Audit_$HostName`_$Date"

New-Item -ItemType Directory $Base | Out-Null

$HTML="$Base\PCI_Audit_Report.html"
$PDF="$Base\PCI_Audit_Report.pdf"

function Row($Control,$Status,$Evidence){
@"
<tr>
<td>$Control</td>
<td class='$Status'>$Status</td>
<td>$Evidence</td>
</tr>
"@
}

$Results=@()

# ==================================
# INFORMACION DEL SISTEMA
# ==================================

$OS=(Get-CimInstance Win32_OperatingSystem).Caption
$Version=(Get-CimInstance Win32_OperatingSystem).Version
$IP=(Get-NetIPAddress -AddressFamily IPv4 | Where {$_.IPAddress -notlike "169.*"} | Select -First 1).IPAddress

# ==================================
# FIREWALL
# ==================================

$Firewall=Get-NetFirewallProfile

if($Firewall.Enabled -contains $false){
$Results+=Row "Firewall Enabled" "FAIL" "Firewall deshabilitado"
}else{
$Results+=Row "Firewall Enabled" "PASS" "Firewall activo"
}

# ==================================
# ANTIVIRUS
# ==================================

$AV=Get-MpComputerStatus

if($AV.AntivirusEnabled){
$Results+=Row "Antivirus Protection" "PASS" "Windows Defender activo"
}else{
$Results+=Row "Antivirus Protection" "FAIL" "Antivirus deshabilitado"
}

# ==================================
# BITLOCKER
# ==================================

$BitLocker=Get-BitLockerVolume

if($BitLocker.ProtectionStatus -contains "On"){
$Results+=Row "Disk Encryption (BitLocker)" "PASS" "BitLocker activo"
}else{
$Results+=Row "Disk Encryption (BitLocker)" "FAIL" "Disco sin cifrar"
}

# ==================================
# PASSWORD POLICY
# ==================================

$PassPolicy=net accounts
$Results+=Row "Password Policy" "INFO" ($PassPolicy -join "<br>")

# ==================================
# ACCOUNT LOCKOUT POLICY
# ==================================

$Lockout=(net accounts | Select-String "Lockout")
$Results+=Row "Account Lockout Policy" "INFO" ($Lockout -join "<br>")

# ==================================
# ADMINISTRADORES
# ==================================

$Admins=Get-LocalGroupMember Administrators
$AdminList=$Admins.Name -join "<br>"
$Results+=Row "Local Administrators" "INFO" $AdminList

# ==================================
# USUARIOS PRIVILEGIADOS SOSPECHOSOS
# ==================================

$Suspicious=@()

foreach($user in $Admins){

if($user.Name -notmatch "Administrator|Domain Admins"){
$Suspicious+=$user.Name
}

}

if($Suspicious.Count -gt 0){
$Results+=Row "Suspicious Privileged Accounts" "WARNING" ($Suspicious -join "<br>")
}else{
$Results+=Row "Suspicious Privileged Accounts" "PASS" "No suspicious privileged users"
}

# ==================================
# SERVICIOS ACTIVOS
# ==================================

$Services=Get-Service | Where {$_.Status -eq "Running"} | Select -First 20

$ServList=$Services | ForEach-Object{
"$($_.Name) - $($_.DisplayName)"
}

$Results+=Row "Active Services (Top 20)" "INFO" ($ServList -join "<br>")

# ==================================
# WINDOWS PATCHES INSTALADOS
# ==================================

$Hotfix=Get-HotFix | Sort InstalledOn -Descending | Select -First 10

$PatchList=$Hotfix | ForEach-Object{
"$($_.HotFixID) - Installed: $($_.InstalledOn)"
}

if($PatchList.Count -gt 0){

$Results+=Row "Installed Security Patches (Top 10)" "INFO" ($PatchList -join "<br>")

$LastPatch=$Hotfix[0].InstalledOn
$Results+=Row "Last Patch Installed Date" "INFO" $LastPatch

}else{

$Results+=Row "Installed Security Patches" "WARNING" "No patch information detected"

}

# ==================================
# SERVICIOS VULNERABLES
# ==================================

$BadServices=@("Telnet","RemoteRegistry","SNMP")

$Found=@()

foreach($S in $BadServices){

$Service=Get-Service -Name $S -ErrorAction SilentlyContinue

if($Service -and $Service.Status -eq "Running"){
$Found+="$S RUNNING"
}

}

if($Found.Count -eq 0){
$Results+=Row "Vulnerable Services" "PASS" "No vulnerable services detected"
}else{
$Results+=Row "Vulnerable Services" "FAIL" ($Found -join "<br>")
}

# ==================================
# PUERTOS ABIERTOS
# ==================================

$Ports=Get-NetTCPConnection -State Listen | Select LocalAddress,LocalPort -Unique

$PortList=$Ports | ForEach-Object{
"$($_.LocalAddress):$($_.LocalPort)"
}

$Results+=Row "Open Listening Ports" "INFO" ($PortList -join "<br>")

# ==================================
# PUERTOS CRITICOS
# ==================================

$CriticalPorts=@(3389,445,21,23,25)

$FoundCritical=@()

foreach($p in $Ports){

if($CriticalPorts -contains $p.LocalPort){
$FoundCritical+="$($p.LocalPort) OPEN"
}

}

if($FoundCritical.Count -gt 0){
$Results+=Row "Critical Ports Exposure" "WARNING" ($FoundCritical -join "<br>")
}else{
$Results+=Row "Critical Ports Exposure" "PASS" "No critical ports exposed"
}

# ==================================
# SMBv1
# ==================================

$SMB=Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol

if($SMB.State -eq "Enabled"){
$Results+=Row "SMBv1 Protocol" "FAIL" "SMBv1 habilitado"
}else{
$Results+=Row "SMBv1 Protocol" "PASS" "SMBv1 deshabilitado"
}

# ==================================
# TLS 1.0 / 1.1
# ==================================

$TLSIssues=@()

$TLS10="HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server"
$TLS11="HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server"

$TLS10Value=(Get-ItemProperty -Path $TLS10 -Name Enabled -ErrorAction SilentlyContinue).Enabled
$TLS11Value=(Get-ItemProperty -Path $TLS11 -Name Enabled -ErrorAction SilentlyContinue).Enabled

if($TLS10Value -eq 1){$TLSIssues+="TLS 1.0 ENABLED"}
if($TLS11Value -eq 1){$TLSIssues+="TLS 1.1 ENABLED"}

if($TLSIssues.Count -gt 0){
$Results+=Row "Insecure TLS Versions" "FAIL" ($TLSIssues -join "<br>")
}else{
$Results+=Row "Insecure TLS Versions" "PASS" "TLS 1.0 / 1.1 disabled"
}

# ==================================
# TLS 1.2
# ==================================

$TLS12="HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Server"
$TLS12Value=(Get-ItemProperty -Path $TLS12 -Name Enabled -ErrorAction SilentlyContinue).Enabled

if($TLS12Value -eq 1){
$Results+=Row "Secure TLS Version" "PASS" "TLS 1.2 enabled"
}else{
$Results+=Row "Secure TLS Version" "WARNING" "TLS 1.2 not detected"
}

# ==================================
# RDP
# ==================================

$RDP=(Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server").fDenyTSConnections

if($RDP -eq 0){
$Results+=Row "Remote Desktop" "WARNING" "RDP habilitado"
}else{
$Results+=Row "Remote Desktop" "PASS" "RDP deshabilitado"
}

# ==================================
# RDP SEGURIDAD
# ==================================

$NLA=(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp").UserAuthentication

if($NLA -eq 1){
$Results+=Row "RDP Network Level Authentication" "PASS" "NLA enabled"
}else{
$Results+=Row "RDP Network Level Authentication" "FAIL" "NLA disabled (insecure RDP)"
}

# ==================================
# LOGIN EXITOSOS
# ==================================

$Success=Get-WinEvent -FilterHashtable @{LogName="Security";ID=4624} -MaxEvents 10

$SuccessList=$Success | ForEach-Object{
"$($_.TimeCreated) - Successful login"
}

$Results+=Row "Successful Logins" "INFO" ($SuccessList -join "<br>")

# ==================================
# LOGIN FALLIDOS
# ==================================

$Fail=Get-WinEvent -FilterHashtable @{LogName="Security";ID=4625} -MaxEvents 10

$FailList=$Fail | ForEach-Object{
"$($_.TimeCreated) - Failed login"
}

if($FailList.Count -gt 0){
$Results+=Row "Failed Logins" "WARNING" ($FailList -join "<br>")
}else{
$Results+=Row "Failed Logins" "PASS" "No failed logins detected"
}

# ==================================
# HTML
# ==================================

$Style="<style>body{font-family:Segoe UI;margin:40px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ddd;padding:10px}th{background:#203864;color:white}.PASS{background:#c6efce}.FAIL{background:#ffc7ce}.WARNING{background:#ffe699}.INFO{background:#ddebf7}</style>"

$Page="<html><head>$Style</head><body>
<h1>PCI DSS Windows Security Audit</h1>
<h3>System Information</h3>
<table>
<tr><td>Host</td><td>$HostName</td></tr>
<tr><td>Operating System</td><td>$OS</td></tr>
<tr><td>Version</td><td>$Version</td></tr>
<tr><td>IP Address</td><td>$IP</td></tr>
<tr><td>Audit Date</td><td>$Date</td></tr>
</table>
<br>
<h3>Security Controls</h3>
<table>
<tr><th>Control</th><th>Status</th><th>Evidence</th></tr>
$($Results -join "`n")
</table>
</body></html>"

$Page | Out-File $HTML -Encoding utf8

# EXPORTAR A PDF

$Word=New-Object -ComObject Word.Application
$Word.Visible=$false
$Doc=$Word.Documents.Open($HTML)
$Doc.SaveAs([ref]$PDF,[ref]17)
$Doc.Close()
$Word.Quit()

Write-Host "AUDITORIA COMPLETADA"
Write-Host "Reporte generado:"
Write-Host $PDF