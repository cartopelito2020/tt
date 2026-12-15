#Requires -RunAsAdministrator
<#
  Revision de indicios de explotacion NemesIIS (CVE-2026-142748) en un servidor IIS.
  SOLO LECTURA: no modifica nada en el servidor. Ejecutar como administrador en cada IIS.

  Uso:
    .\Revisar-NemesIIS.ps1
    .\Revisar-NemesIIS.ps1 -Desde 2026-12-08 -LogsIIS 'D:\Logs\IIS' -MinLargo 200

  Resultados: consola + CSV en C:\Temp\NemesIIS-<SERVIDOR>
#>
param(
    [datetime]$Desde    = '2026-12-08',
    [string]  $LogsIIS  = 'C:\inetpub\logs\LogFiles',
    [int]     $MinLargo = 200,   # largo minimo de cs-uri-stem a reportar (el exploit usa rutas muy largas)
    [string]  $Salida   = "C:\Temp\NemesIIS-$env:COMPUTERNAME"
)

$ErrorActionPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Path $Salida -Force | Out-Null
$resumen = [ordered]@{}

function Seccion($t) { Write-Host "`n=== $t ===" -ForegroundColor Cyan }
function Guardar($datos, $nombre) {
    $n = @($datos | Where-Object { $_ }).Count
    $script:resumen[$nombre] = $n
    if ($n -gt 0) {
        $datos | Export-Csv "$Salida\$nombre.csv" -NoTypeInformation -Encoding UTF8
        Write-Host "$n hallazgo(s) -> $Salida\$nombre.csv" -ForegroundColor Yellow
    } else {
        Write-Host 'Sin hallazgos' -ForegroundColor Green
    }
}
function Datos-Evento($ev) {
    $h = @{}
    ([xml]$ev.ToXml()).Event.EventData.Data | ForEach-Object { $h[$_.Name] = $_.'#text' }
    $h
}

Import-Module WebAdministration

# ---------------------------------------------------------------- 0. Contexto
Seccion "Parches instalados desde $($Desde.ToString('yyyy-MM-dd')) (define la ventana de exposicion)"
Get-HotFix | Where-Object { $_.InstalledOn -ge $Desde } | Sort-Object InstalledOn |
    Format-Table HotFixID, Description, InstalledOn -AutoSize
Write-Host "Ultimo arranque: $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime)"

Seccion 'ASP.NET clasico instalado y pools'
Get-WindowsFeature Web-Asp-Net45, Web-Asp-Net, NET-Framework-45-ASPNET |
    Format-Table Name, InstallState -AutoSize
Get-ChildItem IIS:\AppPools |
    Select-Object Name, managedRuntimeVersion, @{n='Identidad';e={$_.processModel.identityType}} |
    Format-Table -AutoSize

# ---------------------------------------------------------------- 1. Archivos web nuevos
Seccion 'Archivos nuevos o modificados en rutas de sitios, apps y directorios virtuales'
$rutas = @((Get-Website).physicalPath) + @((Get-WebApplication).PhysicalPath) + @((Get-WebVirtualDirectory).PhysicalPath) |
    Where-Object { $_ } |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } |
    Sort-Object -Unique
$ext = '*.aspx','*.ashx','*.asmx','*.asax','*.ascx','*.svc','*.config','*.dll','*.ps1','*.bat','*.exe','*.vb','*.cs'
$archivos = Get-ChildItem -Path $rutas -Recurse -Include $ext -File |
    Where-Object { $_.CreationTime -ge $Desde -or $_.LastWriteTime -ge $Desde } |
    Select-Object FullName, Length, CreationTime, LastWriteTime
Guardar $archivos 'archivos_web_nuevos'

# ---------------------------------------------------------------- 2. Temporary ASP.NET Files
Seccion 'Temporary ASP.NET Files: registros .compiled'
$tmp  = Get-Item "$env:windir\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files"
$comp = $tmp | Get-ChildItem -Recurse -Filter *.compiled -File | Where-Object { $_.LastWriteTime -ge $Desde }
Write-Host "$(@($comp).Count) archivos .compiled desde la fecha (normal tras reinicios/despliegues; revisar los sospechosos)."
$comp | Select-Object FullName, LastWriteTime | Export-Csv "$Salida\compiled_todos.csv" -NoTypeInformation -Encoding UTF8
$sosp = $comp | Select-String -Pattern ('virtualPath="[^"]{' + $MinLargo + ',}"'), 'virtualPath="[^"]*\.\.[\\/]', 'nemesiis' -List |
    Select-Object Path, @{n='Coincidencia';e={$_.Line.Trim()}}
Guardar $sosp 'compiled_sospechosos'

# ---------------------------------------------------------------- 3. Logs IIS
Seccion "Logs IIS: marcadores conocidos y rutas de $MinLargo+ caracteres"
$logs = Get-ChildItem $LogsIIS -Recurse -Filter *.log -File | Where-Object { $_.LastWriteTime -ge $Desde }
Write-Host "$(@($logs).Count) archivos de log a revisar en $LogsIIS"

$marcas = $logs | Select-String -Pattern 'nemesiis', 'hackedhacked', '149\.104\.111\.71' |
    Select-Object Path, LineNumber, Line
Guardar $marcas 'logs_marcadores'

$largas = foreach ($f in $logs) {
    $idx = 4   # posicion por defecto de cs-uri-stem; se recalcula con la linea #Fields
    Get-Content $f.FullName -ReadCount 2000 | ForEach-Object {
        foreach ($l in $_) {
            if ($l.StartsWith('#Fields:')) { $idx = [array]::IndexOf($l.Substring(9).Split(' '), 'cs-uri-stem'); continue }
            if ($l.StartsWith('#') -or $idx -lt 0) { continue }
            $c = $l.Split(' ')
            if ($c.Count -gt $idx -and $c[$idx].Length -ge $MinLargo) {
                [pscustomobject]@{ Archivo = $f.FullName; Largo = $c[$idx].Length; Linea = $l }
            }
        }
    }
}
Guardar $largas 'logs_rutas_largas'

# ---------------------------------------------------------------- 4. Procesos hijos de w3wp
Seccion 'Procesos lanzados por w3wp.exe (Security 4688 y Sysmon 1)'
$hijos4688 = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Desde } | ForEach-Object {
    $d = Datos-Evento $_
    if ($d.ParentProcessName -match 'w3wp\.exe$') {
        [pscustomobject]@{ Hora = $_.TimeCreated; Proceso = $d.NewProcessName; Comando = $d.CommandLine; Padre = $d.ParentProcessName }
    }
}
Guardar $hijos4688 'w3wp_hijos_4688'

$hijosSysmon = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $Desde } | ForEach-Object {
    $d = Datos-Evento $_
    if ($d.ParentImage -match 'w3wp\.exe$') {
        [pscustomobject]@{ Hora = $_.TimeCreated; Proceso = $d.Image; Comando = $d.CommandLine; Usuario = $d.User; PadreCmd = $d.ParentCommandLine }
    }
}
Guardar $hijosSysmon 'w3wp_hijos_sysmon'

$audit = auditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' 2>$null | Select-String 'Success|Correcto|Aciertos'
if (-not $audit) { Write-Host 'AVISO: la auditoria de creacion de procesos parece desactivada; un resultado vacio en 4688 no prueba nada.' -ForegroundColor Magenta }

# ---------------------------------------------------------------- 5. Persistencia
Seccion 'Persistencia: tareas programadas, cuentas, servicios y modulos IIS'
$tareas = Get-ScheduledTask | Where-Object { $_.Date } |
    Where-Object { try { [datetime]$_.Date -ge $Desde } catch { $false } } |
    Select-Object TaskPath, TaskName, Date, Author, @{n='Accion';e={ ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ' }}
Guardar $tareas 'tareas_programadas_nuevas'

$cuentas = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720, 4722, 4728, 4732, 4738; StartTime = $Desde } |
    Select-Object TimeCreated, Id, @{n='Mensaje';e={ $_.Message -replace '\s+', ' ' }}
Guardar $cuentas 'eventos_cuentas'

$servicios = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $Desde } |
    Select-Object TimeCreated, @{n='Mensaje';e={ $_.Message -replace '\s+', ' ' }}
Guardar $servicios 'servicios_nuevos'

$modulos = Get-WebConfiguration '//globalModules/add' |
    Where-Object { $_.image -notmatch '\\inetsrv\\' } |
    Select-Object name, image, @{n='FechaDll';e={ (Get-Item ([Environment]::ExpandEnvironmentVariables($_.image))).LastWriteTime }}
Guardar $modulos 'modulos_iis_fuera_de_inetsrv'

# ---------------------------------------------------------------- 6. Antimalware
Seccion 'Detecciones de Microsoft Defender (si esta activo)'
$det = Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $Desde } |
    Select-Object InitialDetectionTime, ThreatID, @{n='Recursos';e={ $_.Resources -join '; ' }}
Guardar $det 'defender_detecciones'

# ---------------------------------------------------------------- Resumen
Seccion 'Resumen'
$resumen.GetEnumerator() | ForEach-Object { '{0,-32} {1}' -f $_.Key, $_.Value }
Write-Host "`nCSV en: $Salida"


Import-Module WebAdministration
# Nivel servidor
Get-WebConfiguration system.web/machineKey -PSPath 'MACHINE/WEBROOT' |
  Select validation, decryption, validationKey, decryptionKey
# Cada sitio (lo que realmente se aplica)
Get-Website | % {
  $c = Get-WebConfiguration system.web/machineKey -PSPath "IIS:\Sites\$($_.Name)"
  [pscustomobject]@{ Sitio=$_.Name; Validation=$c.validationKey; Decryption=$c.decryptionKey }
} | Format-Table -AutoSize
# Buscar machineKey escritas en cualquier web.config de los sitios
Get-Website | % { Get-ChildItem $_.PhysicalPath -Recurse -Filter web.config -EA 0 | Select-String machineKey } |
  Select Path, LineNumber
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.7-1.msi -OutFile $env:tmp\wazuh-agent; msiexec.exe /i $env:tmp\wazuh-agent /q WAZUH_MANAGER='192.9.200.3' WAZUH_AGENT_GROUP='SRV-CLOUD-CLARO' WAZUH_AGENT_NAME='Intranet-Des' 
