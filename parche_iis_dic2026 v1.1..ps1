<#
.SYNOPSIS
  Instala y verifica los parches de diciembre 2026 para IIS / ASP.NET en Windows Server.
  Cubre NemesIIS (CVE-2026-142748), CVE-2026-105519 e iis2bleed (CVE-2026-145705).

.DESCRIPTION
  Modo Verificar (por defecto, solo lectura): indica si el servidor ya esta protegido.
  Modo Instalar: instala el .NET Framework del 8-dic y el OOB de Windows del 10-dic
  desde Windows Update, WSUS o archivos .msu locales. Con -Reiniciar, reinicia una sola vez.

  Ejecutar EN LA CONSOLA DEL SERVIDOR como administrador. La API de Windows Update
  no permite instalar a traves de una sesion remota de PowerShell (Invoke-Command).

  Los KB y builds salen de los avisos publicados entre el 8 y el 11 de diciembre de 2026.
  Confirmarlos en el Microsoft Update Catalog antes de usarlo en produccion.

.EXAMPLE
  .\parche_iis_dic2026.ps1
  Solo verifica el estado. No cambia nada.

.EXAMPLE
  .\parche_iis_dic2026.ps1 -Modo Instalar
  Instala desde Windows Update (directo a Microsoft) sin reiniciar.

.EXAMPLE
  .\parche_iis_dic2026.ps1 -Modo Instalar -Origen Local -Carpeta C:\Temp\parches -Reiniciar
  Instala los .msu descargados del Catalog y reinicia en 60 segundos.
  Despues del reinicio, volver a ejecutarlo sin parametros para confirmar.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateSet('Verificar', 'Instalar')]
    [string]$Modo = 'Verificar',

    [ValidateSet('WindowsUpdate', 'WSUS', 'Local')]
    [string]$Origen = 'WindowsUpdate',

    [string]$Carpeta = 'C:\Temp\parches',

    [switch]$Reiniciar
)

# --- Tabla de objetivos por version (build) -------------------------------
# KbSO    = OOB de Windows del 10-dic (acumulativo, incluye el CU del 8-dic)
# UbrMin  = UBR minimo esperado tras reiniciar
# Net     = KB de .NET Framework del 8-dic segun la version de .NET instalada
$objetivos = @{
    '14393' = @{ SO = 'Windows Server 2016'; KbSO = 'KB5143581'; KbSOAlt = $null;       UbrMin = 9784;  Net = @{ '4.8' = 'KB5137295' } }
    '17763' = @{ SO = 'Windows Server 2019'; KbSO = 'KB5143582'; KbSOAlt = $null;       UbrMin = 9625;  Net = @{ '4.8' = 'KB5137289'; '4.7.2' = 'KB5137290' } }
    '20348' = @{ SO = 'Windows Server 2022'; KbSO = 'KB5143584'; KbSOAlt = $null;       UbrMin = 6019;  Net = @{ '4.8.1' = 'KB5137284'; '4.8' = 'KB5137287' } }
    '26100' = @{ SO = 'Windows Server 2025'; KbSO = 'KB5143580'; KbSOAlt = 'KB5143588'; UbrMin = 34034; Net = @{ '4.8.1' = 'KB5137282' } }
}

# --- Funciones -------------------------------------------------------------
function Get-NetVersion {
    $rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
    if (-not $rel)          { return $null }
    if ($rel -ge 533320)    { return '4.8.1' }
    if ($rel -ge 528040)    { return '4.8' }
    if ($rel -ge 461808)    { return '4.7.2' }
    return '4.6.2-4.7.1'
}

function Test-KbInstalado([string]$Kb) {
    if (-not $Kb) { return $false }
    if (Get-HotFix -Id $Kb -ErrorAction SilentlyContinue) { return $true }
    try {
        $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $n = $s.GetTotalHistoryCount()
        if ($n -gt 0) {
            # ResultCode 2 = instalado correctamente
            $hit = $s.QueryHistory(0, $n) | Where-Object { $_.Title -match $Kb -and $_.ResultCode -eq 2 }
            if ($hit) { return $true }
        }
    } catch { }
    return $false
}

# Windows Update entrega el .NET dentro de un acumulado con OTRO numero de KB
# ("2026-12 Cumulative Update for .NET Framework ..."). Por eso, ademas del KB
# del componente, se acepta ese acumulado instalado con exito en el historial.
function Test-NetInstalado {
    if ($kbNet -and (Test-KbInstalado $kbNet)) { return $true }
    try {
        $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $n = $s.GetTotalHistoryCount()
        if ($n -gt 0) {
            $hit = $s.QueryHistory(0, $n) | Where-Object {
                $_.ResultCode -eq 2 -and $_.Title -match '2026-12' -and
                $_.Title -match '\.NET Framework' -and $_.Title -notmatch 'Preview'
            }
            if ($hit) { return $true }
        }
    } catch { }
    return $false
}

function Test-ReinicioPendiente {
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
}

function Invoke-Verificacion {
    $cv      = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $ubr     = [int]$cv.UBR
    $buildOk = $ubr -ge $obj.UbrMin
    $kbSoOk  = (Test-KbInstalado $obj.KbSO) -or ($obj.KbSOAlt -and (Test-KbInstalado $obj.KbSOAlt))
    $netOk   = if ($kbNet) { Test-NetInstalado } else { $null }
    $pend    = Test-ReinicioPendiente

    $sw  = Get-Item "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll" -ErrorAction SilentlyContinue
    $swv = if ($sw) { '{0}.{1}.{2}.{3}' -f $sw.VersionInfo.FileMajorPart, $sw.VersionInfo.FileMinorPart, $sw.VersionInfo.FileBuildPart, $sw.VersionInfo.FilePrivatePart } else { 'no encontrado' }

    if ($buildOk -and $netOk -ne $false -and -not $pend) {
        $estado = 'PROTEGIDO'
    } elseif (($kbSoOk -or $buildOk) -and $netOk -ne $false -and $pend) {
        $estado = 'INSTALADO - FALTA REINICIAR'
    } else {
        $estado = 'NO PROTEGIDO'
    }
    if ($null -eq $netOk -and $estado -eq 'PROTEGIDO') { $estado = 'PROTEGIDO (revisar .NET manualmente)' }

    [pscustomobject]@{
        Fecha             = Get-Date -Format 'yyyy-MM-dd HH:mm'
        Servidor          = $env:COMPUTERNAME
        SO                = $obj.SO
        Build             = "$($cv.CurrentBuildNumber).$ubr"
        BuildMinimo       = "$($cv.CurrentBuildNumber).$($obj.UbrMin)"
        BuildOK           = $buildOk
        KB_Windows        = $obj.KbSO
        KB_Windows_OK     = $kbSoOk
        NET_Version       = $netVer
        KB_NET            = if ($kbNet) { $kbNet } else { 'sin KB en tabla' }
        KB_NET_OK         = $netOk
        SystemWeb_dll     = $swv
        IIS_Instalado     = [bool](Get-Service W3SVC -ErrorAction SilentlyContinue)
        ReinicioPendiente = $pend
        UltimoArranque    = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        Estado            = $estado
    }
}

function Install-DesdeWU([string[]]$Kbs) {
    $session  = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    if ($Origen -eq 'WindowsUpdate') { $searcher.ServerSelection = 2 }   # 2 = directo a Microsoft, ignora WSUS
    Write-Host "Buscando actualizaciones en $Origen (puede tardar varios minutos)..."
    $sr   = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    $buscarNet = $kbNet -and ($Kbs -contains $kbNet)
    foreach ($u in $sr.Updates) {
        $ids = @($u.KBArticleIDs | ForEach-Object { "KB$_" })
        $porKb  = [bool]($ids | Where-Object { $_ -in $Kbs })
        $porNet = $buscarNet -and $u.Title -match '2026-12' -and
                  $u.Title -match '\.NET Framework' -and $u.Title -notmatch 'Preview'
        if ($porKb -or $porNet) {
            if (-not $u.EulaAccepted) { $u.AcceptEula() }
            [void]$coll.Add($u)
            Write-Host "  Encontrado: $($u.Title)"
        }
    }
    if ($coll.Count -eq 0) {
        Write-Warning "No se encontraron $($Kbs -join ', ') en $Origen. Puede que ya esten instalados, que WSUS no los tenga aprobados o que una politica bloquee Windows Update. Alternativa: descargar los .msu del Microsoft Update Catalog y usar -Origen Local."
        return $false
    }
    Write-Host 'Descargando...'
    $dl = $session.CreateUpdateDownloader(); $dl.Updates = $coll; [void]$dl.Download()
    Write-Host 'Instalando...'
    $inst = $session.CreateUpdateInstaller(); $inst.Updates = $coll
    $r = $inst.Install()
    for ($i = 0; $i -lt $coll.Count; $i++) {
        $res = $r.GetUpdateResult($i)
        Write-Host ("  {0}: ResultCode={1} (2=OK, 3=OK con errores, 4=fallo) HResult=0x{2:X8}" -f $coll.Item($i).Title, $res.ResultCode, $res.HResult)
    }
    return ($r.ResultCode -in 2, 3)
}

function Install-DesdeLocal([string[]]$Kbs) {
    $ok = $true
    foreach ($kb in $Kbs) {
        $f = Get-ChildItem -Path $Carpeta -Filter "*$kb*.msu" -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $f) { Write-Warning "No hay .msu de $kb en $Carpeta"; $ok = $false; continue }
        Write-Host "Instalando $($f.Name)..."
        $p = Start-Process -FilePath wusa.exe -ArgumentList "`"$($f.FullName)`" /quiet /norestart" -Wait -PassThru
        switch ($p.ExitCode) {
            0            { Write-Host "  $kb : instalado" }
            3010         { Write-Host "  $kb : instalado, requiere reinicio" }
            2359302      { Write-Host "  $kb : ya estaba instalado" }
            -2145124329  { Write-Warning "  $kb : no aplica a este servidor (revisar version de .NET o de Windows)"; $ok = $false }
            default      { Write-Warning ("  $kb : fallo, codigo {0} (0x{0:X8})" -f $p.ExitCode); $ok = $false }
        }
    }
    return $ok
}

# --- Principal -------------------------------------------------------------
New-Item -Path C:\Temp -ItemType Directory -Force | Out-Null
$log = "C:\Temp\parche_dic2026_{0}_{1}.log" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmm')
Start-Transcript -Path $log | Out-Null

try {
    $build = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
    $obj   = $objetivos[$build]
    if (-not $obj) {
        Write-Warning "Build $build no esta en la tabla. Windows Server 2012/2012 R2 no tiene correccion: aislar o retirar."
        return
    }
    $netVer = Get-NetVersion
    $kbNet  = if ($netVer -and $obj.Net.ContainsKey($netVer)) { $obj.Net[$netVer] } else { $null }
    if (-not $kbNet) { Write-Warning ".NET $netVer sin KB en la tabla. En Server 2016 con .NET anterior a 4.8 la correccion va dentro del acumulado de Windows. Confirmar en el Catalog." }

    Write-Host "`n=== Estado ANTES ===" -ForegroundColor Cyan
    $antes = Invoke-Verificacion
    $antes | Format-List

    if ($Modo -eq 'Verificar') { return }
    if ($antes.Estado -like 'PROTEGIDO*') { Write-Host 'El servidor ya esta protegido. No se instala nada.' -ForegroundColor Green; return }

    # Pre-chequeos
    $libre = [math]::Round((Get-PSDrive C).Free / 1GB, 1)
    if ($libre -lt 10) { Write-Warning "Solo hay $libre GB libres en C:. Se recomiendan 10 GB. Abortando."; return }
    if ($antes.Estado -eq 'INSTALADO - FALTA REINICIAR') {
        Write-Host 'Los parches ya estan instalados; solo falta reiniciar.' -ForegroundColor Yellow
    } else {
        # Primero .NET, luego Windows. Ambos sin reiniciar.
        $kbs = @()
        if ($kbNet -and -not (Test-NetInstalado)) { $kbs += $kbNet }
        if (-not ((Test-KbInstalado $obj.KbSO) -or ($obj.KbSOAlt -and (Test-KbInstalado $obj.KbSOAlt)))) { $kbs += $obj.KbSO }
        if ($kbs.Count -eq 0) {
            Write-Host 'Ambos parches figuran como instalados. Revisar el estado: puede faltar solo el reinicio.' -ForegroundColor Yellow
        } else {
            Write-Host "`nKB a instalar: $($kbs -join ', ')" -ForegroundColor Cyan
            $ok = if ($Origen -eq 'Local') { Install-DesdeLocal $kbs } else { Install-DesdeWU $kbs }
            if (-not $ok) { Write-Warning 'La instalacion no termino bien. Revisar el log antes de reiniciar.' }
        }
    }

    Write-Host "`n=== Estado DESPUES de instalar ===" -ForegroundColor Cyan
    $despues = Invoke-Verificacion
    $despues | Format-List

    if ($Reiniciar -and $despues.Estado -eq 'INSTALADO - FALTA REINICIAR') {
        Write-Host 'Reiniciando en 60 segundos (cancelar con: shutdown /a)...' -ForegroundColor Yellow
        shutdown.exe /r /t 60 /c "Parche IIS diciembre 2026"
    } elseif ($despues.Estado -ne 'PROTEGIDO') {
        Write-Host 'Reiniciar en la ventana acordada (Restart-Computer) y volver a ejecutar este script sin parametros.' -ForegroundColor Yellow
    }
}
finally {
    # Deja constancia del estado en un CSV acumulado (sirve como evidencia del cambio)
    if ($obj) {
        Invoke-Verificacion | Export-Csv -Path 'C:\Temp\estado_parche_dic2026.csv' -NoTypeInformation -Append -Encoding UTF8
    }
    Stop-Transcript | Out-Null
    Write-Host "Log: $log"
}
