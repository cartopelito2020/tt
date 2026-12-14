# Inventario read-only de servidores IIS y estado de parches - dic 2026
$servers = Get-ADComputer -Filter 'OperatingSystem -like "*Server*" -and Enabled -eq $true' |
           Select-Object -ExpandProperty Name

$result = Invoke-Command -ComputerName $servers -ErrorAction SilentlyContinue -ScriptBlock {
    $cv   = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $w3   = Get-Service W3SVC -ErrorAction SilentlyContinue
    $ndp  = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
    $http = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
    $sysweb = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
    $forms = $false; $sites = ''
    if ($w3) {
        Import-Module WebAdministration -ErrorAction SilentlyContinue
        $ws    = Get-Website
        $sites = ($ws | ForEach-Object { "$($_.Name)[$($_.Bindings.Collection.bindingInformation -join ';')]" }) -join ' | '
        $paths = $ws | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.PhysicalPath) }
        $forms = [bool](Get-ChildItem $paths -Recurse -Filter web.config -ErrorAction SilentlyContinue |
                 Select-String -Pattern 'mode="Forms"' -List)
    }
    [pscustomobject]@{
        Server      = $env:COMPUTERNAME
        Producto    = $cv.ProductName
        Build       = "$($cv.CurrentBuildNumber).$($cv.UBR)"
        IIS         = [bool]$w3
        Sitios      = $sites
        NetRelease  = $ndp
        SystemWeb   = (Get-Item $sysweb -ErrorAction SilentlyContinue).VersionInfo.FileVersion
        FormsAuth   = $forms
        Http2TlsOff = ($http.EnableHttp2Tls -eq 0)
        UltimoBoot  = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        DiscoLibreC = [math]::Round((Get-PSDrive C).Free / 1GB, 1)
    }
}

$result | Export-Csv .\inventario_windows_dic2026.csv -NoTypeInformation -Encoding UTF8
$result | Where-Object IIS | Export-Csv .\inventario_iis_dic2026.csv -NoTypeInformation -Encoding UTF8