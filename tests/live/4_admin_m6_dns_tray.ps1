param([string]$Py = "python", [string]$Wifi = "Wi-Fi")
# $Py: python.exe của venv đã cài tests\requirements.txt + playwright (PowerShell admin KHÔNG kế thừa venv đang kích hoạt)
$ErrorActionPreference = "Continue"
$T = $PSScriptRoot                                              # thư mục script (tests\live)
$R = Split-Path (Split-Path $T -Parent) -Parent                 # gốc dự án
$L = if ($env:OGK_LIVE_STATE) { $env:OGK_LIVE_STATE } else { Join-Path $env:TEMP "ogk-live" }
$O = Join-Path $R "tests\results\live"
$VPY = $Py
New-Item -ItemType Directory -Force $L, $O, C:\Users\Public\ogk_test | Out-Null
Copy-Item "$T\be_na*.ps1" C:\Users\Public\ogk_test\ -Force
$env:PYTHONUTF8 = "1"
Start-Transcript -Path "$L\admin2b.log" -Force
function Stat { Push-Location $T; $s = & $VPY -c "from lib import status; import json; print(json.dumps(status()))" 2>$null; Pop-Location; return $s }
function Section($n) { "`n==================== $n  [" + (Get-Date -Format "HH:mm:ss.fff") + "] ====================" }
function WaitIpc { for ($i = 0; $i -lt 120; $i++) { $s = Stat; if ($s -match '"enrolled"') { return $s }; Start-Sleep -Milliseconds 500 }; return $null }
function DnsWifi { (Get-DnsClientServerAddress -InterfaceAlias $Wifi -AddressFamily IPv4).ServerAddresses -join "," }

try {


    Section "C. M6 lui dong ho 3 gio (sau ban sua)"
    "status truoc: " + (Stat)
    $sw = [Diagnostics.Stopwatch]::StartNew(); $orig = Get-Date
    Set-Date -Date $orig.AddHours(-3) | Out-Null
    "da lui gio: " + (Get-Date)
    for ($i = 0; $i -lt 10; $i++) { Start-Sleep -Seconds 10; "t+" + [int]$sw.Elapsed.TotalSeconds + "s " + (Stat) }
    Set-Date -Date $orig.Add($sw.Elapsed) | Out-Null
    "da tra gio: " + (Get-Date)
    Start-Sleep -Seconds 15
    "status sau khi tra gio: " + (Stat)

    Section "D. M3 #1 doi DNS Wi-Fi sang 8.8.8.8"
    Set-DnsClientServerAddress -InterfaceAlias $Wifi -ServerAddresses "8.8.8.8"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    "ngay sau khi doi: " + (DnsWifi)
    "nslookup he thong luc DNS=8.8.8.8: " + ((nslookup -timeout=2 -retry=1 restricted-sim-01.example 2>&1 | Out-String) -replace "\s+", " ")
    while ($sw.Elapsed.TotalSeconds -lt 150 -and (DnsWifi) -ne "127.0.0.1") { Start-Sleep -Milliseconds 500 }
    "Agent dat lai DNS=" + (DnsWifi) + " sau " + [math]::Round($sw.Elapsed.TotalSeconds, 1) + " s"

    Section "E. M3 #8 tai khoan thuong: DNS van bi loc"
    $pw = "Ogk!" + [guid]::NewGuid().ToString("N").Substring(0, 12)
    $sec = ConvertTo-SecureString $pw -AsPlainText -Force
    New-LocalUser -Name "ogk-be-na" -Password $sec -AccountNeverExpires -Description "OGK nghiem thu (tam)" | Out-Null
    Add-LocalGroupMember -Group "Users" -Member "ogk-be-na" -ErrorAction SilentlyContinue
    $cred = New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\ogk-be-na", $sec)
    $p = Start-Process powershell.exe -Credential $cred -LoadUserProfile -WorkingDirectory "C:\Users\Public\ogk_test" `
        -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\Users\Public\ogk_test\be_na_dns.ps1" -PassThru -WindowStyle Hidden
    $p.WaitForExit(120000) | Out-Null
    Get-Content "C:\Users\Public\ogk_test\be_na_dns.txt" -Encoding UTF8
    Remove-LocalUser -Name "ogk-be-na"
    Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like "*ogk-be-na*" } | Remove-CimInstance
    "da xoa tai khoan tam: " + (-not (Get-LocalUser ogk-be-na -ErrorAction SilentlyContinue)) + ", profile: " + (-not (Test-Path C:\Users\ogk-be-na))

    Section "F. ca 20b tray-command hong -> Agent tu dung + tra mang"
    Push-Location $T; & $VPY set_tray_cmd.py "C:\khong-ton-tai.exe"; Pop-Location
    Restart-Service OGKAgent -Force
    WaitIpc | Out-Null
    Start-Sleep -Seconds 5
    Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*agent.tray*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force; "da kill Tray pid " + $_.ProcessId }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 900 -and (Get-Service OGKAgent).Status -ne "Stopped") { Start-Sleep -Seconds 1 }
    "service: " + (Get-Service OGKAgent).Status + " sau " + [math]::Round($sw.Elapsed.TotalSeconds) + " s"
    Start-Sleep -Seconds 3
    "DNS Wi-Fi sau khi Agent tu dung: " + (DnsWifi)
    "Luat OGK-*: " + ((Get-NetFirewallRule -DisplayName "OGK-*" -ErrorAction SilentlyContinue | Measure-Object).Count)
    "Chrome DoH policy con: " + [bool](Get-ItemProperty HKLM:\SOFTWARE\Policies\Google\Chrome -Name DnsOverHttpsMode -ErrorAction SilentlyContinue)
    Get-Content C:\ProgramData\OpenGuardKids\logs\agent.log -Encoding UTF8 | Select-String -Pattern "Tray UI|tray_missing|dừng" | Select-Object -Last 8 | ForEach-Object Line
    Push-Location $T; & $VPY set_tray_cmd.py null; Pop-Location
    Start-Service OGKAgent
    $sw = [Diagnostics.Stopwatch]::StartNew()
    WaitIpc | Out-Null
    while ($sw.Elapsed.TotalSeconds -lt 120 -and (DnsWifi) -ne "127.0.0.1") { Start-Sleep -Milliseconds 500 }
    "khoi dong lai: DNS=" + (DnsWifi) + " sau " + [math]::Round($sw.Elapsed.TotalSeconds, 1) + " s"
    Start-Sleep -Seconds 5
    "status: " + (Stat)

    Section "G. dong bo gio"
    Set-Service w32time -StartupType Manual -ErrorAction SilentlyContinue
    Start-Service w32time -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 3
    w32tm /resync /force
    w32tm /stripchart /computer:time.windows.com /samples:2 /dataonly
} catch {
    "LOI: $_"
} finally {
    Copy-Item C:\ProgramData\OpenGuardKids\logs\agent.log "$O\agent_service.log" -Force -ErrorAction SilentlyContinue
    Stop-Transcript
    "done" | Out-File "$L\admin2b.done"
}
