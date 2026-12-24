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
$CFG = "C:\ProgramData\OpenGuardKids\agent.json"
$env:PYTHONUTF8 = "1"
Start-Transcript -Path "$L\admin2.log" -Force
function Stat { Push-Location $T; $s = & $VPY -c "from lib import status; import json; print(json.dumps(status()))" 2>$null; Pop-Location; return $s }
function Section($n) { "`n==================== $n  [" + (Get-Date -Format "HH:mm:ss.fff") + "] ====================" }
function WaitIpc { for ($i = 0; $i -lt 120; $i++) { $s = Stat; if ($s -match '"enrolled"') { return $s }; Start-Sleep -Milliseconds 500 }; return $null }
function WriteJson($obj) { [IO.File]::WriteAllText($CFG, ($obj | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false))) }

try {


    # ---------- 1. M1: bắt gói DNS bằng pktmon ----------
    Section "1. M1 pktmon"
    pktmon stop 2>$null | Out-Null
    pktmon filter remove | Out-Null
    pktmon filter add DNS53 -p 53
    pktmon start --capture --pkt-size 0 --file-name "$L\m1.etl"
    Start-Sleep -Seconds 2
    ipconfig /flushdns | Out-Null
    foreach ($n in "restricted-sim-01.example", "www.facebook.com", "hcmus.edu.vn", "www.google.com", "moet.gov.vn") {
        nslookup $n 127.0.0.1 2>&1 | Out-Null
        Resolve-DnsName $n -Type A -ErrorAction SilentlyContinue | Out-Null
        Start-Sleep -Milliseconds 300
    }
    & $VPY -c "import sys; sys.path.insert(0, r'$R\agent\tools'); from measure_dns import query; [print(n, query('8.8.8.8', n, timeout=2)[1] is not None) for n in ['restricted-sim-01.example']]"
    Start-Sleep -Seconds 2
    pktmon stop
    pktmon etl2pcap "$L\m1.etl" --out "$L\m1.pcapng"
    pktmon filter remove | Out-Null
    Copy-Item "$L\m1.pcapng" "$O\M1_pktmon_dns.pcapng" -Force


    # ---------- 4. M3 #9: admin kill service -> Recovery Options ----------
    Section "4. M3 #9 kill pythonservice (admin)"
    $old = (Get-CimInstance Win32_Service -Filter "Name='OGKAgent'").ProcessId
    $w = Start-Process -FilePath $VPY -ArgumentList "dns_watch.py 40 M3_9_dns_khi_kill_service" -WorkingDirectory $T -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 3
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Stop-Process -Id $old -Force
    $new = $null
    while ($sw.Elapsed.TotalSeconds -lt 60) {
        $svc = Get-CimInstance Win32_Service -Filter "Name='OGKAgent'"
        if ($svc.State -eq "Running" -and $svc.ProcessId -ne $old -and $svc.ProcessId -ne 0) { $new = $svc.ProcessId; break }
        Start-Sleep -Milliseconds 100
    }
    "pid cu $old -> moi $new, SCM chay lai sau " + [math]::Round($sw.Elapsed.TotalSeconds, 2) + " s"
    $s = WaitIpc
    "IPC tra loi lai sau " + [math]::Round($sw.Elapsed.TotalSeconds, 2) + " s: $s"
    $w.WaitForExit()
    Get-Content "$O\M3_9_dns_khi_kill_service.json"

    # ---------- 5. ca 19 / M3 #8: tài khoản thường khác ----------
    Section "5. M3 #8 tai khoan thuong ogk-be-na"
    $pw = "Ogk!" + [guid]::NewGuid().ToString("N").Substring(0, 12)
    $sec = ConvertTo-SecureString $pw -AsPlainText -Force
    New-LocalUser -Name "ogk-be-na" -Password $sec -AccountNeverExpires -Description "OGK nghiem thu (tam)" | Out-Null
    Add-LocalGroupMember -Group "Users" -Member "ogk-be-na" -ErrorAction SilentlyContinue
    "nhom Administrators: " + ((Get-LocalGroupMember Administrators | ForEach-Object Name) -join ", ")
    $cred = New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\ogk-be-na", $sec)
    Start-Service seclogon -ErrorAction SilentlyContinue
    $p = Start-Process powershell.exe -Credential $cred -LoadUserProfile -WorkingDirectory "C:\Users\Public\ogk_test" `
        -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\Users\Public\ogk_test\be_na.ps1" -PassThru -WindowStyle Hidden
    $p.WaitForExit(180000) | Out-Null
    Get-Content "C:\Users\Public\ogk_test\be_na_result.txt" -Encoding UTF8
    "service sau khi be-na thu: " + (Get-Service OGKAgent).Status + ", DNS Wi-Fi: " + ((Get-DnsClientServerAddress -InterfaceAlias $Wifi -AddressFamily IPv4).ServerAddresses -join ",")
    Remove-LocalUser -Name "ogk-be-na"
    Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like "*ogk-be-na*" } | Remove-CimInstance
    "da xoa tai khoan tam: " + (-not (Get-LocalUser ogk-be-na -ErrorAction SilentlyContinue)) + ", profile: " + (-not (Test-Path C:\Users\ogk-be-na))
} catch {
    "LOI: $_"
} finally {
    Copy-Item C:\ProgramData\OpenGuardKids\logs\agent.log "$O\agent_service.log" -Force
    Stop-Transcript
    "done" | Out-File "$L\admin2.done"
}
