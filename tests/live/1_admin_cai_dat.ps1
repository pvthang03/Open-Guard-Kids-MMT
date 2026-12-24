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
Start-Transcript -Path "$L\admin1.log" -Force
try {
    "== DNS truoc khi cai =="
    Get-DnsClientServerAddress | Where-Object ServerAddresses | Format-Table InterfaceAlias, AddressFamily, ServerAddresses -AutoSize | Out-String
    Get-NetFirewallRule -DisplayName "OGK-*" -ErrorAction SilentlyContinue | Format-Table DisplayName | Out-String

    if (-not (Test-Path "C:\Program Files\Python312\python.exe")) {
        "== Cai Python 3.12 cho moi nguoi dung =="
        winget install --id Python.Python.3.12 -e --scope machine --silent --accept-package-agreements `
            --accept-source-agreements --override "/quiet InstallAllUsers=1 PrependPath=0 Include_test=0"
    }
    "Python: " + (Test-Path "C:\Program Files\Python312\python.exe")
    if (-not (Test-Path "C:\Program Files\Wireshark\tshark.exe")) {
        "== Cai Wireshark (khong Npcap) =="
        winget install --id WiresharkFoundation.Wireshark -e --silent --accept-package-agreements --accept-source-agreements
    }
    "Wireshark: " + (Test-Path "C:\Program Files\Wireshark\tshark.exe")

    "== Ma ghep doi moi =="
    $env:PYTHONUTF8 = "1"
    Push-Location $T
    & $VPY setup_family.py | Out-Null
    Pop-Location
    $fam = Get-Content "$L\family.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    "code=" + $fam.code

    "== install.ps1 =="
    $t0 = Get-Date
    & "$R\agent\install.ps1" -Server "https://127.0.0.1:8443" -Pin $fam.pin -Code $fam.code -Python "C:\Program Files\Python312\python.exe"
    "install.ps1 mat " + ((Get-Date) - $t0).TotalSeconds + " s"
    "== Kiem tra =="
    Get-Service OGKAgent | Format-List Name, Status, StartType | Out-String
    sc.exe qc OGKAgent
    sc.exe qfailure OGKAgent
    icacls "C:\Program Files\OpenGuardKids"
    icacls "C:\ProgramData\OpenGuardKids"
    Start-Sleep -Seconds 20
    Get-DnsClientServerAddress | Where-Object ServerAddresses | Format-Table InterfaceAlias, AddressFamily, ServerAddresses -AutoSize | Out-String
    Get-NetFirewallRule -DisplayName "OGK-*" | Format-Table DisplayName, Direction, Action, Enabled | Out-String
    reg query "HKLM\SOFTWARE\Policies\Google\Chrome" /v DnsOverHttpsMode
    reg query "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v DnsOverHttpsMode
} catch {
    "LOI: $_"
} finally {
    Stop-Transcript
    "done" | Out-File "$L\admin1.done"
}
