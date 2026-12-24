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
Start-Transcript -Path "$L\admin3.log" -Force
try {
    "== ca 21 lap lai sau ban sua (mot lan sai = mot lan dem) =="
    $env:PYTHONUTF8 = "1"
    Copy-Item "$R\agent\service\api.py" "C:\Program Files\OpenGuardKids\agent\service\" -Force
    Start-Service OGKAgent
    Push-Location $T; & $VPY final_21b.py; Pop-Location
    Start-Sleep -Seconds 5
    "== service truoc khi go dang ky =="
    sc.exe query OGKAgent
    if (Test-Path C:\ProgramData\OpenGuardKids\logs\agent.log) { Copy-Item C:\ProgramData\OpenGuardKids\logs\agent.log "$O\agent_service.log" -Force }
    if ((Get-Service OGKAgent -ErrorAction SilentlyContinue).Status -eq "Running") { Stop-Service OGKAgent -Force }
    sc.exe delete OGKAgent
    Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { $_.CommandLine -like "*-m agent.tray" -or $_.CommandLine -like "*-m agent.service.probe" } | ForEach-Object { "dung $($_.ProcessId) $($_.CommandLine)"; Stop-Process -Id $_.ProcessId -Force }
    Start-Sleep -Seconds 2
    Remove-Item "C:\Program Files\OpenGuardKids" -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item "C:\ProgramData\OpenGuardKids" -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item "C:\Users\Public\ogk_test" -Recurse -Force -ErrorAction SilentlyContinue
    "== KIEM TRA NGUYEN TRANG =="
    "service con: " + [bool](Get-Service OGKAgent -ErrorAction SilentlyContinue)
    "Program Files\OpenGuardKids con: " + (Test-Path "C:\Program Files\OpenGuardKids")
    "ProgramData\OpenGuardKids con: " + (Test-Path "C:\ProgramData\OpenGuardKids")
    Get-DnsClientServerAddress | Where-Object ServerAddresses | Format-Table InterfaceAlias, AddressFamily, ServerAddresses -AutoSize | Out-String
    "Luat tuong lua OGK-*: " + ((Get-NetFirewallRule -DisplayName "OGK-*" -ErrorAction SilentlyContinue | Measure-Object).Count)
    "Chrome DoH policy: " + [bool](Get-ItemProperty HKLM:\SOFTWARE\Policies\Google\Chrome -Name DnsOverHttpsMode -ErrorAction SilentlyContinue)
    "Edge DoH policy: " + [bool](Get-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Edge -Name DnsOverHttpsMode -ErrorAction SilentlyContinue)
    "Firefox DoH policy: " + [bool](Get-ItemProperty HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS -ErrorAction SilentlyContinue)
    "tai khoan ogk-be-na: " + [bool](Get-LocalUser ogk-be-na -ErrorAction SilentlyContinue)
    "gio he thong: " + (Get-Date) + " | w32tm: " + ((w32tm /query /status | Select-String "Last Successful Sync Time") -join "")
    "tien trinh agent con: " + ((Get-CimInstance Win32_Process | Where-Object { ($_.Name -eq "pythonw.exe" -and $_.CommandLine -like "*-m agent.*") -or $_.Name -eq "pythonservice.exe" } | Measure-Object).Count)
    "nslookup restricted-sim-01.example: " + ((nslookup -timeout=2 restricted-sim-01.example 2>&1 | Out-String) -replace "\s+", " ")
    "nslookup hcmus.edu.vn: " + ((nslookup -timeout=2 hcmus.edu.vn 2>&1 | Out-String) -replace "\s+", " ")
} catch { "LOI: $_" } finally {
    Stop-Transcript
    "done" | Out-File "$L\admin3.done"
}
