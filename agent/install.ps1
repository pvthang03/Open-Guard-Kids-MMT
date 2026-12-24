<#
  Cài OGK-Agent Service trên máy Windows của trẻ (chạy PowerShell "Run as Administrator").

  .\install.ps1 -Server https://192.168.1.10:8443 -Pin <sha256-chung-chi> [-Code ABCD2345]

  Việc script làm:
   1. Chép gói agent vào C:\Program Files\OpenGuardKids  (Users chỉ ĐỌC được -> trẻ không sửa được mã chạy dưới SYSTEM)
   2. pip install -r requirements.txt + đăng ký DLL của pywin32 (để LocalSystem nạp được)
   3. Ghi cấu hình (server, mã ghim chứng chỉ) vào %ProgramData%\OpenGuardKids (ACL SYSTEM/Administrators)
   4. Cài Windows Service OGKAgent (LocalSystem, tự khởi động) + Recovery Options, rồi khởi động
   5. (tùy chọn) Ghép đôi bằng mã 8 ký tự phụ huynh tạo trên dashboard
  Yêu cầu: Python 3.11+ cài "for all users" (C:\Program Files\Python3xx), tick "Add to PATH".
#>
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [string]$Pin,
    [string]$Code,
    [string]$InstallDir = "$env:ProgramFiles\OpenGuardKids",
    [switch]$NoTrayRequired,    # CHỈ dùng khi thử nghiệm lúc Tray UI chưa có
    [string]$Python             # đường dẫn python.exe cài "for all users" (mặc định: python trong PATH)
)
$ErrorActionPreference = "Stop"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw "Hãy chạy PowerShell bằng quyền Administrator." }

$py = if ($Python) { $Python } else { (Get-Command python -ErrorAction Stop).Source }
if ($py -like "*\WindowsApps\*") {
    # Python bản Microsoft Store: chỉ là "app execution alias" theo từng người dùng -> LocalSystem không chạy được
    throw ("Python ở $py là bản Microsoft Store, service (LocalSystem) không dùng được. Cài Python 3.11+ " +
           "'for all users' (vd: winget install Python.Python.3.12 --scope machine) rồi chạy lại với " +
           "-Python 'C:\Program Files\Python312\python.exe'.")
}
Write-Host "Python: $py"

# 1. Chép mã nguồn
$src = Split-Path -Parent $PSScriptRoot          # thư mục gốc dự án (chứa agent\)
New-Item -ItemType Directory -Force -Path "$InstallDir\agent" | Out-Null
Copy-Item "$src\agent\__init__.py" "$InstallDir\agent\" -Force
Copy-Item "$src\agent\service" "$InstallDir\agent\" -Recurse -Force
if (Test-Path "$src\agent\tray") { Copy-Item "$src\agent\tray" "$InstallDir\agent\" -Recurse -Force }
Copy-Item "$src\agent\requirements.txt" "$InstallDir\agent\" -Force
# Users: chỉ đọc + chạy; chỉ SYSTEM/Administrators được sửa
icacls $InstallDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null

# 2. Thư viện
& $py -m pip install --upgrade -r "$InstallDir\agent\requirements.txt"
$post = Join-Path (Split-Path $py) "Scripts\pywin32_postinstall.py"
if (Test-Path $post) { & $py $post -install | Out-Null }
else { & $py -m pywin32_postinstall -install | Out-Null }     # pywin32 >= 307: module thay cho script

# 3. Cấu hình + 4. Service
Push-Location $InstallDir
try {
    $cfgArgs = @("-m", "agent.service", "config", "--server", $Server)
    if ($Pin) { $cfgArgs += @("--pin", $Pin) }
    if ($NoTrayRequired) { $cfgArgs += "--no-require-tray" }
    & $py @cfgArgs
    & $py -m agent.service install
    & $py -m agent.service start
    Start-Sleep -Seconds 3
    # 5. Ghép đôi
    if ($Code) { & $py -m agent.service enroll $Code }
    & $py -m agent.service status
} finally { Pop-Location }

Write-Host "`nXong. Kiểm tra: Get-Service OGKAgent ; sc.exe qfailure OGKAgent ; nslookup restricted-sim-01.example"
Write-Host "Gỡ cài đặt hợp pháp: cd '$InstallDir'; python -m agent.service uninstall  (cần mật khẩu phụ huynh)"
