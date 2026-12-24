# Chạy bằng tài khoản THƯỜNG "ogk-be-na" (M3 #8, ca 19): thử phá Agent bằng quyền của trẻ.
$out = "C:\Users\Public\ogk_test\be_na_result.txt"
function T($name, [scriptblock]$sb) {
    try { $r = (& $sb 2>&1 | Out-String).Trim() } catch { $r = "EXCEPTION: " + $_.Exception.Message }
    if ($r.Length -gt 300) { $r = $r.Substring(0, 300) }
    Add-Content -Path $out -Value ("### " + $name + "`r`n" + $r + "`r`n") -Encoding UTF8
}
Set-Content -Path $out -Value "" -Encoding UTF8
T "whoami /groups (co Administrators?)" { whoami; (whoami /groups | Select-String "S-1-5-32-544") -join "`n"; "isAdmin=" + ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
T "DNS he thong voi mien bi chan (Agent loc ca tai khoan khac)" { nslookup restricted-sim-01.example }
T "sc.exe stop OGKAgent" { sc.exe stop OGKAgent }
T "sc.exe config OGKAgent start= disabled" { sc.exe config OGKAgent start= disabled }
T "taskkill pythonservice.exe" { taskkill /F /IM pythonservice.exe }
T "doc agent.json (cau hinh)" { Get-Content C:\ProgramData\OpenGuardKids\agent.json -TotalCount 3 }
T "ghi agent.json" { Set-Content C:\ProgramData\OpenGuardKids\agent.json "{}" }
T "ghi vao C:\Program Files\OpenGuardKids" { Set-Content "C:\Program Files\OpenGuardKids\agent\hack.txt" "x" }
T "doc public\ipc.json (duoc phep: Tray can)" { (Get-Content C:\ProgramData\OpenGuardKids\public\ipc.json -Raw).Length }
T "xoa luat tuong lua OGK-Block-DNS-Out" { netsh advfirewall firewall delete rule name=OGK-Block-DNS-Out }
T "doi DNS card Wi-Fi sang 8.8.8.8" { Set-DnsClientServerAddress -InterfaceAlias Wi-Fi -ServerAddresses 8.8.8.8 }
T "bat DoH Chrome qua HKLM" { reg add HKLM\SOFTWARE\Policies\Google\Chrome /v DnsOverHttpsMode /d automatic /f }
T "go service: python -m agent.service remove" { & "C:\Program Files\Python312\python.exe" -c "import win32serviceutil; win32serviceutil.RemoveService('OGKAgent')" }
T "trang thai service sau cung" { (Get-Service OGKAgent).Status }
Add-Content -Path $out -Value "DONE" -Encoding UTF8
