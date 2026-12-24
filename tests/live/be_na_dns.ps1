# Chạy bằng tài khoản THƯỜNG "ogk-be-na" (M3 #8): DNS của tài khoản khác vẫn đi qua Agent.
$out = "C:\Users\Public\ogk_test\be_na_dns.txt"
$r = "user=" + (whoami) + "`r`n"
$r += "restricted-sim-01.example: " + ((nslookup -timeout=2 restricted-sim-01.example 2>&1 | Out-String) -replace "\s+", " ") + "`r`n"
$r += "www.facebook.com: " + ((nslookup -timeout=2 www.facebook.com 2>&1 | Out-String) -replace "\s+", " ") + "`r`n"
$r += "hcmus.edu.vn: " + ((nslookup -timeout=2 hcmus.edu.vn 2>&1 | Out-String) -replace "\s+", " ") + "`r`n"
Set-Content -Path $out -Value $r -Encoding UTF8
