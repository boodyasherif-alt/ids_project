$ErrorActionPreference = "Stop"
$base = "C:\ids\rules"
$url  = "https://rules.emergingthreats.net/open/suricata-8.0.1/emerging.rules.tar.gz"
$tmp  = "$env:TEMP\et_rules"

Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory $tmp | Out-Null

Write-Host "Downloading Emerging Threats rules..."
Invoke-WebRequest $url -OutFile "$tmp\et.tar.gz" -UseBasicParsing
tar -xzf "$tmp\et.tar.gz" -C $tmp

$etFiles = Get-ChildItem "$tmp\rules\*.rules"
Write-Host "ET rule files found:" $etFiles.Count

# merge our rules + ET rules into one file
$all = Get-Content (@("$base\local.rules") + $etFiles.FullName) | Where-Object { $_ -notmatch 'file\.magic' }
[IO.File]::WriteAllLines("$base\combined.rules", $all, (New-Object Text.UTF8Encoding $false))

$count = ($all | Where-Object { $_ -match '^\s*alert' }).Count
Write-Host "Done. Active rules in combined.rules:" $count

