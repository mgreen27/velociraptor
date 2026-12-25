$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
$v = "c:\v"
mkdir $v | Out-Null
Invoke-WebRequest "https://github.com/Velocidex/velociraptor/releases/download/v0.77.6/velociraptor-v0.77.6-windows-amd64.msi" -OutFile "$v\r.msi"
Start-Process msiexec -Wait -ArgumentList "/a $v\r.msi /qn TARGETDIR=$v\r"
$exe = Get-ChildItem "$v\r" -Recurse -Filter *.exe | Select-Object -First 1
mkdir X:\output\0.77.6 -Force | Out-Null
Copy-Item $exe.FullName "X:\output\0.77.6\velociraptor.exe"
X:\output\clock.exe
foreach ($n in "0.77.6", "master", "fix") {
  "=== $n"
  foreach ($i in 1..3) {
    & "X:\output\$n\velociraptor.exe" query -f "X:\stress\loop.vql" --format jsonl 2>"$v\err.txt"
    Get-Content "$v\err.txt" | Select-String -Pattern "ERROR|panic|DATA RACE" | Select-Object -First 4
    "--"
  }
}
$g = "--testonly", "--env", "srcDir=X:\", "--config", "X:\artifacts\testdata\windows\github_actions.config.yaml"
foreach ($n in "master", "fix") {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $fail = 0; $runs = 0; $race = 0
  while ($sw.Elapsed.TotalSeconds -lt 300) {
    $out = & "X:\output\$n\velociraptor.exe" golden "X:\stress\oldtest\" --filter=lru @g 2>&1 | Out-String
    $runs++
    if ($LASTEXITCODE -ne 0) { $fail++; if ($fail -le 2) { ($out -split "`n" | Select-String "field=|did not match") -join "`n" } }
    if ($out -match "DATA RACE") { $race++ }
  }
  "old golden test, ${n}: $fail of $runs runs failed, races $race"
}
$fail = 0
foreach ($i in 1..20) {
  & "X:\output\fix\velociraptor.exe" golden "X:\artifacts\testdata\server\testcases\" --filter=lru @g 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) { $fail++ }
}
"new golden test, fix: $fail of 20 runs failed"
exit 0
