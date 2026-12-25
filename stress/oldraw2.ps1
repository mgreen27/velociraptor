$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
$base = "https://github.com/Velocidex/velociraptor/releases/download"
$v = "c:\v"
mkdir $v | Out-Null
Invoke-WebRequest "$base/v0.77.2/velociraptor-v0.77.2-windows-amd64.exe" -OutFile "$v\0.77.2.exe"
foreach ($n in "0.77.4", "0.77.6") {
  Invoke-WebRequest "$base/v$n/velociraptor-v$n-windows-amd64.msi" -OutFile "$v\$n.msi"
  Start-Process msiexec -Wait -ArgumentList "/a $v\$n.msi /qn TARGETDIR=$v\$n"
  $exe = Get-ChildItem "$v\$n" -Recurse -Filter *.exe | Select-Object -First 1
  "msi $n -> $($exe.FullName) $($exe.Length)"
  Copy-Item $exe.FullName "$v\$n.exe"
}

@"
create vdisk file=$v\t.vhd maximum=64 type=fixed
select vdisk file=$v\t.vhd
attach vdisk
create partition primary
format fs=ntfs quick label=TEST
assign letter=V
"@ | Set-Content "$v\dp.txt"
diskpart /s "$v\dp.txt" | Out-String

foreach ($n in "0.77.2", "0.77.4", "0.77.6") {
  $exe = "$v\$n.exe"
  "=== $n $((& $exe version 2>$null | Select-String '^version' | Out-String).Trim())"
  foreach ($q in "scan", "device", "mixed") {
    "--- $q"
    & $exe query -f ".\stress\old-$q.vql" --format jsonl 2>"$v\err.txt"
    Get-Content "$v\err.txt" | Select-String -Pattern "ERROR|panic|rror|Failed|yara" | Select-Object -First 6
  }
}
exit 0
