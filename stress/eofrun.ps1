$ErrorActionPreference = "Continue"
$v = "c:\v"
mkdir $v | Out-Null
@"
create vdisk file=$v\t.vhd maximum=64 type=fixed
select vdisk file=$v\t.vhd
attach vdisk
create partition primary
format fs=ntfs quick label=TEST
assign letter=V
"@ | Set-Content "$v\dp.txt"
diskpart /s "$v\dp.txt" | Out-Null
$b = New-Object byte[] 40MB
(New-Object Random 1).NextBytes($b)
[IO.File]::WriteAllBytes("V:\p.bin", $b)
Write-VolumeCache V
Start-Sleep 3
$g = "--env", "srcDir=X:\", "--config", "X:\artifacts\testdata\windows\github_actions.config.yaml"
foreach ($n in "master", "pr5319", "eof", "both") {
  "=== $n"
  $exe = "X:\output\$n\velociraptor.exe"
  $out = & $exe golden "X:\artifacts\testdata\windows\" --filter=raw_disk --testonly @g 2>&1 | Out-String
  "golden raw_disk exit=$LASTEXITCODE failed=$($out -match 'did not match') race=$($out -match 'DATA RACE')"
  foreach ($q in "start", "hash", "scan", "mixed", "device", "parallel") {
    "--- $q"
    & $exe query -f "X:\stress\old-$q.vql" --format jsonl 2>"$v\err.txt"
    Get-Content "$v\err.txt" | Select-String -Pattern "ERROR|panic|DATA RACE" | Select-Object -First 4
  }
}
exit 0
