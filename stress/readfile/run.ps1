# Checks if read_file() returns the right process memory.
param([string]$Name)
$exe = "X:\output\velociraptor.exe"
$dir = "X:\stress\readfile"

"=== START $Name"
& $exe version

"=== 1 the same address again"
& $exe query -f $dir\readfile.vql --format jsonl

# This process has the test beacon and many PE files in its memory.
$command = "-NoProfile -Command `$b=[IO.File]::ReadAllBytes('X:\artifacts\testdata\files\CSDump.bin'); Start-Sleep 900"
$target = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList $command
Start-Sleep 8
$id = $target.Id
"target alive=$(-not $target.HasExited)"

"=== 2 yara() then read_file()"
1..5 | ForEach-Object { & $exe query -f $dir\hits.vql --env "TargetPid=$id" --format jsonl }

"=== 3 vad() then read_file()"
1..3 | ForEach-Object { & $exe query -f $dir\vad.vql --env "TargetPid=$id" --format jsonl }

"=== 4 Windows.Carving.CobaltStrike"
1..2 | ForEach-Object {
  $out = & $exe artifacts collect Windows.Carving.CobaltStrike --args ProcessRegex=powershell --args "PidRegex=^$id`$" --format jsonl
  "rows=$(@($out | Where-Object { $_ -match 'Rule' }).Count) decoded=$(@($out | Where-Object { $_ -match '137.220.53.51' }).Count)"
  $out | ForEach-Object { $_.Substring(0, [Math]::Min(700, $_.Length)) }
}

"=== 5 Windows.Memory.PEDump"
1..2 | ForEach-Object {
  $out = & $exe artifacts collect Windows.Memory.PEDump --args "Pid=$id" --format jsonl
  "exe rows=$(@($out | Where-Object { $_ -match 'Address' }).Count)"
  $out | ForEach-Object { $_.Substring(0, [Math]::Min(500, $_.Length)) }
}
$out = & $exe artifacts collect Windows.Memory.PEDump --args "Pid=$id" --args "FilenameRegex=.+(exe|dll)$" --format jsonl
"exe and dll rows=$(@($out | Where-Object { $_ -match 'Address' }).Count)"

Stop-Process -Id $id -Force
"=== END $Name"
exit 0
