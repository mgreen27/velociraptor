param([int]$Count)
$dir = "X:\artifacts\testdata\windows"
$golden = "--testonly", "--env", "srcDir=X:\", "--config", "$dir\github_actions.config.yaml"
$builds = "master", "first", "second"

"=== 1 golden test of the accessor"
foreach ($v in $builds) {
  $out = & X:\output\$v\velociraptor.exe golden $dir\ --filter=process_accessor @golden 2>&1 | Out-String
  "$v exit=$LASTEXITCODE true=$([regex]::Matches($out, '"SameData": true').Count) false=$([regex]::Matches($out, '"SameData": false').Count) failed=$($out -match 'did not match')"
  if ($LASTEXITCODE -ne 0) { [regex]::Match($out, '(?s)Failed X:.*?\r?\n\]').Value }
}

"=== 2 memory region starts"
$command = "-NoProfile -Command `$b=[IO.File]::ReadAllBytes('X:\artifacts\testdata\files\CSDump.bin'); Start-Sleep 3000"
$target = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList $command
Start-Sleep 8
foreach ($v in $builds) {
  & X:\output\$v\velociraptor.exe query -f X:\stress\starts.vql --env "TargetPid=$($target.Id)" --format jsonl | Out-File -Encoding utf8 X:\output\starts-$v.txt
  "$v rows=$((Get-Content X:\output\starts-$v.txt).Count)"
  python X:\stress\starts.py X:\output\starts-$v.txt
}
Stop-Process -Id $target.Id -Force

"=== 3 Windows.Memory.ProcessInfo on all processes"
1..3 | ForEach-Object {
  foreach ($v in $builds) {
    $rows = & X:\output\$v\velociraptor.exe artifacts collect Windows.Memory.ProcessInfo --format jsonl | Where-Object { $_ -like '{*' } | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable }
    $bad = @($rows | Where-Object { -not $_.Env -or $_.Env.Count -eq 0 })
    "$v rows=$(@($rows).Count) without environment=$($bad.Count) without command line=$(@($rows | Where-Object { -not $_.CommandLine }).Count) names=$(($bad | ForEach-Object { $_.Name + ':' + $_.Pid }) -join ',')"
  }
}

"=== 4 all Windows golden tests"
Copy-Item X:\stress\processes_x.yaml $dir\processes_x.in.yaml
1..$Count | ForEach-Object {
  foreach ($v in $builds) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $out = & X:\output\$v\velociraptor.exe -v golden $dir\ @golden 2>&1 | Out-String
    $failed = ([regex]::Matches($out, "Failed X:\\artifacts\\testdata\\windows\\([^\r\n]*)\.in\.yaml") | ForEach-Object { $_.Groups[1].Value }) -join ","
    "RUN $_ $v seconds=$([int]$sw.Elapsed.TotalSeconds) failed=[$failed]"
    $out -split "\r?\n" | Where-Object { $_ -match '^ *"(Diag|Ppid|Exe|ComSpec|EnvCount)' } | ForEach-Object { "   " + $_.Trim() }
  }
}
exit 0
