param([int]$Count)
$dir = "X:\artifacts\testdata\windows"
$golden = "--testonly", "--env", "srcDir=X:\", "--config", "$dir\github_actions.config.yaml"
$builds = "master", "new"

"=== 1 golden test of the accessor"
foreach ($v in $builds) {
  $out = & X:\output\$v\velociraptor.exe golden $dir\ --filter=process_accessor @golden 2>&1 | Out-String
  "$v exit=$LASTEXITCODE failed=$($out -match 'did not match')"
}

"=== 2 memory region starts"
$names = "explorer", "powershell", "lsass", "svchost", "services", "Runner.Worker", "provisioner", "dockerd", "WmiPrvSE"
$procs = Get-Process | Where-Object { $names -contains $_.ProcessName } | Group-Object ProcessName | ForEach-Object { $_.Group | Sort-Object WorkingSet64 -Descending | Select-Object -First 1 }
foreach ($p in $procs) {
  foreach ($v in $builds) {
    & X:\output\$v\velociraptor.exe query -f X:\stress\starts.vql --env "TargetPid=$($p.Id)" --format jsonl 2>$null | Out-File -Encoding utf8 X:\output\starts-$v.txt
    "$($p.ProcessName) $v rows=$(@(Get-Content X:\output\starts-$v.txt).Count)"
    python X:\stress\starts.py X:\output\starts-$v.txt
  }
}

"=== 3 Windows.Memory.ProcessInfo on all processes"
1..2 | ForEach-Object {
  foreach ($v in $builds) {
    $rows = & X:\output\$v\velociraptor.exe artifacts collect Windows.Memory.ProcessInfo --format jsonl | Where-Object { $_ -like '{*' } | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable }
    $bad = @($rows | Where-Object { -not $_.Env -or $_.Env.Count -eq 0 })
    "$v rows=$(@($rows).Count) without environment=$($bad.Count) without command line=$(@($rows | Where-Object { -not $_.CommandLine }).Count) variables=$(($rows | ForEach-Object { $_.Env.Count } | Measure-Object -Sum).Sum)"
  }
}

"=== 4 all Windows golden tests"
vssadmin create shadow /for=c:
1..$Count | ForEach-Object {
  foreach ($v in $builds) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $out = & X:\output\$v\velociraptor.exe -v golden $dir\ @golden 2>&1 | Out-String
    $code = $LASTEXITCODE
    $failed = ([regex]::Matches($out, "Failed X:\\artifacts\\testdata\\windows\\([^\r\n]*)\.in\.yaml") | ForEach-Object { $_.Groups[1].Value }) -join ","
    "RUN $_ $v exit=$code seconds=$([int]$sw.Elapsed.TotalSeconds) race=$($out -match 'DATA RACE') failed=[$failed]"
  }
}
exit 0
