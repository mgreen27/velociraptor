# Runs a golden test many times and reports every run that is not clean.
param([string]$Dir, [string]$Filter, [int]$Count, [int]$Parallel = 1)

$runs = 1..$Count | ForEach-Object -ThrottleLimit $Parallel -Parallel {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $out = & X:\output\velociraptor.exe -v golden $using:Dir "--filter=$using:Filter" --testonly --env "srcDir=X:\" --config X:\artifacts\testdata\windows\github_actions.config.yaml 2>&1 | Out-String
  $code = $LASTEXITCODE
  $ok = ($code -eq 0) -and ($out -notmatch "did not match") -and ($out -notmatch "DATA RACE") -and ($out -notmatch "goroutine profile")
  [pscustomobject]@{ Run = $_; Ok = $ok; Code = $code; Ms = $sw.ElapsedMilliseconds; Out = $out }
}
foreach ($r in $runs) {
  "run $($r.Run) ok=$($r.Ok) code=$($r.Code) ms=$($r.Ms)"
  if (-not $r.Ok) { $r.Out }
}
$bad = @($runs | Where-Object { -not $_.Ok }).Count
$ms = $runs | Measure-Object -Property Ms -Average -Maximum
"SUMMARY dir=$Dir filter=$Filter count=$Count parallel=$Parallel bad=$bad avg_ms=$([int]$ms.Average) max_ms=$($ms.Maximum)"
exit 0
