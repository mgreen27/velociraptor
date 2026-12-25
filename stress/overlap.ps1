# Runs the live test many times. A second row shows up as more plugin calls.
param([int]$Count, [int]$Parallel)
foreach ($v in "old", "new", "old", "new") {
  $runs = 1..$Count | ForEach-Object -ThrottleLimit $Parallel -Parallel {
    $out = & X:\output\velociraptor.exe -v golden X:\stress\live_$using:v\ --testonly --env "srcDir=X:\" --config X:\artifacts\testdata\windows\github_actions.config.yaml 2>&1 | Out-String
    $calls = [regex]::Matches($out, 'DEBUG:Query Stats: \{"RowsScanned":\d+,"PluginsCalled":(\d+)') | ForEach-Object { [int]$_.Groups[1].Value }
    [pscustomobject]@{ Code = $LASTEXITCODE; Race = $out -match 'DATA RACE'; Match = $out -notmatch 'did not match'; Timeout = $out -match 'goroutine profile'; Calls = ($calls | Measure-Object -Maximum).Maximum; Out = $out }
  }
  "SUMMARY $v runs=$Count parallel=$Parallel ok=$(@($runs | Where-Object { $_.Code -eq 0 }).Count) race=$(@($runs | Where-Object { $_.Race }).Count) no match=$(@($runs | Where-Object { -not $_.Match }).Count) timeout=$(@($runs | Where-Object { $_.Timeout }).Count) plugin calls: $(($runs | Group-Object Calls | Sort-Object Name | ForEach-Object { $_.Name + ' x' + $_.Count }) -join ', ')"
  $runs | Where-Object { $_.Code -ne 0 -and -not $_.Race } | Select-Object -First 1 | ForEach-Object { $_.Out.Substring([Math]::Max(0, $_.Out.Length - 3000)) }
}
exit 0
