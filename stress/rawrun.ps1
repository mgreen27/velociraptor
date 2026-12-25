$g = "--env", "srcDir=X:\", "--config", "X:\artifacts\testdata\windows\github_actions.config.yaml"
foreach ($v in "master", "new") {
  "=== $v"
  $exe = "X:\output\$v\velociraptor.exe"
  foreach ($d in "X:\artifacts\testdata\server\testcases\", "X:\artifacts\testdata\windows\") {
    $out = & $exe golden $d --filter=read_file --testonly @g 2>&1 | Out-String
    "$v golden $d exit=$LASTEXITCODE failed=$($out -match 'did not match')"
    if ($LASTEXITCODE -ne 0) { ($out -split "`n" | Where-Object { $_ -match '^\s+"' }) -replace "\x1b\[[0-9;]*m", "|" }
  }
  & $exe query -f X:\stress\raw.vql --format jsonl 2>$null
  & $exe query -f X:\stress\part.vql --format jsonl 2>$null
}
exit 0
