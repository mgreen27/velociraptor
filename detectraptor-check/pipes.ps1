# Start common Windows programs that use named pipes, then a few harmless
# pipes with names from the rule table.
param([string]$Stage)
$ErrorActionPreference = 'Continue'
$temp = $env:RUNNER_TEMP
$table = @(
    'SearchTextHarvester42', 'scerpc_7a', 'scerpc1f', 'DserNamePipe1b', 'msagent_f0', 'postex_ssh_1a2b',
    'status_3c', 'isapi_dg2', 'paexec', 'RPC_abcd_1f', 'NetClient_2e', 'Winsock2\CatalogChangeListener-3f-1a'
)

if ($Stage -eq 'serve') {
    $open = foreach ($name in $table) {
        New-Object IO.Pipes.NamedPipeServerStream($name, 'InOut', 4)
    }
    "Serving $($open.Count) pipes"
    Start-Sleep 1500
}
elseif ($Stage -eq 'programs') {
    Get-CimInstance Win32_OperatingSystem | Format-List Caption, Version, BuildNumber, OSArchitecture
    Get-MpComputerStatus | Format-List AMRunningMode
    if (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue) {
        Install-WindowsFeature Search-Service | Format-List Success, RestartNeeded
    }
    foreach ($name in 'WSearch', 'Spooler', 'ssh-agent', 'docker', 'SQLWriter', 'SQLBrowser', 'TermService',
                      'SessionEnv', 'RemoteRegistry', 'LanmanServer', 'Browser', 'W32Time', 'VSS', 'msiserver',
                      'TapiSrv', 'RasMan', 'Themes', 'WinRM', 'QWAVE', 'FontCache', 'edgeupdate', 'gupdate', 'GoogleUpdaterService') {
        if (Get-Service $name -ErrorAction SilentlyContinue) {
            Set-Service $name -StartupType Manual -ErrorAction SilentlyContinue
            Start-Service $name -ErrorAction SilentlyContinue
        }
    }
    $edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    $chrome = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"
    $firefox = "$env:ProgramFiles\Mozilla Firefox\firefox.exe"
    if (Test-Path $edge) { Start-Process $edge '--headless=new', '--no-first-run', "--user-data-dir=$temp\edge", 'about:blank' }
    if (Test-Path $chrome) { Start-Process $chrome '--headless=new', '--no-first-run', "--user-data-dir=$temp\chrome", 'about:blank' }
    if (Test-Path $firefox) { Start-Process $firefox '-headless', '-no-remote', 'about:blank' }
    $local = Get-Command sqllocaldb.exe -ErrorAction SilentlyContinue
    if ($local) { & $local.Source start MSSQLLocalDB }
    Start-Process mmc.exe 'secpol.msc'
    Start-Process notepad.exe
    Start-Process explorer.exe
    Start-Process cmd.exe -ArgumentList '/c', 'pwsh -NoProfile -Command Start-Sleep 1500' -WindowStyle Hidden
}
elseif ($Stage -eq 'sysmon') {
    # Sysmon is a Windows feature in newer builds.
    $feature = Get-WindowsOptionalFeature -Online -ErrorAction SilentlyContinue | Where-Object FeatureName -like '*Sysmon*'
    "Sysmon feature: $($feature.FeatureName) $($feature.State)"
    if ($feature) {
        Enable-WindowsOptionalFeature -Online -FeatureName $feature.FeatureName -NoRestart | Format-List RestartNeeded
        Set-Content "$temp\sysmon.xml" @'
<Sysmon schemaversion="4.50">
  <EventFiltering>
    <PipeEvent onmatch="exclude"/>
  </EventFiltering>
</Sysmon>
'@
        sysmon.exe -accepteula -i "$temp\sysmon.xml"
        Get-Service *sysmon* | Format-Table Name, Status
    }
}
elseif ($Stage -eq 'activity') {
    Restart-Service WSearch -Force -ErrorAction SilentlyContinue
    Restart-Service Spooler -Force -ErrorAction SilentlyContinue
    secedit.exe /export /cfg "$temp\policy.inf" /quiet
    secedit.exe /analyze /db "$temp\policy.sdb" /cfg "$temp\policy.inf" /quiet
    gpupdate.exe /force
    sc.exe query | Out-Null
    net.exe accounts
    Start-Sleep 30
}
Get-Service WSearch, Spooler -ErrorAction SilentlyContinue | Format-Table Name, Status
exit 0
