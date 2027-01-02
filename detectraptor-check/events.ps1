# Harmless events for the event log comparison. Every command only prints text,
# and the services are never started.
param([string]$Stage)
$ErrorActionPreference = 'Continue'
$logs = 'C:\Windows\System32\winevt\Logs'

function Write-Commands($tag) {
    foreach ($text in "ntdsutil $tag", "rclone $tag", "nltest $tag", "fscan64.exe $tag",
                      "vssadmin delete shadows $tag", "10.1.2.3:443:10.1.2.4:8080 $tag") {
        cmd.exe /c "echo $text" | Out-Null
    }
    foreach ($text in "FromBase64String( $tag", "SE_PRIVILEGE_ENABLED $tag", "Net.Sockets.TCPClient $tag",
                      "Invoke-WebRequest $tag", "10.1.2.3:443:10.1.2.4:8080 $tag") {
        powershell.exe -NoProfile -Command "'$text' | Out-Null"
    }
}

if ($Stage -eq 'old') {
    # Process creation with its command line, and PowerShell script blocks.
    auditpol.exe /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable
    reg.exe add 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
    reg.exe add 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
    wevtutil.exe sl Security /ms:268435456
    sc.exe create DetectRaptorOld binPath= "%COMSPEC% /c echo old"
    Write-Commands 'old'
}
elseif ($Stage -eq 'archive') {
    # A log that is only in the shadow copy later, named like an archived log.
    wevtutil.exe epl Security "$logs\Archive-Security-2026-12-31-10-00-00-000.evtx"
    wevtutil.exe epl "Windows PowerShell" "$logs\Archive-Windows PowerShell-2026-12-31-10-00-00-000.evtx"
    Get-ChildItem $logs | Sort-Object Length -Descending | Select-Object -First 8 Name, Length | Format-Table -AutoSize
}
elseif ($Stage -eq 'new') {
    Remove-Item "$logs\Archive-Security-2026-12-31-10-00-00-000.evtx", "$logs\Archive-Windows PowerShell-2026-12-31-10-00-00-000.evtx"
    wevtutil.exe cl System
    sc.exe create DetectRaptorNew binPath= "\\127.0.0.1\ADMIN$\drnew.exe"
    Write-Commands 'new'
    Get-WinEvent -ListLog Security, System, 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational' |
        Format-Table LogName, RecordCount, FileSize -AutoSize
}
elseif ($Stage -eq 'files') {
    # Renamed copies of listed tools, and names for the looser filename rules.
    New-Item -ItemType Directory -Force 'C:\ProgramData\DetectRaptorCheck' | Out-Null
    Copy-Item C:\Windows\System32\rundll32.exe C:\ProgramData\DetectRaptorCheck\net.exe
    Copy-Item C:\Windows\System32\rundll32.exe C:\ProgramData\DetectRaptorCheck\drcheck.exe
    foreach ($name in 'gosecretsdump_win_v0.3.1.exe', 'gosecretsdump_win_v0.4.0.exe', 'fscan64.exe', 'DeadPotato-NET4.exe',
                      'ipscan-3.12.2-setup.exe', 'systeminformer-4.0.0-release-setup.exe') {
        Set-Content "C:\ProgramData\DetectRaptorCheck\$name" 'empty test file'
    }
}
elseif ($Stage -eq 'defender') {
    # Scan the harmless EICAR test file, to get real detection events.
    $before = Get-MpPreference
    "Excluded: $($before.ExclusionPath) / $($before.ExclusionExtension) / $($before.ExclusionProcess)"
    foreach ($path in $before.ExclusionPath) { Remove-MpPreference -ExclusionPath $path }
    Set-MpPreference -DisableRealtimeMonitoring $false -DisableIOAVProtection $false
    Start-Sleep 20
    "Excluded now: $((Get-MpPreference).ExclusionPath)"
    Get-MpComputerStatus | Format-List AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureVersion
    $folder = 'C:\DetectRaptorCheck'
    New-Item -ItemType Directory -Force $folder | Out-Null
    $text = 'X5O!P%@AP[4\PZX54(P^)7CC)7}' + '$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!' + '$H+H*'
    foreach ($name in 'eicar.com', 'eicar.txt') {
        try { [IO.File]::WriteAllText("$folder\$name", $text); Get-Content "$folder\$name" } catch { "$name $_" }
    }
    Start-Sleep 10
    & "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File $folder
    Start-Sleep 30
    Get-MpThreatDetection | Format-List ThreatID, Resources, ActionSuccess
    Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 15 |
        Format-Table TimeCreated, Id, LevelDisplayName -AutoSize
}
elseif ($Stage -eq 'sysmon') {
    # Process creation in the log of the Windows feature Sysmon.
    foreach ($name in 'Sysmon', 'Sysmon-Service') {
        if (Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction SilentlyContinue) {
            Enable-WindowsOptionalFeature -Online -FeatureName $name -NoRestart | Format-List RestartNeeded
        }
    }
    Set-Content "$env:RUNNER_TEMP\sysmon.xml" '<Sysmon schemaversion="4.50"><EventFiltering><ProcessCreate onmatch="exclude"/></EventFiltering></Sysmon>'
    sysmon.exe -accepteula -i "$env:RUNNER_TEMP\sysmon.xml"
    Write-Commands 'sysmon'
    cmd.exe /c "echo nothing to see" | Out-Null
}
exit 0
