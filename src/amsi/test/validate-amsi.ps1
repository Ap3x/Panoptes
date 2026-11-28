# Purpose: End-to-end validation of the Panoptes AMSI provider on a lab machine. Optionally
#          registers the x64/x86 DLLs, then drives real AMSI hosts (64- and 32-bit PowerShell,
#          WSH JScript and VBScript, and Test_PanoptesAmsi --amsi) with clean content, indicator
#          content and the Panoptes test marker. It checks that the hosts block exactly the
#          marker content (the provider's AMSI_RESULT is respected) and that each scan reached
#          pano.log through PanoptesService (Source "Amsi").
# Target:  Windows 10 22H2 (build 19045). Lab use only. Run elevated, with PanoptesService
#          running, from any folder.
#
# The marker is assembled at run time so this script's own text is never blocked.
param(
    # Folder with PanoptesAmsix64.dll / PanoptesAmsix86.dll (and tests\Test_PanoptesAmsi*.exe)
    [string]$DllDir = 'C:\Program Files\Panoptes',
    # Where PanoptesService writes pano*.log
    [string]$LogDir = 'C:\ProgramData\Panoptes\Logs',
    [string]$OutDir = (Join-Path $env:TEMP 'panoptes-amsi-validate'),
    [switch]$Register,
    [switch]$Unregister
)

$ErrorActionPreference = 'Continue'
$marker = 'PanoptesAmsi' + 'TestSample-' + '8f3c2a71'
$clsid = '{08D736B9-8E2F-4BF1-BDE9-D3C10F371D92}'
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$regsvr = @{
    x64 = "$env:windir\System32\regsvr32.exe"
    x86 = "$env:windir\SysWOW64\regsvr32.exe"
}

function Invoke-Regsvr([string]$Arch, [switch]$Remove) {
    $dll = Join-Path $DllDir "PanoptesAmsi$Arch.dll"
    if (-not (Test-Path $dll)) { Write-Host "  $dll not found, skipping"; return }
    $args = @('/s') + $(if ($Remove) { @('/u') } else { @() }) + @("`"$dll`"")
    $p = Start-Process $regsvr[$Arch] -ArgumentList $args -Wait -PassThru
    Write-Host ("  regsvr32 {0}{1}: exit {2}" -f $(if ($Remove) { '/u ' } else { '' }), $dll, $p.ExitCode)
}

if ($Unregister) {
    Write-Host 'Unregistering the AMSI provider'
    Invoke-Regsvr x64 -Remove
    Invoke-Regsvr x86 -Remove
    exit 0
}
if ($Register) {
    Write-Host 'Registering the AMSI provider'
    Invoke-Regsvr x64
    Invoke-Regsvr x86
}

# Environment
$os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$amsiVersion = (Get-Item "$env:windir\System32\amsi.dll").VersionInfo.FileVersion
Write-Host ("Build {0}.{1} ({2}), amsi.dll {3}" -f $os.CurrentBuild, $os.UBR, $os.DisplayVersion, $amsiVersion)
Write-Host ("AMSI FeatureBits: {0}" -f (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\AMSI' -ErrorAction SilentlyContinue).FeatureBits)
Write-Host 'Registered AMSI providers (64-bit view):'
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' | ForEach-Object { Write-Host "  $($_.PSChildName)" }
Write-Host 'Registered AMSI providers (32-bit view):'
Get-ChildItem 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  $($_.PSChildName)" }
$service = Get-Process PanoptesService -ErrorAction SilentlyContinue
Write-Host ("PanoptesService running: {0}" -f [bool]$service)

$runStart = [DateTime]::UtcNow
$results = New-Object System.Collections.Generic.List[object]

function Add-Result($Name, $Expect, $Blocked, $Detail) {
    $ok = ($Expect -eq 'block') -eq $Blocked
    $results.Add([pscustomobject]@{ Case = $Name; Expected = $Expect; Blocked = $Blocked; Result = $(if ($ok) { 'PASS' } else { 'FAIL' }); Detail = $Detail })
}

function Test-PowerShell([string]$Name, [string]$Exe, [string]$Command, [string]$Expect) {
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Command))
    $out = & $Exe -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1 | Out-String
    $blocked = $out -match 'malicious content|blocked by your antivirus'
    Add-Result $Name $Expect $blocked ("exit {0}: {1}" -f $LASTEXITCODE, ($out.Trim() -split "`n")[0])
}

function Test-Wsh([string]$Name, [string]$Ext, [string]$Body, [string]$Expect) {
    $file = Join-Path $OutDir "case-$Name.$Ext"
    Set-Content -Path $file -Value $Body -Encoding Unicode
    $out = & "$env:windir\System32\cscript.exe" //NoLogo $file 2>&1 | Out-String
    $blocked = $out -match 'antivirus|malicious|0x800700E1|blocked'
    Add-Result $Name $Expect $blocked ("exit {0}: {1}" -f $LASTEXITCODE, ($out.Trim() -split "`n")[0])
}

$ps64 = "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe"
$ps32 = "$env:windir\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"

Test-PowerShell 'ps64-clean' $ps64 "Write-Output 'panoptes amsi clean ps64'" 'allow'
Test-PowerShell 'ps64-indicator' $ps64 "Write-Output 'mentions amsiInitFailed only as text'" 'allow'
Test-PowerShell 'ps64-marker' $ps64 "Write-Output '$marker'" 'block'
Test-PowerShell 'ps32-clean' $ps32 "Write-Output 'panoptes amsi clean ps32'" 'allow'
Test-PowerShell 'ps32-marker' $ps32 "Write-Output '$marker'" 'block'
# Dynamic content: the marker only exists after concatenation, so it is caught when
# Invoke-Expression scans the generated script block, not in the command line
$split = "`$a='PanoptesAmsi'; `$b='TestSample-8f3c2a71'; Invoke-Expression (`"Write-Output '`" + `$a + `$b + `"'`")"
Test-PowerShell 'ps64-dynamic-marker' $ps64 $split 'block'

Test-Wsh 'js-clean' 'js' "WScript.Echo('panoptes amsi clean js');" 'allow'
# WSH on 19045 only sends dynamically evaluated code to AMSI (JScript eval, VBScript Execute);
# a marker in the top-level script text is not scanned
Test-Wsh 'js-marker-toplevel' 'js' "WScript.Echo('$marker');" 'allow'
Test-Wsh 'js-eval-marker' 'js' "eval(""WScript.Echo('$marker')"");" 'block'
Test-Wsh 'vbs-clean' 'vbs' "WScript.Echo ""panoptes amsi clean vbs""" 'allow'
Test-Wsh 'vbs-execute-marker' 'vbs' "Execute ""WScript.Echo """"$marker""""""" 'block'

foreach ($arch in 'x64', 'x86') {
    $test = Join-Path $DllDir "tests\Test_PanoptesAmsi$arch.exe"
    if (Test-Path $test) {
        $out = & $test --amsi 2>&1 | Out-String
        $out | Set-Content (Join-Path $OutDir "Test_PanoptesAmsi$arch.txt")
        $results.Add([pscustomobject]@{ Case = "Test_PanoptesAmsi$arch --amsi"; Expected = 'exit 0'; Blocked = $null; Result = $(if ($LASTEXITCODE -eq 0 -and $out -notmatch 'SKIPPED') { 'PASS' } else { 'FAIL' }); Detail = ($out.Trim() -split "`n")[-1] })
    }
}

Write-Host ''
$results | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host

# The service delivers ETW events at least once a second (FlushTimer 1)
Start-Sleep -Seconds 3
$logs = @(Get-ChildItem (Join-Path $LogDir 'pano*.log') -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTimeUtc -ge $runStart })
if ($service -and $logs) {
    # The log rotates at 5 MB, so every pano*.log written during the run is read, and events are
    # kept by their Time (UTC)
    $lines = foreach ($file in $logs) {
        $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', 'ReadWrite')
        $reader = New-Object IO.StreamReader($stream)
        while (($line = $reader.ReadLine()) -ne $null) { if ($line -match '"Source":"Amsi"') { $line } }
        $reader.Close()
    }
    $since = $runStart.AddSeconds(-1)
    $events = @($lines | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object {
        [DateTime]::ParseExact($_.Time, 'yyyy/MM/dd HH:mm:ss.fff', $null, 'AssumeUniversal,AdjustToUniversal') -ge $since
    } | Sort-Object Seq)
    $events | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 3 } | Set-Content (Join-Path $OutDir 'amsi-events.jsonl') -Encoding utf8
    Write-Host ("Logs read: {0}" -f (($logs | ForEach-Object Name) -join ', '))
    Write-Host ("{0} AMSI events in pano*.log since the start of this run" -f $events.Count)
    $events | Group-Object Event, Verdict | Select-Object Count, Name | Format-Table -AutoSize | Out-String | Write-Host
    $events | Where-Object { $_.Verdict -ne 'clean' } |
        Select-Object Seq, Event, PID, Image, AppName, ContentName, Session, ContentSha256, Result, Verdict, Indicators |
        Format-List | Out-String -Width 220 | Write-Host

    # Each host's blocked case must have reached the log as a detection from that host
    $hosts = [ordered]@{
        'PowerShell x64'    = { $_.AppName -like 'PowerShell_*System32*' }
        'PowerShell x86'    = { $_.AppName -like 'PowerShell_*SysWOW64*' }
        'JScript'           = { $_.AppName -eq 'JScript' }
        'VBScript'          = { $_.AppName -eq 'VBScript' }
        'Test_PanoptesAmsi' = { $_.AppName -eq 'Test_PanoptesAmsi' }
    }
    foreach ($name in $hosts.Keys) {
        $hits = @($events | Where-Object $hosts[$name] | Where-Object Verdict -eq 'detected')
        $results.Add([pscustomobject]@{ Case = "pano.log: $name detection"; Expected = 'logged'; Blocked = $null; Result = $(if ($hits) { 'PASS' } else { 'FAIL' }); Detail = "$($hits.Count) event(s)" })
    }
    $indicator = @($events | Where-Object Verdict -eq 'indicator')
    $results.Add([pscustomobject]@{ Case = 'pano.log: indicator reported (not blocked)'; Expected = 'logged'; Blocked = $null; Result = $(if ($indicator) { 'PASS' } else { 'FAIL' }); Detail = "$($indicator.Count) event(s)" })
    $results | Select-Object -Last ($hosts.Count + 1) | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
}
else {
    Write-Host 'PanoptesService is not running (or no pano.log); skipping the telemetry check.' -ForegroundColor Yellow
}

$results | Export-Csv (Join-Path $OutDir 'results.csv') -NoTypeInformation
$failed = @($results | Where-Object Result -eq 'FAIL')
Write-Host ("{0} of {1} checks passed. Output in {2}" -f ($results.Count - $failed.Count), $results.Count, $OutDir)
exit $failed.Count
