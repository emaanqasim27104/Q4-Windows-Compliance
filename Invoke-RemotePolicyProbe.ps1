# One authorized Windows endpoint per job. No outbound port scans or policy changes.
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
 [Parameter(Mandatory)][ValidateRange(1,4)][int]$Slot,
 [switch]$Optimize
)
$ErrorActionPreference='Stop'
$targets=@('192.168.88.10','192.168.88.11','192.168.88.12','192.168.88.13')
$ports=@(80,3389,22,8291)
$target=$targets[$Slot-1]
$out=Join-Path $PSScriptRoot "Evidence\client-$Slot"
New-Item -ItemType Directory -Force -Path $out | Out-Null
$os=Get-CimInstance Win32_OperatingSystem
$start=[datetime]::UtcNow
$addresses=@(Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred |
 Where-Object { $_.IPAddress -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' } |
 Select-Object -ExpandProperty IPAddress -Unique)
$hosted=$env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted'
if (!$hosted -and $target -notin $addresses) { throw "This PC does not own the assigned address $target." }
$mode=if ($hosted) {'GitHub-hosted'} else {'Local lab'}
$problems=@()
$listenerOK=$true
try { $listening=@(Get-NetTCPConnection -State Listen) }
catch { $listenerOK=$false; $listening=@(); $problems+="Listener query: $_" }
Write-Host "Collected listeners for slot $Slot. Reading active firewall rules."
$profiles=@()
$rules=@()
$fwOK=$true
try {
 $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
  [ordered]@{Profile=$_.Name;Enabled=[string]$_.Enabled;DefaultInbound=[string]$_.DefaultInboundAction}
 })
 $inbound=Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound
 $rules=@(foreach ($rule in $inbound) {
  foreach ($filter in @($rule | Get-NetFirewallPortFilter)) {
   if ([string]$filter.Protocol -notin 'TCP','6','Any') { continue }
   $covered=@()
   foreach ($item in @($filter.LocalPort)) {
    foreach ($number in $ports) {
     if ($item -eq [string]$number -or ($item -match '^(\d+)-(\d+)$' -and $number -ge [int]$Matches[1] -and $number -le [int]$Matches[2])) { $covered+=$number }
    }
   }
   if ($covered.Count) {
    [ordered]@{Name=$rule.Name;Display=$rule.DisplayName;Enabled=[string]$rule.Enabled;Action=[string]$rule.Action;Profile=[string]$rule.Profile;Protocol=[string]$filter.Protocol;LocalPort=@($filter.LocalPort);Covered=$covered}
   }
  }
 })
} catch { $fwOK=$false; $problems+="Firewall query: $_" }
$checks=@(foreach ($n in $ports) {
 $bound=@($listening | Where-Object LocalPort -eq $n)
 $relevant=@($rules | Where-Object { $n -in $_.Covered -and $_.Enabled -eq 'True' })
 $state=if (!$listenerOK) {'Unknown'} elseif ($bound.Count) {'Listening'} else {'No listener'}
 [ordered]@{Port=$n;State=$state;Bindings=@($bound | ForEach-Object {$_.LocalAddress})
  EnabledAllow=@($relevant | Where-Object {$_.Action -eq 'Allow'}).Count
  EnabledBlock=@($relevant | Where-Object {$_.Action -eq 'Block'}).Count}
})
$term=Get-Service TermService
$deny=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
$configured=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
$rdp=[ordered]@{DenyConnections=$deny;Service=[string]$term.Status;ConfiguredPort=$configured;TCP3389=$checks[1].State}
$disk=[ordered]@{}
function Invoke-DiskTask([string]$Task,[string]$Option) {
 $log=Join-Path $out "$Task.txt"
 $err=Join-Path $out "$Task.stderr.txt"
 Write-Host "Starting $Task on C: at $([datetime]::UtcNow.ToString('o'))"
 $proc=New-Object System.Diagnostics.Process
 $proc.StartInfo.FileName="$env:SystemRoot\System32\defrag.exe"
 $proc.StartInfo.Arguments="C: $Option /U /V"
 $proc.StartInfo.UseShellExecute=$false
 $proc.StartInfo.CreateNoWindow=$true
 $proc.StartInfo.RedirectStandardOutput=$true
 $proc.StartInfo.RedirectStandardError=$true
 [void]$proc.Start()
 $stream=$proc.StandardOutput.ReadToEndAsync()
 $errors=$proc.StandardError.ReadToEndAsync()
 $proc.WaitForExit()
 $code=$proc.ExitCode
 $body=$stream.Result
 $stderr=$errors.Result
 $proc.Dispose()
 [IO.File]::WriteAllText($log,$body,[Text.Encoding]::Unicode)
 if ($stderr) { [IO.File]::WriteAllText($err,$stderr,[Text.Encoding]::Unicode) }
 Write-Host "Finished $Task with exit $code"
 $status=if ($code -eq 0 -and $body) {'Completed'} else {'Error'}
 $disk[$Task]=[ordered]@{Command="defrag C: $Option /U /V";Status=$status;ExitCode=$code;Output=$body;ErrorText=$stderr}

}
Invoke-DiskTask 'analysis' '/A'
if ($Optimize) { Invoke-DiskTask 'maintenance' '/O' }
$report=[ordered]@{Slot=$Slot;TargetIP=$target;ObservedPrivateIPv4=$addresses;AddressMatches=($target -in $addresses)
 Environment=$mode;HostName=$env:COMPUTERNAME;ActionsRun=$env:GITHUB_RUN_ID;StartUTC=$start.ToString('o')
 EndUTC=[datetime]::UtcNow.ToString('o');OS=$os.Caption;Build=$os.BuildNumber;Ports=$checks;RDP=$rdp
 FirewallProfiles=$profiles;FirewallQueryOK=$fwOK;InboundPortRules=$rules;Disk=$disk;Problems=$problems}
$report | ConvertTo-Json -Depth 12 | Set-Content "$out\audit.json" -Encoding UTF8
$lines=@(
 "Q4 / CLIENT $Slot    $mode    Run $env:GITHUB_RUN_ID"
 "Assigned $target    Observed $($addresses -join ', ')    Match $($report.AddressMatches)"
 "$($os.Caption)    Build $($os.BuildNumber)    $env:COMPUTERNAME"
 "RDP deny flag $deny    TermService $($term.Status)    Configured port $configured"
 "Firewall query $fwOK    Explicit inbound port rules $($rules.Count)"
 "TCP      Listener          Enabled allow / block (port-specific)"
 foreach ($p in $checks) { '{0,-8} {1,-17} {2} / {3}' -f $p.Port,$p.State,$p.EnabledAllow,$p.EnabledBlock }
 foreach ($k in $disk.Keys) { "$($disk[$k].Command)    $($disk[$k].Status)    Exit $($disk[$k].ExitCode)" }
 foreach ($issue in $problems) { "ERROR $issue" }
 "UTC $($report.EndUTC)"
)
$lines | Tee-Object -FilePath "$out\summary.txt"
if ($env:GITHUB_STEP_SUMMARY) { $lines | ForEach-Object { "    $_" } | Out-File $env:GITHUB_STEP_SUMMARY -Append -Encoding UTF8 }
