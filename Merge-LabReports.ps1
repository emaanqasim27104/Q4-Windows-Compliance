# Merge the four local records copied into Evidence/client-1 through client-4.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceRoot)
$ErrorActionPreference='Stop'
$records=@(foreach ($id in 1..4) {
 $record=Get-Content -Raw -Encoding UTF8 (Join-Path $EvidenceRoot "client-$id\audit.json") | ConvertFrom-Json
 if ($record.Slot -ne $id -or $record.TargetIP -ne "192.168.88.$(9+$id)") {throw "Slot $id does not match the exam matrix"}
 if ($record.Environment -ne 'Local lab' -or !$record.AddressMatches -or $record.TargetIP -notin $record.ObservedPrivateIPv4) {throw "Slot $id has no verified LAN address"}
 if (($record.Ports.Port -join ',') -ne '80,3389,22,8291') {throw "Missing port profile in slot $id"}
 if (!$record.FirewallQueryOK -or $record.Problems.Count -or $record.Disk.maintenance.Status -ne 'Completed') {Write-Warning "Review slot $id before sign-off"}
 $record
})
$target=Join-Path $EvidenceRoot 'Q4-Classroom.json'
if (Test-Path $target) {throw 'Archive the previous classroom file before merging again.'}
[ordered]@{CapturedUTC=[datetime]::UtcNow.ToString('o');clients=$records} | ConvertTo-Json -Depth 14 | Set-Content $target -Encoding UTF8
Write-Host "Created $target"
