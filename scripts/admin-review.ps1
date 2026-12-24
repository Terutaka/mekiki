#requires -Version 7.2
[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidateSet('approve','revoke')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$')][string]$Package,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+(?:-[a-z0-9-]+(?:\.[a-z0-9-]+)*)?$')][string]$Version,
    [Parameter(Mandatory)][ValidateLength(1,500)][string]$Reason,
    [string]$Repository,
    [string]$Sha512,
    [string]$Request
)
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$WhatIfPreference -and !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator privileges required'
}
$root = 'C:\Program Files\MekikiReviews'
if ([Environment]::GetFolderPath('ProgramFiles') -ne 'C:\Program Files') {
    throw 'Unsupported Program Files location'
}
$name = "$Package@$Version"
$key = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($name))).ToLowerInvariant()
$path = Join-Path $root "$key.jsonl"
$record = [ordered]@{
    name=$name
    actor=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    reason=$Reason.Trim()
    time=[DateTime]::UtcNow.ToString('o')
    decision='revoked'
}
if (!$record.reason) { throw 'Reason required' }
if ($Action -eq 'approve') {
    if (!$Repository -or !$Request -or $Repository -notmatch '^[a-z0-9_.-]+/[a-z0-9_.-]+$') {
        throw 'Provide the expected repository and a reviewed request file'
    }
    if ($Request -notmatch '^[A-Za-z]:\\' -or [IO.FileInfo]::new($Request).Length -gt 65536) {
        throw 'Supply a small local JSON file'
    }
    $review = [IO.File]::ReadAllText($Request) | ConvertFrom-Json -AsHashtable -Depth 10
    $report = $review.report
    if ($review.name -cne $name -or $review.tool -cne '2026.12.8' -or $Sha512 -cnotmatch '^[a-f0-9]{128}$' -or $report.npm_sha512 -cne $Sha512 -or
        $report.target -cne $Package -or $report.ecosystem -cne 'npm' -or $report.resolved_repo -cne $Repository -or
        $report.status -cne 'Warn' -or $report.recommended_action -cne 'review_warnings' -or
        $report.risk_flags.Count -ne 0 -or $report.checks.Count -ne 11) { throw 'Request mismatch' }
    $expected = 'existence','typosquatting','package_status','archive_status','repository_backlink','slopsquatting','known_vulnerabilities','openssf_scorecard','license','install_hooks','prompt_injection'
    foreach ($id in $expected) {
        $items = @($report.checks | Where-Object { $_.name -ceq $id })
        if ($items.Count -ne 1) { throw "Missing or duplicate check $id" }
        if ($id -eq 'openssf_scorecard') {
            if ($items[0].status -cne 'Warn' -or $items[0].detail -cne 'scorecard data unavailable') {
                throw 'Only missing Scorecard data qualifies'
            }
        } elseif ($items[0].status -cne 'Pass') { throw "Blocking check $id" }
    }
    $record.tool = $review.tool
    $record.report = $report
    $record.decision = 'approved'
}
if (!$PSCmdlet.ShouldProcess("$name $Repository", "$Action local administrator review")) { return }
[IO.Directory]::CreateDirectory($root) | Out-Null
foreach ($item in @($root, $path)) {
    if ((Test-Path -LiteralPath $item) -and ((Get-Item -LiteralPath $item -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Review directory and log must not be links'
    }
}
$line = ConvertTo-Json -InputObject $record -Compress -Depth 12
if ([Text.Encoding]::UTF8.GetByteCount($line) -gt 60000) { throw 'Record too large' }
[IO.File]::AppendAllText($path, $line + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
Write-Output "$name $($record.decision)"
