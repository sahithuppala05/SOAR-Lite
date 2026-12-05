<#
.SYNOPSIS
    Stage 1 (SOAR-Lite): Filters noisy security logs to isolate suspicious external IP events.
.DESCRIPTION
    Reads raw authentication/firewall/web logs (or live Windows Security Event ID 4625 logs),
    drops benign noise, private RFC 1918/loopback IPs, and allowlisted IPs, then exports
    a deduplicated CSV sorted by hit count for Stage 2 Python enrichment.
.EXAMPLE
    .\scripts\filter_logs.ps1 -InputLog .\samples\auth_sample.log -OutputCsv .\samples\filtered_events.csv
.EXAMPLE
    .\scripts\filter_logs.ps1 -FromWindowsSecurityLog -MaxEvents 200 -OutputCsv .\samples\win_failed_logons.csv
#>

param(
    [string]$InputLog = ".\samples\auth_sample.log",
    [string]$OutputCsv = ".\samples\filtered_events.csv",
    [string]$AllowlistPath = ".\config\allowlist.txt",
    [switch]$FromWindowsSecurityLog,
    [int]$MaxEvents = 500
)

# Load allowlisted IPs
$allowlist = @()
if (Test-Path $AllowlistPath) {
    $allowlist = Get-Content -Path $AllowlistPath |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and -not $_.StartsWith("#") }
}

# Actionable security patterns (customize for additional log sources)
$suspiciousPattern = "Failed password|Invalid user|BLOCK|DENY|401|403|EventID=4625"
$ipRegex = "\b(?:\d{1,3}\.){3}\d{1,3}\b"

# Non-routable / private / documentation IPv4 prefixes to drop as noise
$nonPublicIpRegex = "^(0\.|10\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|127\.|169\.254\.|172\.(1[6-9]|2\d|3[0-1])\.|192\.0\.2\.|192\.168\.|198\.51\.100\.|203\.0\.113\.|22[4-9]\.|23\d\.|24\d\.|25[0-5]\.)"

function Test-ValidPublicIPv4 {
    param([string]$Ip)
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$parsed)) {
        return $false
    }
    if ($parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return $false
    }
    if ($Ip -match $nonPublicIpRegex) {
        return $false
    }
    return $true
}

$results = New-Object System.Collections.Generic.List[object]
$totalLines = 0
$matchedLines = 0

if ($FromWindowsSecurityLog) {
    Write-Host "[*] Reading up to $MaxEvents Windows Security Event ID 4625 (Failed Logon) events..."
    try {
        $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625 } -MaxEvents $MaxEvents -ErrorAction Stop
    }
    catch {
        Write-Error "Could not read Windows Security log (Run PowerShell as Administrator): $_"
        exit 1
    }

    foreach ($evt in $events) {
        $totalLines++
        $msg = ($evt.Message -replace "\r?\n", " ").Trim()
        $matches = [regex]::Matches($msg, $ipRegex)
        foreach ($m in $matches) {
            $ip = $m.Value
            if ((Test-ValidPublicIPv4 -Ip $ip) -and ($allowlist -notcontains $ip)) {
                $matchedLines++
                $results.Add([PSCustomObject]@{
                    SourceIP   = $ip
                    MatchedLog = "EventID=4625 Time=$($evt.TimeCreated.ToString('s')) $msg"
                })
            }
        }
    }
}
else {
    if (-not (Test-Path $InputLog)) {
        Write-Error "Input log file not found: $InputLog"
        exit 1
    }

    Get-Content -Path $InputLog | ForEach-Object {
        $totalLines++
        $line = $_

        if ($line -match $suspiciousPattern) {
            $matches = [regex]::Matches($line, $ipRegex)
            foreach ($m in $matches) {
                $ip = $m.Value
                if ((Test-ValidPublicIPv4 -Ip $ip) -and ($allowlist -notcontains $ip)) {
                    $matchedLines++
                    $results.Add([PSCustomObject]@{
                        SourceIP   = $ip
                        MatchedLog = $line.Trim()
                    })
                }
            }
        }
    }
}

# Deduplicate by IP and count occurrences to reduce alert fatigue
$summary = $results | Group-Object -Property SourceIP | ForEach-Object {
    [PSCustomObject]@{
        SourceIP    = $_.Name
        EventCount  = $_.Count
        SampleEvent = $_.Group[0].MatchedLog
    }
} | Sort-Object -Property EventCount -Descending

$outputDir = Split-Path -Path $OutputCsv -Parent
if ($outputDir -and -not (Test-Path $outputDir)) {
    New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
}

$summary | Export-Csv -Path $OutputCsv -NoTypeInformation -Encoding UTF8

$reduction = if ($totalLines -gt 0) {
    [math]::Round((1 - ($summary.Count / $totalLines)) * 100, 1)
} else { 0 }

Write-Host "[+] Processed $totalLines raw log lines ($matchedLines suspicious external hits)."
Write-Host "[+] Reduced to $($summary.Count) unique external IPs ($reduction% volume reduction)."
Write-Host "[+] Filtered CSV saved to: $OutputCsv"
