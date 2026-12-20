"""Read-only Windows indicators. Filter sensitive records before returning JSON."""

from ..ps import run_ps

_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$result = @{}
function Check($key, [scriptblock]$read) {
    try {
        $result[$key] = @(& $read)
    } catch {
        $result[$key] = $null
    }
}
function RiskyLaunch($line) {
    $line -match '(?i)(?:\\temp\\|%temp%\\|\\downloads\\)[^"]*\.(exe|ps1|vbs|js|bat|cmd)\b' -or
    ($line -match '\b(?:powershell|pwsh)(?:\.exe)?\b' -and
     $line -match '(?:^|\s)-(?:enc(?:odedcommand)?\s+|w(?:indowstyle)?\s+hidden\b)')
}
Check startup {
    foreach ($s in (Get-CimInstance Win32_StartupCommand -Property Name,Command)) {
        if (RiskyLaunch $s.Command) { [string]$s.Name }
    }
}
Check tasks {
    foreach ($t in (Get-ScheduledTask)) {
        if ($t.State -eq 'Disabled') { continue }
        foreach ($a in $t.Actions) {
            if (RiskyLaunch "$($a.Execute) $($a.Arguments)") { [string]$t.TaskName; break }
        }
    }
}
Check connections {
    $programs = @{}
    foreach ($p in (Get-CimInstance Win32_Process -Property ProcessId,Name,ExecutablePath)) {
        $programs[[int]$p.ProcessId] = $p
    }
    foreach ($c in (Get-NetTCPConnection)) {
        # A dynamic local port and lower remote port suggest an outbound session.
        if ($c.State -ne 'Established' -or $c.LocalPort -lt 49152 -or $c.RemotePort -ge 49152) { continue }
        $ip = [ipaddress]$c.RemoteAddress
        if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
        if ([ipaddress]::IsLoopback($ip) -or $ip.IsIPv6LinkLocal -or
            $ip.ToString() -match '^(10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|f[cd][0-9a-f]{2}:)') { continue }
        $p = $programs[[int]$c.OwningProcess]
        if ($p.Name -match '^(powershell|pwsh|mshta|wscript|cscript)\.exe$' -or
            $p.ExecutablePath -match '\\(temp|downloads)\\') { [int]$p.ProcessId }
    }
}
Check defender {
    foreach ($t in (Get-MpThreat)) {
        $family = if ($t.ThreatName -match 'ransom|filecoder') { 'ransom' }
                  elseif ($t.ThreatName -match 'steal|pws:|keylog|password|spyware') { 'stealer' }
                  else { 'other' }
        if ($t.IsActive) { "active_$family" } else { "past_$family" }
    }
}
Check cpu {
    $samples = @(Get-CimInstance Win32_PerfFormattedData_PerfProc_Process)
    if (!$samples.Count) { throw 'No CPU counters' }
    foreach ($s in $samples) {
        if ($s.IDProcess -gt 0 -and $s.PercentProcessorTime / [Environment]::ProcessorCount -ge 80) {
            [int]$s.IDProcess
        }
    }
}
Check gpu {
    $samples = @(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine)
    if (!$samples.Count) { throw 'No GPU counters' }
    foreach ($s in $samples) {
        if ($s.UtilizationPercentage -ge 90 -and $s.Name -match '^pid_(\d+)_') { [int]$Matches[1] }
    }
}
$result | ConvertTo-Json -Compress -Depth 3
"""


def collect():
    result = run_ps(_SCRIPT, timeout=35)
    return result if isinstance(result, dict) else {}
