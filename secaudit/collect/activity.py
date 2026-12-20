"""Point-in-time process checks. Only fixed signal codes and PIDs leave PowerShell."""

from ..ps import run_ps

SIGNALS = {
    "miner": ("mining", "known miner filename"),
    "pool": ("mining", "Stratum mining pool argument"),
    "browser": ("harvesting", "copy or query of a browser login or cookie database"),
    "credentials": ("stealer", "a script or archiver referencing a browser key store"),
    "recovery": ("ransomware", "a command to remove Windows recovery copies"),
    "export": ("harvesting", "bulk database export"),
}

# Keep command lines inside the collector. Even an unmatched command may contain passwords.
_CLASSIFY = r"""
$hidden = 0
$hits = @(foreach ($p in $processes) {
    if ($p.ProcessId -in 0,4,$PID) { continue }
    $name = $p.Name
    $cmd = $p.CommandLine
    if (!$cmd) { $hidden++ }
    $signal = $null
    if ($name -match '^(xmrig(-proxy)?|t-rex|lolminer|nbminer|teamredminer|phoenixminer|gminer)\.exe$') {
        $signal = 'miner'
    } elseif ($cmd -match '(?:^|[\s"''=])stratum(?:\+(?:tcp|ssl|tls))?://[^\s"'']+') {
        $signal = 'pool'
    }
    if ($signal) { @{code=$signal; process_id=$p.ProcessId} }

    if (($name -eq 'vssadmin.exe' -and $cmd -match '\bdelete\s+shadows\b') -or
        ($name -eq 'wmic.exe' -and $cmd -match '\bshadowcopy\b.*\bdelete\b') -or
        ($name -eq 'wbadmin.exe' -and $cmd -match '\bdelete\s+catalog\b')) {
        @{code='recovery'; process_id=$p.ProcessId}
    }
    if ($name -match '^(7z|rar|powershell|pwsh|cmd|pythonw?)\.exe$' -and
        $cmd -match '\\(?:Local State|logins\.json)(?:["''\s]|$)' -and
        $cmd -match '\b(copy|copy2|copyfile|copy-item|compress-archive|a|add)\b') {
        @{code='credentials'; process_id=$p.ProcessId}
    }
    if (($name -match '^(mysqldump|mariadb-dump)\.exe$' -and $cmd -cmatch '(?:^|\s)(?:--all-databases|-A)(?:\s|$)') -or
        ($name -eq 'pg_dumpall.exe' -and $cmd -and $cmd -notmatch '\s(--help|--version|--globals-only|--roles-only|--schema-only)(\s|$)')) {
        @{code='export'; process_id=$p.ProcessId}
    } elseif ($cmd -match '\\(?:Login Data|Network\\Cookies|cookies\.sqlite|key4\.db)(?:["''\s]|$)' -and
        ($name -match '^(sqlite3|robocopy|xcopy|7z|rar)\.exe$' -or
         ($name -match '^(powershell|pwsh|cmd|pythonw?|wscript|cscript)\.exe$' -and
          $cmd -match '\b(copy|copy2|copyfile|copy-item|compress-archive|sqlite3|select)\b'))) {
        @{code='browser'; process_id=$p.ProcessId}
    }
})
@{hidden=$hidden; hits=$hits} | ConvertTo-Json -Depth 3 -Compress
"""

_SCRIPT = r"""
try {
    $processes = @(Get-CimInstance Win32_Process -Property Name,ProcessId,CommandLine -ErrorAction Stop)
    if (!$processes.Count) { throw 'No process data' }
} catch {
    '{}'
    exit
}
""" + _CLASSIFY


def collect():
    result = run_ps(_SCRIPT, timeout=20)
    if not isinstance(result, dict) or not isinstance(result.get("hits"), list):
        return None
    return result
