"""Asks Windows Update which updates are waiting to be installed. Read-only search;
it can take a minute or two, so it runs as its own step."""

from typing import Any, Dict, Optional

from ..ps import IS_WINDOWS, as_list, run_ps

SCRIPT = r"""
$s = New-Object -ComObject Microsoft.Update.Session
$q = $s.CreateUpdateSearcher()
$q.Online = $true
$res = $q.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
@{ ok = $true; updates = @($res.Updates | ForEach-Object { @{ title = $_.Title; severity = "$($_.MsrcSeverity)";
   security = [bool](@($_.Categories | Where-Object { $_.Name -match 'Security' }).Count) } }) } | ConvertTo-Json -Depth 4 -Compress
"""


def collect(timeout: int = 240) -> Optional[Dict[str, Any]]:
    if not IS_WINDOWS:
        return None
    r = run_ps(SCRIPT, timeout=timeout)
    if not isinstance(r, dict):
        return None
    r["updates"] = as_list(r.get("updates"))
    return r
