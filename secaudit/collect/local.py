"""Reads this PC's security settings. Read-only: nothing here changes a setting.

One PowerShell run collects everything as JSON. Each part is wrapped so a check that
can't run (no permission, older Windows) just comes back empty instead of failing.
Works without admin rights.
"""

import os
import socket
from typing import Any, Dict

from ..ps import IS_WINDOWS, run_ps

SCRIPT = r"""
$r = @{}
function Try-It($name, [scriptblock]$block) { try { $r[$name] = & $block } catch { $r[$name] = $null } }

Try-It 'os' {
  $o = Get-CimInstance Win32_OperatingSystem
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  @{ caption = $o.Caption; version = $o.Version; build = [int]$o.BuildNumber; ubr = $cv.UBR;
     display_version = $cv.DisplayVersion; release_id = $cv.ReleaseId; edition = $cv.EditionID;
     installation_type = $cv.InstallationType; product_type = [int]$o.ProductType;
     last_boot = $o.LastBootUpTime.ToString('s'); computer = $env:COMPUTERNAME }
}
Try-It 'hardware' {
  $c = Get-CimInstance Win32_ComputerSystem
  $b = Get-CimInstance Win32_SystemEnclosure
  @{ maker = $c.Manufacturer; model = $c.Model; pc_type = [int]$c.PCSystemType;
     chassis = @($b.ChassisTypes) ; user = $c.UserName; domain = $c.Domain; part_of_domain = $c.PartOfDomain }
}
Try-It 'hotfixes' {
  @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending |
    Select-Object -First 5 | ForEach-Object { @{ id = $_.HotFixID; installed = $_.InstalledOn.ToString('s') } })
}
Try-It 'update_history' {
  $s = New-Object -ComObject Microsoft.Update.Session
  $q = $s.CreateUpdateSearcher()
  $n = $q.GetTotalHistoryCount()
  $h = if ($n -gt 0) { $q.QueryHistory(0, [Math]::Min($n, 30)) } else { @() }
  @($h | Where-Object { $_.ResultCode -eq 2 } | ForEach-Object { @{ title = $_.Title; date = $_.Date.ToLocalTime().ToString('s') } })
}
Try-It 'av_products' {
  @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct |
    ForEach-Object { @{ name = $_.displayName; state = [int]$_.productState } })
}
Try-It 'defender' {
  $m = Get-MpComputerStatus
  @{ realtime = $m.RealTimeProtectionEnabled; av_enabled = $m.AntivirusEnabled; sig_age = $m.AntivirusSignatureAge;
     tamper = $m.IsTamperProtected; mode = "$($m.AMRunningMode)" }
}
Try-It 'firewall' {
  @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { @{ name = "$($_.Name)"; enabled = [bool]($_.Enabled -eq 1 -or "$($_.Enabled)" -eq 'True') } })
}
Try-It 'third_party_fw' {
  @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct | ForEach-Object { @{ name = $_.displayName; state = [int]$_.productState } })
}
Try-It 'bitlocker' {
  $drive = $env:SystemDrive
  $shell = New-Object -ComObject Shell.Application
  $v = $shell.NameSpace($drive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection')
  @{ drive = $drive; protection = $v }
}
Try-It 'secure_boot' { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State').UEFISecureBootEnabled }
Try-It 'uac' {
  $p = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
  @{ enable_lua = $p.EnableLUA; consent_admin = $p.ConsentPromptBehaviorAdmin; inactivity = $p.InactivityTimeoutSecs }
}
Try-It 'screensaver' {
  $d = Get-ItemProperty 'HKCU:\Control Panel\Desktop'
  $pol = Get-ItemProperty 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop'
  @{ active = $d.ScreenSaveActive; secure = $d.ScreenSaverIsSecure; timeout = $d.ScreenSaveTimeOut;
     pol_secure = $pol.ScreenSaverIsSecure; pol_timeout = $pol.ScreenSaveTimeOut }
}
Try-It 'rdp' {
  $t = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
  $w = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
  @{ deny = $t.fDenyTSConnections; nla = $w.UserAuthentication; port = $w.PortNumber }
}
Try-It 'smb1' {
  $c = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10'
  $s = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
  @{ client_start = $c.Start; server_value = $s.SMB1 }
}
Try-It 'autorun' { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer').NoDriveTypeAutoRun }
Try-It 'local_users' {
  @(Get-LocalUser | ForEach-Object { @{ name = $_.Name; enabled = [bool]$_.Enabled; password_required = [bool]$_.PasswordRequired;
     last_logon = if ($_.LastLogon) { $_.LastLogon.ToString('s') } else { $null };
     password_last_set = if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString('s') } else { $null };
     password_expires = if ($_.PasswordExpires) { $_.PasswordExpires.ToString('s') } else { $null };
     description = $_.Description; sid = "$($_.SID)"; source = "$($_.PrincipalSource)" } })
}
Try-It 'admins' {
  $names = @()
  try { $names = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { "$($_.Name)" }) }
  catch {
    $g = [ADSI]"WinNT://./$((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]),group"
    $names = @($g.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('AdsPath', 'GetProperty', $null, $_, $null) -replace '^WinNT://', '' -replace '/', '\' })
  }
  $names
}
Try-It 'me' {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p = New-Object Security.Principal.WindowsPrincipal($id)
  @{ name = $id.Name; is_admin_group = [bool]($id.Groups | Where-Object { $_.Value -eq 'S-1-5-32-544' }); elevated = $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
}
Try-It 'listening' {
  $procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
  @(Get-NetTCPConnection -State Listen | ForEach-Object { @{ address = $_.LocalAddress; port = [int]$_.LocalPort; pid = [int]$_.OwningProcess; process = $procs[[int]$_.OwningProcess] } })
}
Try-It 'net' {
  @(Get-NetIPConfiguration | Where-Object { $_.IPv4Address -and $_.NetAdapter.Status -eq 'Up' } | ForEach-Object {
    @{ alias = $_.InterfaceAlias; description = $_.InterfaceDescription;
       ipv4 = "$($_.IPv4Address[0].IPAddress)"; prefix = [int]$_.IPv4Address[0].PrefixLength;
       gateway = if ($_.IPv4DefaultGateway) { "$($_.IPv4DefaultGateway[0].NextHop)" } else { $null };
       dns = @($_.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique);
       mac = "$($_.NetAdapter.MacAddress)"; profile = "$($_.NetProfile.NetworkCategory)"; network_name = "$($_.NetProfile.Name)" } })
}
Try-It 'name_lookup' {
  $pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -ErrorAction SilentlyContinue
  @{ llmnr_policy = $pol.EnableMulticast;
     netbios = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' |
       ForEach-Object { @{ adapter = $_.Description; option = [int]$_.TcpipNetbiosOptions } }) }
}
Try-It 'shares' { @(Get-SmbShare | Where-Object { $_.Name -notmatch '\$$' } | ForEach-Object { @{ name = $_.Name; path = $_.Path } }) }
Try-It 'wifi' { (netsh wlan show interfaces) -join "`n" }
$r | ConvertTo-Json -Depth 6 -Compress
"""


def collect() -> Dict[str, Any]:
    """Everything about this PC, as plain data. Empty parts mean 'couldn't check'."""
    facts = run_ps(SCRIPT, timeout=180) if IS_WINDOWS else None
    facts = facts if isinstance(facts, dict) else {}
    facts.setdefault("os", {})
    if not facts["os"]:
        facts["os"] = {"computer": socket.gethostname(), "caption": "", "build": 0}
    facts["platform"] = "windows" if IS_WINDOWS else os.name
    return facts
