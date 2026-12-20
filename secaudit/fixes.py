"""Plain-English 'why it matters' and 'how to fix it' for every kind of finding."""

FIXES = {
    "startup": dict(
        area="Devices", effort="Review",
        why="An automatic launch uses a temporary or downloads folder, or hidden or encoded PowerShell. Installers can do this too.",
        steps=["Open Task Manager > Startup apps and check the listed entry and publisher.",
               "Ask IT to verify unfamiliar entries and run a full antivirus scan."]),
    "tasks": dict(
        area="Devices", effort="Review",
        why="A scheduled task uses a temporary or downloads folder, or hidden or encoded PowerShell. Approved maintenance can do this.",
        steps=["Open Task Scheduler and find the named task. Check its author, triggers and actions.",
               "Confirm the task with IT before changing it."]),
    "connections": dict(
        area="Devices", effort="Review",
        why="A script host or program in a temporary or downloads folder has a likely outbound internet connection. Updates can do this too.",
        steps=["Open Resource Monitor > Network and verify the process and destination. Process IDs can change.",
               "Ask IT to check network logs for the scan time if this was unexpected."]),
    "defender": dict(
        area="Devices", effort="Review",
        why="Microsoft Defender reported an active threat at scan time.",
        steps=["Open Windows Security > Virus & threat protection > Protection history.",
               "Check the affected items and follow Defender's recommended actions. Contact IT for help."]),
    "stealer": dict(
        area="Devices", effort="Review",
        why="Browser profile files can contain saved sign-in details. A profile backup may also copy these files.",
        steps=["Verify the program in Task Manager and check for a planned profile backup.",
               "If unexplained, notify IT and review account activity from a trusted device."]),
    "ransomware": dict(
        area="Devices", effort="Review",
        why="Removing recovery copies can make it harder to recover from ransomware. Backup maintenance can also do this.",
        steps=["Check whether backup maintenance was scheduled at the scan time.",
               "If unexpected, contact IT immediately and verify that separate backups are available."]),
    "mining": dict(
        area="Devices", effort="Review",
        why="A miner can use your PC's processing power without permission. A filename or pool address alone cannot confirm infection.",
        steps=["Check whether the owner approved mining on this PC.",
               "In Task Manager > Details, verify the program and publisher. Process IDs can be reused.",
               "If unexplained, ask IT to investigate and run a full antivirus scan."]),
    "harvesting": dict(
        area="Devices", effort="Review",
        why="Backups and migrations can look like data theft. The command alone cannot show whether data was read or sent anywhere.",
        steps=["Check the scan time against scheduled backups and approved migrations.",
               "Ask IT to verify the program, account and destination using activity logs. Process IDs can be reused.",
               "If unexplained, report possible data exposure and run a full antivirus scan."]),
    "os_unsupported": dict(
        area="Patching", effort="1 to 2 hours",
        why="This version of Windows no longer gets security fixes. New weaknesses found in it stay open "
            "forever, and attackers look for exactly these PCs.",
        steps=["Check the PC can run Windows 11: Settings > Windows Update shows it if it can.",
               "Back up the PC, then install the latest Windows 11 version.",
               "If the PC can't be upgraded, plan to replace it, and keep it off the internet until then."]),
    "os_extended": dict(
        area="Patching", effort="1 to 2 hours",
        why="Windows 10 only gets security fixes while it is on Microsoft's paid Extended Security Updates. "
            "When that ends, the PC stops being safe to use online.",
        steps=["Check Settings > Windows Update to see if the PC can move to Windows 11.",
               "Plan the upgrade or a replacement PC before the extended updates end."]),
    "os_version_old": dict(
        area="Patching", effort="1 hour",
        why="This Windows 11 version has passed its end of support date, so it no longer gets security fixes.",
        steps=["Open Settings > Windows Update and press Check for updates.",
               "Install the offered feature update (the newer Windows 11 version) and restart."]),
    "updates_stale": dict(
        area="Patching", effort="30 min",
        why="Windows hasn't installed updates in a while. Monthly updates close weaknesses that attackers already know about.",
        steps=["Open Settings > Windows Update and press Check for updates.",
               "Install everything offered and restart.",
               "Make sure updates aren't paused (the Pause updates option)."]),
    "updates_waiting": dict(
        area="Patching", effort="30 min",
        why="Updates have downloaded but aren't installed yet, so the fixes in them aren't protecting the PC.",
        steps=["Open Settings > Windows Update.", "Press Install or Restart now, then let the PC finish."]),
    "av_off": dict(
        area="Devices", effort="5 min",
        why="With no antivirus running, harmful files and downloads aren't caught before they run.",
        steps=["Open Windows Security > Virus & threat protection.",
               "Turn on Real-time protection, or start the antivirus app you pay for.",
               "Run a Quick scan once it's on."]),
    "av_outdated": dict(
        area="Devices", effort="5 min",
        why="The antivirus hasn't updated its list of known threats, so it misses newer ones.",
        steps=["Open Windows Security > Virus & threat protection > Protection updates.",
               "Press Check for updates."]),
    "firewall_off": dict(
        area="Devices", effort="5 min",
        why="The firewall blocks other devices from connecting to this PC. With it off, anything on the network can try.",
        steps=["Open Windows Security > Firewall & network protection.",
               "Turn the firewall on for every network type listed as off."]),
    "disk_unencrypted": dict(
        area="Devices", effort="20 min plus waiting",
        why="If this PC is lost or stolen, anyone can take the drive out and read every file on it.",
        steps=["Open Settings > Privacy & security > Device encryption (or search for 'Manage BitLocker').",
               "Turn it on and save the recovery key somewhere safe, not on this PC.",
               "Leave the PC on while it finishes encrypting."]),
    "disk_paused": dict(
        area="Devices", effort="5 min",
        why="BitLocker is set up but paused, so the drive isn't protected right now.",
        steps=["Search for 'Manage BitLocker' and press Resume protection."]),
    "screen_lock": dict(
        area="Devices", effort="5 min",
        why="An unattended PC that doesn't lock lets anyone walking past use it as the signed-in person.",
        steps=["Open Settings > Personalisation > Lock screen > Screen saver.",
               "Pick a wait of 10 minutes or less and tick 'On resume, display logon screen'."]),
    "uac_off": dict(
        area="Devices", effort="5 min plus restart",
        why="User Account Control is off, so any program can make system changes without asking.",
        steps=["Search for 'Change User Account Control settings'.",
               "Move the slider back to the default (second from top), press OK, then restart."]),
    "rdp_no_nla": dict(
        area="Devices", effort="5 min",
        why="Remote desktop lets people reach the sign-in screen before proving who they are, which makes attacks easier.",
        steps=["Open Settings > System > Remote Desktop.",
               "Turn on 'Require devices to use Network Level Authentication to connect'.",
               "If nobody uses remote desktop, turn Remote Desktop off."]),
    "rdp_on": dict(
        area="Devices", effort="5 min",
        why="Remote desktop is switched on. That's fine if it's used, but it's one more way in if it isn't.",
        steps=["If nobody connects to this PC remotely, open Settings > System > Remote Desktop and turn it off."]),
    "smb1": dict(
        area="Devices", effort="10 min plus restart",
        why="SMB1 is a very old file-sharing method with known holes. WannaCry ransomware spread through it.",
        steps=["Search for 'Turn Windows features on or off'.",
               "Untick 'SMB 1.0/CIFS File Sharing Support', press OK and restart."]),
    "secure_boot_off": dict(
        area="Devices", effort="15 min",
        why="Secure Boot stops harmful software loading before Windows starts. It's off on this PC.",
        steps=["Restart into the PC's firmware settings (Settings > System > Recovery > Advanced startup > UEFI Firmware Settings).",
               "Turn Secure Boot on, save and restart. Ask for help if you're unsure."]),
    "guest_on": dict(
        area="Accounts", effort="5 min",
        why="The Guest account lets anyone sign in to this PC without a password.",
        steps=["Search for 'Computer Management' > Local Users and Groups > Users.",
               "Right-click Guest > Properties, tick 'Account is disabled'."]),
    "builtin_admin_on": dict(
        area="Accounts", effort="5 min",
        why="The built-in Administrator account is a well-known target that password-guessing attacks try first.",
        steps=["Make sure you have another admin account you can sign in with.",
               "In Computer Management > Local Users and Groups > Users, disable 'Administrator'."]),
    "no_password": dict(
        area="Accounts", effort="5 min",
        why="This account can sign in with no password at all.",
        steps=["Sign in as that user (or an admin) and set a password in Settings > Accounts > Sign-in options.",
               "If the account isn't used, disable it."]),
    "daily_admin": dict(
        area="Accounts", effort="15 min",
        why="The account used every day has admin rights, so anything harmful it opens gets full control of the PC.",
        steps=["Create a separate admin account for installs and changes.",
               "Change the everyday account to a Standard user in Settings > Accounts > Other users."]),
    "many_admins": dict(
        area="Accounts", effort="10 min",
        why="Lots of accounts have admin rights. Each one is another way to take over the PC.",
        steps=["Review the admin list and change anyone who doesn't need it to a Standard user."]),
    "stale_account": dict(
        area="Accounts", effort="5 min",
        why="An account nobody has used in months is still switched on. Old accounts are often forgotten passwords waiting to be guessed.",
        steps=["If the person has left or the account isn't needed, disable it in Computer Management > Local Users and Groups."]),
    "risky_listen": dict(
        area="Devices", effort="10 min",
        why="This PC accepts connections from the network for a service that's often attacked.",
        steps=["Check whether that program is needed.", "If not, uninstall it or stop it starting with Windows.",
               "If it is, make sure the firewall only lets trusted devices reach it."]),
    "wifi_open": dict(
        area="Network", effort="10 min",
        why="This Wi-Fi has no password, so anyone nearby can join it and see unencrypted traffic.",
        steps=["Sign in to the router's settings page.", "Set Wi-Fi security to WPA2 or WPA3 with a strong password.",
               "Reconnect your devices with the new password."]),
    "wifi_weak": dict(
        area="Network", effort="10 min",
        why="This Wi-Fi uses old security (WEP or WPA) that can be cracked in minutes.",
        steps=["Sign in to the router's settings page.", "Change Wi-Fi security to WPA2 or WPA3.",
               "If the router can't, it's time to replace it."]),
    "internet_port_critical": dict(
        area="Network", effort="15 min",
        why="This service can be reached from anywhere on the internet. Automated bots try passwords on it constantly, "
            "putting the business at risk of ransomware.",
        steps=["Sign in to the router and remove the port forwarding rule for this port.",
               "If remote access is needed, use a VPN or a remote support tool instead.",
               "Run this scan again to confirm it's closed."]),
    "internet_port": dict(
        area="Network", effort="15 min",
        why="A port is reachable from the internet. If nobody needs it from outside, it's an open door.",
        steps=["Sign in to the router and check its port forwarding list.",
               "Remove any rule that isn't needed, then run this scan again."]),
    "internet_vulns": dict(
        area="Network", effort="1 hour",
        why="Public scanners list known weaknesses in software reachable at your internet address.",
        steps=["Update the router's firmware and anything forwarded through it.",
               "Remove port forwarding rules that aren't needed, then run this scan again."]),
    "upnp_on": dict(
        area="Network", effort="5 min",
        why="UPnP lets any device on the network open ports to the internet by itself, without asking anyone.",
        steps=["Sign in to the router's settings page.", "Find UPnP (often under Advanced or NAT) and turn it off.",
               "If a game console or app stops working, add a specific port rule for it instead."]),
    "telnet_open": dict(
        area="Network", effort="15 min",
        why="Telnet sends logins in plain text and is a favourite target for bots that take over cameras and routers.",
        steps=["Sign in to the device's settings and turn off Telnet.",
               "Update its firmware and change its admin password.",
               "If Telnet can't be turned off, keep the device off the internet or replace it."]),
    "vnc_open": dict(
        area="Network", effort="10 min",
        why="Screen sharing (VNC) is open on this device. VNC is often set up with weak or no passwords.",
        steps=["If nobody uses it, turn it off on that device.", "If it's needed, set a strong password and don't forward it to the internet."]),
    "ftp_open": dict(
        area="Network", effort="10 min",
        why="FTP sends passwords and files unencrypted across the network.",
        steps=["Turn FTP off on that device if it isn't used.", "If files must be shared, use SFTP or a cloud folder instead."]),
    "unknown_devices": dict(
        area="Network", effort="15 min",
        why="There are devices on the network that couldn't be identified. Every device should be one you know about.",
        steps=["Check the list on the Network page (Connected devices).",
               "Match each one to a real device. The router's device list often shows names.",
               "Anything you can't account for: change the Wi-Fi password and reconnect only your devices."]),
    "no_spf": dict(
        area="Network", effort="20 min",
        why="Without an SPF record, anyone can send email that claims to come from your domain.",
        steps=["Sign in where your domain's DNS is managed.",
               "Add the SPF TXT record your email provider gives (for Microsoft 365: v=spf1 include:spf.protection.outlook.com -all)."]),
    "no_dmarc": dict(
        area="Network", effort="20 min",
        why="Without DMARC, email providers don't know to reject fake emails sent in your name.",
        steps=["Sign in where your domain's DNS is managed.",
               "Add a TXT record at _dmarc with: v=DMARC1; p=quarantine; rua=mailto:you@yourdomain",
               "After a few weeks of clean reports, change p=quarantine to p=reject."]),
    "dmarc_none": dict(
        area="Network", effort="10 min",
        why="DMARC is set to 'none', which only watches. Fake emails in your name still get delivered.",
        steps=["Change the _dmarc record's p=none to p=quarantine, then later p=reject."]),
    "no_dkim": dict(
        area="Network", effort="20 min",
        why="No DKIM signing was found, so receivers can't verify your emails weren't changed or faked.",
        steps=["Turn on DKIM in your email provider's admin centre (Microsoft 365: Defender > Email authentication).",
               "Add the DNS records it gives you."]),
    "known_holes": dict(
        area="Network", effort="30 min",
        why="This device reports software with publicly known security holes. Attackers on the network, "
            "or on the internet if the device is reachable from there, use lists of exactly these.",
        steps=["Install the latest firmware or software update for the device from its maker's website or its own settings page.",
               "If the maker no longer offers updates, plan to replace it, and switch off the service if it isn't needed.",
               "Rescan afterwards to confirm it reports a newer version."]),
    "old_name_lookup": dict(
        area="Network", effort="15 min per PC, or once for all with Group Policy",
        why="When this PC can't find a name (like a mistyped shared folder), it asks every device on the network. "
            "Anyone on the same network can answer 'that's me', and the PC sends them its sign-in details, "
            "which can then be cracked offline.",
        steps=["Turn off LLMNR: open Group Policy (gpedit.msc) > Computer Configuration > Administrative Templates > "
               "Network > DNS Client, and set 'Turn off multicast name resolution' to Enabled. On Windows Home, set the "
               "registry value HKLM\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient EnableMulticast to 0.",
               "Turn off NetBIOS: Control Panel > Network and Sharing Center > Change adapter settings > the network adapter > "
               "Properties > Internet Protocol Version 4 > Properties > Advanced > WINS > Disable NetBIOS over TCP/IP.",
               "For several PCs, set both with Group Policy or Intune so every PC gets them."]),
    "breached": dict(
        area="Accounts", effort="15 min",
        why="This email address appears in a known data breach. If the same password is used anywhere, attackers already have it.",
        steps=["Change the password for this email account, and anywhere the same password was used.",
               "Turn on 2-step sign-in (an app or text code) for the account.",
               "Use a password manager so every site gets its own password."]),
    "exposed_admin": dict(
        area="Network", effort="15 min",
        why="A management or sign-in page on this device answers anyone on the network. If it still has its "
            "default or a weak password, someone could take the device over.",
        steps=["Open the device's page and sign in.",
               "Set a long, unique admin password, and turn off remote or internet access to the page if it isn't needed.",
               "If it's a router, camera or printer, check the maker's app or site for a firmware update too."]),
    "anon_ftp": dict(
        area="Network", effort="15 min",
        why="This device's file service (FTP) lets anyone in with no password at all. Whatever it shares can be read, "
            "and often written to, by anyone on the network.",
        steps=["Sign in to the device and turn off anonymous or guest FTP access.",
               "If file sharing is needed, require a password, or switch to a service that encrypts (SFTP).",
               "Turn the FTP service off entirely if nothing uses it."]),
    "plaintext_service": dict(
        area="Network", effort="30 min",
        why="This service sends everything, passwords included, as plain text that anyone on the network can read.",
        steps=["Turn the service off if nothing needs it.",
               "If it's needed, replace it with an encrypted version (for example SSH in place of Telnet).",
               "Limit which devices can reach it."]),
    "exposed_database": dict(
        area="Network", effort="30 min",
        why="A service that should stay private is reachable from the wider network. If it has no password, or a weak "
            "one, its data can be read, changed or wiped.",
        steps=["Set a strong password on the service and turn on its access controls.",
               "Bind it to localhost or a trusted network only, so it isn't reachable from the whole LAN.",
               "Turn it off if this device shouldn't be running it."]),
    "weak_tls": dict(
        area="Network", effort="30 min",
        why="This device's secure pages use an outdated or untrustworthy certificate or protocol, so the lock in the "
            "browser can't be relied on and the connection may be readable.",
        steps=["Update the device's firmware or software, which usually brings newer, safe settings.",
               "Replace an expired or self-signed certificate with a current one.",
               "Turn off old TLS versions (1.0 and 1.1) in the device's settings if it offers the choice."]),
    "reachable_hole": dict(
        area="Network", effort="30 min to 1 hour",
        why="A known security hole in this device's software isn't just listed, it's reachable right now from the "
            "network, so it's the first thing worth closing.",
        steps=["Update the software or firmware to a version that fixes the hole.",
               "If no update exists yet, turn the service off or limit which devices can reach it.",
               "Rescan afterwards to confirm the hole is closed."]),
}
