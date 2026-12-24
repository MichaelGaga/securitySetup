# Security Audit

A Windows app that checks a PC, the network it's on, and a business's email and accounts, then gives a score, plain-English fixes and a client-ready PDF report.

**Download:** [Latest release](https://github.com/MichaelGaga/securitySetup/releases/tag/latest).
- `Security-Audit-Setup.exe` installs it with a Start menu shortcut, an optional desktop icon and an uninstaller. It asks whether to install for just you (no admin password) or everyone on the PC.
- `Security-Audit-Windows.zip` is the portable copy. Unzip, then run `Security Audit.exe`.

## What it checks
- **This PC:** Windows version and support, updates, antivirus, firewall, disk encryption (BitLocker), screen lock, UAC, remote desktop, SMB1, Secure Boot, open ports.
- **Threat Detection** checks running programs for miner names, mining pool arguments, bulk database exports, copying of browser sign-in files and removal of recovery copies. It also checks startup programs, scheduled tasks, likely outbound connections from script hosts or temporary locations, and active and past Microsoft Defender threats. A CPU sample of at least 80% per process or GPU engine sample of at least 90% is informational. Only active Defender threats affect the score among Defender records.
  - These are snapshots. Backups, updates and approved scripts can trigger matches. Hidden or short-lived activity can be missed. Connection direction is inferred from ports. The scan cannot confirm infection or data theft.
  - Results may include matching startup and task names, process IDs, indicator categories and coverage counts. These checks never open databases or save raw command lines or destination addresses. Run a new scan on each PC to populate the section.
- **Accounts:** local Windows accounts, admins, accounts with no password, and staff email addresses against known data breaches (free XposedOrNot service).
- **Network:** devices on the network, router auto port opening (UPnP) and forwarded ports, Telnet/VNC/FTP left open, Wi-Fi security, what the internet can see (Shodan InternetDB), DNS servers.
- **Email domain:** SPF, DMARC and DKIM records.

It only reads. It never changes a setting, never tries passwords and never attacks anything. Only scan networks you own or have permission to check.

## Updates
Security Audit looks for a newer version when it opens, and installs it only when you press **Update now**. Results and settings are kept. **Check for updates** is at the bottom left. This is separate from scanning: it asks GitHub for the newest version number and sends nothing about the PC or its audits.

## Several PCs
Use the portable zip for this. Copy the whole folder to a USB stick and run it on each PC. Results collect in the stick's `Audit data` folder, and each PC shows up as a device.

## Building
Every push to `main` builds the exe on GitHub, self-tests it with a real scan, and replaces the Latest release. To build on your own PC, run `Build EXE.bat`. The installer recipe is `installer/SecurityAudit.iss` (Inno Setup 6). An installed copy keeps its results in `%APPDATA%\Security Audit`.
