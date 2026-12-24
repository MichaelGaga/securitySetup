; Windows installer for Security Audit, built with Inno Setup 6.
; GitHub builds it on every push (see .github/workflows/build.yml). To build it yourself,
; build the exe first, then run:  iscc /DAppVersion=1.1.0 installer\SecurityAudit.iss

#ifndef AppVersion
  #define AppVersion "1.2.0"
#endif

[Setup]
AppId={{3D32ECC0-FDF3-467B-9AAE-CC592FFCD273}
AppName=Security Audit
AppVersion={#AppVersion}
AppVerName=Security Audit {#AppVersion}
AppPublisher=Mike's Modding Workshop
AppPublisherURL=https://github.com/MichaelGaga/securitySetup
AppSupportURL=https://github.com/MichaelGaga/securitySetup
DefaultDirName={autopf}\Security Audit
DefaultGroupName=Security Audit
DisableProgramGroupPage=yes
; Asks "just me or everyone on this PC". Just me needs no admin password.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist
OutputBaseFilename=Security-Audit-Setup
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\Security Audit.exe
UninstallDisplayName=Security Audit
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Put a Security Audit icon on the desktop"; GroupDescription: "Shortcuts:"

[Files]
Source: "..\dist\Security Audit\*"; DestDir: "{app}"; Excludes: "Audit data\*"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "installed.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Security Audit"; Filename: "{app}\Security Audit.exe"
Name: "{autoprograms}\Vault"; Filename: "{app}\Vault.exe"
Name: "{autodesktop}\Security Audit"; Filename: "{app}\Security Audit.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Security Audit.exe"; Description: "Open Security Audit now"; Flags: nowait postinstall skipifsilent
