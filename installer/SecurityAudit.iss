; Windows installer for Security Audit, built with Inno Setup 6.
; GitHub builds it on every push (see .github/workflows/build.yml). To build it yourself,
; build the exe first, then run:  iscc /DAppVersion=1.1.0 installer\SecurityAudit.iss

#ifndef AppVersion
  #define AppVersion "1.2.0"
#endif
; These let a test build install side by side with the real app (own id, name, folder).
#ifndef AppId
  #define AppId "{{3D32ECC0-FDF3-467B-9AAE-CC592FFCD273}"
#endif
#ifndef AppName
  #define AppName "Security Audit"
#endif
#ifndef DirName
  #define DirName "Security Audit"
#endif
#ifndef OutputBase
  #define OutputBase "Security-Audit-Setup"
#endif

[Setup]
AppId={#AppId}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=Mike's Modding Workshop
AppPublisherURL=https://github.com/MichaelGaga/securitySetup
AppSupportURL=https://github.com/MichaelGaga/securitySetup
DefaultDirName={autopf}\{#DirName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
; Asks "just me or everyone on this PC". Just me needs no admin password.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist
OutputBaseFilename={#OutputBase}
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\Security Audit.exe
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Put a {#AppName} icon on the desktop"; GroupDescription: "Shortcuts:"

[Files]
Source: "..\dist\Security Audit\*"; DestDir: "{app}"; Excludes: "Audit data\*"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "installed.txt"; DestDir: "{app}"; Flags: ignoreversion
#ifdef TestBuild
; Marks this as the separate Vault test build, so the app labels its title bar.
Source: "vault-test.txt"; DestDir: "{app}"; Flags: ignoreversion
#endif

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\Security Audit.exe"
Name: "{autoprograms}\Vault ({#AppName})"; Filename: "{app}\Vault.exe"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\Security Audit.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Security Audit.exe"; Description: "Open {#AppName} now"; Flags: nowait postinstall skipifsilent
