; AegisGuard Antivirus installer (built automatically by GitHub Actions)
[Setup]
AppName=AegisGuard Antivirus
AppVersion=2.0.0
AppPublisher=AegisGuard
DefaultDirName={autopf}\AegisGuard
DefaultGroupName=AegisGuard
OutputBaseFilename=AegisGuard-Setup
SetupIconFile=assets\aegis.ico
UninstallDisplayIcon={app}\AegisGuard.exe
PrivilegesRequired=admin
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Files]
Source: "dist\AegisGuard.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\aegis-cli.exe"; DestDir: "{app}"; Flags: ignoreversion

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"
Name: "autostart"; Description: "Start real-time protection when Windows starts"

[Icons]
Name: "{group}\AegisGuard Antivirus"; Filename: "{app}\AegisGuard.exe"
Name: "{group}\Uninstall AegisGuard"; Filename: "{uninstallexe}"
Name: "{autodesktop}\AegisGuard Antivirus"; Filename: "{app}\AegisGuard.exe"; Tasks: desktopicon

[Run]
Filename: "schtasks.exe"; Parameters: "/Create /TN ""AegisGuard Protection"" /TR ""\""{app}\AegisGuard.exe\"" --minimized"" /SC ONLOGON /RL HIGHEST /F"; Flags: runhidden; Tasks: autostart
Filename: "{app}\AegisGuard.exe"; Description: "Launch AegisGuard"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
Filename: "schtasks.exe"; Parameters: "/Delete /TN ""AegisGuard Protection"" /F"; Flags: runhidden; RunOnceId: "DelTask"
Filename: "{app}\AegisGuard.exe"; Parameters: "--uninstall-cleanup"; Flags: runhidden waituntilterminated; RunOnceId: "Cleanup"
