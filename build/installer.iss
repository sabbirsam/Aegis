; Inno Setup 6 script. Build after build.ps1:  iscc build\installer.iss   (Inno Setup is NOT required for the rest of the project)
; The installer is unsigned unless you add SignTool lines. Unsigned installers trigger SmartScreen warnings.
#define AppName "Aegis Shield"
#define AppVersion "0.2.0"
#define AppExe "AegisShield.exe"

[Setup]
AppId={{6B1F2B8E-5C0E-4B8B-9C54-AE615510D001}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Aegis Shield
DefaultDirName={autopf}\AegisShield
DefaultGroupName={#AppName}
OutputDir=..\dist\installer
OutputBaseFilename=AegisShield-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
UninstallDisplayIcon={app}\{#AppExe}
WizardStyle=modern
SetupIconFile=..\src\aegis\ui\img\aegis.ico

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked
Name: "autostart"; Description: "Start Aegis Shield when I sign in (needed for real-time protection)"

[Files]
Source: "..\dist\AegisShield\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; Per-user autostart: starts protecting in the notification area (tray icon) without opening the window
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "AegisShield"; \
  ValueData: """{app}\{#AppExe}"" --tray"; Tasks: autostart; Flags: uninsdeletevalue

; Explorer right-click "Scan with Aegis Shield" on files, folders, drives and an open folder's empty space.
; (Windows 11 shows classic entries under "Show more options"; Shift+right-click opens that menu directly.)
Root: HKA; Subkey: "Software\Classes\*\shell\AegisShield.Scan"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Scan with Aegis Shield"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\*\shell\AegisShield.Scan"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#AppExe}"",0"
Root: HKA; Subkey: "Software\Classes\*\shell\AegisShield.Scan"; ValueType: string; ValueName: "MultiSelectModel"; ValueData: "Player"
Root: HKA; Subkey: "Software\Classes\*\shell\AegisShield.Scan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" --scan-path ""%1"""
Root: HKA; Subkey: "Software\Classes\Directory\shell\AegisShield.Scan"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Scan with Aegis Shield"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Directory\shell\AegisShield.Scan"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#AppExe}"",0"
Root: HKA; Subkey: "Software\Classes\Directory\shell\AegisShield.Scan"; ValueType: string; ValueName: "MultiSelectModel"; ValueData: "Player"
Root: HKA; Subkey: "Software\Classes\Directory\shell\AegisShield.Scan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" --scan-path ""%1"""
Root: HKA; Subkey: "Software\Classes\Directory\Background\shell\AegisShield.Scan"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Scan this folder with Aegis Shield"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Directory\Background\shell\AegisShield.Scan"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#AppExe}"",0"
Root: HKA; Subkey: "Software\Classes\Directory\Background\shell\AegisShield.Scan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" --scan-path ""%V"""
Root: HKA; Subkey: "Software\Classes\Drive\shell\AegisShield.Scan"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Scan with Aegis Shield"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Drive\shell\AegisShield.Scan"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#AppExe}"",0"
Root: HKA; Subkey: "Software\Classes\Drive\shell\AegisShield.Scan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" --scan-path ""%1"""

[Run]
Filename: "{app}\{#AppExe}"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; User data (settings, quarantine vault, database) in %ProgramData%\AegisShield is kept on purpose;
; delete it manually for a full removal. Quarantined files are recoverable only while it exists.
Type: filesandordirs; Name: "{app}"
