; Citadel installer (Inno Setup 6). Built by the GitHub workflow:
;   iscc /DAppVersion=1.2.3 installer\setup.iss   ->   dist\Citadel-Setup.exe
; The AppId below identifies Citadel to Windows: keep it the same in every release so a new
; installer upgrades the old one in place.
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{387126BC-B5DB-4F25-B614-C3DC2E37EFC0}
AppName=Citadel
AppVersion={#AppVersion}
AppVerName=Citadel {#AppVersion}
AppPublisher=Mukhtar
AppCopyright=Copyright (C) 2026 Mukhtar
AppPublisherURL=https://github.com/0x-stdout/Citadel-Network-Firewall
AppSupportURL=https://github.com/0x-stdout/Citadel-Network-Firewall/issues
AppUpdatesURL=https://github.com/0x-stdout/Citadel-Network-Firewall/releases
DefaultDirName={autopf}\Citadel
DefaultGroupName=Citadel
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
SetupIconFile=..\assets\citadel.ico
UninstallDisplayIcon={app}\citadel.exe
UninstallDisplayName=Citadel
OutputDir=..\dist
OutputBaseFilename=Citadel-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; Citadel changes Windows filters, which needs administrator rights, so it installs for all users.
PrivilegesRequired=admin
; A running Citadel is stopped by the [Code] section below (Citadel hides in the tray when its
; window is closed, so Windows' own "close applications" step can't end it). Its filters stay in
; place while it is stopped.
CloseApplications=no
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "..\target\release\citadel.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\docs\*"; DestDir: "{app}\docs"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\Citadel"; Filename: "{app}\citadel.exe"
Name: "{autodesktop}\Citadel"; Filename: "{app}\citadel.exe"; Tasks: desktopicon

[Registry]
; Always start Citadel "as administrator" (Windows asks once per start). Without administrator rights
; it cannot change filters, watch packets or measure traffic. Removed again on uninstall.
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"; ValueType: string; ValueName: "{app}\citadel.exe"; ValueData: "~ RUNASADMIN"; Flags: uninsdeletevalue

[Run]
Filename: "{app}\citadel.exe"; Description: "Start Citadel"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
; Citadel changes more than its own folder: Windows filters (permanent, they outlive the program), a
; marked section of the hosts file, a start-up task, upload limits and, if Citadel switched it off,
; Windows Defender Firewall. "-uninstall -purge" puts every one of them back and deletes Citadel's
; settings, lists and logs, so nothing is left behind.
Filename: "{app}\citadel.exe"; Parameters: "-uninstall -purge"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveEverything"

[UninstallDelete]
; Anything else left in the program folder (the program files themselves are removed by the uninstaller).
Type: filesandordirs; Name: "{app}"

[Code]
procedure StopCitadel();
var
  rc: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM citadel.exe', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Sleep(800);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopCitadel();
  Result := '';
end;

function InitializeUninstall(): Boolean;
begin
  StopCitadel();
  Result := True;
end;
