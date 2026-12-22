; TunnelDeck Windows installer (Inno Setup 6).
; Build from the repository root:  ISCC.exe TunnelDeck.iss
[Setup]
AppId={{6F1D3E2A-9C4B-4B7E-9F21-7A5D8C3B1E04}
AppName=TunnelDeck
AppVersion=6.0.2
AppVerName=TunnelDeck 6.0.2
AppPublisher=wahyubudiprastowo
AppPublisherURL=https://github.com/wahyubudiprastowo/tunneldeck
AppSupportURL=https://github.com/wahyubudiprastowo/tunneldeck/issues
AppUpdatesURL=https://github.com/wahyubudiprastowo/tunneldeck/releases
DefaultDirName={localappdata}\opencode-unlimited\tunneldeck-app
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
OutputDir=dist-win\installer
OutputBaseFilename=TunnelDeck-6.0.2-Setup
SetupIconFile=src\assets\TunnelDeck.ico
UninstallDisplayIcon={app}\TunnelDeck.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
RestartApplications=no
DisableWelcomePage=no
LicenseFile=LICENSE

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: checkedonce

[Files]
Source: "dist-win\TunnelDeck\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "install-windows-tunneldeck.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\TunnelDeck"; Filename: "{app}\TunnelDeck.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\TunnelDeck"; Filename: "{app}\TunnelDeck.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\install-windows-tunneldeck.ps1"" -InPlace -NoLaunch -NoShortcuts"; StatusMsg: "Registering TunnelDeck keeper and PATH shims..."; Flags: runhidden waituntilterminated
Filename: "{app}\TunnelDeck.exe"; Description: "{cm:LaunchProgram,TunnelDeck}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: files; Name: "{userdesktop}\TunnelDeck.lnk"
Type: files; Name: "{userprograms}\TunnelDeck.lnk"
Type: filesandordirs; Name: "{app}\_internal"

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/IM TunnelDeck.exe /F"; Flags: runhidden; RunOnceId: "KillTunnelDeck"
Filename: "schtasks.exe"; Parameters: "/End /TN TunnelDeck-Keeper"; Flags: runhidden; RunOnceId: "EndKeeper"
Filename: "schtasks.exe"; Parameters: "/Delete /TN TunnelDeck-Keeper /F"; Flags: runhidden; RunOnceId: "DeleteKeeper"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec('schtasks.exe', '/End /TN TunnelDeck-Keeper', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM TunnelDeck.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(500);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    // The app folder can remain empty because the uninstaller finishes after
    // [UninstallDelete] runs. Remove anything left so uninstall is clean.
    DelTree(ExpandConstant('{app}'), True, True, True);
    RemoveDir(ExpandConstant('{app}'));
  end;
end;
