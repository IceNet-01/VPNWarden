; Built by build.ps1, which passes in Version and SourceFiles.
#define Name "VPNWarden"

[Setup]
AppId={{8D0C5B0E-6A0F-4E57-9B7A-2F6C1D93A4E1}
AppName={#Name}
AppVersion={#Version}
AppPublisher=IceNet-01
AppPublisherURL=https://github.com/IceNet-01/VPNWarden
DefaultDirName={autopf}\{#Name}
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.22000
LicenseFile=..\LICENSE.md
SetupIconFile=..\src\VPNWarden.App\VPNWarden.ico
UninstallDisplayIcon={app}\VPNWarden.exe
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
CloseApplications=no
OutputDir=..\publish
OutputBaseFilename={#Name}-{#Version}-setup

[Tasks]
Name: wireguard; Description: "Download and install WireGuard from wireguard.com (needed to connect)"; Check: NeedsWireGuard

[InstallDelete]
; Files from an older version that this one no longer has.
Type: files; Name: "{app}\*.dll"
Type: files; Name: "{app}\*.json"

[Files]
Source: "{#SourceFiles}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{commonprograms}\{#Name}"; Filename: "{app}\VPNWarden.exe"

[Registry]
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#Name}"; ValueData: """{app}\VPNWarden.exe"" --tray"; Flags: uninsdeletevalue

[Run]
Filename: "{app}\VPNWarden.exe"; Description: "Open VPNWarden"; Flags: postinstall nowait runasoriginaluser skipifsilent

[Code]
function Run(const Exe, Params: String): Integer;
begin
  if not Exec(ExpandConstant('{sys}\' + Exe), Params, '', SW_HIDE, ewWaitUntilTerminated, Result) then
    Result := -1;
end;

function ServiceExists: Boolean;
begin
  Result := Run('sc.exe', 'query VPNWarden') = 0;
end;

// "net stop" waits for the service to finish, unlike "sc stop".
procedure StopEverything;
begin
  if ServiceExists then Run('net.exe', 'stop VPNWarden');
  Run('taskkill.exe', '/F /IM VPNWarden.exe');
  Sleep(1000);
end;

function NeedsWireGuard: Boolean;
begin
  Result := not FileExists(ExpandConstant('{commonpf64}\WireGuard\wireguard.exe'));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopEverything;
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
begin
  if CurStep <> ssPostInstall then Exit;
  if WizardIsTaskSelected('wireguard') then
  begin
    WizardForm.StatusLabel.Caption := 'Downloading and installing WireGuard...';
    if not Exec(ExpandConstant('{app}\VPNWarden.Service.exe'), '--install-wireguard', '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
      SuppressibleMsgBox('WireGuard couldn''t be downloaded or installed. VPNWarden will offer to try again when you open it.', mbInformation, MB_OK, IDOK);
    WizardForm.StatusLabel.Caption := 'Starting VPNWarden...';
  end;
  if not ServiceExists then
  begin
    // The inner quotes stay part of the service's path, so Windows can't run something else along the way.
    Code := Run('sc.exe', 'create VPNWarden binPath= "\"' + ExpandConstant('{app}\VPNWarden.Service.exe') +
      '\"" start= auto DisplayName= VPNWarden depend= BFE/netprofm');
    if Code <> 0 then RaiseException('Windows couldn''t add the VPNWarden service (code ' + IntToStr(Code) + ').');
    Run('sc.exe', 'description VPNWarden "Keeps WireGuard on, except on trusted networks."');
  end;
  // Restart after a crash or a failed exit.
  Run('sc.exe', 'failure VPNWarden reset= 86400 actions= restart/2000/restart/5000/restart/30000');
  Run('sc.exe', 'failureflag VPNWarden 1');
  Code := Run('net.exe', 'start VPNWarden');
  if Code <> 0 then RaiseException('The VPNWarden service didn''t start (code ' + IntToStr(Code) + ').');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Data: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    StopEverything;
    Run('sc.exe', 'delete VPNWarden');
  end;
  Data := ExpandConstant('{commonappdata}\VPNWarden');
  if (CurUninstallStep = usPostUninstall) and DirExists(Data) and
     (SuppressibleMsgBox('Also delete your trusted networks and other VPNWarden settings?', mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES) then
    DelTree(Data, True, True, True);
end;
