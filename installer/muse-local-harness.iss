#ifndef MyAppVersion
  #define MyAppVersion "0.2.1"
#endif

#define MyAppName "Muse Local Harness"
#define MyAppPublisher "Deanx270"
#define MyAppURL "https://github.com/Deanx270/muse-local-harness"
#define MyAppExeName "muse-local-harness.exe"
#define MyAppTrayClass "MuseLocalHarnessTrayClass"
#define MyAppCmdQuit 1006

[Setup]
AppId={{7A9B4C2E-6F1D-4E8B-9C5A-2D3F8E1B4A60}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=muse-local-harness-setup
SetupIconFile=..\assets\app.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
VersionInfoVersion={#MyAppVersion}.0
VersionInfoProductName={#MyAppName}
VersionInfoDescription={#MyAppName} Setup

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "startup"; Description: "Start {#MyAppName} automatically when I sign in to Windows"
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "..\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\CONNECTOR-BRIEF.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Comment: "Start Muse Local Harness and open its dashboard"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon
Name: "{userstartup}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: startup

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--open-dashboard"; Description: "Start {#MyAppName} and open the dashboard"; Flags: nowait postinstall skipifsilent

[Code]
const
  WM_COMMAND = $0111;

procedure StopRunningHarness();
var
  Hwnd: HWND;
  Attempts: Integer;
begin
  Hwnd := FindWindowByClassName('{#MyAppTrayClass}');
  if Hwnd <> 0 then
  begin
    PostMessage(Hwnd, WM_COMMAND, {#MyAppCmdQuit}, 0);
    for Attempts := 1 to 30 do
    begin
      Sleep(100);
      if FindWindowByClassName('{#MyAppTrayClass}') = 0 then
        Break;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunningHarness();
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    StopRunningHarness();
end;
