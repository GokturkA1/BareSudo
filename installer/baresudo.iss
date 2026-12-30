; BareSudo Inno Setup Installer Script (requires Inno Setup 6.3+)
; Pass preprocessor defines via ISCC:
;   /DAppVersion=0.1.1
;   /DTarget=x86_64-pc-windows-msvc
;   /DBinDir=staging\x86_64-pc-windows-msvc
;   /DArchAllowed=x64compatible
;   /DArchInstall64=x64compatible   (omit for 32-bit i686)
;   /DOutputBaseFilename=baresudo-x86_64-pc-windows-msvc-setup

#ifndef AppVersion
  #define AppVersion "0.1.1"
#endif
#ifndef Target
  #define Target "x86_64-pc-windows-msvc"
#endif
#ifndef BinDir
  #define BinDir "..\target\release"
#endif
#ifndef ArchAllowed
  #define ArchAllowed "x64compatible"
#endif
#ifndef OutputBaseFilename
  #define OutputBaseFilename "baresudo-" + Target + "-setup"
#endif

[Setup]
AppId={{5DEA7FB4-6A63-4EB6-B0F7-264A604E42CC}
AppName=BareSudo
AppVersion={#AppVersion}
AppVerName=BareSudo {#AppVersion} ({#Target})
AppPublisher=GokturkA1
AppPublisherURL=https://github.com/GokturkA1/BareSudo
AppSupportURL=https://github.com/GokturkA1/BareSudo/issues
AppUpdatesURL=https://github.com/GokturkA1/BareSudo/releases
DefaultDirName={commonpf}\BareSudo
DisableDirPage=no
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
OutputDir=..\dist\installers
OutputBaseFilename={#OutputBaseFilename}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ChangesEnvironment=yes
ArchitecturesAllowed={#ArchAllowed}
#ifdef ArchInstall64
ArchitecturesInstallIn64BitMode={#ArchInstall64}
#endif
UninstallDisplayIcon={app}\baresudo.exe
VersionInfoVersion={#AppVersion}
VersionInfoProductName=BareSudo
VersionInfoDescription=BareSudo Setup ({#Target})

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addtopath"; Description: "Add BareSudo to the system PATH (recommended)"; GroupDescription: "System integration:"; Flags: checkedonce

[Files]
Source: "{#BinDir}\baresudo.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Code]
const
  MachineEnvKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

function NormalizePath(const S: String): String;
var
  R: String;
begin
  R := Trim(S);
  while (Length(R) > 3) and (R[Length(R)] = '\') do
    Delete(R, Length(R), 1);
  if (Length(R) = 2) and (R[2] = ':') then
    R := R + '\';
  Result := R;
end;

function PathListContains(const PathList, TargetDir: String): Boolean;
var
  Remaining, Entry, NormTarget: String;
  SepPos: Integer;
begin
  Result := False;
  NormTarget := NormalizePath(TargetDir);
  Remaining := PathList;
  while Length(Remaining) > 0 do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;
    if CompareText(NormalizePath(Entry), NormTarget) = 0 then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

procedure AddDirToMachinePath(const Dir: String);
var
  CurrentPath, NewPath, CleanDir: String;
begin
  CleanDir := NormalizePath(Dir);
  if CleanDir = '' then
    Exit;
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, MachineEnvKey, 'Path', CurrentPath) then
    CurrentPath := '';
  if PathListContains(CurrentPath, CleanDir) then
    Exit;
  if CurrentPath = '' then
    NewPath := CleanDir
  else if CurrentPath[Length(CurrentPath)] = ';' then
    NewPath := CurrentPath + CleanDir
  else
    NewPath := CurrentPath + ';' + CleanDir;
  if not RegWriteExpandStringValue(HKEY_LOCAL_MACHINE, MachineEnvKey, 'Path', NewPath) then
    Log('Failed to update machine PATH.');
end;

procedure RemoveDirFromMachinePath(const Dir: String);
var
  CurrentPath, Remaining, Entry, NewPath, NormTarget: String;
  SepPos: Integer;
  Changed: Boolean;
begin
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, MachineEnvKey, 'Path', CurrentPath) then
    Exit;
  NormTarget := NormalizePath(Dir);
  Remaining := CurrentPath;
  NewPath := '';
  Changed := False;
  while Length(Remaining) > 0 do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;
    if CompareText(NormalizePath(Entry), NormTarget) = 0 then
      Changed := True
    else if Entry <> '' then
    begin
      if NewPath <> '' then
        NewPath := NewPath + ';';
      NewPath := NewPath + Entry;
    end;
  end;
  if Changed then
    RegWriteExpandStringValue(HKEY_LOCAL_MACHINE, MachineEnvKey, 'Path', NewPath);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddDirToMachinePath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    RemoveDirFromMachinePath(ExpandConstant('{app}'));
end;
