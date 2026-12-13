; Setup wizard for Unbreakable Forensics on Windows (Inno Setup 6).
;
; Built by .github/workflows/installer.yml, which first builds the wheel and
; then runs, from the repository root:
;
;   iscc /DWheelFile=<path to the .whl> /DAppCommit=<commit> [/DViewerExe=<path to ufviewer.exe>] installer\windows\unbreakableforensics.iss
;
; What the wizard does, for the current user only (no administrator rights):
;   1. checks that Python 3.10 or newer with Tk is installed (the py launcher
;      or python.exe on PATH); if not, it says so and stops before copying anything;
;   2. copies the wheel, the licence and the icon into the install folder;
;   3. makes a private Python environment in <install folder>\runtime and installs
;      the wheel into it from the copied file only (no download);
;   4. adds Start menu shortcuts (and a desktop one if ticked);
;   5. from 0.33.0, when built with /DViewerExe, copies the Rust evidence viewer
;      (ufviewer.exe) into <install folder>\viewer and adds a Start menu shortcut.
;   6. for the all-in-one package of 6.0.0 (stage F6.2), when built with /DPythonDir,
;      /DJavaDir, /DGhidraDir and /DJadxDir (build_local.py checks each archive's
;      SHA-256 against docs/packaging/bundled-programs.md first), copies a full
;      Python with Tk, a Java runtime, Ghidra and JADX into the install folder and
;      makes the runtime from that Python, so no Python on the PC is needed;
;   7. with Java bundled, one optional task adds two outbound firewall rules that
;      block the bundled Java. It is the only step that needs administrator rights:
;      Windows asks for them for that one command (runas), and the rest stays per user.
; The uninstaller removes the install folder, runtime included. It never touches
; case folders, captures or the window's settings file.

#ifndef AppVersion
  #define AppVersion "6.1.2"
#endif
#ifndef AppCommit
  #define AppCommit "unknown"
#endif
#ifndef WheelFile
  #error Give the wheel with /DWheelFile=<path to the .whl>
#endif
#define WheelName ExtractFileName(WheelFile)
; Named apart from the rules I keep by hand for my own tools folder, so neither touches the other.
#define FirewallJava "Unbreakable Forensics offline Java (java.exe)"
#define FirewallJavaw "Unbreakable Forensics offline Java (javaw.exe)"

[Setup]
AppId={{3FFCAF9E-50B2-4D81-B652-69459B2D068D}
AppName=Unbreakable Forensics
AppVersion={#AppVersion}
AppVerName=Unbreakable Forensics {#AppVersion} (commit {#AppCommit})
AppPublisher=Unbreakable Forensics project
AppComments=Reads Android memory images; never writes to them.
DefaultDirName={autopf}\Unbreakable Forensics
DefaultGroupName=Unbreakable Forensics
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
LicenseFile=..\..\LICENSE
InfoBeforeFile=before-install.txt
OutputDir=..\..\dist
OutputBaseFilename=UnbreakableForensics-Setup-{#AppVersion}-{#AppCommit}
SetupIconFile=unbreakableforensics.ico
UninstallDisplayIcon={app}\unbreakableforensics.ico
UninstallDisplayName=Unbreakable Forensics {#AppVersion}
WizardStyle=modern
WizardImageFile=wizard-large.bmp,wizard-large-2x.bmp
WizardSmallImageFile=wizard-small.bmp,wizard-small-2x.bmp
Compression=lzma2
SolidCompression=yes
SetupLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
#ifdef PythonDir
WelcomeLabel2=This will install Unbreakable Forensics {#AppVersion} (commit {#AppCommit}) for your Windows account.%n%nIt brings its own Python, Java, Ghidra and JADX and keeps them in the install folder, so nothing else on this PC is changed. Only the optional firewall step asks for administrator rights.
#else
WelcomeLabel2=This will install Unbreakable Forensics {#AppVersion} (commit {#AppCommit}) for your Windows account.%n%nIt uses the Python already on this PC and keeps its own copy of everything it needs in the install folder, so your other Python projects are not changed.
#endif

[CustomMessages]
NoPython=Unbreakable Forensics needs Python 3.10 or newer, with Tk (the "tcl/tk and IDLE" option of the python.org installer).%n%nNo suitable Python was found. Install one from python.org, then run this setup again. Nothing has been installed.
RuntimeFailed=The private Python environment could not be made. Details are in:%n%n%1%n%nThe shortcuts will not work until this is fixed. Run this setup again, or uninstall it from Settings > Apps.

[Tasks]
Name: "desktopicon"; Description: "Put a shortcut on the desktop"; Flags: unchecked
#ifdef JavaDir
Name: "javafirewall"; Description: "Block the included Java (used by Ghidra and JADX) from the network. Windows asks for administrator rights for this one step."
#endif

[Files]
Source: "{#WheelFile}"; DestDir: "{app}\wheel"; Flags: ignoreversion
Source: "unbreakableforensics.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\..\CREDITS.md"; DestDir: "{app}"; DestName: "CREDITS.txt"; Flags: ignoreversion
Source: "before-install.txt"; DestDir: "{app}"; DestName: "README.txt"; Flags: ignoreversion
#ifdef LemonDir
; LEMON v2.0 (GPL-2.0, EURECOM): the unchanged release files, its licence and its source, fetched and hash-checked by the build.
Source: "{#LemonDir}\*"; DestDir: "{app}\lemon"; Flags: ignoreversion
#endif
#ifdef ViewerExe
; The Rust evidence viewer, built by the same workflow from viewer/ at this commit.
Source: "{#ViewerExe}"; DestDir: "{app}\viewer"; DestName: "ufviewer.exe"; Flags: ignoreversion
#endif
; The all-in-one package: unchanged release files, each archive's SHA-256 checked by build_local.py
; against docs/packaging/bundled-programs.md, with their own licence and notice files inside.
#ifdef PythonDir
Source: "{#PythonDir}\*"; DestDir: "{app}\python"; Flags: ignoreversion recursesubdirs createallsubdirs
#endif
#ifdef JavaDir
Source: "{#JavaDir}\*"; DestDir: "{app}\java"; Flags: ignoreversion recursesubdirs createallsubdirs
#endif
#ifdef GhidraDir
Source: "{#GhidraDir}\*"; DestDir: "{app}\ghidra"; Flags: ignoreversion recursesubdirs createallsubdirs
#endif
#ifdef JadxDir
Source: "{#JadxDir}\*"; DestDir: "{app}\jadx"; Flags: ignoreversion recursesubdirs createallsubdirs
#endif

[Icons]
Name: "{group}\Unbreakable Forensics"; Filename: "{app}\runtime\Scripts\unbreakableforensics-gui.exe"; WorkingDir: "{userdocs}"; IconFilename: "{app}\unbreakableforensics.ico"; AppUserModelID: "UnbreakableForensics.Window"
Name: "{group}\Unbreakable Forensics command line"; Filename: "{cmd}"; Parameters: "/k ""title Unbreakable Forensics && call ""{app}\runtime\Scripts\activate.bat"" && unbreakableforensics --version"""; WorkingDir: "{userdocs}"; IconFilename: "{app}\unbreakableforensics.ico"
#ifdef ViewerExe
Name: "{group}\Unbreakable Forensics viewer"; Filename: "{app}\viewer\ufviewer.exe"; WorkingDir: "{userdocs}"; IconFilename: "{app}\viewer\ufviewer.exe"; AppUserModelID: "UnbreakableForensics.Viewer"
#endif
Name: "{group}\Uninstall Unbreakable Forensics"; Filename: "{uninstallexe}"
Name: "{userdesktop}\Unbreakable Forensics"; Filename: "{app}\runtime\Scripts\unbreakableforensics-gui.exe"; WorkingDir: "{userdocs}"; IconFilename: "{app}\unbreakableforensics.ico"; AppUserModelID: "UnbreakableForensics.Window"; Tasks: desktopicon

[Run]
#ifdef JavaDir
; The one elevated step: netsh from the system folder, with fixed arguments, asked for with runas.
; Old rules of the same name are deleted first, so running setup again leaves one of each.
; If the request is refused, the rest of the install is kept and the rules are not added.
Filename: "{sys}\cmd.exe"; Parameters: "/c netsh advfirewall firewall delete rule name=""{#FirewallJava}"" & netsh advfirewall firewall delete rule name=""{#FirewallJavaw}"" & netsh advfirewall firewall add rule name=""{#FirewallJava}"" dir=out action=block enable=yes program=""{app}\java\bin\java.exe"" && netsh advfirewall firewall add rule name=""{#FirewallJavaw}"" dir=out action=block enable=yes program=""{app}\java\bin\javaw.exe"""; Verb: "runas"; Flags: shellexec waituntilterminated runhidden; StatusMsg: "Adding the firewall rules for the included Java (Windows asks for administrator rights)..."; Tasks: javafirewall
#endif
Filename: "{app}\runtime\Scripts\unbreakableforensics-gui.exe"; Description: "Open Unbreakable Forensics now"; WorkingDir: "{userdocs}"; Flags: postinstall nowait skipifsilent

#ifdef JavaDir
[UninstallRun]
; Removes the two rules again; Windows asks for administrator rights. Nothing to remove if they were never added.
Filename: "{sys}\cmd.exe"; Parameters: "/c netsh advfirewall firewall delete rule name=""{#FirewallJava}"" & netsh advfirewall firewall delete rule name=""{#FirewallJavaw}"""; Verb: "runas"; Flags: shellexec waituntilterminated runhidden; RunOnceId: "RemoveJavaFirewallRules"; Tasks: javafirewall
#endif

[UninstallDelete]
Type: filesandordirs; Name: "{app}\runtime"
#ifdef PythonDir
Type: filesandordirs; Name: "{app}\python"
#endif
; The bundled programs write into their own folders after setup, so the uninstall log does not list those files:
; Ghidra's first run adds a .sla.lock beside each .sla in Ghidra\Processors\*\data\languages (135 such files in the Ghidra 12.2 copy on my PC; not counted on the runner).
#ifdef JavaDir
Type: filesandordirs; Name: "{app}\java"
#endif
#ifdef GhidraDir
Type: filesandordirs; Name: "{app}\ghidra"
#endif
#ifdef JadxDir
Type: filesandordirs; Name: "{app}\jadx"
#endif
Type: files; Name: "{app}\install-log.txt"
Type: files; Name: "{app}\build-info.txt"
Type: dirifempty; Name: "{app}"

[Code]
var
  PythonExe: String;

{ Ask one candidate interpreter to check itself and write its own full path. }
function TryPython(const Exe, Prefix: String): Boolean;
var
  Code: Integer;
  Answer: String;
  Found: AnsiString;
begin
  Result := False;
  Answer := ExpandConstant('{tmp}\python-path.txt');
  DeleteFile(Answer);
  if Exec(Exe, Prefix + '-c "import sys, tkinter; sys.exit(3) if sys.version_info < (3, 10) else open(sys.argv[1], ''w'').write(sys.executable)" "' + Answer + '"',
          '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0) and LoadStringFromFile(Answer, Found) then
  begin
    PythonExe := Trim(String(Found));
    Result := FileExists(PythonExe);
  end;
end;

function FindPython(): Boolean;
begin
  Result := TryPython('py.exe', '-3 ')
    or TryPython(ExpandConstant('{localappdata}\Programs\Python\Launcher\py.exe'), '-3 ')
    or TryPython(ExpandConstant('{win}\py.exe'), '-3 ')
    or TryPython('python.exe', '');
end;

function InitializeSetup(): Boolean;
begin
#ifdef PythonDir
  { The bundled Python is copied with the other files; it is checked when the runtime is made. }
  Result := True;
#else
  Result := FindPython();
  if not Result then
    SuppressibleMsgBox(CustomMessage('NoPython'), mbError, MB_OK, IDOK);
#endif
end;

{ Run one command with its output appended to the install log. }
function RunLogged(const Exe, Params, Log: String): Boolean;
var
  Code: Integer;
begin
  SaveStringToFile(Log, '> "' + Exe + '" ' + Params + #13#10, True);
  Result := Exec(ExpandConstant('{cmd}'), '/C ""' + Exe + '" ' + Params + ' >> "' + Log + '" 2>&1"',
                 ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
  SaveStringToFile(Log, 'exit code ' + IntToStr(Code) + #13#10, True);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Runtime, Log: String;
  Ok: Boolean;
begin
  if CurStep <> ssPostInstall then
    exit;
  Runtime := ExpandConstant('{app}\runtime');
  Log := ExpandConstant('{app}\install-log.txt');
#ifdef PythonDir
  PythonExe := ExpandConstant('{app}\python\python.exe');
#endif
  SaveStringToFile(Log, 'Unbreakable Forensics {#AppVersion}, commit {#AppCommit}' + #13#10 +
                   'Python used: ' + PythonExe + #13#10, False);
  if DirExists(Runtime) then
    DelTree(Runtime, True, True, True);
  WizardForm.StatusLabel.Caption := 'Making the private Python environment...';
  { The same check as for a Python found on the PC: 3.10 or newer, with Tk. }
  Ok := RunLogged(PythonExe, '-c "import sys, tkinter; sys.exit(3) if sys.version_info < (3, 10) else None"', Log);
  if Ok then
    Ok := RunLogged(PythonExe, '-m venv "' + Runtime + '"', Log);
  if Ok then
  begin
    WizardForm.StatusLabel.Caption := 'Installing Unbreakable Forensics into it...';
    Ok := RunLogged(Runtime + '\Scripts\python.exe',
                    '-m pip install --no-index --no-deps --disable-pip-version-check "' +
                    ExpandConstant('{app}\wheel\{#WheelName}') + '"', Log);
  end;
  if Ok then
    Ok := RunLogged(Runtime + '\Scripts\unbreakableforensics.exe', '--version', Log);
#ifdef GhidraDir
  { Fill in the handover's tool paths with the bundled copies, only where none is set yet. }
  if Ok then
    Ok := RunLogged(Runtime + '\Scripts\unbreakableforensics.exe',
                    'reverse-tools --keep-set --set ghidra "' + ExpandConstant('{app}\ghidra\support\analyzeHeadless.bat') + '"', Log)
      and RunLogged(Runtime + '\Scripts\unbreakableforensics.exe',
                    'reverse-tools --keep-set --set jadx "' + ExpandConstant('{app}\jadx\bin\jadx.bat') + '"', Log)
      and RunLogged(Runtime + '\Scripts\unbreakableforensics.exe',
                    'reverse-tools --keep-set --set java "' + ExpandConstant('{app}\java\bin\java.exe') + '"', Log);
#endif
  if Ok then
    SaveStringToFile(ExpandConstant('{app}\build-info.txt'),
                     'version {#AppVersion}' + #13#10 + 'commit {#AppCommit}' + #13#10 +
                     'wheel {#WheelName}' + #13#10, False)
  else
    SuppressibleMsgBox(FmtMessage(CustomMessage('RuntimeFailed'), [Log]), mbError, MB_OK, IDOK);
end;
