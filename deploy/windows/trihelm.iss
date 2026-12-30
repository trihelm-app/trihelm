; Inno Setup script for the Trihelm Windows desktop installer.
; Build:
;   iscc /DMyAppVersion=1.2.3 /DSourceExe=artifacts\trihelm.exe ^
;        /DSourceReadme=deploy\windows\README.txt /DSourceRootReadme=.github\README.md ^
;        /DSourceLicense=LICENSE deploy\windows\trihelm.iss
#ifndef MyAppVersion
  #define MyAppVersion "0.0.0"
#endif
#ifndef SourceExe
  #define SourceExe "artifacts\trihelm.exe"
#endif
#ifndef SourceReadme
  #define SourceReadme "deploy\windows\README.txt"
#endif
#ifndef SourceRootReadme
  #define SourceRootReadme ".github\README.md"
#endif
#ifndef SourceLicense
  #define SourceLicense "LICENSE"
#endif

#define MyAppName "Trihelm"
#define MyAppPublisher "Trihelm"

[Setup]
AppId={{6F2E9A7C-3C55-4B7A-9E3D-1C4D2A5B8E11}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\Trihelm
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\artifacts
OutputBaseFilename=trihelm-setup-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName={#MyAppName}
SetupLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "trihelm.exe"; Flags: ignoreversion
Source: "{#SourceReadme}"; DestDir: "{app}"; DestName: "README.txt"; Flags: ignoreversion
Source: "{#SourceRootReadme}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceLicense}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Trihelm"; Filename: "{app}\trihelm.exe"
Name: "{autodesktop}\Trihelm"; Filename: "{app}\trihelm.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\trihelm.exe"; Description: "{cm:LaunchProgram,Trihelm}"; Flags: nowait postinstall skipifsilent
