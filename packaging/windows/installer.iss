; Inno Setup script for the Windows installer. Built by .github/workflows/build-apps.yml.
#define AppVersion GetEnv("APP_VERSION")

[Setup]
AppId={{7C1E7E44-3D7B-4E0B-9F3B-2B7C1D5A9E10}
AppName=Code Reviewer
AppVersion={#AppVersion}
AppPublisher=TForge
DefaultDirName={autopf}\TForge\Code Reviewer
DefaultGroupName=TForge
OutputBaseFilename=CodeReviewer-{#AppVersion}-Windows-Setup
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequiredOverridesAllowed=dialog
WizardStyle=modern

[Files]
Source: "..\..\dist\CodeReviewer\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\Code Reviewer"; Filename: "{app}\CodeReviewer.exe"
Name: "{autodesktop}\Code Reviewer"; Filename: "{app}\CodeReviewer.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Run]
Filename: "{app}\CodeReviewer.exe"; Description: "Open Code Reviewer"; Flags: nowait postinstall skipifsilent
