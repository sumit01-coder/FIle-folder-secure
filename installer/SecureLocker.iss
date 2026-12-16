; SecureLocker Inno Setup Installer Script (per-user install, no UAC required)
#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif
#ifndef MySourceDir
  #define MySourceDir "..\dist\SecureLocker"
#endif
#ifndef MyOutputDir
  #define MyOutputDir "..\dist"
#endif
#ifndef MyIconFile
  #define MyIconFile "..\secure_locker\assets\securelocker.ico"
#endif

[Setup]
AppId={{8D6B4F3E-4A9D-4F29-B57A-91E5A27B0F10}
AppName=SecureLocker
AppVersion={#MyAppVersion}
AppPublisher=Sumit Patel
DefaultDirName={localappdata}\Programs\SecureLocker
DefaultGroupName=SecureLocker
PrivilegesRequired=lowest
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir={#MyOutputDir}
OutputBaseFilename=SecureLockerSetup-v{#MyAppVersion}
SetupIconFile={#MyIconFile}
UninstallDisplayIcon={app}\SecureLocker.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ChangesAssociations=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "assocvlslock"; Description: "Associate .vlslock containers with SecureLocker"; GroupDescription: "Windows Explorer Integration"

[Files]
Source: "{#MySourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\SecureLocker"; Filename: "{app}\SecureLocker.exe"; IconFilename: "{app}\secure_locker\assets\securelocker.ico"
Name: "{group}\Uninstall SecureLocker"; Filename: "{uninstallexe}"
Name: "{autodesktop}\SecureLocker"; Filename: "{app}\SecureLocker.exe"; IconFilename: "{app}\secure_locker\assets\securelocker.ico"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Classes\.vlslock"; ValueType: string; ValueName: ""; ValueData: "SecureLocker.Container"; Flags: uninsdeletevalue; Tasks: assocvlslock
Root: HKCU; Subkey: "Software\Classes\SecureLocker.Container"; ValueType: string; ValueName: ""; ValueData: "SecureLocker Encrypted Vault"; Flags: uninsdeletekey; Tasks: assocvlslock
Root: HKCU; Subkey: "Software\Classes\SecureLocker.Container\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\secure_locker\assets\securelocker.ico"",0"; Tasks: assocvlslock
Root: HKCU; Subkey: "Software\Classes\SecureLocker.Container\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\SecureLocker.exe"" --target ""%1"""; Tasks: assocvlslock

[Run]
Filename: "{app}\SecureLocker.exe"; Description: "{cm:LaunchProgram,SecureLocker}"; Flags: nowait postinstall skipifsilent
