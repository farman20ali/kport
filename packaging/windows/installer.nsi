; ============================================================
;  kport Windows NSIS Installer Script
;  Built with NSIS (https://nsis.sourceforge.io/)
;
;  Produces: kport-<VERSION>-setup.exe
;  Installs: kport.exe to $PROGRAMFILES64\kport\
;  Features: Safe long-PATH registration (Win32 API, no PowerShell),
;            Start Menu, PE VersionInfo, silent install (/S)
;
;  Build: makensis packaging\windows\installer.nsi
; ============================================================

Unicode True
SetCompressor /SOLID lzma

; ---- Includes -----------------------------------------------
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "WinMessages.nsh"

; ---- Version (overridden by build_win.py via /DVERSION=x.y.z) ----
!ifndef VERSION
  !define VERSION "5.3.1"
!endif
!ifndef VERSION_QUAD
  !define VERSION_QUAD "5.3.1.0"
!endif
!ifndef OUTFILE
  !define OUTFILE "..\..\dist\win\kport-${VERSION}-setup.exe"
!endif
!ifndef KPORT_EXE
  !define KPORT_EXE "..\..\dist\win\kport.exe"
!endif

; ---- Installer Metadata -------------------------------------
Name              "kport ${VERSION}"
OutFile           "${OUTFILE}"
InstallDir        "$PROGRAMFILES64\kport"
InstallDirRegKey  HKLM "Software\kport" "InstallDir"
RequestExecutionLevel admin
BrandingText      "kport — Cross-platform port inspector and killer"

; ---- PE VersionInfo for kport-setup.exe ---------------------
VIProductVersion "${VERSION_QUAD}"
VIAddVersionKey /LANG=1033 "ProductName"      "kport"
VIAddVersionKey /LANG=1033 "CompanyName"      "Alien Hub"
VIAddVersionKey /LANG=1033 "FileDescription"  "kport Windows Installer"
VIAddVersionKey /LANG=1033 "FileVersion"      "${VERSION_QUAD}"
VIAddVersionKey /LANG=1033 "ProductVersion"   "${VERSION_QUAD}"
VIAddVersionKey /LANG=1033 "InternalName"     "kport-setup"
VIAddVersionKey /LANG=1033 "OriginalFilename" "kport-${VERSION}-setup.exe"
VIAddVersionKey /LANG=1033 "LegalCopyright"   "Copyright (C) 2026 Alien Hub (Farman Ali Ujjan). Apache-2.0."

; ---- MUI Settings -------------------------------------------
!define MUI_ABORTWARNING
!define MUI_ICON "..\..\assets\icons\windows\icon_256_256_ico.ico"
!define MUI_UNICON "..\..\assets\icons\windows\icon_256_256_ico.ico"
!define MUI_WELCOMEPAGE_TITLE "Install kport ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT  "kport is a cross-platform CLI tool to inspect and kill processes by port.$\r$\n$\r$\nClick Next to install kport ${VERSION}."
; NOTE: MUI_FINISHPAGE_RUN intentionally omitted — launching the exe after
; install causes issues in Chocolatey/WinGet automated testing (silent /S mode).
!define MUI_FINISHPAGE_LINK     "GitHub: github.com/farman20ali/kport"
!define MUI_FINISHPAGE_LINK_LOCATION "https://github.com/farman20ali/kport"

; ---- Pages --------------------------------------------------
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\..\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

; ---- Long-PATH Safe Registry Helpers (Win32 API, no PowerShell) ----
; Uses a 64 KiB UTF-16 buffer via System::Call (max 32,767 chars + NUL) so
; PATH values > 1024 chars are never truncated and no external shell is spawned.

!define ENV_REG_KEY "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
!define HKEY_LOCAL_MACHINE_INT 0x80000002
!define KEY_READ_WRITE 0x2001F
!define REG_EXPAND_SZ_TYPE 2
!define PATH_BUF_BYTES 65536
!define PATH_MAX_READ_BYTES 65534

Function AddInstDirToMachinePath
  Push $0 ; hKey
  Push $1 ; rc / temp
  Push $2 ; buf ptr
  Push $3 ; byte size / ptr cursor / len
  Push $4 ; scratch buf ptr / tail ptr
  Push $5 ; found flag
  Push $6 ; segment end ptr / end char / total len

  System::Call 'advapi32::RegOpenKeyExW(i ${HKEY_LOCAL_MACHINE_INT}, w "${ENV_REG_KEY}", i 0, i ${KEY_READ_WRITE}, *i .r0) i .r1'
  ${If} $1 != 0
    DetailPrint "Warning: Unable to open system Environment key (error $1)."
    Goto done
  ${EndIf}

  System::Alloc ${PATH_BUF_BYTES}
  Pop $2
  ${If} $2 == 0
    System::Call 'advapi32::RegCloseKey(i r0)'
    Goto done
  ${EndIf}

  StrCpy $3 ${PATH_MAX_READ_BYTES}
  System::Call 'advapi32::RegQueryValueExW(i r0, w "Path", i 0, i 0, i r2, *i r3r3) i .r1'

  ${If} $1 == 2 ; ERROR_FILE_NOT_FOUND
    System::Call 'kernel32::lstrcpyW(i r2, w "$INSTDIR")'
    Goto write_val
  ${ElseIf} $1 != 0
    DetailPrint "Warning: Unable to query system PATH (error $1)."
    Goto cleanup
  ${EndIf}

  ; Check whether $INSTDIR is already present as a ';' token
  System::Alloc ${PATH_BUF_BYTES}
  Pop $4
  ${If} $4 == 0
    Goto cleanup
  ${EndIf}
  System::Call 'kernel32::lstrcpyW(i r4, i r2)'

  StrCpy $5 0 ; found = 0
  StrCpy $3 $4
  ${Do}
    ${If} $3 == 0
      ${ExitDo}
    ${EndIf}
    System::Call 'shlwapi::StrChrW(i r3, i 59) i .r6' ; 59 = ';'
    ${If} $6 != 0
      System::Call 'kernel32::RtlZeroMemory(i r6, i 2)'
    ${EndIf}
    System::Call 'kernel32::lstrcmpiW(i r3, w "$INSTDIR") i .r1'
    ${If} $1 == 0
      StrCpy $5 1
      ${ExitDo}
    ${EndIf}
    ${If} $6 == 0
      ${ExitDo}
    ${EndIf}
    IntOp $3 $6 + 2
  ${Loop}
  System::Free $4

  ${If} $5 == 1
    DetailPrint "$INSTDIR is already in system PATH."
    Goto cleanup
  ${EndIf}

  System::Call 'kernel32::lstrlenW(i r2) i .r3'
  System::Call 'kernel32::lstrlenW(w "$INSTDIR") i .r6'
  IntOp $6 $3 + $6
  IntOp $6 $6 + 2 ; room for ';' + trailing NUL
  ${If} $6 > 32767
    DetailPrint "Warning: System PATH is too large to safely append."
    Goto cleanup
  ${EndIf}

  ${If} $3 > 0
    ; Append ';' only if existing PATH does not already end with ';'
    IntOp $4 $3 - 1
    IntOp $4 $4 * 2
    IntOp $4 $2 + $4
    System::Call '*$4(&i2 .r6)'
    ${If} $6 != 59
      System::Call 'kernel32::lstrcatW(i r2, w ";")'
    ${EndIf}
  ${EndIf}
  System::Call 'kernel32::lstrcatW(i r2, w "$INSTDIR")'

write_val:
  System::Call 'kernel32::lstrlenW(i r2) i .r3'
  IntOp $3 $3 + 1
  IntOp $3 $3 * 2
  System::Call 'advapi32::RegSetValueExW(i r0, w "Path", i 0, i ${REG_EXPAND_SZ_TYPE}, i r2, i r3) i .r1'
  ${If} $1 == 0
    SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000
  ${Else}
    DetailPrint "Warning: Failed to update system PATH (error $1)."
  ${EndIf}

cleanup:
  System::Free $2
  System::Call 'advapi32::RegCloseKey(i r0)'

done:
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0
FunctionEnd

Function un.RemoveInstDirFromMachinePath
  Push $0 ; hKey
  Push $1 ; rc
  Push $2 ; src buf
  Push $3 ; cursor / byte size
  Push $4 ; dst buf
  Push $5 ; semi ptr
  Push $6 ; len
  Push $7 ; removed flag

  System::Call 'advapi32::RegOpenKeyExW(i ${HKEY_LOCAL_MACHINE_INT}, w "${ENV_REG_KEY}", i 0, i ${KEY_READ_WRITE}, *i .r0) i .r1'
  ${If} $1 != 0
    Goto done
  ${EndIf}

  System::Alloc ${PATH_BUF_BYTES}
  Pop $2
  System::Alloc ${PATH_BUF_BYTES}
  Pop $4
  ${If} $2 == 0
  ${OrIf} $4 == 0
    ${If} $2 != 0
      System::Free $2
    ${EndIf}
    ${If} $4 != 0
      System::Free $4
    ${EndIf}
    System::Call 'advapi32::RegCloseKey(i r0)'
    Goto done
  ${EndIf}

  StrCpy $3 ${PATH_MAX_READ_BYTES}
  System::Call 'advapi32::RegQueryValueExW(i r0, w "Path", i 0, i 0, i r2, *i r3r3) i .r1'
  ${If} $1 != 0
    Goto cleanup
  ${EndIf}

  StrCpy $7 0 ; removed = 0
  StrCpy $3 $2
  ${Do}
    ${If} $3 == 0
      ${ExitDo}
    ${EndIf}
    System::Call 'shlwapi::StrChrW(i r3, i 59) i .r5' ; 59 = ';'
    ${If} $5 != 0
      System::Call 'kernel32::RtlZeroMemory(i r5, i 2)'
    ${EndIf}
    System::Call 'kernel32::lstrlenW(i r3) i .r6'
    ${If} $6 > 0
      System::Call 'kernel32::lstrcmpiW(i r3, w "$INSTDIR") i .r1'
      ${If} $1 == 0
        StrCpy $7 1
      ${Else}
        System::Call 'kernel32::lstrlenW(i r4) i .r6'
        ${If} $6 > 0
          System::Call 'kernel32::lstrcatW(i r4, w ";")'
        ${EndIf}
        System::Call 'kernel32::lstrcatW(i r4, i r3)'
      ${EndIf}
    ${EndIf}
    ${If} $5 == 0
      ${ExitDo}
    ${EndIf}
    IntOp $3 $5 + 2
  ${Loop}

  ${If} $7 == 0
    Goto cleanup
  ${EndIf}

  System::Call 'kernel32::lstrlenW(i r4) i .r3'
  IntOp $3 $3 + 1
  IntOp $3 $3 * 2
  System::Call 'advapi32::RegSetValueExW(i r0, w "Path", i 0, i ${REG_EXPAND_SZ_TYPE}, i r4, i r3) i .r1'
  ${If} $1 == 0
    SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000
  ${EndIf}

cleanup:
  System::Free $4
  System::Free $2
  System::Call 'advapi32::RegCloseKey(i r0)'

done:
  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0
FunctionEnd

; ---- Sections -----------------------------------------------

Section "kport Core" SecCore
  SectionIn RO    ; Mandatory — cannot be deselected

  SetOutPath "$INSTDIR"
  File "${KPORT_EXE}"

  ; Write registry info (for uninstaller + Programs & Features)
  WriteRegStr HKLM "Software\kport" "InstallDir"   "$INSTDIR"
  WriteRegStr HKLM "Software\kport" "Version"      "${VERSION}"

  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport" \
                "DisplayName"          "kport ${VERSION}"
  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport" \
                "DisplayVersion"       "${VERSION}"
  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport" \
                "Publisher"            "Alien Hub"
  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport" \
                "UninstallString"      '"$INSTDIR\uninstall.exe"'
  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport" \
                "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport" \
                "InstallLocation"      "$INSTDIR"
  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport" \
                "URLInfoAbout"         "https://github.com/farman20ali/kport"
  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport" \
                "HelpLink"             "https://github.com/farman20ali/kport/issues"
  WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport" \
                "DisplayIcon"          "$INSTDIR\kport.exe"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport" \
                "NoModify"             1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport" \
                "NoRepair"             1

  ; Estimate size (KB) — rough size of kport.exe bundle
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport" \
                "EstimatedSize"        15000

  WriteUninstaller "$INSTDIR\uninstall.exe"

SectionEnd

Section "Add to System PATH" SecPath
  DetailPrint "Adding $INSTDIR to system PATH..."
  Call AddInstDirToMachinePath
SectionEnd

Section "Start Menu Shortcut" SecStartMenu
  CreateDirectory "$SMPROGRAMS\kport"
  CreateShortcut  "$SMPROGRAMS\kport\kport.lnk" \
                  "$INSTDIR\kport.exe" \
                  "--version" \
                  "$INSTDIR\kport.exe" 0 \
                  SW_SHOWNORMAL ALT|F4 \
                  "kport — port inspector and killer"
  CreateShortcut  "$SMPROGRAMS\kport\Uninstall kport.lnk" \
                  "$INSTDIR\uninstall.exe"
SectionEnd

; ---- Uninstaller --------------------------------------------

Section "Uninstall"
  ; Remove from PATH
  DetailPrint "Removing $INSTDIR from system PATH..."
  Call un.RemoveInstDirFromMachinePath

  ; Remove files
  Delete "$INSTDIR\kport.exe"
  Delete "$INSTDIR\uninstall.exe"
  RMDir  "$INSTDIR"

  ; Remove Start Menu
  Delete "$SMPROGRAMS\kport\kport.lnk"
  Delete "$SMPROGRAMS\kport\Uninstall kport.lnk"
  RMDir  "$SMPROGRAMS\kport"

  ; Remove registry entries
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\kport"
  DeleteRegKey HKLM "Software\kport"

SectionEnd
