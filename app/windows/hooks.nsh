; VPNMosaic installer hooks.
;  - remember the language chosen in the installer for the app's first start;
;  - a "Components" page (after the files are installed, before the finish page):
;      * WSL 2 backend, with optional Linux packages per VPN type (Fortinet: openfortivpn,
;        OpenVPN: openvpn). On Next it checks WSL and the Linux tools inside it, and offers to
;        install what is missing in visible terminal windows (sudo asks for the Linux password).
;      * Native Windows backend: keeps wintun.dll (signed Wintun driver) next to VPNMosaic.
;      * Helper service (installations for all users only): starts sessions without a UAC
;        prompt; it runs only files from the Program Files installation.
;    The choice is saved in HKCU\Software\VPNMosaic (Backends) for the app.
; This file is included before the language files: use the language id (1034 = Spanish), not ${LANG_SPANISH}.

!include nsDialogs.nsh

!define VPNRELAY_SPANISH 1034

Var VpnRelayWslBox
Var VpnRelayFortiBox
Var VpnRelayOpenVpnBox
Var VpnRelayNativeBox
Var VpnRelayHelperBox
Var VpnRelayWsl
Var VpnRelayForti
Var VpnRelayOpenVpn
Var VpnRelayNative
Var VpnRelayHelper

; Sets $R9 to the English or Spanish text, by the installer language.
!macro VPNRELAY_TEXT EN ES
  ${If} $LANGUAGE = ${VPNRELAY_SPANISH}
    StrCpy $R9 `${ES}`
  ${Else}
    StrCpy $R9 `${EN}`
  ${EndIf}
!macroend

; $R6 = 0 when the default distribution runs and has every tool in $R4 (as root, so /usr/sbin is on PATH).
!macro VPNRELAY_CHECK_TOOLS
  nsExec::ExecToLog `"$R8" --user root --exec sh -c "$R4"`
  Pop $R6
!macroend

!macro NSIS_HOOK_PREFINISHPAGE
  Page custom VpnRelayTypesPage VpnRelayTypesLeave

  Function VpnRelayTypesPage
    ${If} $PassiveMode = 1
    ${OrIf} ${Silent}
      Abort
    ${EndIf}
    !insertmacro VPNRELAY_TEXT "Components" "Componentes"
    StrCpy $R8 $R9
    !insertmacro VPNRELAY_TEXT "Choose what to install." "Elige qué instalar."
    !insertmacro MUI_HEADER_TEXT $R8 $R9
    nsDialogs::Create 1018
    Pop $R0
    ${If} $R0 == error
      Abort
    ${EndIf}
    !insertmacro VPNRELAY_TEXT "WSL 2 backend" "Motor WSL 2"
    ${NSD_CreateCheckbox} 0 0 100% 11u $R9
    Pop $VpnRelayWslBox
    ; Inspect registered distributions without starting WSL or parsing localized output.
    ; The Windows optional feature alone (or only a WSL 1 distro) is insufficient.
    StrCpy $R1 0
    ${Do}
      ClearErrors
      EnumRegKey $R2 HKCU "Software\Microsoft\Windows\CurrentVersion\Lxss" $R1
      ${If} $R2 == ""
        ${ExitDo}
      ${EndIf}
      IntOp $R1 $R1 + 1
      ReadRegDWORD $R3 HKCU "Software\Microsoft\Windows\CurrentVersion\Lxss\$R2" "Version"
      ${If} $R3 == 2
        ${NSD_Check} $VpnRelayWslBox
        ${ExitDo}
      ${EndIf}
    ${Loop}
    ${NSD_OnClick} $VpnRelayWslBox VpnRelayWslClicked
    ${NSD_CreateCheckbox} 12u 13u 95% 11u "Fortinet (openfortivpn)"
    Pop $VpnRelayFortiBox
    ${NSD_Check} $VpnRelayFortiBox
    !insertmacro VPNRELAY_TEXT "OpenVPN (openvpn 2.6+)" "OpenVPN (openvpn 2.6 o posterior)"
    ${NSD_CreateCheckbox} 12u 26u 95% 11u $R9
    Pop $VpnRelayOpenVpnBox
    ${NSD_Check} $VpnRelayOpenVpnBox
    Push $VpnRelayWslBox
    Call VpnRelayWslClicked
    !insertmacro VPNRELAY_TEXT "Native Windows backend (Fortinet and OpenVPN)" "Motor nativo de Windows (Fortinet y OpenVPN)"
    ${NSD_CreateCheckbox} 0 44u 100% 11u $R9
    Pop $VpnRelayNativeBox
    ${NSD_Check} $VpnRelayNativeBox
    !insertmacro VPNRELAY_TEXT "Native OpenVPN requires OpenVPN Community 2.7 with DCO and tapctl, installed separately." "OpenVPN nativo requiere instalar por separado OpenVPN Community 2.7 con DCO y tapctl."
    ${NSD_CreateLabel} 12u 94u 95% 26u $R9
    Pop $R0
    !insertmacro VPNRELAY_TEXT "Helper service (no approval prompt per connection)" "Servicio auxiliar (sin confirmación en cada conexión)"
    ${NSD_CreateCheckbox} 0 60u 100% 11u $R9
    Pop $VpnRelayHelperBox
    ${If} $MultiUser.InstallMode == "AllUsers"
      ${NSD_Check} $VpnRelayHelperBox
    ${Else}
      EnableWindow $VpnRelayHelperBox 0
      !insertmacro VPNRELAY_TEXT "Only when installing for all users." "Solo al instalar para todos los usuarios."
      ${NSD_CreateLabel} 12u 73u 95% 11u $R9
      Pop $R0
    ${EndIf}
    nsDialogs::Show
  FunctionEnd

  Function VpnRelayWslClicked
    Pop $R0
    ${NSD_GetState} $VpnRelayWslBox $R0
    ${If} $R0 == ${BST_CHECKED}
      EnableWindow $VpnRelayFortiBox 1
      EnableWindow $VpnRelayOpenVpnBox 1
    ${Else}
      EnableWindow $VpnRelayFortiBox 0
      EnableWindow $VpnRelayOpenVpnBox 0
    ${EndIf}
  FunctionEnd

  Function VpnRelayTypesLeave
    ${NSD_GetState} $VpnRelayWslBox $VpnRelayWsl
    ${NSD_GetState} $VpnRelayFortiBox $VpnRelayForti
    ${NSD_GetState} $VpnRelayOpenVpnBox $VpnRelayOpenVpn
    ${NSD_GetState} $VpnRelayNativeBox $VpnRelayNative
    ${NSD_GetState} $VpnRelayHelperBox $VpnRelayHelper
    ${If} $VpnRelayWsl != ${BST_CHECKED}
    ${AndIf} $VpnRelayNative != ${BST_CHECKED}
      !insertmacro VPNRELAY_TEXT "Choose at least one backend." "Elige al menos un motor."
      MessageBox MB_OK|MB_ICONEXCLAMATION $R9
      Abort
    ${EndIf}
    ; The backends the app offers for new connections.
    StrCpy $R0 ""
    ${If} $VpnRelayWsl == ${BST_CHECKED}
      StrCpy $R0 "wsl"
    ${EndIf}
    ${If} $VpnRelayNative == ${BST_CHECKED}
      ${If} $R0 == ""
        StrCpy $R0 "native"
      ${Else}
        StrCpy $R0 "$R0,native"
      ${EndIf}
    ${Else}
      Delete "$INSTDIR\wintun.dll"
      Delete "$INSTDIR\wintun-LICENSE.txt"
    ${EndIf}
    WriteRegStr HKCU "Software\VPNMosaic" "Backends" $R0
    ; The helper service, for installations under Program Files only.
    ${If} $MultiUser.InstallMode == "AllUsers"
      ${If} $VpnRelayHelper == ${BST_CHECKED}
        nsExec::ExecToLog `"$INSTDIR\${MAINBINARYNAME}.exe" --install-broker`
        Pop $R0
        ${If} $R0 != 0
          !insertmacro VPNRELAY_TEXT \
            "The helper service could not be installed." \
            "No se pudo instalar el servicio auxiliar."
          MessageBox MB_OK|MB_ICONEXCLAMATION $R9
        ${EndIf}
      ${Else}
        nsExec::ExecToLog `"$INSTDIR\${MAINBINARYNAME}.exe" --remove-broker`
        Pop $R0
      ${EndIf}
    ${EndIf}
    ${If} $VpnRelayWsl == ${BST_CHECKED}
      Call VpnRelaySetupWsl
    ${EndIf}
  FunctionEnd

  Function VpnRelaySetupWsl
    Push $R4
    Push $R5
    Push $R6
    Push $R7
    Push $R8
    Push $R9
    ; The installer is 32-bit: System32 is redirected, so reach the 64-bit wsl.exe and cmd.exe through Sysnative.
    StrCpy $R7 "$WINDIR\System32"
    ${If} ${FileExists} "$WINDIR\Sysnative\wsl.exe"
      StrCpy $R7 "$WINDIR\Sysnative"
    ${EndIf}
    StrCpy $R8 "$R7\wsl.exe"
    ; Tools every type needs, then one client per chosen type.
    StrCpy $R4 "command -v ip && command -v iptables && command -v python3 && command -v sudo"
    StrCpy $R5 "iproute2 iptables python3 dnsutils"
    ${If} $VpnRelayForti == ${BST_CHECKED}
      StrCpy $R4 "$R4 && command -v openfortivpn"
      StrCpy $R5 "$R5 openfortivpn"
    ${EndIf}
    ${If} $VpnRelayOpenVpn == ${BST_CHECKED}
      StrCpy $R4 "$R4 && command -v openvpn"
      StrCpy $R5 "$R5 openvpn"
    ${EndIf}

    ; 1. WSL and a default Linux distribution.
    nsExec::ExecToLog `"$R8" --exec /bin/true`
    Pop $R6
    ${If} $R6 != 0
      !insertmacro VPNRELAY_TEXT \
        "WSL (Ubuntu) is not installed. Install it now?$\r$\n$\r$\nUbuntu will ask for a Linux user name and password; keep the password for the next step." \
        "WSL (Ubuntu) no está instalado. ¿Instalarlo ahora?$\r$\n$\r$\nUbuntu pedirá un usuario y una contraseña de Linux; guarda la contraseña para el siguiente paso."
      MessageBox MB_YESNO|MB_ICONQUESTION $R9 IDNO vpnrelay_skipped
      ExecWait `"$R7\cmd.exe" /c title WSL setup && "$R8" --install && echo. && echo Done. && pause`
      nsExec::ExecToLog `"$R8" --exec /bin/true`
      Pop $R6
      ${If} $R6 != 0
        !insertmacro VPNRELAY_TEXT \
          "WSL is not ready yet. Restart if asked, open Ubuntu once, then run this installer again." \
          "WSL aún no está listo. Reinicia si se pide, abre Ubuntu una vez y vuelve a ejecutar este instalador."
        MessageBox MB_OK|MB_ICONINFORMATION $R9
        Goto vpnrelay_done
      ${EndIf}
    ${EndIf}

    ; 2. The Linux tools inside the distribution.
    !insertmacro VPNRELAY_CHECK_TOOLS
    ${If} $R6 != 0
      !insertmacro VPNRELAY_TEXT \
        "Missing Linux packages:$\r$\n$R5$\r$\n$\r$\nInstall them now? A terminal will ask for your Linux password." \
        "Faltan paquetes de Linux:$\r$\n$R5$\r$\n$\r$\n¿Instalarlos ahora? Una terminal pedirá tu contraseña de Linux."
      MessageBox MB_YESNO|MB_ICONQUESTION $R9 IDNO vpnrelay_skipped
      ExecWait `"$R8" --cd ~ --exec bash -c "echo 'VPNMosaic: installing $R5.'; echo; if command -v apt-get >/dev/null; then sudo apt-get update && sudo apt-get install -y $R5; else echo 'This distribution has no apt-get. Install these with its package manager: $R5'; fi; echo; read -r -p 'Press Enter to close this window. ' _"`
      !insertmacro VPNRELAY_CHECK_TOOLS
      ${If} $R6 != 0
        !insertmacro VPNRELAY_TEXT \
          "Packages still missing. In Ubuntu, run:$\r$\n$\r$\nsudo apt-get install $R5" \
          "Aún faltan paquetes. En Ubuntu, ejecuta:$\r$\n$\r$\nsudo apt-get install $R5"
        MessageBox MB_OK|MB_ICONEXCLAMATION $R9
      ${EndIf}
    ${EndIf}
    Goto vpnrelay_done

    vpnrelay_skipped:
      !insertmacro VPNRELAY_TEXT \
        "WSL 2 connections need WSL and its packages. See README.md." \
        "Las conexiones WSL 2 necesitan WSL y sus paquetes. Consulta README.md."
      MessageBox MB_OK|MB_ICONINFORMATION $R9
    vpnrelay_done:
    Pop $R9
    Pop $R8
    Pop $R7
    Pop $R6
    Pop $R5
    Pop $R4
  FunctionEnd
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ${If} $LANGUAGE = ${VPNRELAY_SPANISH}
    WriteRegStr HKCU "Software\VPNMosaic" "Language" "es"
  ${Else}
    WriteRegStr HKCU "Software\VPNMosaic" "Language" "en"
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; The helper service runs the executable that is about to be removed.
  nsExec::ExecToLog `"$INSTDIR\${MAINBINARYNAME}.exe" --remove-broker`
  Pop $R0
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  DeleteRegKey HKCU "Software\VPNMosaic"
!macroend
