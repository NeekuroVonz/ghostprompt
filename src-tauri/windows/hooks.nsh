; Undo proxy, CA trust and environment changes before the files go away.
!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode <> 1
    ExecWait '"$INSTDIR\ghostprompt.exe" --cleanup'
  ${EndIf}
!macroend
