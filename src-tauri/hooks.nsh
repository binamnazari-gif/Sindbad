!macro NSIS_HOOK_PREINSTALL
  nsExec::Exec 'taskkill /F /IM sing-box.exe /T'
  Sleep 800
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::Exec 'taskkill /F /IM sing-box.exe /T'
  Sleep 800
!macroend
