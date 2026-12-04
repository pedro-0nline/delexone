@echo off
rem ============================================================
rem  sincronizar-ad.bat  -  wrapper para a Tarefa Agendada da GPO
rem
rem  Copia o .ps1 do NETLOGON para o disco local antes de executar.
rem  Rodando direto de \\servidor, o PowerShell trata o arquivo como
rem  zona de rede e pede confirmacao de seguranca. Como SYSTEM nao ha
rem  ninguem para responder, ele assume "Nao executar" e sai sem fazer
rem  nada - o mesmo problema que ja aconteceu com o Remove-RustDesk.
rem
rem  Deve ficar na MESMA pasta do sincronizar-ad.ps1.
rem ============================================================

setlocal

rem  %~dpn0 = mesma pasta e mesmo nome deste .bat, sem extensao.
rem  Assim o par .bat/.ps1 casa mesmo se o arquivo for renomeado
rem  (navegadores costumam remover o hifen ao baixar).
set "ORIGEM=%~dpn0.ps1"
rem  ProgramData e gravavel tanto por SYSTEM quanto por administrador,
rem  o que permite testar o wrapper na mao antes de agendar.
set "DESTINO=%ProgramData%\TopDesk\%~n0.ps1"
set "LOGDIR=%ProgramData%\TopDesk"
set "LOG=%LOGDIR%\sincronizar-ad-wrapper.log"

if not exist "%LOGDIR%" mkdir "%LOGDIR%" >nul 2>&1


echo %date% %time% Wrapper iniciado por %USERNAME% >> "%LOG%"

if not exist "%ORIGEM%" (
    echo %date% %time% [ERRO] Script nao encontrado: %ORIGEM% >> "%LOG%"
    endlocal & exit /b 2
)

copy /y "%ORIGEM%" "%DESTINO%" >nul 2>&1
if not exist "%DESTINO%" (
    echo %date% %time% [ERRO] Falha ao copiar para %DESTINO% >> "%LOG%"
    endlocal & exit /b 3
)

rem remove o marcador de zona, caso o arquivo traga um
echo. > "%DESTINO%:Zone.Identifier" 2>nul

powershell.exe -ExecutionPolicy Bypass -NoProfile -NonInteractive -File "%DESTINO%"
set "RC=%errorlevel%"

echo %date% %time% PowerShell retornou %RC% >> "%LOG%"
del /f /q "%DESTINO%" >nul 2>&1

endlocal & exit /b %RC%
