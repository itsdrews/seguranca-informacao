@echo off
rem Atalho para o iniciar.ps1 (pode ser aberto com dois cliques).
rem Exemplo com clientes CLI:  iniciar.bat -Clientes alice,bob
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0iniciar.ps1" %*
