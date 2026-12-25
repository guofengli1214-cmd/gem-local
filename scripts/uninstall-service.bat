@echo off
setlocal
cd /d "%~dp0\.."
node bin\gem-local.mjs service uninstall %*
