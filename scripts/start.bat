@echo off
setlocal

REM Clear proxy environment variables so gem-local handles local traffic directly.
set HTTP_PROXY=
set HTTPS_PROXY=
set ALL_PROXY=
set http_proxy=
set https_proxy=
set all_proxy=

cd /d "%~dp0\.."
node bin\gem-local.mjs start %*
