@echo off
setlocal

set HTTP_PROXY=
set HTTPS_PROXY=
set ALL_PROXY=
set http_proxy=
set https_proxy=
set all_proxy=

cd /d "%~dp0\.."
node bin\gem-local.mjs supervise %*
