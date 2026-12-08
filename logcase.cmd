@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
python "%SCRIPT_DIR%log-and-disorder\scripts\logcase.py" %*
exit /b %ERRORLEVEL%
