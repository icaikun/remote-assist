@echo off
chcp 65001 >nul
setlocal

set "PY=%REMOTE_ASSIST_PYTHON%"
if "%PY%"=="" (
    where python >nul 2>&1 && set "PY=python"
)
if "%PY%"=="" (
    if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
)
if "%PY%"=="" (
    if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
)
if "%PY%"=="" (
    where py >nul 2>&1 && set "PY=py -3"
)
if "%PY%"=="" (
    echo [ERROR] 未找到 Python 3，请先安装 Python 3.10+ 或设置环境变量 REMOTE_ASSIST_PYTHON。
    pause
    exit /b 1
)

%PY% "%~dp0server.py" %*
pause
