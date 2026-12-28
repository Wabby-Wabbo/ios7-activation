@echo off
setlocal enableextensions
cd /d "%~dp0"
chcp 936 >nul
title iOS 7 跳激活助手
set "LOG=%~dp0launcher.log"
echo. >>"%LOG%"
echo [%date% %time%] 启动 >>"%LOG%"

set "PY="
for /f "delims=" %%o in ('py -3 -c "import sys;print(sys.version_info[0])" 2^>nul') do if "%%o"=="3" set "PY=py -3"

set "REALPY=0"
for /f "delims=" %%p in ('where python 2^>nul') do (
  echo %%p | findstr /i "WindowsApps" >nul
  if errorlevel 1 set "REALPY=1"
)
if not defined PY if "%REALPY%"=="1" for /f "delims=" %%o in ('python -c "import sys;print(sys.version_info[0])" 2^>nul') do if "%%o"=="3" set "PY=python"

if not defined PY (
  for /d %%d in ("%USERPROFILE%\.dsh\dsh-runtimes\*") do (
    if not defined PY if exist "%%d\dependencies\python\python.exe" set "PY=%%d\dependencies\python\python.exe"
  )
)

if not defined PY (
  echo.
  echo [错误] 这台电脑没有可用的 Python 3。
  echo        请安装 Python 3.9 以上版本（https://www.python.org/downloads/），
  echo        安装时勾选 "Add python.exe to PATH"，然后再双击本文件。
  echo.
  pause
  exit /b 1
)

echo 使用解释器: %PY%
set "PYTHONPATH=%~dp0;%~dp0vendor;%PYTHONPATH%"
set "PYTHONIOENCODING=utf-8"
%PY% -c "import sys,tkinter,paramiko;print('SELFTEST OK',sys.version.split()[0],'paramiko',paramiko.__version__)" >>"%LOG%" 2>&1
if errorlevel 1 (
  echo.
  echo [错误] 解释器缺少 tkinter 或 paramiko，详细日志：%LOG%
  echo.
  powershell -NoProfile -Command "Get-Content '%LOG%' -Tail 20"
  pause
  exit /b 1
)

%PY% -m ios7bypass.gui
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo.
  echo [错误] 程序异常退出（退出码 %RC%），最近日志：
  echo.
  powershell -NoProfile -Command "Get-Content '%LOG%' -Tail 30"
  pause
)
