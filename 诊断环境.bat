@echo off
setlocal enableextensions
cd /d "%~dp0"
chcp 936 >nul
title 环境自检
echo ==========================================
echo   iOS 7 跳激活助手 - 环境自检
echo ==========================================
echo.
echo [1] 当前目录
echo     %CD%
echo.
echo [2] PATH 里的 python
where python 2>nul
where python3 2>nul
where py 2>nul
echo.
echo [3] DSH 自带的 Python
for /d %%d in ("%USERPROFILE%\.dsh\dsh-runtimes\*") do (
  if exist "%%d\dependencies\python\python.exe" echo     %%d\dependencies\python\python.exe
)
echo.
set "PYTHONPATH=%~dp0;%~dp0vendor;%PYTHONPATH%"
set "PY="
for /d %%d in ("%USERPROFILE%\.dsh\dsh-runtimes\*") do (
  if not defined PY if exist "%%d\dependencies\python\python.exe" set "PY=%%d\dependencies\python\python.exe"
)
if not defined PY set "PY=python"
echo [4] 依赖完整性
"%PY%" -c "import sys;print('    Python',sys.version.split()[0],sys.executable)" 2>&1
"%PY%" -c "import tkinter;print('    tkinter',tkinter.TkVersion)" 2>&1
"%PY%" -c "import paramiko,cryptography,bcrypt;print('    paramiko',paramiko.__version__,'/ cryptography',cryptography.__version__,'/ bcrypt',bcrypt.__version__)" 2>&1
echo.
echo [5] 设备相关端口（27015=Apple 服务, 2022=jar 隧道, 6414=LIK 隧道）
powershell -NoProfile -Command "27015,2022,6414 | ForEach-Object { $p=$_; $ok=$false; try { $c=New-Object Net.Sockets.TcpClient; $ok=$c.ConnectAsync('127.0.0.1',$p).Wait(500); $c.Close() } catch {}; $s = '未监听'; if ($ok) { $s='可连接' }; Write-Host ('    127.0.0.1:' + $p + ' -> ' + $s) }"
echo.
pause
