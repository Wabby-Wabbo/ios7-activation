"""生成 GBK 编码的启动器与自检脚本（cmd 默认按 GBK 解析中文）。"""
from __future__ import annotations

import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

LAUNCHER = r"""@echo off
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
"""

DIAG = r"""@echo off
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
"""

DOWNLOAD = r"""@echo off
setlocal enableextensions
cd /d "%~dp0"
chcp 936 >nul
title 下载 iPhone4 iOS7.0.4 IPSW
set "PY="
for /d %%d in ("%USERPROFILE%\.dsh\dsh-runtimes\*") do (
  if not defined PY if exist "%%d\dependencies\python\python.exe" set "PY=%%d\dependencies\python\python.exe"
)
if not defined PY set "PY=python"
echo 正在下载 iPhone3,1 的 iOS 7.0.4 (11B554a) IPSW（约 1.1 GB，可断点续传）...
echo 保存位置：%~dp0iPhone3,1_7.0.4_11B554a_Restore.ipsw
echo.
"%PY%" "%~dp0tools\download_ipsw.py" "%~dp0"
echo.
echo 下载完成后，回到“跳激活助手”，点 IPSW 后面的“选择”，选中这个文件即可。
pause
"""


def write_bat(name: str, text: str) -> None:
    path = os.path.join(ROOT, name)
    with open(path, "wb") as fp:
        fp.write(text.replace("\n", "\r\n").encode("gbk", "replace"))
    print("written", path, os.path.getsize(path))


if __name__ == "__main__":
    write_bat("启动GUI.bat", LAUNCHER)
    write_bat("诊断环境.bat", DIAG)
    write_bat("下载IPSW.bat", DOWNLOAD)
