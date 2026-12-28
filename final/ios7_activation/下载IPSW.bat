@echo off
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
