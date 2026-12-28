@echo off
chcp 65001 >nul
setlocal
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PY=C:\Users\admin\.dsh\dsh-runtimes\dsh-next-primary-runtime\dependencies\python\python.exe"
if not exist "%PY%" set "PY=python"
for %%I in ("%~dp0..") do set "ROOT=%%~fI"
if not exist "%ROOT%\work" mkdir "%ROOT%\work"
>"%ROOT%\work\switch_driver.log" echo === switch Apple USB driver to 2017 (oem112) %DATE% %TIME% ===
"%PY%" "%ROOT%\tools\force_old_apple_driver.py" >> "%ROOT%\work\switch_driver.log" 2>&1
>>"%ROOT%\work\switch_driver.log" echo --- normal mode 1297 ---
"%PY%" "%ROOT%\tools\force_old_normal_driver.py" >> "%ROOT%\work\switch_driver.log" 2>&1
exit /b
