@echo off
chcp 65001 >nul
setlocal
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo 正在请求管理员权限...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set PY=C:\Users\admin\.dsh\dsh-runtimes\dsh-next-primary-runtime\dependencies\python\python.exe
set ROOT=C:\Users\admin\Documents\deepseek-harness\default-workspace\ios7_activation
"%PY%" "%ROOT%\tools\force_old_apple_driver.py"
echo.
echo 完成。请按任意键关闭。
pause >nul
