@echo off
echo ============================================================
echo            按进程抓包工具 - 管理员权限启动器
echo ============================================================
echo.
echo 正在检查管理员权限...

:: 检查管理员权限
net session >nul 2>&1
if %errorLevel% == 0 (
    echo ✓ 已具有管理员权限
    echo.
    echo 启动抓包程序...
    python main.py
) else (
    echo ✗ 需要管理员权限
    echo.
    echo 正在请求管理员权限...
    powershell -Command "Start-Process cmd -ArgumentList '/c cd /d %cd% && python main.py && pause' -Verb RunAs"
)

echo.
echo 程序已退出，按任意键关闭此窗口...
pause >nul





