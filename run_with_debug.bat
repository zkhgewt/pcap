@echo off
echo ===================================
echo 按进程抓包工具 - 调试模式
echo ===================================
echo.

:: 检查Python是否已安装
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo 错误: 未检测到Python安装
    echo 请先安装Python 3.7或更高版本
    pause
    exit /b 1
)

:: 检查是否有管理员权限
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo 警告: 程序未以管理员权限运行
    echo 抓包功能需要管理员权限
    echo.
    echo 是否继续运行？(可能功能受限)
    pause
) else (
    echo [OK] 已检测到管理员权限
)

:: 设置环境变量启用调试模式
set PYTHONUNBUFFERED=1
set DEBUG_MODE=1

:: 运行主程序并捕获输出
echo.
echo 正在启动程序（调试模式）...
echo ===================================
echo.

python main.py 2>&1

if %errorlevel% neq 0 (
    echo.
    echo ===================================
    echo 程序异常退出，错误代码: %errorlevel%
    echo.
    echo 常见问题解决方案:
    echo 1. 确保已安装所有依赖: pip install -r requirements.txt
    echo 2. 确保以管理员权限运行
    echo 3. 检查防火墙设置
    echo 4. 确保WinPcap/Npcap已安装
    echo ===================================
)

echo.
pause