@echo off
chcp 65001 >nul
echo =====================================================
echo           网络抓包工具 - 可执行文件构建脚本
echo =====================================================
echo.

echo [1/5] 检查Python环境...
python --version >nul 2>&1
if errorlevel 1 (
    echo 错误: 未找到Python环境！
    echo 请确保Python已正确安装并添加到PATH环境变量中。
    pause
    exit /b 1
)
echo Python环境检查通过

echo.
echo [2/5] 检查并安装依赖包...
echo 正在安装/更新依赖包...
pip install -r requirements.txt
if errorlevel 1 (
    echo 错误: 依赖包安装失败！
    pause
    exit /b 1
)
echo 依赖包安装完成

echo.
echo [3/5] 清理之前的构建文件...
if exist "dist" rmdir /s /q "dist"
if exist "build" rmdir /s /q "build"
echo 清理完成

echo.
echo [4/5] 开始构建可执行文件...
echo 这可能需要几分钟时间，请耐心等待...
pyinstaller packet_capture_tool.spec --clean --noconfirm
if errorlevel 1 (
    echo 错误: 构建失败！
    echo 请检查错误信息并解决问题后重试。
    pause
    exit /b 1
)

echo.
echo [5/5] 构建完成检查...
if exist "dist\PacketCaptureTool.exe" (
    echo ✓ 可执行文件构建成功！
    echo 文件位置: dist\PacketCaptureTool.exe
    echo.
    echo 使用说明:
    echo 1. 双击 dist\PacketCaptureTool.exe 运行程序
    echo 2. 首次运行时会请求管理员权限（抓包功能需要）
    echo 3. 请确保系统已安装Npcap或WinPcap驱动
    echo.
    echo 注意事项:
    echo • 首次运行可能较慢（需要解压文件）
    echo • 某些杀毒软件可能会误报，请添加信任
    echo • 程序需要网络权限和管理员权限
    echo.
    set /p choice="是否立即测试运行可执行文件？(y/n): "
    if /i "%choice%"=="y" (
        echo 正在启动程序...
        start "" "dist\PacketCaptureTool.exe"
    )
) else (
    echo ✗ 构建失败！未找到可执行文件
    echo 请检查构建过程中的错误信息
)

echo.
echo 构建脚本执行完成
pause

