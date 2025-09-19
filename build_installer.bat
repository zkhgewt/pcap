@echo off
chcp 65001 >nul
echo =====================================================
echo         网络抓包工具 - 安装程序构建脚本
echo =====================================================
echo.

echo 检查NSIS环境...
where makensis >nul 2>&1
if errorlevel 1 (
    echo 警告: 未找到NSIS编译器！
    echo.
    echo 要创建Windows安装程序，请执行以下步骤：
    echo 1. 下载并安装NSIS: https://nsis.sourceforge.io/Download
    echo 2. 将NSIS安装目录添加到PATH环境变量
    echo 3. 重新运行此脚本
    echo.
    echo 当前将跳过安装程序创建，仅生成可执行文件...
    echo.
) else (
    echo NSIS环境检查通过
)

echo 检查可执行文件...
if not exist "dist\PacketCaptureTool.exe" (
    echo 未找到可执行文件，先执行构建...
    call build_executable.bat
    if errorlevel 1 (
        echo 构建失败，无法创建安装程序
        pause
        exit /b 1
    )
)

where makensis >nul 2>&1
if not errorlevel 1 (
    echo.
    echo 开始创建安装程序...
    makensis installer.nsi
    if errorlevel 1 (
        echo 安装程序创建失败！
        pause
        exit /b 1
    ) else (
        echo.
        echo ✓ 安装程序创建成功！
        echo 文件位置: PacketCaptureToolSetup.exe
        echo.
        echo 安装程序功能：
        echo • 自动安装到Program Files目录
        echo • 创建开始菜单快捷方式
        echo • 创建桌面快捷方式
        echo • 包含完整的卸载程序
        echo • 自动请求管理员权限
    )
)

echo.
echo 构建完成！生成的文件：
if exist "dist\PacketCaptureTool.exe" (
    echo ✓ dist\PacketCaptureTool.exe - 独立可执行文件
)
if exist "PacketCaptureToolSetup.exe" (
    echo ✓ PacketCaptureToolSetup.exe - Windows安装程序
)

echo.
pause

