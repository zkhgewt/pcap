@echo off
chcp 65001 > nul
title 安装依赖包

echo 安装按进程抓包工具依赖包...
echo.

REM 检查Python是否可用
python --version > nul 2>&1
if %errorlevel% neq 0 (
    echo 错误: Python未安装或不在PATH中
    echo 请安装Python 3.7或更高版本
    pause
    exit /b 1
)

echo 正在安装依赖包...
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

if %errorlevel% equ 0 (
    echo.
    echo 依赖包安装完成！
    echo 现在可以运行 run.bat 启动程序
) else (
    echo.
    echo 依赖包安装失败！
    echo 请检查网络连接和Python环境
)

pause

