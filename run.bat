@echo off
chcp 65001 > nul
title 按进程抓包工具

echo 启动按进程抓包工具...
echo.

REM 检查Python是否可用
python --version > nul 2>&1
if %errorlevel% neq 0 (
    echo 错误: Python未安装或不在PATH中
    echo 请安装Python 3.7或更高版本
    pause
    exit /b 1
)

REM 运行主程序
python main.py

REM 如果程序异常退出，暂停以查看错误信息
if %errorlevel% neq 0 (
    echo.
    echo 程序异常退出，错误代码: %errorlevel%
    pause
)

