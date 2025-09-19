"""
按进程抓包工具 - 主程序入口
根据设计文档开发的网络抓包工具

作者: AI Assistant
版本: 1.0
日期: 2024
"""

import sys
import os
import ctypes
import platform
import traceback

# 添加当前目录到Python路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def check_admin_privileges():
    """检查管理员权限"""
    try:
        if platform.system() == "Windows":
            return ctypes.windll.shell32.IsUserAnAdmin()
        else:
            return os.geteuid() == 0
    except:
        return False


def request_admin_privileges():
    """请求管理员权限"""
    if platform.system() == "Windows":
        try:
            # 重新以管理员身份运行
            ctypes.windll.shell32.ShellExecuteW(
                None, 
                "runas", 
                sys.executable, 
                " ".join(sys.argv), 
                None, 
                1
            )
            return True
        except:
            return False
    else:
        print("请使用 sudo 运行此程序")
        return False


def check_dependencies():
    """检查依赖项"""
    missing_deps = []
    
    try:
        import PyQt5
    except ImportError:
        missing_deps.append("PyQt5")
    
    try:
        import psutil
    except ImportError:
        missing_deps.append("psutil")
    
    try:
        import scapy
    except ImportError:
        missing_deps.append("scapy")
    
    if missing_deps:
        print("错误: 缺少以下依赖包:")
        for dep in missing_deps:
            print(f"  - {dep}")
        print()
        print("请运行以下命令安装:")
        print(f"pip install {' '.join(missing_deps)}")
        print()
        print("或者运行:")
        print("pip install -r requirements.txt")
        return False
    
    return True


def check_winpcap():
    """检查Windows下的WinPcap/Npcap驱动"""
    if platform.system() == "Windows":
        try:
            from scapy.all import get_if_list
            interfaces = get_if_list()
            if not interfaces:
                raise Exception("No interfaces found")
        except Exception as e:
            print("错误: 未检测到网络抓包驱动程序！")
            print()
            print("Windows系统需要安装以下驱动之一:")
            print("1. Npcap (推荐): https://nmap.org/npcap/")
            print("2. WinPcap: https://www.winpcap.org/")
            print()
            print("请安装后重启程序。")
            return False
    
    return True


def show_welcome_message():
    """显示欢迎信息"""
    print("=" * 60)
    print("           按进程抓包工具 v1.0")
    print("=" * 60)
    print("功能特性:")
    print("• 可视化展示系统中所有联网进程")
    print("• 支持用户选择特定进程进行抓包")
    print("• 实时展示选中进程的网络连接五元组信息")
    print("• 支持通过双击连接查看详细PCAP数据包内容")
    print("• 自动保存PCAP文件，可用Wireshark等工具分析")
    print("=" * 60)


def main():
    """主函数"""
    try:
        # 显示欢迎信息
        show_welcome_message()
        
        # 检查依赖
        print("检查依赖项...")
        if not check_dependencies():
            input("按Enter键退出...")
            return 1
        
        # 检查抓包驱动
        print("检查抓包驱动...")
        if not check_winpcap():
            input("按Enter键退出...")
            return 1
        
        # 检查管理员权限
        print("检查管理员权限...")
        if not check_admin_privileges():
            print("需要管理员权限才能进行网络抓包")
            
            try:
                # 导入PyQt5来显示对话框
                from PyQt5.QtWidgets import QApplication, QMessageBox
                
                app = QApplication(sys.argv)
                app.setQuitOnLastWindowClosed(True)
                
                result = QMessageBox.question(
                    None,
                    "权限确认", 
                    "此程序需要管理员权限才能进行网络数据包捕获。\n\n是否以管理员身份重新运行程序？",
                    QMessageBox.Yes | QMessageBox.No,
                    QMessageBox.Yes
                )
                
                if result == QMessageBox.Yes:
                    if request_admin_privileges():
                        return 0  # 新实例将以管理员身份启动
                    else:
                        QMessageBox.critical(None, "错误", "无法获取管理员权限")
                        return 1
                else:
                    return 1
                    
            except ImportError:
                # PyQt5不可用，使用命令行提示
                response = input("是否以管理员身份重新运行程序？(y/n): ").lower()
                if response in ['y', 'yes']:
                    if request_admin_privileges():
                        return 0
                    else:
                        print("无法获取管理员权限")
                        return 1
                else:
                    return 1
        
        print("权限检查通过")
        
        # 启动主界面
        print("启动主界面...")
        from main_window import main as run_gui
        
        return run_gui()
        
    except KeyboardInterrupt:
        print("\n程序被用户中断")
        return 0
        
    except Exception as e:
        print(f"程序运行错误: {e}")
        print("\n详细错误信息:")
        traceback.print_exc()
        
        # 尝试显示错误对话框
        try:
            from PyQt5.QtWidgets import QApplication, QMessageBox
            app = QApplication(sys.argv)
            QMessageBox.critical(None, "运行错误", f"程序运行时发生错误:\n\n{str(e)}")
        except:
            pass
        
        input("按Enter键退出...")
        return 1


if __name__ == "__main__":
    sys.exit(main())

