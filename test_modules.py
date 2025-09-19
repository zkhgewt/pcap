"""
模块测试脚本
测试各个模块的基本功能
"""

import sys
import os
import time
import traceback

def test_imports():
    """测试模块导入"""
    print("测试模块导入...")
    
    modules = [
        "process_monitor",
        "packet_capture", 
        "packet_parser",
        "storage_manager",
        "main_window",
        "capture_window",
        "pcap_files_dialog"
    ]
    
    for module_name in modules:
        try:
            __import__(module_name)
            print(f"  ✓ {module_name}")
        except ImportError as e:
            print(f"  ✗ {module_name}: {e}")
            return False
        except Exception as e:
            print(f"  ⚠ {module_name}: {e}")
    
    return True


def test_dependencies():
    """测试依赖包"""
    print("\n测试依赖包...")
    
    dependencies = {
        "PyQt5": "PyQt5.QtWidgets",
        "psutil": "psutil",
        "scapy": "scapy.all", 
        "sqlite3": "sqlite3"
    }
    
    for name, module in dependencies.items():
        try:
            __import__(module)
            print(f"  ✓ {name}")
        except ImportError:
            print(f"  ✗ {name} - 未安装")
            return False
        except Exception as e:
            print(f"  ⚠ {name}: {e}")
    
    return True


def test_process_monitor():
    """测试进程监控模块"""
    print("\n测试进程监控模块...")
    
    try:
        from process_monitor import ProcessMonitor
        
        monitor = ProcessMonitor()
        print("  ✓ ProcessMonitor创建成功")
        
        # 测试获取进程
        monitor.update_processes()
        processes = monitor.get_network_processes()
        print(f"  ✓ 发现 {len(processes)} 个网络进程")
        
        # 显示前3个进程
        for i, (pid, proc) in enumerate(list(processes.items())[:3]):
            info = proc.get_display_info()
            print(f"    进程 {info['pid']}: {info['name']} ({info['connection_count']} 连接)")
        
        return True
        
    except Exception as e:
        print(f"  ✗ 进程监控测试失败: {e}")
        traceback.print_exc()
        return False


def test_packet_parser():
    """测试数据包解析模块"""
    print("\n测试数据包解析模块...")
    
    try:
        from packet_parser import PacketParser, FiveTuple
        
        parser = PacketParser()
        print("  ✓ PacketParser创建成功")
        
        # 测试五元组
        tuple1 = FiveTuple("192.168.1.1", 80, "192.168.1.2", 12345, "TCP")
        print(f"  ✓ 五元组创建: {tuple1}")
        
        # 测试统计
        stats = parser.get_statistics()
        print(f"  ✓ 统计信息: {stats}")
        
        return True
        
    except Exception as e:
        print(f"  ✗ 数据包解析测试失败: {e}")
        traceback.print_exc()
        return False


def test_storage_manager():
    """测试存储管理模块"""
    print("\n测试存储管理模块...")
    
    try:
        from storage_manager import StorageManager
        
        storage = StorageManager("test_captures")
        print("  ✓ StorageManager创建成功")
        
        # 测试创建会话
        session_id, filepath = storage.start_capture_session(1234, "TestProcess")
        if session_id:
            print(f"  ✓ 会话创建成功: {session_id}")
            
            # 结束会话
            storage.end_capture_session(session_id)
            print("  ✓ 会话结束成功")
        
        # 列出文件
        files = storage.get_pcap_files()
        print(f"  ✓ PCAP文件数量: {len(files)}")
        
        return True
        
    except Exception as e:
        print(f"  ✗ 存储管理测试失败: {e}")
        traceback.print_exc()
        return False


def test_capture_engine():
    """测试抓包引擎"""
    print("\n测试抓包引擎模块...")
    
    try:
        from packet_capture import PacketCaptureEngine
        
        engine = PacketCaptureEngine("test_captures")
        print("  ✓ PacketCaptureEngine创建成功")
        
        # 测试获取网络接口
        interfaces = engine.get_available_interfaces()
        print(f"  ✓ 发现 {len(interfaces)} 个网络接口")
        
        for iface in interfaces[:3]:  # 显示前3个接口
            print(f"    接口: {iface}")
        
        # 测试统计
        stats = engine.get_capture_statistics()
        print(f"  ✓ 抓包统计: {stats}")
        
        return True
        
    except Exception as e:
        print(f"  ✗ 抓包引擎测试失败: {e}")
        traceback.print_exc()
        return False


def test_gui_modules():
    """测试GUI模块"""
    print("\n测试GUI模块...")
    
    try:
        # 测试PyQt5应用
        from PyQt5.QtWidgets import QApplication
        
        app = QApplication([])
        print("  ✓ QApplication创建成功")
        
        # 测试主窗口类导入
        from main_window import MainWindow
        print("  ✓ MainWindow类导入成功")
        
        # 测试抓包窗口类导入  
        from capture_window import CaptureWindow
        print("  ✓ CaptureWindow类导入成功")
        
        # 测试文件对话框类导入
        from pcap_files_dialog import PcapFilesDialog
        print("  ✓ PcapFilesDialog类导入成功")
        
        app.quit()
        return True
        
    except Exception as e:
        print(f"  ✗ GUI模块测试失败: {e}")
        traceback.print_exc()
        return False


def test_file_structure():
    """测试文件结构"""
    print("\n测试文件结构...")
    
    required_files = [
        "main.py",
        "process_monitor.py", 
        "packet_capture.py",
        "packet_parser.py",
        "storage_manager.py",
        "main_window.py",
        "capture_window.py",
        "pcap_files_dialog.py",
        "requirements.txt",
        "README.md",
        "使用说明.md"
    ]
    
    for filename in required_files:
        if os.path.exists(filename):
            print(f"  ✓ {filename}")
        else:
            print(f"  ✗ {filename} - 文件不存在")
            return False
    
    return True


def main():
    """主测试函数"""
    print("=" * 60)
    print("           按进程抓包工具 - 模块测试")
    print("=" * 60)
    
    tests = [
        ("文件结构", test_file_structure),
        ("依赖包", test_dependencies),
        ("模块导入", test_imports),
        ("进程监控", test_process_monitor),
        ("数据包解析", test_packet_parser),
        ("存储管理", test_storage_manager),
        ("抓包引擎", test_capture_engine),
        ("GUI模块", test_gui_modules)
    ]
    
    passed = 0
    total = len(tests)
    
    for test_name, test_func in tests:
        try:
            if test_func():
                passed += 1
                print(f"\n{test_name} 测试: ✓ 通过")
            else:
                print(f"\n{test_name} 测试: ✗ 失败")
        except Exception as e:
            print(f"\n{test_name} 测试: ✗ 异常 - {e}")
    
    print("\n" + "=" * 60)
    print(f"测试结果: {passed}/{total} 个测试通过")
    
    if passed == total:
        print("🎉 所有测试通过！程序可以正常运行。")
        return 0
    else:
        print("⚠️  部分测试失败，请检查相关模块。")
        return 1


if __name__ == "__main__":
    sys.exit(main())






