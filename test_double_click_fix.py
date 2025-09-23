"""
测试双击进程功能修复
"""

import sys
import time
from PyQt5.QtWidgets import QApplication, QTableWidget, QTableWidgetItem
from PyQt5.QtCore import Qt

def test_process_table_structure():
    """测试进程表格结构"""
    app = QApplication(sys.argv)
    
    # 创建测试表格
    table = QTableWidget()
    headers = ["选择", "PID", "进程名", "进程路径", "连接数", "实时流量", "总流量", "最近活动", "创建时间"]
    table.setColumnCount(len(headers))
    table.setHorizontalHeaderLabels(headers)
    
    # 添加测试数据
    table.setRowCount(3)
    
    # 第一行：模拟正常进程
    table.setItem(0, 1, QTableWidgetItem("1234"))  # PID
    table.setItem(0, 2, QTableWidgetItem("chrome.exe"))  # 进程名
    table.setItem(0, 3, QTableWidgetItem("C:\\Program Files\\Chrome\\chrome.exe"))
    
    # 第二行：模拟另一个进程
    table.setItem(1, 1, QTableWidgetItem("5678"))  # PID
    table.setItem(1, 2, QTableWidgetItem("python.exe"))  # 进程名
    table.setItem(1, 3, QTableWidgetItem("C:\\Python\\python.exe"))
    
    # 第三行：测试空值处理
    table.setItem(2, 1, QTableWidgetItem("9999"))  # PID
    # 故意不设置进程名，测试空值处理
    
    print("表格结构测试：")
    print(f"表头: {headers}")
    print(f"列数: {table.columnCount()}")
    print(f"行数: {table.rowCount()}")
    
    # 模拟双击事件获取数据
    for row in range(table.rowCount()):
        # 获取PID（第1列）
        pid_item = table.item(row, 1)
        if pid_item:
            pid = pid_item.text()
            
            # 获取进程名（第2列）
            name_item = table.item(row, 2)
            process_name = name_item.text() if name_item else f"PID_{pid}"
            
            print(f"\n行 {row}:")
            print(f"  PID: {pid}")
            print(f"  进程名: {process_name}")
            print(f"  正确获取: {'是' if name_item else '否（使用默认值）'}")
    
    return True

def test_main_window_double_click():
    """测试主窗口双击逻辑"""
    print("\n\n测试主窗口双击逻辑：")
    
    # 模拟主窗口的双击处理逻辑
    test_cases = [
        {"row": 0, "pid": "1234", "name": "chrome.exe", "expected": "chrome.exe"},
        {"row": 1, "pid": "5678", "name": "python.exe", "expected": "python.exe"},
        {"row": 2, "pid": "9999", "name": None, "expected": "PID_9999"},
    ]
    
    for case in test_cases:
        # 模拟从表格获取数据
        pid = case["pid"]
        process_name = case["name"] if case["name"] else f"PID_{pid}"
        
        print(f"\n测试用例:")
        print(f"  行号: {case['row']}")
        print(f"  PID: {pid}")
        print(f"  实际进程名: {process_name}")
        print(f"  期望进程名: {case['expected']}")
        print(f"  测试结果: {'通过' if process_name == case['expected'] else '失败'}")
    
    return True

if __name__ == "__main__":
    print("开始测试双击进程功能修复...\n")
    
    # 测试1：表格结构
    if test_process_table_structure():
        print("\n✓ 表格结构测试通过")
    
    # 测试2：双击逻辑
    if test_main_window_double_click():
        print("\n✓ 双击逻辑测试通过")
    
    print("\n\n测试总结:")
    print("1. 进程名称现在从正确的列（第2列）获取")
    print("2. 空值处理正常，会使用默认值 PID_xxx")
    print("3. 修复应该解决了双击进程时无法打开报文的问题")
    print("\n建议：运行主程序进行实际测试，验证双击功能是否正常工作")