"""
PCAP文件管理对话框
用于查看、管理和打开PCAP文件
"""

import os
import sys
import subprocess
import platform
from datetime import datetime
from typing import List, Dict

try:
    from PyQt5.QtWidgets import (QDialog, QVBoxLayout, QHBoxLayout, QTableWidget,
                                QTableWidgetItem, QPushButton, QHeaderView,
                                QAbstractItemView, QMessageBox, QFileDialog,
                                QLabel, QLineEdit, QComboBox)
    from PyQt5.QtCore import Qt
    from PyQt5.QtGui import QFont
    PYQT5_AVAILABLE = True
except ImportError:
    print("错误: PyQt5 未安装")
    sys.exit(1)


class PcapFilesDialog(QDialog):
    """PCAP文件管理对话框"""
    
    def __init__(self, parent, files: List[Dict], storage_manager):
        super().__init__(parent)
        
        self.files = files
        self.storage_manager = storage_manager
        self.filtered_files = files.copy()
        
        self.init_ui()
        self.load_files()
    
    def init_ui(self):
        """初始化用户界面"""
        self.setWindowTitle("PCAP文件管理")
        self.setGeometry(300, 300, 800, 600)
        self.setModal(True)
        
        # 创建主布局
        main_layout = QVBoxLayout(self)
        
        # 创建工具栏
        toolbar_layout = self.create_toolbar()
        main_layout.addLayout(toolbar_layout)
        
        # 创建文件表格
        self.files_table = self.create_files_table()
        main_layout.addWidget(self.files_table)
        
        # 创建控制按钮
        control_layout = self.create_control_buttons()
        main_layout.addLayout(control_layout)
    
    def create_toolbar(self) -> QHBoxLayout:
        """创建工具栏"""
        layout = QHBoxLayout()
        
        # 搜索框
        layout.addWidget(QLabel("搜索:"))
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("输入文件名或进程名进行搜索...")
        self.search_input.textChanged.connect(self.filter_files)
        layout.addWidget(self.search_input)
        
        # 状态过滤
        layout.addWidget(QLabel("状态:"))
        self.status_filter = QComboBox()
        self.status_filter.addItems(["全部", "活跃", "已完成"])
        self.status_filter.currentTextChanged.connect(self.filter_files)
        layout.addWidget(self.status_filter)
        
        # 刷新按钮
        refresh_btn = QPushButton("刷新")
        refresh_btn.clicked.connect(self.refresh_files)
        layout.addWidget(refresh_btn)
        
        layout.addStretch()
        return layout
    
    def create_files_table(self) -> QTableWidget:
        """创建文件表格"""
        table = QTableWidget()
        
        # 设置列
        headers = ["文件名", "进程名", "PID", "状态", "数据包数", "文件大小", 
                  "开始时间", "结束时间", "持续时间"]
        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)
        
        # 设置表格属性
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setAlternatingRowColors(True)
        table.setSortingEnabled(True)
        
        # 设置列宽
        header = table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Stretch)  # 文件名
        header.setSectionResizeMode(1, QHeaderView.Interactive)  # 进程名
        
        table.setColumnWidth(1, 120)  # 进程名
        table.setColumnWidth(2, 80)   # PID
        table.setColumnWidth(3, 80)   # 状态
        table.setColumnWidth(4, 80)   # 数据包数
        table.setColumnWidth(5, 100)  # 文件大小
        table.setColumnWidth(6, 150)  # 开始时间
        table.setColumnWidth(7, 150)  # 结束时间
        table.setColumnWidth(8, 100)  # 持续时间
        
        # 连接双击事件
        table.cellDoubleClicked.connect(self.on_file_double_click)
        
        return table
    
    def create_control_buttons(self) -> QHBoxLayout:
        """创建控制按钮"""
        layout = QHBoxLayout()
        
        # 打开文件
        self.open_btn = QPushButton("打开文件")
        self.open_btn.clicked.connect(self.open_selected_file)
        layout.addWidget(self.open_btn)
        
        # 用Wireshark打开
        self.wireshark_btn = QPushButton("用Wireshark打开")
        self.wireshark_btn.clicked.connect(self.open_with_wireshark)
        layout.addWidget(self.wireshark_btn)
        
        # 导出文件
        self.export_btn = QPushButton("导出文件")
        self.export_btn.clicked.connect(self.export_selected_file)
        layout.addWidget(self.export_btn)
        
        # 删除文件
        self.delete_btn = QPushButton("删除文件")
        self.delete_btn.setStyleSheet("background-color: #ff6b6b; color: white;")
        self.delete_btn.clicked.connect(self.delete_selected_file)
        layout.addWidget(self.delete_btn)
        
        layout.addStretch()
        
        # 文件数量标签
        self.count_label = QLabel()
        layout.addWidget(self.count_label)
        
        # 关闭按钮
        close_btn = QPushButton("关闭")
        close_btn.clicked.connect(self.close)
        layout.addWidget(close_btn)
        
        return layout
    
    def load_files(self):
        """加载文件列表"""
        self.update_files_table(self.filtered_files)
    
    def update_files_table(self, files: List[Dict]):
        """更新文件表格"""
        try:
            self.files_table.setRowCount(len(files))
            
            for row, file_info in enumerate(files):
                # 文件名
                filename = file_info.get('filename', '')
                self.files_table.setItem(row, 0, QTableWidgetItem(filename))
                
                # 进程名
                process_name = file_info.get('process_name', '')
                self.files_table.setItem(row, 1, QTableWidgetItem(process_name))
                
                # PID
                process_id = file_info.get('process_id', 0)
                self.files_table.setItem(row, 2, QTableWidgetItem(str(process_id)))
                
                # 状态
                status = file_info.get('status', 'unknown')
                status_item = QTableWidgetItem(status)
                if status == 'active':
                    status_item.setBackground(Qt.green)
                elif status == 'completed':
                    status_item.setBackground(Qt.lightGray)
                self.files_table.setItem(row, 3, status_item)
                
                # 数据包数
                packet_count = file_info.get('packet_count', 0)
                self.files_table.setItem(row, 4, QTableWidgetItem(str(packet_count)))
                
                # 文件大小
                file_size = file_info.get('size', 0)
                size_str = self.format_file_size(file_size)
                self.files_table.setItem(row, 5, QTableWidgetItem(size_str))
                
                # 开始时间
                start_time = file_info.get('start_time', 0)
                start_str = datetime.fromtimestamp(start_time).strftime('%Y-%m-%d %H:%M:%S') if start_time else ''
                self.files_table.setItem(row, 6, QTableWidgetItem(start_str))
                
                # 结束时间
                end_time = file_info.get('end_time', 0)
                end_str = datetime.fromtimestamp(end_time).strftime('%Y-%m-%d %H:%M:%S') if end_time else '进行中'
                self.files_table.setItem(row, 7, QTableWidgetItem(end_str))
                
                # 持续时间
                if start_time and end_time:
                    duration = end_time - start_time
                    duration_str = f"{duration:.1f}s"
                elif start_time:
                    duration = datetime.now().timestamp() - start_time
                    duration_str = f"{duration:.1f}s (进行中)"
                else:
                    duration_str = ''
                self.files_table.setItem(row, 8, QTableWidgetItem(duration_str))
            
            # 更新文件数量
            total_size = sum(f.get('size', 0) for f in files)
            self.count_label.setText(f"文件数: {len(files)} | 总大小: {self.format_file_size(total_size)}")
            
        except Exception as e:
            print(f"更新文件表格失败: {e}")
    
    def filter_files(self):
        """过滤文件列表"""
        try:
            search_text = self.search_input.text().lower()
            status_filter = self.status_filter.currentText()
            
            filtered = []
            for file_info in self.files:
                # 文本过滤
                if search_text:
                    searchable = f"{file_info.get('filename', '')} {file_info.get('process_name', '')}".lower()
                    if search_text not in searchable:
                        continue
                
                # 状态过滤
                if status_filter != "全部":
                    status = file_info.get('status', '')
                    if status_filter == "活跃" and status != 'active':
                        continue
                    elif status_filter == "已完成" and status != 'completed':
                        continue
                
                filtered.append(file_info)
            
            self.filtered_files = filtered
            self.update_files_table(filtered)
            
        except Exception as e:
            print(f"过滤文件失败: {e}")
    
    def refresh_files(self):
        """刷新文件列表"""
        try:
            # 重新获取文件列表
            self.files = self.storage_manager.get_pcap_files()
            self.filter_files()
            
        except Exception as e:
            QMessageBox.warning(self, "警告", f"刷新文件列表失败: {str(e)}")
    
    def get_selected_file(self) -> Dict:
        """获取选中的文件"""
        current_row = self.files_table.currentRow()
        if current_row >= 0 and current_row < len(self.filtered_files):
            return self.filtered_files[current_row]
        return None
    
    def on_file_double_click(self, row: int, column: int):
        """文件双击事件"""
        self.open_with_wireshark()
    
    def open_selected_file(self):
        """打开选中的文件"""
        try:
            file_info = self.get_selected_file()
            if not file_info:
                QMessageBox.information(self, "信息", "请选择一个文件")
                return
            
            filepath = file_info.get('filepath', '')
            if not os.path.exists(filepath):
                QMessageBox.warning(self, "警告", "文件不存在")
                return
            
            # 用系统默认程序打开
            if platform.system() == "Windows":
                os.startfile(filepath)
            elif platform.system() == "Darwin":  # macOS
                subprocess.call(["open", filepath])
            else:  # Linux
                subprocess.call(["xdg-open", filepath])
                
        except Exception as e:
            QMessageBox.critical(self, "错误", f"打开文件失败: {str(e)}")
    
    def open_with_wireshark(self):
        """用Wireshark打开文件"""
        try:
            file_info = self.get_selected_file()
            if not file_info:
                QMessageBox.information(self, "信息", "请选择一个文件")
                return
            
            filepath = file_info.get('filepath', '')
            if not os.path.exists(filepath):
                QMessageBox.warning(self, "警告", "文件不存在")
                return
            
            # 查找Wireshark
            wireshark_paths = [
                "C:\\Program Files\\Wireshark\\Wireshark.exe",
                "C:\\Program Files (x86)\\Wireshark\\Wireshark.exe",
                "/Applications/Wireshark.app/Contents/MacOS/Wireshark",
                "wireshark"  # 系统PATH中
            ]
            
            wireshark_exe = None
            for path in wireshark_paths:
                if os.path.exists(path) or path == "wireshark":
                    wireshark_exe = path
                    break
            
            if wireshark_exe:
                subprocess.Popen([wireshark_exe, filepath], shell=False)
                QMessageBox.information(self, "信息", "正在启动Wireshark...")
            else:
                QMessageBox.warning(self, "警告", "未找到Wireshark，请确保已安装Wireshark")
                
        except Exception as e:
            QMessageBox.critical(self, "错误", f"启动Wireshark失败: {str(e)}")
    
    def export_selected_file(self):
        """导出选中的文件"""
        try:
            file_info = self.get_selected_file()
            if not file_info:
                QMessageBox.information(self, "信息", "请选择一个文件")
                return
            
            source_path = file_info.get('filepath', '')
            if not os.path.exists(source_path):
                QMessageBox.warning(self, "警告", "源文件不存在")
                return
            
            # 选择保存位置
            default_name = file_info.get('filename', 'export.pcap')
            filename, _ = QFileDialog.getSaveFileName(
                self, "导出PCAP文件", default_name,
                "PCAP Files (*.pcap);;All Files (*)"
            )
            
            if filename:
                # 复制文件
                import shutil
                shutil.copy2(source_path, filename)
                QMessageBox.information(self, "成功", f"文件已导出到:\\n{filename}")
                
        except Exception as e:
            QMessageBox.critical(self, "错误", f"导出文件失败: {str(e)}")
    
    def delete_selected_file(self):
        """删除选中的文件"""
        try:
            file_info = self.get_selected_file()
            if not file_info:
                QMessageBox.information(self, "信息", "请选择一个文件")
                return
            
            filename = file_info.get('filename', '')
            
            # 确认删除
            reply = QMessageBox.question(
                self, "确认删除", 
                f"确定要删除文件 '{filename}' 吗？\\n此操作无法撤销！",
                QMessageBox.Yes | QMessageBox.No, 
                QMessageBox.No
            )
            
            if reply == QMessageBox.Yes:
                if self.storage_manager.delete_pcap_file(filename):
                    QMessageBox.information(self, "成功", "文件已删除")
                    self.refresh_files()
                else:
                    QMessageBox.warning(self, "警告", "删除文件失败")
                    
        except Exception as e:
            QMessageBox.critical(self, "错误", f"删除文件失败: {str(e)}")
    
    def format_file_size(self, size: int) -> str:
        """格式化文件大小"""
        if size < 1024:
            return f"{size} B"
        elif size < 1024 * 1024:
            return f"{size / 1024:.1f} KB"
        elif size < 1024 * 1024 * 1024:
            return f"{size / (1024 * 1024):.1f} MB"
        else:
            return f"{size / (1024 * 1024 * 1024):.1f} GB"

