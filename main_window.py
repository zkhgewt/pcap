"""
GUI主界面模块
负责用户交互界面的展示和操作处理
"""

import sys
import os
import threading
import time
from typing import Dict, List
from datetime import datetime
from functools import partial

try:
    from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                                QHBoxLayout, QTableWidget, QTableWidgetItem, 
                                QPushButton, QLineEdit, QLabel, QCheckBox,
                                QStatusBar, QMessageBox, QHeaderView, QAbstractItemView,
                                QSplitter, QTextEdit, QProgressBar, QComboBox, QSpinBox)
    from PyQt5.QtCore import QTimer, Qt, QThread, pyqtSignal, QSize
    from PyQt5.QtGui import QIcon, QFont, QPixmap
    PYQT5_AVAILABLE = True
except ImportError:
    print("错误: PyQt5 未安装，GUI功能不可用")
    PYQT5_AVAILABLE = False
    sys.exit(1)

from process_monitor import ProcessMonitor, ProcessInfo
from packet_capture import PacketCaptureEngine
from storage_manager import StorageManager
from capture_window import CaptureWindow


class ProcessUpdateThread(QThread):
    """进程更新线程"""
    processes_updated = pyqtSignal(dict)
    
    def __init__(self, process_monitor):
        super().__init__()
        self.process_monitor = process_monitor
        self.running = True
    
    def run(self):
        while self.running:
            try:
                self.process_monitor.update_processes()
                processes = self.process_monitor.get_network_processes()
                self.processes_updated.emit(processes)
                # 适当延长更新间隔，减少对用户操作的干扰
                time.sleep(0.5)  # 500ms延迟，平衡响应性和用户体验
            except Exception as e:
                print(f"进程更新线程错误: {e}")
                time.sleep(1.0)  # 错误时更长延迟
    
    def stop(self):
        self.running = False


class MainWindow(QMainWindow):
    """主窗口类"""
    
    def __init__(self):
        super().__init__()
        
        # 初始化组件
        self.process_monitor = ProcessMonitor()
        self.capture_engine = PacketCaptureEngine()
        self.storage_manager = StorageManager()
        
        # 界面状态
        self.selected_processes = {}  # {pid: checkbox_state}
        self.is_capturing = False
        self.capture_windows = {}  # {pid: CaptureWindow}
        self.auto_select_new_processes = False  # 是否自动勾选新进程
        self.previous_processes = set()  # 上次的进程PID集合
        self.process_traffic_stats = {}  # {pid: {'bytes': 0, 'packets': 0}}
        
        # 调试模式状态
        self.debug_mode_enabled = False
        
        # 用户交互状态追踪
        self.user_interacting = False
        self.last_interaction_time = 0
        
        # 进程发现时间跟踪（用于稳定排序）
        self.process_discovery_order = {}  # {pid: discovery_time}
        self.discovery_counter = 0
        
        # 进程更新线程
        self.update_thread = ProcessUpdateThread(self.process_monitor)
        self.update_thread.processes_updated.connect(self.update_process_table)
        
        # 降低更新间隔以获得更准确的连接数统计
        self.process_monitor.update_interval = 2  # 从5秒改为2秒
        
        # 初始化界面
        self.init_ui()
        self.init_statusbar()
        self.init_connections()
        
        # 启动进程监控
        self.start_process_monitoring()
    
    def init_ui(self):
        """初始化用户界面"""
        self.setWindowTitle("按进程抓包工具 v1.0")
        self.setGeometry(100, 100, 1200, 800)
        
        # 设置图标
        self.setWindowIcon(self.style().standardIcon(self.style().SP_ComputerIcon))
        
        # 创建中央部件
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        # 创建主布局
        main_layout = QVBoxLayout(central_widget)
        
        # 创建工具栏
        toolbar_layout = self.create_toolbar()
        main_layout.addLayout(toolbar_layout)
        
        # 创建分割器
        splitter = QSplitter(Qt.Vertical)
        main_layout.addWidget(splitter)
        
        # 创建进程表格
        self.process_table = self.create_process_table()
        splitter.addWidget(self.process_table)
        
        # 创建信息面板
        info_panel = self.create_info_panel()
        splitter.addWidget(info_panel)
        
        # 设置分割器比例
        splitter.setSizes([600, 200])
        
        # 创建控制按钮
        control_layout = self.create_control_buttons()
        main_layout.addLayout(control_layout)
    
    def create_toolbar(self) -> QHBoxLayout:
        """创建工具栏"""
        layout = QHBoxLayout()
        
        # 搜索框
        layout.addWidget(QLabel("搜索:"))
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("输入进程名或PID进行搜索...")
        self.search_input.textChanged.connect(self.filter_processes)
        layout.addWidget(self.search_input)
        
        # 刷新按钮
        self.refresh_btn = QPushButton("刷新进程列表")
        self.refresh_btn.clicked.connect(self.refresh_processes)
        layout.addWidget(self.refresh_btn)
        
        # 自动刷新复选框
        self.auto_refresh_cb = QCheckBox("自动刷新")
        self.auto_refresh_cb.setChecked(True)
        self.auto_refresh_cb.stateChanged.connect(self.toggle_auto_refresh)
        layout.addWidget(self.auto_refresh_cb)
        
        # 刷新间隔
        layout.addWidget(QLabel("间隔(秒):"))
        self.refresh_interval = QSpinBox()
        self.refresh_interval.setRange(1, 60)
        self.refresh_interval.setValue(5)
        layout.addWidget(self.refresh_interval)
        
        # 排序选项
        layout.addWidget(QLabel("排序:"))
        self.sort_combo = QComboBox()
        self.sort_combo.addItems([
            "稳定排序（新进程在后）",
            "智能排序（推荐）",
            "连接数降序", 
            "进程名升序",
            "PID升序",
            "实时流量降序",
            "总流量降序",
            "最近活动"
        ])
        self.sort_combo.currentTextChanged.connect(self.on_sort_changed)
        layout.addWidget(self.sort_combo)
        
        # 调试模式按钮
        self.debug_btn = QPushButton("启用调试")
        self.debug_btn.clicked.connect(self.toggle_debug_mode)
        layout.addWidget(self.debug_btn)
        
        layout.addStretch()
        return layout
    
    def create_process_table(self) -> QTableWidget:
        """创建进程表格"""
        table = QTableWidget()
        
        # 设置列
        headers = ["选择", "PID", "进程名", "进程路径", "连接数", "实时流量", "总流量", "最近活动", "创建时间"]
        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)
        
        # 设置表格属性
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setAlternatingRowColors(True)
        # 禁用表格内置排序，使用程序控制的排序
        table.setSortingEnabled(False)
        
        # 添加鼠标事件处理以检测用户交互
        table.mousePressEvent = self._on_table_mouse_press
        table.mouseReleaseEvent = self._on_table_mouse_release
        
        # 设置列宽
        header = table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Fixed)  # 选择列固定宽度
        header.setSectionResizeMode(1, QHeaderView.Fixed)  # PID列固定宽度
        header.setSectionResizeMode(2, QHeaderView.Interactive)  # 进程名可调整
        header.setSectionResizeMode(3, QHeaderView.Stretch)  # 路径自适应
        header.setSectionResizeMode(4, QHeaderView.Fixed)  # 连接数固定
        header.setSectionResizeMode(5, QHeaderView.Fixed)  # 实时流量固定
        header.setSectionResizeMode(6, QHeaderView.Fixed)  # 总流量固定
        header.setSectionResizeMode(7, QHeaderView.Fixed)  # 最近活动固定
        header.setSectionResizeMode(8, QHeaderView.Fixed)  # 创建时间固定
        
        table.setColumnWidth(0, 60)   # 选择
        table.setColumnWidth(1, 80)   # PID
        table.setColumnWidth(2, 150)  # 进程名
        table.setColumnWidth(4, 80)   # 连接数
        table.setColumnWidth(5, 90)   # 实时流量
        table.setColumnWidth(6, 90)   # 总流量
        table.setColumnWidth(7, 100)  # 最近活动
        table.setColumnWidth(8, 150)  # 创建时间
        
        # 添加双击事件处理（使用cellDoubleClicked以确保参数一致性）
        table.cellDoubleClicked.connect(self.on_process_double_click)
        
        return table
    
    def create_info_panel(self) -> QWidget:
        """创建信息面板"""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # 统计信息
        self.stats_label = QLabel("就绪")
        self.stats_label.setStyleSheet("font-weight: bold; color: blue;")
        layout.addWidget(self.stats_label)
        
        # 日志信息
        self.log_text = QTextEdit()
        self.log_text.setMaximumHeight(150)
        self.log_text.setReadOnly(True)
        layout.addWidget(self.log_text)
        
        return widget
    
    def create_control_buttons(self) -> QHBoxLayout:
        """创建控制按钮"""
        layout = QHBoxLayout()
        
        # 全选/取消全选
        self.select_all_btn = QPushButton("全选")
        self.select_all_btn.clicked.connect(self.toggle_select_all)
        layout.addWidget(self.select_all_btn)
        
        # 开始抓包
        self.start_capture_btn = QPushButton("开始抓包")
        self.start_capture_btn.setStyleSheet("background-color: green; color: white; font-weight: bold;")
        self.start_capture_btn.clicked.connect(self.start_capture)
        layout.addWidget(self.start_capture_btn)
        
        # 停止抓包
        self.stop_capture_btn = QPushButton("停止抓包")
        self.stop_capture_btn.setStyleSheet("background-color: red; color: white; font-weight: bold;")
        self.stop_capture_btn.setEnabled(False)
        self.stop_capture_btn.clicked.connect(self.stop_capture)
        layout.addWidget(self.stop_capture_btn)
        
        # 查看PCAP文件
        self.view_files_btn = QPushButton("查看PCAP文件")
        self.view_files_btn.clicked.connect(self.view_pcap_files)
        layout.addWidget(self.view_files_btn)
        
        # 清理窗口按钮
        self.clear_windows_btn = QPushButton("清理窗口")
        self.clear_windows_btn.setToolTip("关闭所有连接信息窗口")
        self.clear_windows_btn.clicked.connect(self.clear_capture_windows)
        layout.addWidget(self.clear_windows_btn)
        
        # 清理数据按钮
        self.clear_data_btn = QPushButton("清理数据")
        self.clear_data_btn.setToolTip("清理所有历史抓包数据")
        self.clear_data_btn.clicked.connect(self.clear_capture_data)
        layout.addWidget(self.clear_data_btn)
        
        layout.addStretch()
        
        # 退出按钮
        self.exit_btn = QPushButton("退出")
        self.exit_btn.clicked.connect(self.close)
        layout.addWidget(self.exit_btn)
        
        return layout
    
    def init_statusbar(self):
        """初始化状态栏"""
        self.statusbar = QStatusBar()
        self.setStatusBar(self.statusbar)
        
        # 添加进度条
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        self.statusbar.addPermanentWidget(self.progress_bar)
        
        self.statusbar.showMessage("就绪")
    
    def init_connections(self):
        """初始化信号连接"""
        # 表格双击事件
        self.process_table.cellDoubleClicked.connect(self.on_process_double_click)
        
        # 设置抓包引擎回调
        self.capture_engine.set_global_callbacks(
            packet_callback=self.on_packet_captured,
            stats_callback=self.on_capture_stats
        )
    
    def start_process_monitoring(self):
        """启动进程监控"""
        try:
            # 先获取一次进程列表，为现有进程分配发现顺序
            self.process_monitor.update_processes()
            initial_processes = self.process_monitor.get_network_processes()
            for pid in initial_processes.keys():
                if pid not in self.process_discovery_order:
                    self.process_discovery_order[pid] = self.discovery_counter
                    self.discovery_counter += 1
            
            self.previous_processes = set(initial_processes.keys())
            
            self.update_thread.start()
            self.log_message("进程监控已启动")
            
            if self.debug_mode_enabled:
                print(f"[DEBUG] 初始化完成，发现 {len(initial_processes)} 个网络进程")
        except Exception as e:
            self.log_message(f"启动进程监控失败: {e}")
    
    def update_process_table(self, processes: Dict[int, ProcessInfo]):
        """更新进程表格"""
        try:
            # 如果用户正在交互，跳过更新以避免干扰
            if hasattr(self, 'user_interacting') and self.user_interacting:
                if self.debug_mode_enabled:
                    print("[DEBUG] 跳过表格更新 - 用户正在交互")
                return
            # 保存当前选择状态
            current_selections = {}
            for row in range(self.process_table.rowCount()):
                checkbox = self.process_table.cellWidget(row, 0)
                if checkbox:
                    pid_item = self.process_table.item(row, 1)
                    if pid_item:
                        pid = int(pid_item.text())
                        current_selections[pid] = checkbox.isChecked()
            
            # 检测新进程并自动勾选
            current_processes = set(processes.keys())
            new_processes = current_processes - self.previous_processes
            
            # 为新发现的进程分配发现顺序
            for pid in new_processes:
                if pid not in self.process_discovery_order:
                    self.process_discovery_order[pid] = self.discovery_counter
                    self.discovery_counter += 1
                    if self.debug_mode_enabled:
                        print(f"[DEBUG] 新进程发现: PID {pid}, 顺序: {self.process_discovery_order[pid]}")
            
            # 清理已经不存在的进程的发现记录
            disappeared_processes = self.previous_processes - current_processes
            for pid in disappeared_processes:
                if pid in self.process_discovery_order:
                    del self.process_discovery_order[pid]
                    if self.debug_mode_enabled:
                        print(f"[DEBUG] 进程消失: PID {pid}")
            
            if self.auto_select_new_processes and new_processes:
                for pid in new_processes:
                    current_selections[pid] = True
                    # 如果正在抓包，立即开始抓包新进程
                    if self.is_capturing:
                        self.start_capture_for_process(pid, processes[pid].name)
                        
            self.previous_processes = current_processes.copy()
            
            # 清空表格
            self.process_table.setRowCount(0)
            
            # 应用搜索过滤
            search_text = self.search_input.text().lower()
            filtered_processes = {}
            
            for pid, proc in processes.items():
                if (not search_text or 
                    search_text in proc.name.lower() or 
                    search_text in str(pid) or
                    search_text in proc.exe_path.lower()):
                    filtered_processes[pid] = proc
            
            # 根据用户选择的排序方式对进程进行排序
            sorted_processes = self._sort_processes(filtered_processes)
            
            # 填充表格
            self.process_table.setRowCount(len(sorted_processes))
            
            for row, (pid, proc) in enumerate(sorted_processes):
                info = proc.get_display_info()
                
                # 选择复选框
                checkbox = QCheckBox()
                checkbox.setChecked(current_selections.get(pid, False))
                # 修复闭包问题：使用partial函数来正确绑定pid
                checkbox.stateChanged.connect(partial(self.on_process_selected, pid))
                # 为复选框设置工具提示
                checkbox.setToolTip(f"选择进程 {proc.name} (PID: {pid})")
                self.process_table.setCellWidget(row, 0, checkbox)
                
                # 其他信息
                self.process_table.setItem(row, 1, QTableWidgetItem(str(info['pid'])))
                self.process_table.setItem(row, 2, QTableWidgetItem(info['name']))
                self.process_table.setItem(row, 3, QTableWidgetItem(info['exe_path']))
                self.process_table.setItem(row, 4, QTableWidgetItem(str(info['connection_count'])))
                
                # 获取流量信息
                traffic_info = self.get_process_traffic_info(pid)
                realtime_traffic = traffic_info.get('realtime', '0 B/s')
                total_traffic = traffic_info.get('total', '0 B')
                
                self.process_table.setItem(row, 5, QTableWidgetItem(realtime_traffic))
                self.process_table.setItem(row, 6, QTableWidgetItem(total_traffic))
                self.process_table.setItem(row, 7, QTableWidgetItem(info['last_activity']))
                self.process_table.setItem(row, 8, QTableWidgetItem(info['create_time']))
            
            # 更新统计信息
            total_processes = len(processes)
            displayed_processes = len(filtered_processes)
            # 总连接数应该基于所有进程，显示连接数基于已过滤的进程
            total_connections = sum(proc.connection_count for proc in processes.values())
            displayed_connections = sum(proc.connection_count for proc in filtered_processes.values())
            # 只统计在当前显示进程中被选中的进程
            selected_count = len([pid for pid, selected in current_selections.items() 
                                if selected and pid in filtered_processes])
            
            stats_text = (f"总进程: {total_processes} | "
                         f"显示: {displayed_processes} | "
                         f"已选择: {selected_count} | "
                         f"显示连接: {displayed_connections} | "
                         f"总连接: {total_connections}")
            
            self.stats_label.setText(stats_text)
            
            # 调试输出：每30秒输出一次详细统计信息
            current_debug_time = time.time()
            if hasattr(self, '_last_debug_time'):
                if current_debug_time - self._last_debug_time > 30:
                    self._last_debug_time = current_debug_time
                    self._debug_log_statistics(processes, filtered_processes, current_selections)
            else:
                self._last_debug_time = current_debug_time
            
            if not self.is_capturing:
                self.statusbar.showMessage(f"已更新进程列表 - {datetime.now().strftime('%H:%M:%S')}")
            
        except Exception as e:
            self.log_message(f"更新进程表格失败: {e}")
    
    def get_process_traffic_info(self, pid: int) -> Dict[str, str]:
        """获取进程的流量信息"""
        try:
            current_time = time.time()
            
            # 优先使用抓包数据（更精确）
            if pid in self.capture_engine.process_captures:
                capture = self.capture_engine.process_captures[pid]
                stats = capture.get_statistics()
                current_bytes = stats.get('total_bytes', 0)
                source = 'capture'
            else:
                # 使用进程监控器的基础网络IO统计
                processes = self.process_monitor.get_network_processes()
                if pid in processes:
                    traffic_info = processes[pid].get_network_traffic_info()
                    current_bytes = traffic_info.get('total_bytes', 0)
                    source = 'io_stats'
                else:
                    # 进程不存在或无网络活动
                    if pid in self.process_traffic_stats:
                        del self.process_traffic_stats[pid]
                    return {'realtime': '0 B/s', 'total': '0 B'}
            
            # 初始化或获取历史统计信息
            if pid not in self.process_traffic_stats:
                self.process_traffic_stats[pid] = {
                    'last_bytes': current_bytes,
                    'last_time': current_time,
                    'total_bytes': current_bytes,
                    'init_time': current_time,
                    'smoothed_speed': 0.0,
                    'source': source
                }
                return {
                    'realtime': '0 B/s',
                    'total': self.format_bytes(current_bytes)
                }
            
            last_info = self.process_traffic_stats[pid]
            time_diff = current_time - last_info['last_time']
            
            # 更新数据源（如果从基础IO统计切换到抓包数据）
            if last_info.get('source') != source:
                # 数据源切换，重置统计
                self.process_traffic_stats[pid] = {
                    'last_bytes': current_bytes,
                    'last_time': current_time,
                    'total_bytes': current_bytes,
                    'init_time': current_time,
                    'smoothed_speed': 0.0,
                    'source': source
                }
                return {
                    'realtime': '0 B/s',
                    'total': self.format_bytes(current_bytes)
                }
            
            # 只有当时间差足够大时才更新流量统计（避免频繁更新导致的不稳定）
            if time_diff >= 1.0:  # 至少1秒间隔
                bytes_diff = current_bytes - last_info['last_bytes']
                
                # 确保字节差值为正数
                if bytes_diff >= 0:
                    realtime_speed = bytes_diff / time_diff  # bytes per second
                    
                    # 使用指数平滑算法来平滑速度值
                    alpha = 0.3  # 平滑系数
                    smoothed_speed = alpha * realtime_speed + (1 - alpha) * last_info['smoothed_speed']
                    
                    # 更新统计
                    self.process_traffic_stats[pid] = {
                        'last_bytes': current_bytes,
                        'last_time': current_time,
                        'total_bytes': current_bytes,
                        'init_time': last_info['init_time'],
                        'smoothed_speed': smoothed_speed,
                        'source': source
                    }
                    
                    return {
                        'realtime': self.format_bytes_per_second(smoothed_speed),
                        'total': self.format_bytes(current_bytes)
                    }
                else:
                    # 字节数回退，可能是重新开始监控，重置统计
                    self.process_traffic_stats[pid] = {
                        'last_bytes': current_bytes,
                        'last_time': current_time,
                        'total_bytes': current_bytes,
                        'init_time': current_time,
                        'smoothed_speed': 0.0,
                        'source': source
                    }
                    return {
                        'realtime': '0 B/s',
                        'total': self.format_bytes(current_bytes)
                    }
            else:
                # 时间间隔太短，返回上次的平滑速度值
                smoothed_speed = last_info.get('smoothed_speed', 0.0)
                return {
                    'realtime': self.format_bytes_per_second(smoothed_speed),
                    'total': self.format_bytes(current_bytes)
                }
                
        except Exception as e:
            print(f"获取进程 {pid} 流量信息失败: {e}")
            return {'realtime': '0 B/s', 'total': '0 B'}
    
    def format_bytes(self, bytes_count: int) -> str:
        """格式化字节数"""
        if bytes_count < 1024:
            return f"{bytes_count} B"
        elif bytes_count < 1024 * 1024:
            return f"{bytes_count / 1024:.1f} KB"
        elif bytes_count < 1024 * 1024 * 1024:
            return f"{bytes_count / (1024 * 1024):.1f} MB"
        else:
            return f"{bytes_count / (1024 * 1024 * 1024):.1f} GB"
    
    def format_bytes_per_second(self, bytes_per_sec: float) -> str:
        """格式化每秒字节数"""
        return self.format_bytes(int(bytes_per_sec)) + "/s"
    
    def _debug_log_statistics(self, all_processes: Dict, filtered_processes: Dict, current_selections: Dict):
        """调试输出详细统计信息"""
        try:
            current_time = datetime.now().strftime('%H:%M:%S')
            self.log_message(f"=== 统计调试信息 ({current_time}) ===")
            
            # 进程统计
            self.log_message(f"所有网络进程数: {len(all_processes)}")
            self.log_message(f"显示进程数: {len(filtered_processes)}")
            
            # 连接统计详情
            total_conn = sum(proc.connection_count for proc in all_processes.values())
            displayed_conn = sum(proc.connection_count for proc in filtered_processes.values())
            self.log_message(f"总连接数: {total_conn}, 显示连接数: {displayed_conn}")
            
            # 选中进程统计
            selected_in_display = len([pid for pid, selected in current_selections.items() 
                                     if selected and pid in filtered_processes])
            total_selected = len([pid for pid, selected in current_selections.items() if selected])
            self.log_message(f"选中进程数: {selected_in_display}/{total_selected}")
            
            # 流量统计
            if self.process_traffic_stats:
                active_traffic = len(self.process_traffic_stats)
                self.log_message(f"活跃流量监控进程数: {active_traffic}")
            
            # 示例进程详情（前5个）
            sample_processes = list(all_processes.items())[:5]
            for pid, proc in sample_processes:
                self.log_message(f"  进程 {pid} ({proc.name}): {proc.connection_count} 连接")
            
            self.log_message("=== 调试信息结束 ===")
            
        except Exception as e:
            self.log_message(f"调试统计输出失败: {e}")
    
    def start_capture_for_process(self, pid: int, process_name: str):
        """为单个进程启动抓包"""
        try:
            if pid not in self.capture_engine.process_captures:
                success = self.capture_engine.start_capture_for_processes([pid], {pid: process_name})
                if success:
                    print(f"自动为新进程 {process_name} (PID: {pid}) 启动抓包")
                    self.log_message(f"自动抓包新进程: {process_name} ({pid})")
        except Exception as e:
            print(f"为进程 {pid} 启动抓包失败: {e}")
    
    def on_process_selected(self, pid: int, state: int):
        """进程选择状态改变"""
        self.selected_processes[pid] = state == Qt.Checked
        # 标记用户正在交互，延长保护时间
        self.user_interacting = True
        self.last_interaction_time = time.time()
        
        # 调试输出
        if hasattr(self, 'debug_mode_enabled') and self.debug_mode_enabled:
            status = "选中" if state == Qt.Checked else "取消选中"
            print(f"[DEBUG] 进程 {pid} 被{status}")
            
        # 使用QTimer来重置交互状态，确保在主线程中执行
        if hasattr(self, '_interaction_timer'):
            self._interaction_timer.stop()
        else:
            from PyQt5.QtCore import QTimer
            self._interaction_timer = QTimer()
            self._interaction_timer.setSingleShot(True)
            self._interaction_timer.timeout.connect(self._reset_interaction_state)
        
        # 设置3秒的保护期
        self._interaction_timer.start(3000)
    
    def _reset_interaction_state(self):
        """重置用户交互状态"""
        self.user_interacting = False
        if self.debug_mode_enabled:
            print("[DEBUG] 用户交互状态已重置")
    
    def _on_table_mouse_press(self, event):
        """表格鼠标按下事件"""
        # 标记用户开始交互
        self.user_interacting = True
        self.last_interaction_time = time.time()
        
        if self.debug_mode_enabled:
            print("[DEBUG] 检测到表格鼠标按下，暂停表格更新")
        
        # 调用原始的鼠标按下事件
        QTableWidget.mousePressEvent(self.process_table, event)
    
    def _on_table_mouse_release(self, event):
        """表格鼠标释放事件"""
        # 调用原始的鼠标释放事件
        QTableWidget.mouseReleaseEvent(self.process_table, event)
        
        # 延迟重置交互状态
        if hasattr(self, '_interaction_timer'):
            self._interaction_timer.stop()
        else:
            from PyQt5.QtCore import QTimer
            self._interaction_timer = QTimer()
            self._interaction_timer.setSingleShot(True)
            self._interaction_timer.timeout.connect(self._reset_interaction_state)
        
        # 设置2秒的保护期
        self._interaction_timer.start(2000)
        
        if self.debug_mode_enabled:
            print("[DEBUG] 检测到表格鼠标释放，2秒后恢复表格更新")
    
    def filter_processes(self):
        """过滤进程列表"""
        # 触发进程表格更新
        processes = self.process_monitor.get_network_processes()
        self.update_process_table(processes)
    
    def refresh_processes(self):
        """手动刷新进程"""
        self.process_monitor.force_update()
        self.log_message("手动刷新进程列表")
    
    def toggle_auto_refresh(self, state: int):
        """切换自动刷新"""
        if state == Qt.Checked:
            if not self.update_thread.isRunning():
                self.update_thread.start()
            self.log_message("启用自动刷新")
        else:
            self.update_thread.stop()
            self.log_message("禁用自动刷新")
    
    def toggle_debug_mode(self):
        """切换调试模式"""
        if self.debug_mode_enabled:
            # 禁用调试模式
            self.debug_mode_enabled = False
            self.process_monitor.disable_debug()
            self.debug_btn.setText("启用调试")
            self.log_message("调试模式已禁用")
        else:
            # 启用调试模式
            self.debug_mode_enabled = True
            self.process_monitor.enable_debug()
            self.debug_btn.setText("禁用调试")
            self.log_message("调试模式已启用 - 将输出详细的连接统计信息")
            
            # 输出当前进程统计概况
            self._output_debug_summary()
    
    def on_sort_changed(self):
        """排序方式改变时重新刷新表格"""
        processes = self.process_monitor.get_network_processes()
        self.update_process_table(processes)
    
    def _sort_processes(self, processes_dict: Dict[int, ProcessInfo]) -> List[tuple]:
        """根据选择的排序方式对进程进行排序"""
        sort_type = self.sort_combo.currentText()
        
        def get_process_priority_score(pid: int, proc: ProcessInfo) -> float:
            """计算进程的优先级分数（用于智能排序）"""
            score = 0.0
            
            # 连接数权重 (40%)
            score += proc.connection_count * 4.0
            
            # 流量权重 (30%)
            traffic_info = self.get_process_traffic_info(pid)
            realtime_traffic = traffic_info.get('realtime', '0 B/s')
            try:
                if 'KB/s' in realtime_traffic:
                    score += float(realtime_traffic.split()[0]) * 0.1
                elif 'MB/s' in realtime_traffic:
                    score += float(realtime_traffic.split()[0]) * 100
                elif 'GB/s' in realtime_traffic:
                    score += float(realtime_traffic.split()[0]) * 100000
            except (ValueError, IndexError):
                pass  # 解析失败时忽略流量权重
                
            # 抓包状态权重 (20%)
            if pid in self.capture_engine.process_captures:
                score += 50
                
            # 选中状态权重 (10%)
            if self.selected_processes.get(pid, False):
                score += 20
                
            return score
        
        def get_traffic_bytes(traffic_str: str) -> float:
            """将流量字符串转换为字节数"""
            try:
                if not traffic_str or traffic_str == '0 B/s':
                    return 0.0
                parts = traffic_str.split()
                if len(parts) != 2:
                    return 0.0
                value = float(parts[0])
                unit = parts[1].lower()
                if 'kb' in unit:
                    return value * 1024
                elif 'mb' in unit:
                    return value * 1024 * 1024
                elif 'gb' in unit:
                    return value * 1024 * 1024 * 1024
                return value
            except (ValueError, IndexError):
                return 0.0
        
        def get_total_bytes(traffic_str: str) -> float:
            """将总流量字符串转换为字节数"""
            try:
                if not traffic_str or traffic_str == '0 B':
                    return 0.0
                parts = traffic_str.split()
                if len(parts) != 2:
                    return 0.0
                value = float(parts[0])
                unit = parts[1].lower()
                if 'kb' in unit:
                    return value * 1024
                elif 'mb' in unit:
                    return value * 1024 * 1024
                elif 'gb' in unit:
                    return value * 1024 * 1024 * 1024
                return value
            except (ValueError, IndexError):
                return 0.0
        
        # 根据排序类型进行排序
        if sort_type == "稳定排序（新进程在后）":
            # 稳定排序：按发现顺序排序，新进程在后
            return sorted(
                processes_dict.items(),
                key=lambda x: (
                    self.process_discovery_order.get(x[0], float('inf')),  # 按发现顺序
                    x[1].name.lower(),  # 相同发现时间按进程名排序
                    x[0]  # 最后按PID排序
                )
            )
        elif sort_type == "智能排序（推荐）":
            # 智能排序：综合考虑连接数、流量、抓包状态、选中状态
            return sorted(
                processes_dict.items(),
                key=lambda x: get_process_priority_score(x[0], x[1]),
                reverse=True
            )
        elif sort_type == "连接数降序":
            return sorted(
                processes_dict.items(),
                key=lambda x: (-x[1].connection_count, x[1].name.lower(), x[0])
            )
        elif sort_type == "进程名升序":
            return sorted(
                processes_dict.items(),
                key=lambda x: (x[1].name.lower(), x[0])
            )
        elif sort_type == "PID升序":
            return sorted(
                processes_dict.items(),
                key=lambda x: x[0]
            )
        elif sort_type == "实时流量降序":
            return sorted(
                processes_dict.items(),
                key=lambda x: get_traffic_bytes(self.get_process_traffic_info(x[0]).get('realtime', '0 B/s')),
                reverse=True
            )
        elif sort_type == "总流量降序":
            return sorted(
                processes_dict.items(),
                key=lambda x: get_total_bytes(self.get_process_traffic_info(x[0]).get('total', '0 B')),
                reverse=True
            )
        elif sort_type == "最近活动":
            return sorted(
                processes_dict.items(),
                key=lambda x: x[1].last_activity,
                reverse=True
            )
        else:
            # 默认排序
            return sorted(
                processes_dict.items(),
                key=lambda x: (-x[1].connection_count, x[1].name.lower(), x[0])
            )
    
    def _output_debug_summary(self):
        """输出调试概况信息"""
        try:
            processes = self.process_monitor.get_network_processes()
            total_processes = len(processes)
            total_connections = sum(proc.connection_count for proc in processes.values())
            
            self.log_message(f"=== 调试模式概况 ===")
            self.log_message(f"网络进程总数: {total_processes}")
            self.log_message(f"总连接数: {total_connections}")
            
            # 输出前10个进程的详细信息
            sorted_processes = sorted(
                processes.items(),
                key=lambda x: x[1].connection_count,
                reverse=True
            )
            
            self.log_message(f"连接数最多的进程 (前10个):")
            for i, (pid, proc) in enumerate(sorted_processes[:10]):
                traffic_info = self.get_process_traffic_info(pid)
                self.log_message(f"  {i+1}. PID:{pid} {proc.name} - "
                               f"连接:{proc.connection_count} "
                               f"流量:{traffic_info.get('total', '0 B')}")
            
            # 输出抓包状态
            capture_count = len(self.capture_engine.process_captures)
            self.log_message(f"正在抓包的进程数: {capture_count}")
            
            self.log_message(f"=== 调试模式概况结束 ===")
            
        except Exception as e:
            self.log_message(f"输出调试概况失败: {e}")
    
    def toggle_select_all(self):
        """切换全选状态"""
        # 检查当前是否有选中的进程
        has_selected = any(self.selected_processes.values())
        
        # 如果有选中的，则取消全选；否则全选
        new_state = not has_selected
        
        for row in range(self.process_table.rowCount()):
            checkbox = self.process_table.cellWidget(row, 0)
            if checkbox:
                checkbox.setChecked(new_state)
        
        self.select_all_btn.setText("取消全选" if new_state else "全选")
    
    def start_capture(self):
        """开始抓包"""
        try:
            # 获取选中的进程
            selected_pids = [pid for pid, selected in self.selected_processes.items() if selected]
            
            if not selected_pids:
                QMessageBox.warning(self, "警告", "请先选择要抓包的进程！")
                return
            
            # 获取进程名称
            processes = self.process_monitor.get_network_processes()
            process_names = {pid: processes[pid].name for pid in selected_pids if pid in processes}
            
            # 启动抓包
            if self.capture_engine.start_capture_for_processes(selected_pids, process_names):
                self.is_capturing = True
                self.auto_select_new_processes = True  # 启用新进程自动勾选
                self.start_capture_btn.setEnabled(False)
                self.stop_capture_btn.setEnabled(True)
                self.progress_bar.setVisible(True)
                
                # 显示提示信息
                QMessageBox.information(
                    self, 
                    "抓包已启动", 
                    f"已为 {len(selected_pids)} 个进程启动抓包。\n\n"
                    "新特性:\n"
                    "• 新进程将自动被勾选并开始抓包\n"
                    "• 实时流量显示在进程列表中\n"
                    "• 双击进程行查看抓包详情\n"
                    "• PCAP文件自动保存到captures目录\n\n"
                    "如有权限警告，请以管理员权限重新运行程序。"
                )
            else:
                # 启动失败，检查权限
                import ctypes
                import platform
                
                is_admin = False
                if platform.system() == "Windows":
                    try:
                        is_admin = ctypes.windll.shell32.IsUserAnAdmin()
                    except:
                        pass
                
                if not is_admin:
                    reply = QMessageBox.question(
                        self,
                        "权限不足", 
                        "抓包启动失败，可能是由于权限不足。\n\n"
                        "网络数据包捕获需要管理员权限。\n"
                        "是否以管理员身份重新运行程序？",
                        QMessageBox.Yes | QMessageBox.No,
                        QMessageBox.Yes
                    )
                    
                    if reply == QMessageBox.Yes:
                        # 重新以管理员身份运行
                        try:
                            import sys
                            ctypes.windll.shell32.ShellExecuteW(
                                None, 
                                "runas", 
                                sys.executable, 
                                " ".join(sys.argv),
                                None, 
                                1
                            )
                            self.close()
                        except Exception as e:
                            QMessageBox.critical(self, "错误", f"无法以管理员身份运行: {str(e)}")
                else:
                    QMessageBox.warning(
                        self, 
                        "抓包失败", 
                        "抓包启动失败。\n\n可能原因:\n"
                        "• 网络驱动未安装\n"
                        "• 选择的进程已退出\n"
                        "• 系统防火墙阻止\n\n"
                        "请检查系统配置后重试。"
                    )
            
            # 抓包已启动，PCAP文件将自动保存
            # 双击进程行可查看详细抓包信息
            self.statusbar.showMessage(f"已启动 {len(selected_pids)} 个进程的抓包")
            self.log_message(f"启动抓包，目标进程: {selected_pids}")
                
        except Exception as e:
            self.log_message(f"启动抓包失败: {e}")
            QMessageBox.critical(self, "错误", f"启动抓包失败: {str(e)}")
    
    def stop_capture(self):
        """停止抓包"""
        try:
            self.capture_engine.stop_all_captures()
            self.is_capturing = False
            self.auto_select_new_processes = False  # 禁用新进程自动勾选
            self.start_capture_btn.setEnabled(True)
            self.stop_capture_btn.setEnabled(False)
            self.progress_bar.setVisible(False)
            
            # 不关闭抓包窗口，保留数据供用户查看
            # 只是通知窗口抓包已停止，可以切换到历史数据查看模式
            for window in self.capture_windows.values():
                if hasattr(window, 'on_capture_stopped'):
                    window.on_capture_stopped()
            
            self.statusbar.showMessage("抓包已停止")
            self.log_message("停止抓包 - 连接信息窗口保留，可双击进程查看历史数据")
            
        except Exception as e:
            self.log_message(f"停止抓包失败: {e}")
    
    def clear_capture_windows(self):
        """清理所有抓包窗口"""
        try:
            window_count = len(self.capture_windows)
            
            # 关闭所有抓包窗口
            for window in self.capture_windows.values():
                window.close()
            self.capture_windows.clear()
            
            self.log_message(f"已清理 {window_count} 个连接信息窗口")
            self.statusbar.showMessage(f"已清理 {window_count} 个连接信息窗口")
            
        except Exception as e:
            self.log_message(f"清理窗口失败: {e}")
    
    def clear_capture_data(self):
        """清理历史抓包数据"""
        try:
            # 清理抓包引擎中的历史数据
            data_count = len(self.capture_engine.process_captures)
            self.capture_engine.process_captures.clear()
            self.log_message(f"已清理 {data_count} 个进程的历史抓包数据")
            self.statusbar.showMessage(f"已清理 {data_count} 个进程的历史抓包数据")
        except Exception as e:
            self.log_message(f"清理抓包数据失败: {e}")
    
    def on_process_double_click(self, row: int, column: int):
        """进程双击事件
        
        Args:
            row: 表格行号
            column: 表格列号
        """
        try:
            # 验证行号有效性
            if row < 0 or row >= self.process_table.rowCount():
                self.log_message(f"无效的行号: {row}")
                return
            
            # 获取PID（在第1列）
            pid_item = self.process_table.item(row, 1)
            if not pid_item:
                self.log_message(f"无法获取第{row}行的PID信息")
                return
                
            try:
                pid = int(pid_item.text())
            except ValueError as e:
                self.log_message(f"PID格式错误: {pid_item.text()}")
                return
            
            # 获取进程名称（在第2列）
            name_item = self.process_table.item(row, 2)
            process_name = name_item.text() if name_item else f"PID_{pid}"
            
            # 添加详细的调试日志
            self.log_message(f"双击进程: {process_name} (PID: {pid})")
            
            if self.debug_mode_enabled:
                print(f"[DEBUG] 双击事件详情:")
                print(f"  - 行号: {row}")
                print(f"  - PID: {pid}")
                print(f"  - 进程名: {process_name}")
                print(f"  - 是否正在抓包: {self.is_capturing}")
                print(f"  - 进程是否在抓包中: {pid in self.capture_engine.process_captures if self.capture_engine else 'N/A'}")
            
            # 检查进程是否正在抓包
            if self.is_capturing and pid in self.capture_engine.process_captures:
                # 正在抓包中，显示实时抓包窗口
                if pid in self.capture_windows:
                    self.capture_windows[pid].show()
                    self.capture_windows[pid].raise_()
                else:
                    # 创建新的抓包窗口
                    processes = self.process_monitor.get_network_processes()
                    if pid in processes:
                        capture_window = CaptureWindow(self, pid, process_name, self.capture_engine, self.process_monitor)
                        self.capture_windows[pid] = capture_window
                        capture_window.show()
            else:
                # 进程未在抓包或已停止抓包
                processes = self.process_monitor.get_network_processes()
                if pid in processes:
                    proc = processes[pid]
                    
                    # 检查是否是之前被勾选的进程（无论当前是否正在抓包）
                    is_selected = self.selected_processes.get(pid, False)
                    has_capture_data = pid in self.capture_engine.process_captures
                    
                    if is_selected or has_capture_data:
                        # 如果进程曾经被勾选或有抓包数据，显示连接信息窗口
                        if pid in self.capture_windows:
                            # 如果窗口已存在，显示它
                            try:
                                self.capture_windows[pid].show()
                                self.capture_windows[pid].raise_()
                            except Exception as e:
                                print(f"显示已存在的连接信息窗口失败 (PID {pid}): {e}")
                                # 如果窗口无效，删除引用并重新创建
                                del self.capture_windows[pid]
                        
                        if pid not in self.capture_windows:
                            # 创建新的连接信息窗口
                            try:
                                # 重新获取最新的进程信息
                                if pid not in processes:
                                    self.log_message(f"警告: 进程 {pid} 已不存在，无法创建窗口")
                                    QMessageBox.warning(self, "警告", f"进程 {process_name} (PID: {pid}) 已退出")
                                    return
                                
                                process_name = processes[pid].name
                                self.log_message(f"正在为进程 {process_name} (PID: {pid}) 创建连接信息窗口...")
                                
                                # 验证必要的组件是否可用
                                if not self.capture_engine:
                                    raise Exception("抓包引擎不可用")
                                
                                if not self.process_monitor:
                                    self.log_message(f"警告: 进程监控器不可用，窗口功能可能受限")
                                
                                # 添加调试信息
                                if self.debug_mode_enabled:
                                    print(f"[DEBUG] 创建CaptureWindow参数:")
                                    print(f"  - parent: {self}")
                                    print(f"  - process_id: {pid}")
                                    print(f"  - process_name: {process_name}")
                                    print(f"  - capture_engine: {self.capture_engine}")
                                    print(f"  - process_monitor: {self.process_monitor}")
                                
                                # 创建窗口
                                capture_window = CaptureWindow(self, pid, process_name, self.capture_engine, self.process_monitor)
                                
                                # 检查窗口是否成功创建
                                if capture_window and hasattr(capture_window, 'show'):
                                    self.capture_windows[pid] = capture_window
                                    capture_window.show()
                                    self.log_message(f"成功为进程 {process_name} (PID: {pid}) 创建连接信息窗口")
                                else:
                                    raise Exception("窗口创建失败 - 窗口对象无效")
                                    
                            except Exception as e:
                                error_msg = str(e)
                                print(f"创建连接信息窗口失败 (PID {pid}): {e}")
                                import traceback
                                traceback.print_exc()
                                
                                # 记录详细错误日志
                                self.log_message(f"创建连接信息窗口失败 (PID {pid}): {error_msg}")
                                
                                # 根据错误类型提供不同的解决建议
                                suggestions = []
                                if "权限" in error_msg or "Permission" in error_msg:
                                    suggestions.extend([
                                        "• 以管理员权限重新运行程序",
                                        "• 检查进程的访问权限"
                                    ])
                                if "进程" in error_msg or "Process" in error_msg:
                                    suggestions.extend([
                                        "• 确认进程仍在运行",
                                        "• 刷新进程列表后重试"
                                    ])
                                if "抓包" in error_msg or "capture" in error_msg.lower():
                                    suggestions.extend([
                                        "• 检查网络驱动是否正确安装",
                                        "• 确认WinPcap/Npcap已安装"
                                    ])
                                if not suggestions:
                                    suggestions.extend([
                                        "• 重新启动程序",
                                        "• 检查系统资源使用情况",
                                        "• 重新安装网络驱动"
                                    ])
                                
                                # 显示友好的错误消息
                                QMessageBox.warning(
                                    self, 
                                    "连接信息窗口创建失败", 
                                    f"无法为进程 {processes[pid].name} (PID: {pid}) 创建连接信息窗口\n\n"
                                    f"错误详情: {error_msg}\n\n"
                                    f"建议解决方案:\n" + "\n".join(suggestions) + "\n\n"
                                    f"如果问题持续，请重新启动程序或联系技术支持。"
                                )
                                
                                # 清理可能的残留状态
                                if pid in self.capture_windows:
                                    try:
                                        self.capture_windows[pid].close()
                                    except:
                                        pass
                                    del self.capture_windows[pid]
                    else:
                        # 显示基本进程信息
                        info = proc.get_display_info()
                        
                        msg = f"进程信息:\n"
                        msg += f"PID: {info['pid']}\n"
                        msg += f"名称: {info['name']}\n"
                        msg += f"路径: {info['exe_path']}\n"
                        msg += f"连接数: {info['connection_count']}\n"
                        msg += f"最近活动: {info['last_activity']}\n"
                        msg += f"创建时间: {info['create_time']}\n\n"
                        
                        if not self.is_capturing:
                            msg += "提示: 此进程未在抓包中。\n要查看详细连接信息，请先勾选进程并开始抓包。"
                        else:
                            msg += "提示: 此进程未被选中抓包。\n请勾选进程以开始抓包。"
                        
                        QMessageBox.information(self, "进程详情", msg)
                        
        except Exception as e:
            self.log_message(f"处理双击事件失败: {e}")
    
    def on_packet_captured(self, packet_info):
        """数据包捕获回调"""
        # 这里可以实现实时统计更新
        pass
    
    def on_capture_stats(self, stats):
        """抓包统计回调"""
        if self.is_capturing:
            total_stats = self.capture_engine.get_capture_statistics()
            self.statusbar.showMessage(
                f"抓包中... 总数据包: {total_stats['total_packets']}, "
                f"总字节: {total_stats['total_bytes']}"
            )
    
    def view_pcap_files(self):
        """查看PCAP文件"""
        try:
            files = self.storage_manager.get_pcap_files()
            
            if not files:
                QMessageBox.information(self, "信息", "暂无PCAP文件")
                return
            
            # 创建文件列表对话框
            from pcap_files_dialog import PcapFilesDialog
            dialog = PcapFilesDialog(self, files, self.storage_manager)
            dialog.exec_()
            
        except Exception as e:
            self.log_message(f"查看PCAP文件失败: {e}")
            QMessageBox.critical(self, "错误", f"查看PCAP文件失败: {str(e)}")
    
    def log_message(self, message: str):
        """添加日志消息"""
        timestamp = datetime.now().strftime('%H:%M:%S')
        formatted_message = f"[{timestamp}] {message}"
        self.log_text.append(formatted_message)
        
        # 自动滚动到底部
        cursor = self.log_text.textCursor()
        cursor.movePosition(cursor.End)
        self.log_text.setTextCursor(cursor)
    
    def closeEvent(self, event):
        """关闭事件"""
        try:
            # 停止抓包
            if self.is_capturing:
                self.stop_capture()
            
            # 停止进程监控
            self.update_thread.stop()
            self.update_thread.wait(3000)  # 等待3秒
            
            # 关闭所有抓包窗口
            for window in self.capture_windows.values():
                window.close()
            
            self.log_message("程序退出")
            event.accept()
            
        except Exception as e:
            print(f"关闭程序时发生错误: {e}")
            event.accept()


def main():
    """主函数"""
    app = QApplication(sys.argv)
    
    # 设置应用属性
    app.setApplicationName("按进程抓包工具")
    app.setApplicationVersion("1.0")
    app.setOrganizationName("NetworkTools")
    
    # 创建主窗口
    window = MainWindow()
    window.show()
    
    # 运行应用
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()

