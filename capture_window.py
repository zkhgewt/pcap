"""
抓包详情界面模块
显示特定进程的网络连接信息和数据包详情
"""

import os
import sys
import subprocess
import platform
import logging
from typing import Dict, List
from datetime import datetime

try:
    from PyQt5.QtWidgets import (QDialog, QVBoxLayout, QHBoxLayout, QTableWidget, 
                                QTableWidgetItem, QPushButton, QLabel, QLineEdit,
                                QHeaderView, QAbstractItemView, QSplitter, QTextEdit,
                                QComboBox, QCheckBox, QMessageBox, QFileDialog,
                                QProgressBar, QStatusBar, QFrame, QApplication,
                                QProgressDialog)
    from PyQt5.QtCore import QTimer, Qt, QThread, pyqtSignal, QMutex
    from PyQt5.QtGui import QFont, QColor
    PYQT5_AVAILABLE = True
except ImportError:
    print("错误: PyQt5 未安装")
    sys.exit(1)

from packet_parser import PacketParser, ConnectionInfo, FiveTuple
from storage_manager import StorageManager


class CaptureWindowConfig:
    """抓包窗口配置类"""
    def __init__(self):
        self.update_interval = 2000  # 更新间隔（毫秒）
        self.max_connections_display = 1000  # 最大显示连接数
        self.search_payload_limit = 200  # 搜索payload限制（字节）
        self.search_packet_limit = 15  # 搜索包数量限制
        self.auto_save_interval = 300  # 自动保存间隔（秒）
        self.enable_logging = True  # 启用日志记录
        self.log_level = logging.INFO  # 日志级别
        self.log_file = "capture_window.log"  # 日志文件路径
        self.log_max_size = 10 * 1024 * 1024  # 日志文件最大大小（10MB）
        self.log_backup_count = 5  # 保留的日志备份文件数量


def setup_logging(config: CaptureWindowConfig) -> logging.Logger:
    """设置日志记录系统"""
    logger = logging.getLogger('capture_window')
    
    # 如果已经配置过，直接返回
    if logger.handlers:
        return logger
    
    logger.setLevel(config.log_level)
    
    # 创建日志目录
    log_dir = os.path.dirname(config.log_file) if os.path.dirname(config.log_file) else "logs"
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)
    
    # 设置日志文件路径
    log_file_path = os.path.join(log_dir, os.path.basename(config.log_file))
    
    # 创建文件处理器（支持日志轮转）
    from logging.handlers import RotatingFileHandler
    file_handler = RotatingFileHandler(
        log_file_path,
        maxBytes=config.log_max_size,
        backupCount=config.log_backup_count,
        encoding='utf-8'
    )
    
    # 创建控制台处理器
    console_handler = logging.StreamHandler()
    
    # 设置日志格式
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - [PID:%(process)d] - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    file_handler.setFormatter(formatter)
    console_handler.setFormatter(formatter)
    
    # 添加处理器
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    
    return logger



class ConnectionUpdateThread(QThread):
    """连接更新线程"""
    connections_updated = pyqtSignal(dict)
    
    def __init__(self, packet_parser, config: CaptureWindowConfig = None):
        super().__init__()
        self.packet_parser = packet_parser
        self.config = config or CaptureWindowConfig()
        self.running = True
        self.logger = setup_logging(self.config) if self.config.enable_logging else None
    
    def run(self):
        while self.running:
            try:
                connections = self.packet_parser.get_connections()
                self.connections_updated.emit(connections)
                self.msleep(self.config.update_interval)  # 使用配置的更新间隔
            except Exception as e:
                if self.logger:
                    self.logger.error(f"连接更新线程错误: {e}", exc_info=True)
                else:
                    print(f"连接更新线程错误: {e}")
                    import traceback
                    traceback.print_exc()
                self.msleep(1000)
    
    def stop(self):
        self.running = False





class CaptureWindow(QDialog):
    """抓包详情窗口"""
    
    def __init__(self, parent, process_id: int, process_name: str, capture_engine, process_monitor=None):
        super().__init__(parent)
        
        # 初始化基本属性，确保即使失败也有完整的对象状态
        self.process_id = process_id
        self.process_name = process_name
        self.capture_engine = capture_engine
        self.process_monitor = process_monitor or getattr(parent, 'process_monitor', None)
        self.is_capturing = getattr(parent, 'is_capturing', False) if parent else False
        
        # 初始化界面状态
        self.current_connections = {}
        self.selected_connection = None
        self.auto_refresh = True
        self.highlighted_connections = set()
        
        # 更准确地判断抓包状态
        self.capture_stopped = self._determine_capture_status()
        
        # 初始化组件为None，避免在异常处理中访问未定义的属性
        self.storage_manager = None
        self.packet_parser = None
        self.update_thread = None
        self.config = CaptureWindowConfig()
        
        # 初始化日志记录器
        self.logger = setup_logging(self.config) if self.config.enable_logging else None
    
    def _determine_capture_status(self):
        """更准确地判断抓包状态"""
        try:
            # 检查抓包引擎是否可用
            if not self.capture_engine:
                return True  # 没有抓包引擎，视为已停止
            
            # 检查是否有该进程的抓包实例
            if hasattr(self.capture_engine, 'process_captures'):
                if self.process_id in self.capture_engine.process_captures:
                    capture = self.capture_engine.process_captures[self.process_id]
                    # 检查抓包对象是否已停止
                    if capture and hasattr(capture, 'is_stopped'):
                        return capture.is_stopped
                    # 如果没有is_stopped属性，检查其他状态
                    elif capture and hasattr(capture, 'is_running'):
                        return not capture.is_running
                    else:
                        # 抓包对象无效，视为已停止
                        return True
                else:
                    # 没有该进程的抓包实例，视为已停止
                    return True
            else:
                # 抓包引擎没有process_captures属性，视为已停止
                return True
                
        except Exception as e:
            # 发生异常时，保守地认为已停止
            if self.logger:
                self.logger.warning(f"判断抓包状态时出错: {e}")
            else:
                print(f"判断抓包状态时出错: {e}")
            return True
    
    def log_info(self, message: str):
        """记录信息日志"""
        if self.logger:
            self.logger.info(message)
        else:
            print(f"INFO: {message}")
    
    def log_warning(self, message: str):
        """记录警告日志"""
        if self.logger:
            self.logger.warning(message)
        else:
            print(f"WARNING: {message}")
    
    def log_error(self, message: str, exc_info: bool = False):
        """记录错误日志"""
        if self.logger:
            self.logger.error(message, exc_info=exc_info)
        else:
            print(f"ERROR: {message}")
            if exc_info:
                import traceback
                traceback.print_exc()
        
        try:
            # 初始化存储管理器
            self.storage_manager = StorageManager()
            
            # 验证process_monitor的有效性
            if self.process_monitor is None:
                self.log_warning(f"进程 {self.process_id} 的process_monitor为None，将限制部分功能")
            
            # 数据解析器（按进程过滤）- 添加异常处理
            try:
                self.packet_parser = PacketParser(self.process_id, self.process_monitor)
            except Exception as parser_e:
                self.log_error(f"PacketParser初始化失败: {parser_e}", exc_info=True)
                # 创建一个简化的解析器，只用于显示基本信息
                self.packet_parser = self._create_fallback_parser()
            
            # 连接更新线程 - 添加安全检查
            if self.packet_parser:
                self.update_thread = ConnectionUpdateThread(self.packet_parser, self.config)
                self.update_thread.connections_updated.connect(self.update_connections_table)
            else:
                self.log_warning("无法创建更新线程，PacketParser初始化失败")
            
            # 初始化界面
            self.init_ui()
            self.init_connections()
            
            # 如果抓包已停止，立即加载历史数据
            if self.capture_stopped:
                self.log_info(f"检测到抓包已停止，立即加载历史数据 (PID: {self.process_id})")
                self._load_historical_data()
                self._load_stored_connections()
            
            # 启动更新线程（如果可用且未停止抓包）
            if self.update_thread and not self.capture_stopped:
                try:
                    self.update_thread.start()
                    self.log_info(f"成功启动连接更新线程 (PID: {self.process_id})")
                except Exception as thread_e:
                    self.log_error(f"启动更新线程失败: {thread_e}", exc_info=True)
            
            # 设置抓包回调（添加错误处理）
            self.setup_capture_callbacks()
            
            # 记录成功初始化
            self.log_info(f"CaptureWindow初始化成功 (进程: {self.process_name}, PID: {self.process_id})")
            
        except Exception as e:
            self.log_error(f"CaptureWindow初始化失败: {e}", exc_info=True)
            
            # 确保窗口可以显示，即使功能受限
            try:
                # 首先尝试完成基本的UI初始化
                if not hasattr(self, 'windowTitle') or not self.windowTitle():
                    self.setWindowTitle(f"连接信息 - {self.process_name} (PID: {self.process_id}) - 初始化失败")
                
                # 如果UI没有完全初始化，尝试创建基本的UI组件
                if not hasattr(self, 'stop_btn'):
                    self._create_basic_ui_components()
                
                # 创建一个简化的错误显示界面
                self._create_error_ui(str(e))
                
            except Exception as ui_e:
                if self.logger:
                    self.logger.error(f"创建错误界面失败: {ui_e}", exc_info=True)
                else:
                    print(f"创建错误界面失败: {ui_e}")
                # 最后的备选方案：显示消息框
                try:
                    from PyQt5.QtWidgets import QMessageBox
                    QMessageBox.critical(self, "错误", 
                                       f"连接信息窗口初始化失败:\n{str(e)}\n\n"
                                       f"建议：\n"
                                       f"1. 检查进程是否仍在运行\n"
                                       f"2. 确认程序有足够权限\n"
                                       f"3. 重新启动程序")
                    self.close()
                except Exception:
                    # 如果连消息框都无法显示，直接关闭
                    try:
                        self.close()
                    except:
                        pass
    
    def init_ui(self):
        """初始化用户界面"""
        self.setWindowTitle(f"抓包详情 - {self.process_name} (PID: {self.process_id})")
        self.setGeometry(200, 200, 1000, 700)
        self.setModal(False)
        
        # 创建主布局
        main_layout = QVBoxLayout(self)
        
        # 创建工具栏
        toolbar_layout = self.create_toolbar()
        main_layout.addLayout(toolbar_layout)
        
        # 创建分割器
        splitter = QSplitter(Qt.Vertical)
        main_layout.addWidget(splitter)
        
        # 创建连接表格
        self.connections_table = self.create_connections_table()
        splitter.addWidget(self.connections_table)
        
        # 创建详情面板
        details_panel = self.create_details_panel()
        splitter.addWidget(details_panel)
        
        # 设置分割器比例
        splitter.setSizes([400, 300])
        
        # 创建状态栏
        self.create_statusbar()
        
        # 创建控制按钮
        control_layout = self.create_control_buttons()
        main_layout.addLayout(control_layout)
    
    def create_toolbar(self) -> QHBoxLayout:
        """创建工具栏"""
        layout = QHBoxLayout()
        
        # 进程信息标签
        process_info = QLabel(f"进程: {self.process_name} (PID: {self.process_id})")
        process_info.setStyleSheet("font-weight: bold; color: blue;")
        layout.addWidget(process_info)
        
        layout.addStretch()
        
        # 过滤框
        layout.addWidget(QLabel("过滤:"))
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("输入IP、端口或协议进行过滤...")
        self.filter_input.textChanged.connect(self.filter_connections)
        layout.addWidget(self.filter_input)
        
        # 协议过滤
        layout.addWidget(QLabel("协议:"))
        self.protocol_filter = QComboBox()
        self.protocol_filter.addItems(["全部", "TCP", "UDP", "ICMP", "其他"])
        self.protocol_filter.currentTextChanged.connect(self.filter_connections)
        layout.addWidget(self.protocol_filter)
        
        # 自动刷新
        self.auto_refresh_cb = QCheckBox("自动刷新")
        self.auto_refresh_cb.setChecked(True)
        self.auto_refresh_cb.stateChanged.connect(self.toggle_auto_refresh)
        layout.addWidget(self.auto_refresh_cb)
        
        return layout
    
    def _create_fallback_parser(self):
        """创建备用的数据包解析器"""
        try:
            # 尝试创建一个简化的解析器
            from packet_parser import PacketParser
            return PacketParser(self.process_id, None)
        except Exception as e:
            print(f"创建备用解析器失败: {e}")
            return None
    
    def _create_basic_ui_components(self):
        """创建基本的UI组件，用于异常情况下的降级显示"""
        try:
            # 创建基本的按钮组件
            self.stop_btn = QPushButton("停止抓包")
            self.stop_btn.setStyleSheet("background-color: red; color: white; font-weight: bold;")
            self.stop_btn.setEnabled(False)  # 在错误状态下禁用
            
            self.refresh_btn = QPushButton("手动刷新")
            self.refresh_btn.setEnabled(False)  # 在错误状态下禁用
            
            self.clear_btn = QPushButton("清空连接")
            self.clear_btn.setEnabled(False)  # 在错误状态下禁用
            
            self.save_pcap_btn = QPushButton("保存PCAP")
            self.save_pcap_btn.setEnabled(False)  # 在错误状态下禁用
            
            self.open_wireshark_btn = QPushButton("打开Wireshark")
            self.open_wireshark_btn.setEnabled(False)  # 在错误状态下禁用
            
            # 创建状态标签
            self.status_label = QLabel("初始化失败")
            
            # 创建基本的文本显示组件
            self.details_text = QTextEdit()
            self.details_text.setReadOnly(True)
            
            self.stats_text = QTextEdit()
            self.stats_text.setReadOnly(True)
            
            # 创建基本的表格组件
            self.connections_table = QTableWidget()
            self.connections_table.setRowCount(0)
            self.connections_table.setColumnCount(5)
            self.connections_table.setHorizontalHeaderLabels(["源IP", "源端口", "目的IP", "目的端口", "协议"])
            
            if self.logger:
                self.logger.info("已创建基本UI组件")
            else:
                print("已创建基本UI组件")
                
        except Exception as e:
            if self.logger:
                self.logger.error(f"创建基本UI组件失败: {e}", exc_info=True)
            else:
                print(f"创建基本UI组件失败: {e}")
    
    def _create_error_ui(self, error_message: str):
        """创建错误显示界面"""
        try:
            # 设置基本窗口属性
            self.setGeometry(200, 200, 600, 400)
            
            # 创建主布局
            main_layout = QVBoxLayout(self)
            
            # 错误标题
            error_label = QLabel("连接信息窗口初始化失败")
            error_label.setStyleSheet("font-size: 16px; font-weight: bold; color: red; padding: 10px;")
            error_label.setAlignment(Qt.AlignCenter)
            main_layout.addWidget(error_label)
            
            # 进程信息
            info_label = QLabel(f"进程: {self.process_name} (PID: {self.process_id})")
            info_label.setStyleSheet("font-size: 12px; font-weight: bold; color: blue; padding: 5px;")
            info_label.setAlignment(Qt.AlignCenter)
            main_layout.addWidget(info_label)
            
            # 错误详情
            error_text = QTextEdit()
            error_text.setReadOnly(True)
            error_text.setPlainText(f"错误详情:\n{error_message}\n\n"
                                  f"可能的原因:\n"
                                  f"• 进程已退出或权限不足\n"
                                  f"• 抓包引擎初始化失败\n"
                                  f"• 系统资源不足\n"
                                  f"• 网络驱动问题\n\n"
                                  f"建议解决方案:\n"
                                  f"1. 检查进程是否仍在运行\n"
                                  f"2. 以管理员权限重新运行程序\n"
                                  f"3. 重新启动程序\n"
                                  f"4. 检查网络驱动安装")
            error_text.setMaximumHeight(200)
            main_layout.addWidget(error_text)
            
            # 按钮区域
            button_layout = QHBoxLayout()
            
            # 重试按钮
            retry_btn = QPushButton("重试")
            retry_btn.clicked.connect(self._retry_initialization)
            button_layout.addWidget(retry_btn)
            
            # 关闭按钮
            close_btn = QPushButton("关闭")
            close_btn.clicked.connect(self.close)
            button_layout.addWidget(close_btn)
            
            button_layout.addStretch()
            main_layout.addLayout(button_layout)
            
        except Exception as e:
            if self.logger:
                self.logger.error(f"创建错误界面失败: {e}", exc_info=True)
            else:
                print(f"创建错误界面失败: {e}")
    
    def _retry_initialization(self):
        """重试初始化"""
        try:
            self.close()
            # 由主窗口重新创建窗口
            parent = self.parent()
            if parent and hasattr(parent, 'capture_windows'):
                if self.process_id in parent.capture_windows:
                    del parent.capture_windows[self.process_id]
                # 触发重新创建
                QMessageBox.information(self, "重试", "请重新双击进程行来创建连接信息窗口")
        except Exception as e:
            print(f"重试初始化失败: {e}")
    
    def create_connections_table(self) -> QTableWidget:
        """创建连接表格"""
        table = QTableWidget()
        
        # 设置列
        headers = ["源IP", "源端口", "目的IP", "目的端口", "协议", "状态", 
                              "数据包", "字节数", "开始时间", "最近活动", "持续时间"]
        
        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)
        
        # 设置表格属性
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setAlternatingRowColors(True)
        table.setSortingEnabled(True)
        
        # 设置列宽
        header = table.horizontalHeader()
        for i in range(len(headers)):
            if i in [0, 2]:  # IP列
                header.setSectionResizeMode(i, QHeaderView.Interactive)
                table.setColumnWidth(i, 120)
            elif i in [1, 3, 4, 5]:  # 端口、协议、状态列
                header.setSectionResizeMode(i, QHeaderView.Fixed)
                table.setColumnWidth(i, 80)
            else:  # 其他列
                header.setSectionResizeMode(i, QHeaderView.Interactive)
                table.setColumnWidth(i, 100)
        
        return table
    
    def create_details_panel(self) -> QFrame:
        """创建详情面板"""
        frame = QFrame()
        frame.setFrameStyle(QFrame.StyledPanel)
        layout = QVBoxLayout(frame)
        
        # 创建水平分割器
        splitter = QSplitter(Qt.Horizontal)
        layout.addWidget(splitter)
        
        # 左侧：连接详情和统计信息
        left_frame = QFrame()
        left_layout = QVBoxLayout(left_frame)
        
        # 连接详情标签
        details_label = QLabel("连接详情")
        details_label.setStyleSheet("font-weight: bold; font-size: 12px;")
        left_layout.addWidget(details_label)
        
        # 详情文本
        self.details_text = QTextEdit()
        self.details_text.setReadOnly(True)
        self.details_text.setMaximumHeight(200)
        font = QFont("Courier New", 9)
        self.details_text.setFont(font)
        left_layout.addWidget(self.details_text)
        
        # 统计信息
        stats_label = QLabel("统计信息")
        stats_label.setStyleSheet("font-weight: bold; font-size: 12px;")
        left_layout.addWidget(stats_label)
        
        self.stats_text = QTextEdit()
        self.stats_text.setReadOnly(True)
        self.stats_text.setMaximumHeight(100)
        self.stats_text.setFont(font)
        left_layout.addWidget(self.stats_text)
        
        splitter.addWidget(left_frame)
        
        # 右侧：数据包搜索面板
        search_frame = self.create_packet_search_panel()
        splitter.addWidget(search_frame)
        
        # 设置分割器比例 (详情:搜索 = 3:2)
        splitter.setSizes([300, 200])
        
        return frame
    
    def create_packet_search_panel(self) -> QFrame:
        """创建数据包搜索面板"""
        frame = QFrame()
        frame.setFrameStyle(QFrame.StyledPanel)
        layout = QVBoxLayout(frame)
        
        # 搜索面板标题
        search_label = QLabel("数据包内容搜索")
        search_label.setStyleSheet("font-weight: bold; font-size: 12px; color: #2E86AB;")
        search_label.setToolTip("搜索每个连接前15个数据包的前200字节payload内容")
        layout.addWidget(search_label)
        
        # 协议类型
        protocol_layout = QHBoxLayout()
        protocol_layout.addWidget(QLabel("协议类型:"))
        self.search_protocol = QLineEdit()
        self.search_protocol.setPlaceholderText("TCP, UDP, ICMP等")
        protocol_layout.addWidget(self.search_protocol)
        layout.addLayout(protocol_layout)
        
        # Payload内容搜索（多行输入）
        payload_label = QLabel("Payload内容 (支持多行，每行一个搜索条件):")
        payload_label.setToolTip("搜索连接中前15个数据包的前200字节payload内容")
        layout.addWidget(payload_label)
        
        self.search_payload = QTextEdit()
        self.search_payload.setMaximumHeight(80)
        self.search_payload.setPlaceholderText("例如:\nHTTP/1.1\nUser-Agent\n192.168.1.1\n\n16进制格式:\n48 54 54 50\nff fe fd fc\n\n搜索范围: 前15个包，每包前200字节")
        layout.addWidget(self.search_payload)
        
        # 数据包长度
        length_layout = QHBoxLayout()
        length_layout.addWidget(QLabel("包长度:"))
        
        self.search_length_min = QLineEdit()
        self.search_length_min.setPlaceholderText("最小长度")
        self.search_length_min.setMaximumWidth(80)
        length_layout.addWidget(self.search_length_min)
        
        length_layout.addWidget(QLabel("-"))
        
        self.search_length_max = QLineEdit()
        self.search_length_max.setPlaceholderText("最大长度")
        self.search_length_max.setMaximumWidth(80)
        length_layout.addWidget(self.search_length_max)
        
        length_layout.addStretch()
        layout.addLayout(length_layout)
        
        # 搜索选项
        options_layout = QHBoxLayout()
        self.search_case_sensitive = QCheckBox("区分大小写")
        self.search_regex = QCheckBox("正则表达式")
        self.search_hex = QCheckBox("16进制搜索")
        options_layout.addWidget(self.search_case_sensitive)
        options_layout.addWidget(self.search_regex)
        options_layout.addWidget(self.search_hex)
        options_layout.addStretch()
        layout.addLayout(options_layout)
        
        # 搜索按钮
        button_layout = QHBoxLayout()
        
        self.search_btn = QPushButton("搜索匹配")
        self.search_btn.setStyleSheet("background-color: #2E86AB; color: white; font-weight: bold;")
        self.search_btn.clicked.connect(self.search_packets)
        button_layout.addWidget(self.search_btn)
        
        self.clear_search_btn = QPushButton("清除标记")
        self.clear_search_btn.setStyleSheet("background-color: #A23B72; color: white;")
        self.clear_search_btn.clicked.connect(self.clear_search_highlights)
        button_layout.addWidget(self.clear_search_btn)
        
        layout.addLayout(button_layout)
        
        # 搜索结果显示
        self.search_results = QLabel("搜索结果将在连接表格中高亮显示\n搜索范围: 每连接前15个包，每包前200字节")
        self.search_results.setStyleSheet("color: #666; font-size: 10px;")
        self.search_results.setWordWrap(True)
        self.search_results.setMinimumHeight(40)  # 支持多行显示
        layout.addWidget(self.search_results)
        
        layout.addStretch()
        return frame
    
    def create_statusbar(self):
        """创建状态栏"""
        self.status_label = QLabel("就绪")
        
        # 创建进度条
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        self.progress_bar.setMaximumWidth(200)
    
    def create_control_buttons(self) -> QHBoxLayout:
        """创建控制按钮"""
        layout = QHBoxLayout()
        
        # 停止抓包按钮
        self.stop_btn = QPushButton("停止抓包")
        self.stop_btn.setStyleSheet("background-color: red; color: white; font-weight: bold;")
        self.stop_btn.clicked.connect(self.stop_capture)
        layout.addWidget(self.stop_btn)
        
        # 刷新按钮
        self.refresh_btn = QPushButton("手动刷新")
        self.refresh_btn.clicked.connect(self.manual_refresh)
        layout.addWidget(self.refresh_btn)
        
        # 清空按钮
        self.clear_btn = QPushButton("清空连接")
        self.clear_btn.clicked.connect(self.clear_connections)
        layout.addWidget(self.clear_btn)
        
        # 保存PCAP按钮
        self.save_pcap_btn = QPushButton("保存PCAP")
        self.save_pcap_btn.clicked.connect(self.save_pcap_file)
        layout.addWidget(self.save_pcap_btn)
        
        # 打开Wireshark按钮
        self.open_wireshark_btn = QPushButton("打开Wireshark")
        self.open_wireshark_btn.clicked.connect(self.open_with_wireshark)
        layout.addWidget(self.open_wireshark_btn)
        
        # 调试验证按钮
        self.debug_btn = QPushButton("验证连接")
        self.debug_btn.setStyleSheet("background-color: #FF6B35; color: white;")
        self.debug_btn.clicked.connect(self.debug_connection_info)
        layout.addWidget(self.debug_btn)
        
        # 测试过滤器按钮
        self.test_filter_btn = QPushButton("测试过滤器")
        self.test_filter_btn.setStyleSheet("background-color: #28A745; color: white;")
        self.test_filter_btn.clicked.connect(self.test_wireshark_filter)
        layout.addWidget(self.test_filter_btn)
        
        # 进程过滤状态按钮
        self.filter_status_btn = QPushButton("过滤状态")
        self.filter_status_btn.setStyleSheet("background-color: #6F42C1; color: white;")
        self.filter_status_btn.clicked.connect(self.show_process_filter_status)
        layout.addWidget(self.filter_status_btn)
        
        # 进程匹配调试按钮
        self.process_debug_btn = QPushButton("匹配调试")
        self.process_debug_btn.setStyleSheet("background-color: #E74C3C; color: white;")
        self.process_debug_btn.clicked.connect(self.show_process_matching_debug)
        layout.addWidget(self.process_debug_btn)
        
        layout.addStretch()
        
        # 状态信息
        layout.addWidget(self.status_label)
        layout.addWidget(self.progress_bar)
        
        # 关闭按钮
        self.close_btn = QPushButton("关闭")
        self.close_btn.clicked.connect(self.close)
        layout.addWidget(self.close_btn)
        
        return layout
    
    def check_capture_status(self):
        """检查抓包状态"""
        try:
            import ctypes
            import platform
            
            # 检查管理员权限
            is_admin = False
            if platform.system() == "Windows":
                try:
                    is_admin = ctypes.windll.shell32.IsUserAnAdmin()
                except:
                    pass
            
            if not is_admin:
                # 显示权限警告
                self.show_permission_warning()
            else:
                # 检查抓包引擎状态
                if not hasattr(self.capture_engine, 'process_captures') or \
                   self.process_id not in self.capture_engine.process_captures:
                    self.show_capture_error()
                    
        except Exception as e:
            print(f"检查抓包状态失败: {e}")
    
    def show_permission_warning(self):
        """显示权限警告"""
        warning_text = """
        <div style='color: red; font-weight: bold; font-size: 14px; padding: 10px;'>
        ⚠️ 权限不足警告
        </div>
        <div style='padding: 10px;'>
        程序未以管理员权限运行，无法进行网络数据包捕获。<br><br>
        
        <b>解决方法：</b><br>
        1. 关闭当前程序<br>
        2. 右键点击程序图标<br>
        3. 选择"以管理员身份运行"<br>
        4. 重新启动抓包功能<br><br>
        
        <b>当前状态：</b><br>
        • 进程监控：正常<br>
        • 网络连接检测：正常<br>  
        • 数据包捕获：<span style='color: red;'>需要管理员权限</span><br>
        </div>
        """
        
        self.details_text.setHtml(warning_text)
        self.stats_text.setText("状态: 等待管理员权限以开始抓包...")
        self.status_label.setText("权限不足 - 无法抓包")
    
    def show_capture_error(self):
        """显示抓包错误"""
        error_text = """
        <div style='color: orange; font-weight: bold; font-size: 14px; padding: 10px;'>
        ⚠️ 抓包未启动
        </div>
        <div style='padding: 10px;'>
        该进程的抓包功能未成功启动。<br><br>
        
        <b>可能原因：</b><br>
        • 权限不足<br>
        • 网络驱动问题<br>
        • 进程已退出<br><br>
        
        <b>建议操作：</b><br>
        1. 检查程序是否以管理员权限运行<br>
        2. 确认网络驱动（WinPcap/Npcap）已安装<br>
        3. 重新选择进程并启动抓包<br>
        </div>
        """
        
        self.details_text.setHtml(error_text)
        self.stats_text.setText("状态: 抓包未启动")
        self.status_label.setText("抓包未启动")
    
    def init_connections(self):
        """初始化信号连接"""
        # 表格选择事件（如果表格存在）
        if hasattr(self, 'connections_table') and self.connections_table:
            self.connections_table.itemSelectionChanged.connect(self.on_connection_selected)
            self.connections_table.cellDoubleClicked.connect(self.on_connection_double_click)
    
    def setup_capture_callbacks(self):
        """设置抓包回调"""
        try:
            # 检查抓包引擎是否可用
            if not self.capture_engine:
                self.log_warning(f"进程 {self.process_id} 的抓包引擎不可用，将显示历史数据")
                self.capture_stopped = True
                self.is_capturing = False
                # 尝试加载历史数据和存储的连接信息
                self._load_historical_data()
                self._load_stored_connections()
                return
                
            # 获取当前进程的抓包统计
            if hasattr(self.capture_engine, 'process_captures'):
                if self.process_id in self.capture_engine.process_captures:
                    try:
                        capture = self.capture_engine.process_captures[self.process_id]
                        # 检查capture对象是否有效
                        if capture and hasattr(capture, 'set_packet_callback'):
                            # 检查抓包是否已停止
                            if hasattr(capture, 'is_stopped') and capture.is_stopped:
                                self.log_info(f"进程 {self.process_id} 的抓包已停止，切换到历史数据模式")
                                self.capture_stopped = True
                                self.is_capturing = False
                                # 只有在之前没有加载过历史数据时才加载
                                if not self.current_connections:
                                    self._load_historical_data()
                                    self._load_stored_connections()
                            elif self.is_capturing:
                                # 只有在正在抓包时才设置回调
                                try:
                                    capture.set_packet_callback(self.on_packet_received)
                                    print(f"已为进程 {self.process_id} 设置抓包回调")
                                except Exception as cb_e:
                                    print(f"设置抓包回调失败: {cb_e}")
                                    self.capture_stopped = True
                                    self.is_capturing = False
                            else:
                                print(f"进程 {self.process_id} 的抓包已停止，切换到历史数据模式")
                                self.capture_stopped = True
                                # 只有在之前没有加载过历史数据时才加载
                                if not self.current_connections:
                                    self._load_historical_data()
                        else:
                            print(f"进程 {self.process_id} 的抓包对象无效，切换到历史数据模式")
                            self.capture_stopped = True
                            self.is_capturing = False
                            # 只有在之前没有加载过历史数据时才加载
                            if not self.current_connections:
                                self._load_historical_data()
                    except Exception as capture_e:
                        print(f"访问抓包对象失败: {capture_e}")
                        self.capture_stopped = True
                        self.is_capturing = False
                        # 只有在之前没有加载过历史数据时才加载
                        if not self.current_connections:
                            self._load_historical_data()
                else:
                    # 如果没有找到抓包实例，可能已停止抓包或权限不足
                    self.log_info(f"进程 {self.process_id} 没有活跃的抓包实例，切换到历史数据模式")
                    self.capture_stopped = True
                    self.is_capturing = False
                    
                    if getattr(self.parent(), 'is_capturing', False):
                        # 如果主窗口显示正在抓包，但该进程没有抓包实例，检查状态
                        self.check_capture_status()
                    else:
                        # 主窗口未在抓包，尝试加载历史数据和存储数据
                        if not self.current_connections:
                            self._load_historical_data()
                            self._load_stored_connections()
            else:
                self.log_warning("抓包引擎没有process_captures属性，切换到历史数据模式")
                self.capture_stopped = True
                self.is_capturing = False
                if not self.current_connections:
                    self._load_historical_data()
                    self._load_stored_connections()
                
        except Exception as e:
            self.log_error(f"设置抓包回调失败 (PID {self.process_id}): {e}", exc_info=True)
            
            # 即使设置失败，也要尝试显示历史数据
            self.capture_stopped = True
            self.is_capturing = False
            if not self.current_connections:
                self._load_historical_data()
                self._load_stored_connections()
    
    def _load_historical_data(self):
        """加载历史数据"""
        try:
            connections = {}
            
            # 首先尝试从PacketParser获取连接数据
            if self.packet_parser:
                try:
                    connections = self.packet_parser.get_connections()
                    if connections:
                        self.log_info(f"从PacketParser为进程 {self.process_id} 加载了 {len(connections)} 个历史连接")
                except Exception as e:
                    self.log_warning(f"从PacketParser获取连接失败: {e}")
            
            # 如果PacketParser没有数据，尝试从CaptureEngine获取
            if not connections and self.capture_engine and hasattr(self.capture_engine, 'get_process_connections'):
                try:
                    engine_connections = self.capture_engine.get_process_connections(self.process_id)
                    if engine_connections:
                        connections = engine_connections
                        self.log_info(f"从CaptureEngine为进程 {self.process_id} 加载了 {len(connections)} 个历史连接")
                except Exception as e:
                    self.log_warning(f"从CaptureEngine获取连接失败: {e}")
            
            # 如果有连接数据，显示它们
            if connections:
                self.update_connections_table(connections)
                self.log_info(f"成功加载 {len(connections)} 个历史连接")
            else:
                self.log_info(f"进程 {self.process_id} 没有历史连接数据")
                # 显示空状态提示
                self._show_empty_state()
            
            # 显示历史数据状态
            if hasattr(self, 'status_label') and self.status_label:
                if connections:
                    self.status_label.setText(f"历史数据模式 - 显示 {len(connections)} 个连接")
                else:
                    self.status_label.setText("历史数据模式 - 无连接数据")
                
            # 更新窗口标题
            current_title = self.windowTitle()
            if "历史数据" not in current_title:
                self.setWindowTitle(f"{current_title} - 历史数据")
                    
        except Exception as e:
            self.log_error(f"加载历史数据失败: {e}", exc_info=True)
            if hasattr(self, 'status_label') and self.status_label:
                self.status_label.setText("无历史数据")
    
    def _load_stored_connections(self):
        """加载存储的连接数据"""
        try:
            if not self.storage_manager:
                self.log_warning("存储管理器不可用，无法加载存储的连接数据")
                return
            
            # 尝试从存储管理器获取连接数据
            stored_connections = self.storage_manager.get_process_connections(self.process_id)
            if stored_connections:
                self.log_info(f"为进程 {self.process_id} 加载了 {len(stored_connections)} 个存储的连接")
                
                # 将存储的连接数据转换为当前格式
                connections = {}
                for conn_data in stored_connections:
                    try:
                        # 这里需要根据存储的数据格式来构建连接对象
                        # 暂时先显示基本信息
                        conn_key = f"{conn_data.get('src_ip', 'Unknown')}:{conn_data.get('src_port', 0)}-{conn_data.get('dst_ip', 'Unknown')}:{conn_data.get('dst_port', 0)}-{conn_data.get('protocol', 'Unknown')}"
                        connections[conn_key] = conn_data
                    except Exception as e:
                        self.log_warning(f"处理存储连接数据时出错: {e}")
                        continue
                
                if connections:
                    # 使用简化的方式显示连接
                    self._display_stored_connections(connections)
                    
            else:
                self.log_info(f"进程 {self.process_id} 没有存储的连接数据")
                
        except Exception as e:
            self.log_error(f"加载存储连接数据失败: {e}", exc_info=True)
    
    def _display_stored_connections(self, connections):
        """显示存储的连接数据"""
        try:
            # 设置表格行数
            if hasattr(self, 'connections_table') and self.connections_table:
                self.connections_table.setRowCount(len(connections))
                
                for row, (conn_key, conn_data) in enumerate(connections.items()):
                    try:
                        # 填充基本连接信息
                        items = [
                            QTableWidgetItem(str(conn_data.get('src_ip', 'Unknown'))),
                            QTableWidgetItem(str(conn_data.get('src_port', 0))),
                            QTableWidgetItem(str(conn_data.get('dst_ip', 'Unknown'))),
                            QTableWidgetItem(str(conn_data.get('dst_port', 0))),
                            QTableWidgetItem(str(conn_data.get('protocol', 'Unknown'))),
                            QTableWidgetItem(str(conn_data.get('status', 'Stored'))),
                            QTableWidgetItem(str(conn_data.get('packet_count', 0))),
                            QTableWidgetItem(self.format_bytes(conn_data.get('total_bytes', 0))),
                            QTableWidgetItem(str(conn_data.get('start_time', 'Unknown'))),
                            QTableWidgetItem(str(conn_data.get('last_activity', 'Unknown'))),
                            QTableWidgetItem(f"{conn_data.get('duration', 0):.1f}s")
                        ]
                        
                        # 设置表格项
                        for col, item in enumerate(items):
                            if col < self.connections_table.columnCount():
                                item.connection_key = conn_key
                                self.connections_table.setItem(row, col, item)
                                
                                # 设置存储数据的颜色（灰色表示历史数据）
                                from PyQt5.QtGui import QColor
                                item.setBackground(QColor(240, 240, 240))
                        
                    except Exception as e:
                        self.log_warning(f"显示存储连接行时出错: {e}")
                        continue
                
                # 更新状态
                if hasattr(self, 'status_label') and self.status_label:
                    self.status_label.setText(f"历史数据模式 - 显示 {len(connections)} 个存储的连接")
                    
        except Exception as e:
            self.log_error(f"显示存储连接数据失败: {e}", exc_info=True)
    
    def _show_empty_state(self):
        """显示空状态提示"""
        try:
            if hasattr(self, 'connections_table') and self.connections_table:
                # 清空表格
                self.connections_table.setRowCount(0)
            
            # 在详情区域显示提示信息
            if hasattr(self, 'details_text') and self.details_text:
                empty_message = f"""
                <div style='text-align: center; padding: 20px; color: #666;'>
                <h3>暂无连接数据</h3>
                <p>进程 <b>{self.process_name}</b> (PID: {self.process_id}) 当前没有可显示的连接信息。</p>
                <br>
                <p><b>可能的原因：</b></p>
                <ul style='text-align: left; display: inline-block;'>
                    <li>该进程尚未产生网络连接</li>
                    <li>抓包已停止且没有历史数据</li>
                    <li>进程的网络活动非常短暂</li>
                    <li>数据加载出现问题</li>
                </ul>
                <br>
                <p><b>建议操作：</b></p>
                <ul style='text-align: left; display: inline-block;'>
                    <li>重新勾选进程并开始抓包</li>
                    <li>检查进程是否有网络活动</li>
                    <li>刷新进程列表</li>
                    <li>确认程序有足够权限</li>
                </ul>
                </div>
                """
                self.details_text.setHtml(empty_message)
            
            # 更新状态
            if hasattr(self, 'status_label') and self.status_label:
                self.status_label.setText("无连接数据 - 请检查进程状态")
                
        except Exception as e:
            self.log_error(f"显示空状态失败: {e}", exc_info=True)
    
    def on_capture_stopped(self):
        """抓包停止回调"""
        try:
            self.capture_stopped = True
            self.is_capturing = False
            
            # 更新窗口标题，表示抓包已停止
            current_title = self.windowTitle()
            if "已停止" not in current_title:
                self.setWindowTitle(f"{current_title} - 已停止")
            
            print(f"进程 {self.process_id} 的抓包窗口已切换到历史数据模式")
            
        except Exception as e:
            print(f"处理抓包停止事件失败 (PID {self.process_id}): {e}")
    
    def on_packet_received(self, packet_info):
        """接收到数据包"""
        try:
            # 如果抓包已停止，不处理新的数据包，但保持已有数据显示
            if self.capture_stopped:
                return
            
            # 解析数据包
            packet_data = self.packet_parser.parse_packet(packet_info.packet, packet_info.timestamp)
            if packet_data:
                # 添加到解析器
                self.packet_parser.add_packet(packet_data)
                
        except Exception as e:
            print(f"处理数据包失败: {e}")
    
    def update_connections_table(self, connections: Dict):
        """更新连接表格"""
        try:
            # 检查表格是否已初始化
            if not hasattr(self, 'connections_table') or self.connections_table is None:
                print("连接表格尚未初始化，跳过更新")
                return
            
            # 如果没有连接数据，显示空状态
            if not connections:
                self.connections_table.setRowCount(0)
                if hasattr(self, 'status_label') and self.status_label:
                    self.status_label.setText("无连接数据")
                return
            
            # 限制显示的连接数量，防止内存溢出
            config = getattr(self, 'config', CaptureWindowConfig())
            if len(connections) > config.max_connections_display:
                if self.logger:
                    self.logger.warning(f"连接数量过多({len(connections)})，限制显示前{config.max_connections_display}个")
                else:
                    print(f"连接数量过多({len(connections)})，限制显示前{config.max_connections_display}个")
                # 按最后活动时间排序，保留最新的连接
                sorted_connections = dict(sorted(
                    connections.items(), 
                    key=lambda x: getattr(x[1], 'last_activity', 0), 
                    reverse=True
                )[:config.max_connections_display])
                connections = sorted_connections
            
            # 保存当前选择
            current_row = self.connections_table.currentRow()
            selected_key = None
            if current_row >= 0:
                try:
                    key_item = self.connections_table.item(current_row, 0)
                    if key_item and hasattr(key_item, 'connection_key'):
                        selected_key = key_item.connection_key
                except Exception as e:
                    print(f"保存选择状态失败: {e}")
            
            # 应用过滤 - 添加安全检查
            try:
                filtered_connections = self.apply_filters(connections)
            except Exception as e:
                print(f"应用过滤失败: {e}")
                filtered_connections = connections  # 使用原始数据
            
            # 更新表格
            try:
                self.connections_table.setRowCount(len(filtered_connections))
            except Exception as e:
                print(f"设置表格行数失败: {e}")
                return
            
            # 填充表格数据
            for row, (key, conn) in enumerate(filtered_connections.items()):
                try:
                    # 获取连接显示信息
                    try:
                        info = conn.get_display_info()
                    except Exception as e:
                        print(f"获取连接显示信息失败: {e}")
                        # 使用默认信息
                        info = {
                            'src_ip': 'Unknown', 'src_port': 0, 'dst_ip': 'Unknown', 'dst_port': 0,
                            'protocol': 'Unknown', 'status': 'Unknown', 'packet_count': 0,
                            'total_bytes': 0, 'start_time': 'Unknown', 'last_activity': 'Unknown',
                            'duration': 0
                        }
                    
                    # 创建表格项 - 添加异常处理
                    try:
                        items = [
                            QTableWidgetItem(str(info.get('src_ip', 'Unknown'))),
                            QTableWidgetItem(str(info.get('src_port', 0))),
                            QTableWidgetItem(str(info.get('dst_ip', 'Unknown'))),
                            QTableWidgetItem(str(info.get('dst_port', 0))),
                            QTableWidgetItem(str(info.get('protocol', 'Unknown'))),
                            QTableWidgetItem(str(info.get('status', 'Unknown'))),
                            QTableWidgetItem(str(info.get('packet_count', 0))),
                            QTableWidgetItem(self.format_bytes(info.get('total_bytes', 0))),
                            QTableWidgetItem(str(info.get('start_time', 'Unknown'))),
                            QTableWidgetItem(str(info.get('last_activity', 'Unknown'))),
                            QTableWidgetItem(f"{info.get('duration', 0):.1f}s")
                        ]
                    except Exception as e:
                        print(f"创建表格项失败: {e}")
                        continue  # 跳过这一行
                    
                    # 设置表格项
                    for col, item in enumerate(items):
                        try:
                            item.connection_key = key  # 保存连接键
                            self.connections_table.setItem(row, col, item)
                        except Exception as e:
                            print(f"设置表格项失败 (行{row}, 列{col}): {e}")
                    
                    # 设置颜色 - 添加异常处理
                    try:
                        if hasattr(self, 'highlighted_connections') and key in self.highlighted_connections:
                            # 搜索匹配的连接使用红色高亮
                            color = QColor(255, 200, 200)  # 浅红色
                        else:
                            # 根据协议设置普通颜色
                            protocol = info.get('protocol', 'Unknown')
                            if protocol == 'TCP':
                                color = QColor(200, 255, 200)  # 浅绿色
                            elif protocol == 'UDP':
                                color = QColor(200, 200, 255)  # 浅蓝色
                            else:
                                color = QColor(255, 255, 200)  # 浅黄色
                        
                        for col in range(len(items)):
                            try:
                                self.connections_table.item(row, col).setBackground(color)
                            except:
                                pass  # 忽略颜色设置失败
                    except Exception as e:
                        print(f"设置颜色失败: {e}")
                        
                except Exception as e:
                    print(f"处理连接行失败 (行{row}): {e}")
                    continue  # 跳过这一行
            
            # 恢复选择 - 添加异常处理
            if selected_key:
                try:
                    for row in range(self.connections_table.rowCount()):
                        item = self.connections_table.item(row, 0)
                        if item and hasattr(item, 'connection_key') and item.connection_key == selected_key:
                            self.connections_table.selectRow(row)
                            break
                except Exception as e:
                    print(f"恢复选择失败: {e}")
            
            # 更新状态 - 添加异常处理
            try:
                self.current_connections = connections
                total_packets = sum(getattr(conn, 'packet_count', 0) for conn in connections.values())
                total_bytes = sum(getattr(conn, 'total_bytes', 0) for conn in connections.values())
                
                status_text = (f"连接: {len(filtered_connections)}/{len(connections)} | "
                              f"数据包: {total_packets} | "
                              f"字节: {self.format_bytes(total_bytes)}")
                
                if hasattr(self, 'status_label') and self.status_label:
                    self.status_label.setText(status_text)
                    
            except Exception as e:
                print(f"更新状态失败: {e}")
            
        except Exception as e:
            print(f"更新连接表格失败: {e}")
            import traceback
            traceback.print_exc()
            
            # 在界面上显示错误状态
            try:
                if hasattr(self, 'status_label') and self.status_label:
                    self.status_label.setText(f"表格更新失败: {str(e)[:50]}...")
            except:
                pass
    
    def apply_filters(self, connections: Dict) -> Dict:
        """应用过滤条件"""
        filtered = {}
        
        filter_text = self.filter_input.text().lower()
        protocol_filter = self.protocol_filter.currentText()
        
        for key, conn in connections.items():
            info = conn.get_display_info()
            
            # 文本过滤
            if filter_text:
                searchable_text = f"{info['src_ip']} {info['dst_ip']} {info['src_port']} {info['dst_port']} {info['protocol']}".lower()
                if filter_text not in searchable_text:
                    continue
            
            # 协议过滤
            if protocol_filter != "全部":
                if protocol_filter == "其他" and info['protocol'] in ['TCP', 'UDP', 'ICMP']:
                    continue
                elif protocol_filter != "其他" and info['protocol'] != protocol_filter:
                    continue
            
            filtered[key] = conn
        
        return filtered
    
    def filter_connections(self):
        """过滤连接"""
        self.update_connections_table(self.current_connections)
    
    def on_connection_selected(self):
        """连接选择事件"""
        try:
            current_row = self.connections_table.currentRow()
            if current_row >= 0:
                key_item = self.connections_table.item(current_row, 0)
                if key_item and hasattr(key_item, 'connection_key'):
                    connection_key = key_item.connection_key
                    self.selected_connection = connection_key
                    self.show_connection_details(connection_key)
            
        except Exception as e:
            print(f"处理连接选择失败: {e}")
    
    def show_connection_details(self, connection_key: str):
        """显示连接详情"""
        try:
            conn = self.current_connections.get(connection_key)
            if not conn:
                return
            
            info = conn.get_display_info()
            
            # 显示详细信息
            details = f"五元组: {connection_key}\n"
            details += f"源地址: {info['src_ip']}:{info['src_port']}\n"
            details += f"目标地址: {info['dst_ip']}:{info['dst_port']}\n"
            details += f"协议: {info['protocol']}\n"
            details += f"状态: {info['status']}\n"
            details += f"开始时间: {info['start_time']}\n"
            details += f"最近活动: {info['last_activity']}\n"
            details += f"持续时间: {info['duration']:.2f} 秒\n"
            details += f"数据包数量: {info['packet_count']}\n"
            details += f"发送字节: {self.format_bytes(info['bytes_sent'])}\n"
            details += f"接收字节: {self.format_bytes(info['bytes_received'])}\n"
            details += f"总字节数: {self.format_bytes(info['total_bytes'])}\n"
            
            if info['protocol'] == 'TCP':
                details += f"TCP标志: {', '.join(conn.tcp_flags)}\n"
                details += f"平均包大小: {info['avg_packet_size']:.1f} 字节\n"
                details += f"最大包大小: {info['max_packet_size']} 字节\n"
            
            self.details_text.setText(details)
            
            # 显示统计信息
            stats = self.packet_parser.get_statistics()
            stats_text = f"总连接数: {stats['total_connections']}\n"
            stats_text += f"活跃连接: {stats['active_connections']}\n"
            stats_text += f"总数据包: {stats['total_packets']}\n"
            stats_text += f"总字节数: {self.format_bytes(stats['total_bytes'])}\n"
            
            protocol_stats = stats['protocol_stats']
            for protocol, count in protocol_stats.items():
                stats_text += f"{protocol}: {count} 包\n"
            
            self.stats_text.setText(stats_text)
            
        except Exception as e:
            print(f"显示连接详情失败: {e}")
    
    def on_connection_double_click(self, row: int, column: int):
        """连接双击事件"""
        try:
            key_item = self.connections_table.item(row, 0)
            if key_item and hasattr(key_item, 'connection_key'):
                connection_key = key_item.connection_key
                
                # 打开PCAP文件查看这个连接的数据包
                self.view_connection_packets(connection_key)
                
        except Exception as e:
            print(f"处理双击事件失败: {e}")
    
    def view_connection_packets(self, connection_key: str):
        """查看连接的数据包"""
        try:
            # 获取PCAP文件路径
            pcap_files = self.capture_engine.get_pcap_files()
            pcap_file = pcap_files.get(self.process_id)
            
            if pcap_file and os.path.exists(pcap_file):
                # 尝试用Wireshark打开，并应用过滤条件
                self.open_pcap_with_filter(pcap_file, connection_key)
            else:
                QMessageBox.information(self, "信息", "PCAP文件不存在或尚未生成")
                
        except Exception as e:
            QMessageBox.warning(self, "警告", f"查看数据包失败: {str(e)}")
    
    def open_pcap_with_filter(self, pcap_file: str, connection_key: str):
        """用过滤条件打开PCAP文件"""
        try:
            # 获取连接信息
            conn = self.current_connections.get(connection_key)
            if conn:
                five_tuple = conn.five_tuple
                
                # 构建精确的Wireshark过滤条件
                src_ip = five_tuple.src_ip
                src_port = five_tuple.src_port
                dst_ip = five_tuple.dst_ip
                dst_port = five_tuple.dst_port
                protocol = five_tuple.protocol.lower()
                
                print(f"生成过滤器 - 源: {src_ip}:{src_port}, 目标: {dst_ip}:{dst_port}, 协议: {protocol}")
                
                # 构建双向过滤条件 (使用简化的语法)
                if protocol in ['tcp', 'udp']:
                    # 对于TCP/UDP，使用端口和IP的组合过滤
                    filter_str = (
                        f"(ip.addr == {src_ip} and ip.addr == {dst_ip}) and "
                        f"({protocol}.port == {src_port} and {protocol}.port == {dst_port})"
                    )
                elif protocol == 'icmp':
                    # 对于ICMP，只使用IP地址过滤
                    filter_str = f"icmp and (ip.addr == {src_ip} and ip.addr == {dst_ip})"
                else:
                    # 对于其他协议，使用IP地址匹配
                    filter_str = f"ip.addr == {src_ip} and ip.addr == {dst_ip}"
                
                print(f"Wireshark过滤器: {filter_str}")
                
                # 启动Wireshark
                self.launch_wireshark(pcap_file, filter_str)
                return
            
            # 如果无法获取连接信息，尝试解析连接键
            print(f"无法获取连接信息，尝试解析连接键: {connection_key}")
            self._parse_connection_key_and_filter(pcap_file, connection_key)
            
        except Exception as e:
            print(f"打开PCAP文件失败: {e}")
            self.launch_wireshark(pcap_file)
    
    def _parse_connection_key_and_filter(self, pcap_file: str, connection_key: str):
        """解析连接键并生成过滤器（备用方法）"""
        try:
            # 连接键格式: src_ip:src_port-dst_ip:dst_port-protocol
            parts = connection_key.split('-')
            if len(parts) >= 3:
                src_part = parts[0].split(':')
                dst_part = parts[1].split(':')
                protocol = parts[2].lower()
                
                if len(src_part) == 2 and len(dst_part) == 2:
                    src_ip, src_port = src_part
                    dst_ip, dst_port = dst_part
                    
                    print(f"解析连接键 - 源: {src_ip}:{src_port}, 目标: {dst_ip}:{dst_port}, 协议: {protocol}")
                    
                    # 构建简化的过滤条件
                    if protocol in ['tcp', 'udp'] and src_port != '0' and dst_port != '0':
                        filter_str = (
                            f"(ip.addr == {src_ip} and ip.addr == {dst_ip}) and "
                            f"({protocol}.port == {src_port} and {protocol}.port == {dst_port})"
                        )
                    elif protocol == 'icmp':
                        filter_str = f"icmp and (ip.addr == {src_ip} and ip.addr == {dst_ip})"
                    else:
                        filter_str = f"ip.addr == {src_ip} and ip.addr == {dst_ip}"
                    
                    print(f"备用过滤器: {filter_str}")
                    self.launch_wireshark(pcap_file, filter_str)
                    return
            
            # 解析失败，直接打开文件
            self.launch_wireshark(pcap_file)
            
        except Exception as e:
            print(f"解析连接键失败: {e}")
            self.launch_wireshark(pcap_file)
    
    def launch_wireshark(self, pcap_file: str, display_filter: str = None):
        """启动Wireshark"""
        try:
            # 验证PCAP文件是否存在
            if not os.path.exists(pcap_file):
                QMessageBox.warning(self, "错误", f"PCAP文件不存在: {pcap_file}")
                return
            
            print(f"启动Wireshark - 文件: {pcap_file}")
            if display_filter:
                print(f"使用过滤器: {display_filter}")
            
            # 查找Wireshark
            wireshark_paths = [
                "C:\\Program Files\\Wireshark\\Wireshark.exe",
                "C:\\Program Files (x86)\\Wireshark\\Wireshark.exe",
                "wireshark"  # 系统PATH中
            ]
            
            wireshark_exe = None
            for path in wireshark_paths:
                if path == "wireshark":
                    # 检查PATH中是否有wireshark
                    try:
                        subprocess.run(["where", "wireshark"], 
                                     capture_output=True, check=True, shell=True)
                        wireshark_exe = path
                        break
                    except:
                        continue
                elif os.path.exists(path):
                    wireshark_exe = path
                    break
            
            if wireshark_exe:
                try:
                    cmd = [wireshark_exe, pcap_file]
                    if display_filter:
                        # 验证过滤器不为空且不包含明显错误
                        if display_filter.strip() and not any(x in display_filter for x in ['==None', 'None']):
                            cmd.extend(["-Y", display_filter])
                        else:
                            print("过滤器无效，将不使用过滤器打开")
                    
                    print(f"执行命令: {' '.join(cmd)}")
                    
                    # 启动Wireshark进程
                    process = subprocess.Popen(cmd, shell=False, 
                                             stdout=subprocess.PIPE, 
                                             stderr=subprocess.PIPE)
                    
                    # 检查进程是否成功启动
                    try:
                        # 等待一小段时间看是否立即退出（表示启动失败）
                        exit_code = process.poll()
                        if exit_code is not None and exit_code != 0:
                            stdout, stderr = process.communicate()
                            error_msg = stderr.decode('utf-8', errors='ignore') if stderr else "未知错误"
                            QMessageBox.warning(
                                self, 
                                "Wireshark启动失败", 
                                f"Wireshark启动失败 (退出码: {exit_code})\n\n"
                                f"可能的原因:\n"
                                f"• 过滤器语法错误\n"
                                f"• PCAP文件损坏\n"
                                f"• Wireshark版本不兼容\n\n"
                                f"错误信息: {error_msg[:200]}"
                            )
                            return
                        
                        QMessageBox.information(self, "成功", "Wireshark已启动")
                        
                    except Exception as e:
                        print(f"检查Wireshark启动状态时出错: {e}")
                        QMessageBox.information(self, "信息", "Wireshark正在启动...")
                        
                except subprocess.SubprocessError as e:
                    QMessageBox.warning(self, "启动失败", f"无法启动Wireshark: {str(e)}")
                except Exception as e:
                    QMessageBox.warning(self, "错误", f"启动Wireshark时发生错误: {str(e)}")
            else:
                # 没找到Wireshark，尝试用系统默认程序打开
                reply = QMessageBox.question(
                    self, 
                    "Wireshark未找到", 
                    "未找到Wireshark程序。\n\n"
                    "是否使用系统默认程序打开PCAP文件？",
                    QMessageBox.Yes | QMessageBox.No,
                    QMessageBox.Yes
                )
                
                if reply == QMessageBox.Yes:
                    if platform.system() == "Windows":
                        os.startfile(pcap_file)
                    else:
                        subprocess.call(["xdg-open", pcap_file])
                    
        except Exception as e:
            QMessageBox.critical(self, "错误", f"打开文件时发生错误: {str(e)}")
            if self.logger:
                self.logger.error(f"launch_wireshark错误: {e}", exc_info=True)
            else:
                print(f"launch_wireshark错误: {e}")
    
    def stop_capture(self):
        """停止抓包"""
        try:
            # 获取当前进程的抓包器并完全停止
            if hasattr(self.capture_engine, 'process_captures'):
                if self.capture_engine and self.process_id in self.capture_engine.process_captures:
                    capture = self.capture_engine.process_captures[self.process_id]
                    capture.stop_capture()  # 完全停止捕获
            
            self.capture_stopped = True
            
            # 禁用停止按钮，不允许再次操作（如果按钮存在）
            if hasattr(self, 'stop_btn') and self.stop_btn:
                self.stop_btn.setText("已停止")
                self.stop_btn.setStyleSheet("background-color: gray; color: white; font-weight: bold;")
                self.stop_btn.setEnabled(False)
            
            # 更新状态显示（如果状态标签存在）
            if hasattr(self, 'status_label') and self.status_label:
                current_status = self.status_label.text()
                if "已停止" not in current_status:
                    self.status_label.setText(current_status + " | 已停止")
            
            if self.logger:
                self.logger.info(f"进程 {self.process_id} 抓包已完全停止")
            else:
                print(f"进程 {self.process_id} 抓包已完全停止")
            
        except Exception as e:
            if self.logger:
                self.logger.error(f"停止抓包失败: {e}", exc_info=True)
            else:
                print(f"停止抓包失败: {e}")
    
    def manual_refresh(self):
        """手动刷新"""
        if hasattr(self, 'packet_parser') and self.packet_parser:
            connections = self.packet_parser.get_connections()
            self.update_connections_table(connections)
            
    def clear_connections(self):
        """清空连接"""
        reply = QMessageBox.question(self, "确认", "确定要清空所有连接记录吗？", 
                                   QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        
        if reply == QMessageBox.Yes:
            # 清空解析器中的连接（如果存在）
            if hasattr(self, 'packet_parser') and self.packet_parser:
                self.packet_parser.connections.clear()
            
            # 清空表格（如果存在）
            if hasattr(self, 'connections_table') and self.connections_table:
                self.connections_table.setRowCount(0)
            
            # 清空文本显示（如果存在）
            if hasattr(self, 'details_text') and self.details_text:
                self.details_text.clear()
            if hasattr(self, 'stats_text') and self.stats_text:
                self.stats_text.clear()
            
            # 更新状态（如果存在）
            if hasattr(self, 'status_label') and self.status_label:
                self.status_label.setText("已清空连接记录")
    
    def save_pcap_file(self):
        """保存PCAP文件"""
        try:
            # 获取当前PCAP文件
            pcap_files = self.capture_engine.get_pcap_files()
            current_pcap = pcap_files.get(self.process_id)
            
            if not current_pcap or not os.path.exists(current_pcap):
                QMessageBox.warning(self, "警告", "当前没有可用的PCAP文件")
                return
            
            # 选择保存位置
            filename, _ = QFileDialog.getSaveFileName(
                self, "保存PCAP文件", 
                f"{self.process_name}_{self.process_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap",
                "PCAP Files (*.pcap);;All Files (*)"
            )
            
            if filename:
                # 复制文件
                import shutil
                shutil.copy2(current_pcap, filename)
                QMessageBox.information(self, "成功", f"PCAP文件已保存到:\n{filename}")
            
        except Exception as e:
            QMessageBox.critical(self, "错误", f"保存PCAP文件失败: {str(e)}")
    
    def open_with_wireshark(self):
        """打开当前PCAP文件"""
        try:
            pcap_files = self.capture_engine.get_pcap_files()
            pcap_file = pcap_files.get(self.process_id)
            
            if pcap_file and os.path.exists(pcap_file):
                self.launch_wireshark(pcap_file)
            else:
                QMessageBox.information(self, "信息", "PCAP文件不存在或尚未生成")
                
        except Exception as e:
            QMessageBox.warning(self, "警告", f"打开Wireshark失败: {str(e)}")
    
    def toggle_auto_refresh(self, state: int):
        """切换自动刷新"""
        self.auto_refresh = state == Qt.Checked
        if not self.auto_refresh and self.update_thread.isRunning():
            self.update_thread.stop()
        elif self.auto_refresh and not self.update_thread.isRunning():
            self.update_thread = ConnectionUpdateThread(self.packet_parser)
            self.update_thread.connections_updated.connect(self.update_connections_table)
            self.update_thread.start()
    
    def _parse_hex_pattern(self, pattern: str) -> bytes:
        """解析16进制模式为字节数据"""
        try:
            # 移除空格并转换为大写
            hex_str = pattern.replace(' ', '').replace('\t', '').upper()
            
            # 检查是否为有效的16进制字符
            if not all(c in '0123456789ABCDEF' for c in hex_str):
                return None
                
            # 长度必须是偶数
            if len(hex_str) % 2 != 0:
                return None
                
            # 转换为字节
            byte_data = bytes.fromhex(hex_str)
            return byte_data
            
        except Exception as e:
            print(f"解析16进制失败: {e}")
            return None
    
    def search_packets(self):
        """搜索匹配的数据包"""
        try:
            # 获取搜索条件
            search_protocol = self.search_protocol.text().strip().upper()
            payload_text = self.search_payload.toPlainText().strip()
            length_min_text = self.search_length_min.text().strip()
            length_max_text = self.search_length_max.text().strip()
            
            # 解析长度范围
            length_min = None
            length_max = None
            if length_min_text:
                try:
                    length_min = int(length_min_text)
                except ValueError:
                    QMessageBox.warning(self, "错误", "最小长度必须是数字")
                    return
            
            if length_max_text:
                try:
                    length_max = int(length_max_text)
                except ValueError:
                    QMessageBox.warning(self, "错误", "最大长度必须是数字")
                    return
            
            # 检查是否有搜索条件
            if not search_protocol and not payload_text and length_min is None and length_max is None:
                QMessageBox.information(self, "提示", "请至少输入一个搜索条件")
                return
            
            # 解析payload搜索条件（每行一个）
            payload_patterns = []
            if payload_text:
                lines = [line.strip() for line in payload_text.split('\n') if line.strip()]
                
                # 如果是16进制搜索，验证格式
                if self.search_hex.isChecked():
                    valid_patterns = []
                    invalid_patterns = []
                    for line in lines:
                        if self._parse_hex_pattern(line) is not None:
                            valid_patterns.append(line)
                        else:
                            invalid_patterns.append(line)
                    
                    if invalid_patterns:
                        QMessageBox.warning(
                            self, 
                            "16进制格式错误", 
                            f"以下行的16进制格式不正确:\n{chr(10).join(invalid_patterns)}\n\n"
                            "正确格式示例:\n"
                            "48 54 54 50 (HTTP)\n"
                            "ff fe fd fc\n"
                            "4142434445"
                        )
                        return
                    
                    payload_patterns = valid_patterns
                else:
                    payload_patterns = lines
            
            # 注意：不再自动清除之前的高亮，支持累积搜索结果
            
            # 搜索匹配的连接
            matched_connections = []
            total_checked = 0
            
            for connection_key, connection in self.current_connections.items():
                matched = self._check_connection_match(
                    connection, search_protocol, payload_patterns, 
                    length_min, length_max
                )
                
                if matched:
                    matched_connections.append(connection_key)
                    self.highlighted_connections.add(connection_key)
                
                total_checked += 1
            
            # 更新表格显示高亮
            self._update_table_highlights()
            
            # 显示搜索结果（包括累积结果）
            total_highlighted = len(self.highlighted_connections)
            new_matches = len(matched_connections)
            result_text = f"本次搜索: 在 {total_checked} 个连接中找到 {new_matches} 个新匹配项\n"
            result_text += f"累积高亮: 共 {total_highlighted} 个连接被标记"
            self.search_results.setText(result_text)
            self.search_results.setStyleSheet("color: #2E86AB; font-weight: bold; font-size: 10px;")
            
            if self.logger:
                self.logger.info(f"数据包搜索完成: {len(matched_connections)} 个匹配项")
            else:
                print(f"数据包搜索完成: {len(matched_connections)} 个匹配项")
            
        except Exception as e:
            QMessageBox.critical(self, "搜索错误", f"搜索过程中发生错误: {str(e)}")
            if self.logger:
                self.logger.error(f"搜索错误: {e}", exc_info=True)
            else:
                print(f"搜索错误: {e}")
    
    def _check_connection_match(self, connection, search_protocol, payload_patterns, length_min, length_max):
        """检查连接是否匹配搜索条件"""
        try:
            # 检查协议
            if search_protocol and connection.five_tuple.protocol.upper() != search_protocol:
                return False
            
            # 如果没有数据包，无法检查payload和长度
            if not hasattr(connection, 'packets') or not connection.packets:
                return False
            
            # 获取前N个有payload的数据包（使用配置限制）
            config = getattr(self, 'config', CaptureWindowConfig())
            packets_with_payload = []
            for packet in connection.packets:
                if packet.get('payload_preview'):
                    packets_with_payload.append(packet)
                    if len(packets_with_payload) >= config.search_packet_limit:
                        break
            
            if not packets_with_payload:
                return False
            
            # 检查每个数据包
            for packet in packets_with_payload:
                packet_matched = True
                
                # 检查长度条件
                packet_size = packet.get('size', 0)
                if length_min is not None and packet_size < length_min:
                    packet_matched = False
                if length_max is not None and packet_size > length_max:
                    packet_matched = False
                
                # 检查payload条件
                if payload_patterns and packet_matched:
                    payload_data = packet.get('payload_preview', b'')
                    
                    # 检查是否所有pattern都匹配
                    pattern_matched = True
                    for pattern in payload_patterns:
                        if self.search_hex.isChecked():
                            # 16进制搜索模式
                            hex_pattern = self._parse_hex_pattern(pattern)
                            if hex_pattern is None:
                                # 16进制格式错误，跳过该模式
                                if self.logger:
                                    self.logger.warning(f"16进制格式错误: {pattern}")
                                else:
                                    print(f"16进制格式错误: {pattern}")
                                continue
                            
                            # 在payload字节数据中搜索
                            if isinstance(payload_data, bytes):
                                if hex_pattern not in payload_data:
                                    pattern_matched = False
                                    break
                            else:
                                pattern_matched = False
                                break
                        else:
                            # 文本搜索模式
                            if isinstance(payload_data, bytes):
                                try:
                                    payload_str = payload_data.decode('utf-8', errors='ignore')
                                except:
                                    payload_str = str(payload_data)
                            else:
                                payload_str = str(payload_data)
                            
                            # 根据选项调整搜索
                            search_pattern = pattern
                            if not self.search_case_sensitive.isChecked():
                                payload_str = payload_str.lower()
                                search_pattern = pattern.lower()
                            
                            if self.search_regex.isChecked():
                                import re
                                try:
                                    if not re.search(search_pattern, payload_str):
                                        pattern_matched = False
                                        break
                                except re.error:
                                    # 正则表达式错误，按普通字符串搜索
                                    if search_pattern not in payload_str:
                                        pattern_matched = False
                                        break
                            else:
                                if search_pattern not in payload_str:
                                    pattern_matched = False
                                    break
                    
                    if not pattern_matched:
                        packet_matched = False
                
                # 如果当前数据包匹配所有条件，则连接匹配
                if packet_matched:
                    return True
            
            return False
            
        except Exception as e:
            print(f"检查连接匹配时出错: {e}")
            return False
    
    def _update_table_highlights(self):
        """更新表格中的高亮显示"""
        try:
            for row in range(self.connections_table.rowCount()):
                key_item = self.connections_table.item(row, 0)
                if key_item and hasattr(key_item, 'connection_key'):
                    connection_key = key_item.connection_key
                    
                    if connection_key in self.highlighted_connections:
                        # 设置为红色高亮
                        highlight_color = QColor(255, 200, 200)  # 浅红色
                        for col in range(self.connections_table.columnCount()):
                            item = self.connections_table.item(row, col)
                            if item:
                                item.setBackground(highlight_color)
                    else:
                        # 恢复原来的颜色
                        conn = self.current_connections.get(connection_key)
                        if conn:
                            info = conn.get_display_info()
                            if info['protocol'] == 'TCP':
                                color = QColor(200, 255, 200)  # 浅绿色
                            elif info['protocol'] == 'UDP':
                                color = QColor(200, 200, 255)  # 浅蓝色
                            else:
                                color = QColor(255, 255, 200)  # 浅黄色
                            
                            for col in range(self.connections_table.columnCount()):
                                item = self.connections_table.item(row, col)
                                if item:
                                    item.setBackground(color)
                
        except Exception as e:
            print(f"更新表格高亮失败: {e}")
    
    def debug_connection_info(self):
        """调试验证连接信息"""
        try:
            if not self.selected_connection:
                QMessageBox.information(self, "调试", "请先选择一个连接")
                return
            
            conn = self.current_connections.get(self.selected_connection)
            if not conn:
                QMessageBox.warning(self, "调试", "无法获取连接信息")
                return
            
            # 获取连接的详细信息
            info = conn.get_display_info()
            five_tuple = conn.five_tuple
            
            debug_text = "=== 连接调试信息 ===\n\n"
            debug_text += f"连接键: {self.selected_connection}\n"
            debug_text += f"五元组对象:\n"
            debug_text += f"  源IP: {five_tuple.src_ip}\n"
            debug_text += f"  源端口: {five_tuple.src_port}\n"
            debug_text += f"  目标IP: {five_tuple.dst_ip}\n"
            debug_text += f"  目标端口: {five_tuple.dst_port}\n"
            debug_text += f"  协议: {five_tuple.protocol}\n"
            debug_text += f"  生成的Key: {five_tuple.key}\n\n"
            
            debug_text += f"显示信息对比:\n"
            debug_text += f"  显示源IP: {info['src_ip']}\n"
            debug_text += f"  显示源端口: {info['src_port']}\n"
            debug_text += f"  显示目标IP: {info['dst_ip']}\n"
            debug_text += f"  显示目标端口: {info['dst_port']}\n"
            debug_text += f"  显示协议: {info['protocol']}\n\n"
            
            # 检查数据包信息
            if hasattr(conn, 'packets') and conn.packets:
                debug_text += f"数据包样例 (前3个):\n"
                for i, packet in enumerate(conn.packets[:3]):
                    debug_text += f"  包{i+1}: 大小={packet.get('size', 0)}, "
                    debug_text += f"协议={packet.get('protocol', 'Unknown')}, "
                    debug_text += f"时间戳={packet.get('timestamp', 0)}\n"
                    if 'five_tuple' in packet:
                        pkt_tuple = packet['five_tuple']
                        debug_text += f"       五元组: {pkt_tuple.key}\n"
            
            # 生成Wireshark过滤器
            debug_text += f"\n=== Wireshark过滤器 ===\n"
            
            protocol = five_tuple.protocol.lower()
            if protocol in ['tcp', 'udp']:
                filter_str = (
                    f"(ip.addr == {five_tuple.src_ip} and ip.addr == {five_tuple.dst_ip}) and "
                    f"({protocol}.port == {five_tuple.src_port} and {protocol}.port == {five_tuple.dst_port})"
                )
            elif protocol == 'icmp':
                filter_str = f"icmp and (ip.addr == {five_tuple.src_ip} and ip.addr == {five_tuple.dst_ip})"
            else:
                filter_str = f"ip.addr == {five_tuple.src_ip} and ip.addr == {five_tuple.dst_ip}"
                
            debug_text += f"{filter_str}\n\n"
            
            # 检查一致性
            debug_text += f"=== 一致性检查 ===\n"
            consistency = []
            if five_tuple.src_ip == info['src_ip']:
                consistency.append("✓ 源IP一致")
            else:
                consistency.append(f"✗ 源IP不一致: {five_tuple.src_ip} != {info['src_ip']}")
                
            if five_tuple.src_port == info['src_port']:
                consistency.append("✓ 源端口一致")
            else:
                consistency.append(f"✗ 源端口不一致: {five_tuple.src_port} != {info['src_port']}")
                
            if five_tuple.dst_ip == info['dst_ip']:
                consistency.append("✓ 目标IP一致")
            else:
                consistency.append(f"✗ 目标IP不一致: {five_tuple.dst_ip} != {info['dst_ip']}")
                
            if five_tuple.dst_port == info['dst_port']:
                consistency.append("✓ 目标端口一致")
            else:
                consistency.append(f"✗ 目标端口不一致: {five_tuple.dst_port} != {info['dst_port']}")
                
            if five_tuple.protocol == info['protocol']:
                consistency.append("✓ 协议一致")
            else:
                consistency.append(f"✗ 协议不一致: {five_tuple.protocol} != {info['protocol']}")
            
            debug_text += "\n".join(consistency)
            
            # 显示调试信息
            from PyQt5.QtWidgets import QDialog, QVBoxLayout, QTextEdit, QPushButton
            dialog = QDialog(self)
            dialog.setWindowTitle("连接调试信息")
            dialog.setGeometry(300, 300, 600, 500)
            
            layout = QVBoxLayout(dialog)
            text_edit = QTextEdit()
            text_edit.setPlainText(debug_text)
            text_edit.setReadOnly(True)
            text_edit.setFont(QFont("Courier New", 9))
            layout.addWidget(text_edit)
            
            close_btn = QPushButton("关闭")
            close_btn.clicked.connect(dialog.close)
            layout.addWidget(close_btn)
            
            dialog.exec_()
            
        except Exception as e:
            QMessageBox.critical(self, "调试错误", f"调试过程中发生错误: {str(e)}")
            if self.logger:
                self.logger.error(f"调试错误: {e}", exc_info=True)
            else:
                print(f"调试错误: {e}")
    
    def test_wireshark_filter(self):
        """测试Wireshark过滤器语法"""
        try:
            if not self.selected_connection:
                QMessageBox.information(self, "测试", "请先选择一个连接")
                return
            
            conn = self.current_connections.get(self.selected_connection)
            if not conn:
                QMessageBox.warning(self, "测试", "无法获取连接信息")
                return
            
            five_tuple = conn.five_tuple
            protocol = five_tuple.protocol.lower()
            
            # 生成过滤器
            if protocol in ['tcp', 'udp']:
                filter_str = (
                    f"(ip.addr == {five_tuple.src_ip} and ip.addr == {five_tuple.dst_ip}) and "
                    f"({protocol}.port == {five_tuple.src_port} and {protocol}.port == {five_tuple.dst_port})"
                )
            elif protocol == 'icmp':
                filter_str = f"icmp and (ip.addr == {five_tuple.src_ip} and ip.addr == {five_tuple.dst_ip})"
            else:
                filter_str = f"ip.addr == {five_tuple.src_ip} and ip.addr == {five_tuple.dst_ip}"
            
            # 显示过滤器信息
            from PyQt5.QtWidgets import QDialog, QVBoxLayout, QTextEdit, QPushButton, QHBoxLayout
            dialog = QDialog(self)
            dialog.setWindowTitle("Wireshark过滤器测试")
            dialog.setGeometry(350, 350, 500, 300)
            
            layout = QVBoxLayout(dialog)
            
            # 过滤器信息
            info_text = f"连接信息:\n"
            info_text += f"源地址: {five_tuple.src_ip}:{five_tuple.src_port}\n"
            info_text += f"目标地址: {five_tuple.dst_ip}:{five_tuple.dst_port}\n"
            info_text += f"协议: {five_tuple.protocol}\n\n"
            info_text += f"生成的Wireshark过滤器:\n"
            info_text += f"{filter_str}\n\n"
            info_text += f"过滤器说明:\n"
            if protocol in ['tcp', 'udp']:
                info_text += f"• 匹配两个IP地址之间的通信\n"
                info_text += f"• 同时匹配指定的{protocol.upper()}端口\n"
                info_text += f"• 使用双向过滤（ip.addr和{protocol}.port）"
            elif protocol == 'icmp':
                info_text += f"• 匹配ICMP协议数据包\n"
                info_text += f"• 在指定的两个IP地址之间"
            else:
                info_text += f"• 匹配两个IP地址之间的所有通信"
            
            text_edit = QTextEdit()
            text_edit.setPlainText(info_text)
            text_edit.setReadOnly(True)
            text_edit.setMaximumHeight(200)
            layout.addWidget(text_edit)
            
            # 按钮
            button_layout = QHBoxLayout()
            
            copy_btn = QPushButton("复制过滤器")
            copy_btn.clicked.connect(lambda: self.copy_to_clipboard(filter_str))
            button_layout.addWidget(copy_btn)
            
            test_wireshark_btn = QPushButton("用此过滤器打开Wireshark")
            test_wireshark_btn.clicked.connect(
                lambda: self.test_launch_wireshark_with_filter(dialog, filter_str)
            )
            button_layout.addWidget(test_wireshark_btn)
            
            close_btn = QPushButton("关闭")
            close_btn.clicked.connect(dialog.close)
            button_layout.addWidget(close_btn)
            
            layout.addLayout(button_layout)
            
            dialog.exec_()
                
        except Exception as e:
            QMessageBox.critical(self, "测试错误", f"测试过滤器时发生错误: {str(e)}")
            if self.logger:
                self.logger.error(f"测试过滤器错误: {e}", exc_info=True)
            else:
                print(f"测试过滤器错误: {e}")
    
    def copy_to_clipboard(self, text: str):
        """复制文本到剪贴板"""
        try:
            from PyQt5.QtWidgets import QApplication
            clipboard = QApplication.clipboard()
            clipboard.setText(text)
            QMessageBox.information(self, "成功", "过滤器已复制到剪贴板")
        except Exception as e:
            print(f"复制到剪贴板失败: {e}")
    
    def test_launch_wireshark_with_filter(self, dialog, filter_str: str):
        """测试启动Wireshark"""
        try:
            # 获取PCAP文件
            pcap_files = self.capture_engine.get_pcap_files()
            pcap_file = pcap_files.get(self.process_id)
            
            if pcap_file and os.path.exists(pcap_file):
                dialog.close()
                print(f"测试启动Wireshark - 过滤器: {filter_str}")
                self.launch_wireshark(pcap_file, filter_str)
            else:
                QMessageBox.warning(self, "错误", "PCAP文件不存在或尚未生成")
                
        except Exception as e:
            QMessageBox.warning(self, "错误", f"测试启动失败: {str(e)}")
    
    def clear_search_highlights(self):
        """清除搜索高亮"""
        try:
            self.highlighted_connections.clear()
            self._update_table_highlights()
            self.search_results.setText("搜索结果将在连接表格中高亮显示\n搜索范围: 每连接前15个包，每包前200字节")
            self.search_results.setStyleSheet("color: #666; font-size: 10px;")
            if self.logger:
                self.logger.info("已清除搜索高亮")
            else:
                print("已清除搜索高亮")
            
        except Exception as e:
            if self.logger:
                self.logger.error(f"清除搜索高亮失败: {e}", exc_info=True)
            else:
                print(f"清除搜索高亮失败: {e}")
    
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
    
    def show_process_filter_status(self):
        """显示进程过滤状态"""
        try:
            # 更新进程连接信息
            self.packet_parser._update_process_connections()
            
            # 获取进程连接信息
            process_connections = self.packet_parser.process_connections
            all_connections = self.packet_parser.connections
            
            status_text = f"进程过滤状态报告\n"
            status_text += f"目标进程: {self.process_name} (PID: {self.process_id})\n\n"
            status_text += f"进程预期连接数: {len(process_connections)}\n"
            status_text += f"当前解析的连接数: {len(all_connections)}\n"
            status_text += f"有效显示的连接数: {len(self.packet_parser.get_connections())}\n\n"
            
            if process_connections:
                status_text += f"进程连接列表:\n"
                for i, conn in enumerate(list(process_connections)[:5]):  # 只显示前5个
                    status_text += f"  {i+1}. {conn}\n"
                if len(process_connections) > 5:
                    status_text += f"  ... 还有 {len(process_connections) - 5} 个连接\n"
            else:
                status_text += f"警告: 未找到进程连接信息！\n"
                status_text += f"这可能是因为:\n"
                status_text += f"- 进程暂时没有网络连接\n"
                status_text += f"- 进程监控器未正确初始化\n"
                status_text += f"- 权限不足无法获取进程信息\n"
            
            # 显示调试对话框
            from PyQt5.QtWidgets import QDialog, QVBoxLayout, QTextEdit, QPushButton
            dialog = QDialog(self)
            dialog.setWindowTitle("进程过滤状态")
            dialog.setGeometry(300, 300, 600, 400)
            
            layout = QVBoxLayout(dialog)
            
            text_edit = QTextEdit()
            text_edit.setPlainText(status_text)
            text_edit.setReadOnly(True)
            layout.addWidget(text_edit)
            
            close_btn = QPushButton("关闭")
            close_btn.clicked.connect(dialog.close)
            layout.addWidget(close_btn)
            
            dialog.exec_()
            
        except Exception as e:
            print(f"显示进程过滤状态失败: {e}")
            QMessageBox.critical(self, "错误", f"显示进程过滤状态失败: {e}")
    
    def show_process_matching_debug(self):
        """显示进程匹配调试信息"""
        try:
            # 获取抓包引擎中的进程调试信息
            debug_info = self.capture_engine.get_process_debug_info(self.process_id)
            
            status_text = f"进程匹配调试报告\n"
            status_text += f"目标进程: {self.process_name} (PID: {self.process_id})\n\n"
            
            if debug_info:
                status_text += f"抓包状态: {'运行中' if debug_info.get('is_capturing', False) else '已停止'}\n"
                status_text += f"PCAP文件: {debug_info.get('pcap_filename', 'N/A')}\n"
                status_text += f"进程端口数: {debug_info.get('port_count', 0)}\n"
                status_text += f"进程连接数: {debug_info.get('connection_count', 0)}\n"
                status_text += f"已捕获包数: {debug_info.get('packet_count', 0)}\n"
                status_text += f"总字节数: {debug_info.get('total_bytes', 0)}\n\n"
                
                # 显示调试统计
                debug_stats = debug_info.get('debug_stats', {})
                if debug_stats:
                    status_text += f"=== 抓包统计 ===\n"
                    status_text += f"总捕获: {debug_stats.get('total_captured', 0)} 包\n"
                    status_text += f"通过目标验证: {debug_stats.get('passed_target_check', 0)} 包\n"
                    status_text += f"通过长度验证: {debug_stats.get('passed_length_check', 0)} 包\n"
                    status_text += f"写入PCAP: {debug_stats.get('written_to_pcap', 0)} 包\n"
                    status_text += f"精确匹配: {debug_stats.get('exact_matches', 0)} 包\n"
                    status_text += f"端口匹配: {debug_stats.get('port_matches', 0)} 包\n"
                    status_text += f"被拒绝: {debug_stats.get('rejected_packets', 0)} 包\n\n"
                    
                    # 计算过滤效率
                    total = debug_stats.get('total_captured', 0)
                    written = debug_stats.get('written_to_pcap', 0)
                    if total > 0:
                        efficiency = (written / total) * 100
                        status_text += f"过滤效率: {efficiency:.1f}% (写入/总捕获)\n\n"
                
                # 显示端口列表
                ports = debug_info.get('process_ports', [])
                if ports:
                    status_text += f"进程端口列表:\n"
                    for i, port in enumerate(ports[:10]):  # 只显示前10个
                        status_text += f"  {i+1}. {port}\n"
                    if len(ports) > 10:
                        status_text += f"  ... 还有 {len(ports) - 10} 个端口\n"
                else:
                    status_text += f"警告: 未找到进程端口信息！\n"
                
                status_text += f"\n"
                
                # 显示连接列表
                connections = debug_info.get('process_connections', [])
                if connections:
                    status_text += f"进程连接列表:\n"
                    for i, conn in enumerate(connections[:5]):  # 只显示前5个
                        status_text += f"  {i+1}. {conn}\n"
                    if len(connections) > 5:
                        status_text += f"  ... 还有 {len(connections) - 5} 个连接\n"
                else:
                    status_text += f"警告: 未找到进程连接信息！\n"
            else:
                status_text += f"错误: 无法获取进程调试信息\n"
                status_text += f"可能的原因:\n"
                status_text += f"- 进程尚未开始抓包\n"
                status_text += f"- 抓包引擎未正确初始化\n"
                status_text += f"- 权限不足\n"
            
            # 显示调试对话框
            from PyQt5.QtWidgets import QDialog, QVBoxLayout, QTextEdit, QPushButton, QHBoxLayout
            dialog = QDialog(self)
            dialog.setWindowTitle("进程匹配调试")
            dialog.setGeometry(250, 250, 700, 500)
            
            layout = QVBoxLayout(dialog)
            
            text_edit = QTextEdit()
            text_edit.setPlainText(status_text)
            text_edit.setReadOnly(True)
            layout.addWidget(text_edit)
            
            # 按钮区域
            button_layout = QHBoxLayout()
            
            # 启用调试模式按钮
            enable_debug_btn = QPushButton("启用调试模式")
            enable_debug_btn.clicked.connect(
                lambda: self.capture_engine.enable_debug_for_process(self.process_id)
            )
            button_layout.addWidget(enable_debug_btn)
            
            # 禁用调试模式按钮
            disable_debug_btn = QPushButton("禁用调试模式")
            disable_debug_btn.clicked.connect(
                lambda: self.capture_engine.disable_debug_for_process(self.process_id)
            )
            button_layout.addWidget(disable_debug_btn)
            
            # 刷新按钮
            refresh_btn = QPushButton("刷新")
            refresh_btn.clicked.connect(lambda: dialog.close() or self.show_process_matching_debug())
            button_layout.addWidget(refresh_btn)
            
            # 验证PCAP按钮
            verify_pcap_btn = QPushButton("验证PCAP")
            verify_pcap_btn.clicked.connect(lambda: self.verify_pcap_file())
            button_layout.addWidget(verify_pcap_btn)
            
            # 关闭按钮
            close_btn = QPushButton("关闭")
            close_btn.clicked.connect(dialog.close)
            button_layout.addWidget(close_btn)
            
            layout.addLayout(button_layout)
            
            dialog.exec_()
            
        except Exception as e:
            print(f"显示进程匹配调试失败: {e}")
            QMessageBox.critical(self, "错误", f"显示进程匹配调试失败: {e}")
    
    def verify_pcap_file(self):
        """验证PCAP文件内容是否正确"""
        try:
            # 获取PCAP文件路径
            pcap_files = self.capture_engine.get_pcap_files()
            pcap_file = pcap_files.get(self.process_id)
            
            if not pcap_file or not os.path.exists(pcap_file):
                QMessageBox.warning(self, "警告", "PCAP文件不存在或路径无效")
                return
            
            # 导入scapy来解析PCAP文件
            try:
                from scapy.all import rdpcap
            except ImportError:
                QMessageBox.critical(self, "错误", "无法导入scapy，无法验证PCAP文件")
                return
            
            # 读取PCAP文件
            try:
                packets = rdpcap(pcap_file)
            except Exception as e:
                QMessageBox.critical(self, "错误", f"读取PCAP文件失败: {e}")
                return
            
            # 获取进程信息用于验证
            debug_info = self.capture_engine.get_process_debug_info(self.process_id)
            process_ports = set(debug_info.get('process_ports', []))
            process_connections = set(debug_info.get('process_connections', []))
            
            # 分析PCAP内容
            total_packets = len(packets)
            related_packets = 0
            unrelated_packets = 0
            port_matched = 0
            connection_matched = 0
            
            unrelated_examples = []
            
            for packet in packets:
                try:
                    if packet.haslayer('IP'):
                        src_port = dst_port = 0
                        protocol = "OTHER"
                        
                        if packet.haslayer('TCP'):
                            src_port = packet['TCP'].sport
                            dst_port = packet['TCP'].dport
                            protocol = "TCP"
                        elif packet.haslayer('UDP'):
                            src_port = packet['UDP'].sport
                            dst_port = packet['UDP'].dport
                            protocol = "UDP"
                        
                        # 检查端口匹配
                        port_match = (src_port in process_ports or dst_port in process_ports)
                        
                        # 检查连接匹配
                        src_ip = packet['IP'].src
                        dst_ip = packet['IP'].dst
                        
                        # 创建连接键
                        if (src_ip, src_port) <= (dst_ip, dst_port):
                            conn_key = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
                        else:
                            conn_key = f"{dst_ip}:{dst_port}-{src_ip}:{src_port}-{protocol}"
                        
                        connection_match = conn_key in process_connections
                        
                        if port_match or connection_match:
                            related_packets += 1
                            if port_match:
                                port_matched += 1
                            if connection_match:
                                connection_matched += 1
                        else:
                            unrelated_packets += 1
                            if len(unrelated_examples) < 5:  # 只保存前5个例子
                                unrelated_examples.append(f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} ({protocol})")
                                
                except Exception as e:
                    continue
            
            # 生成验证报告
            report = f"PCAP文件验证报告\n"
            report += f"文件路径: {pcap_file}\n"
            report += f"目标进程: {self.process_name} (PID: {self.process_id})\n\n"
            
            report += f"=== 统计信息 ===\n"
            report += f"总包数: {total_packets}\n"
            report += f"相关包数: {related_packets}\n"
            report += f"无关包数: {unrelated_packets}\n"
            report += f"端口匹配: {port_matched}\n"
            report += f"连接匹配: {connection_matched}\n"
            
            if total_packets > 0:
                accuracy = (related_packets / total_packets) * 100
                report += f"准确率: {accuracy:.1f}%\n\n"
                
                if accuracy < 80:
                    report += f"⚠️  警告: 准确率较低，可能存在进程匹配问题\n\n"
                elif accuracy > 95:
                    report += f"✅ 良好: PCAP文件内容基本准确\n\n"
                else:
                    report += f"ℹ️  一般: PCAP文件内容可接受\n\n"
            
            if unrelated_examples:
                report += f"=== 无关包示例 ===\n"
                for example in unrelated_examples:
                    report += f"• {example}\n"
                
                if len(unrelated_examples) >= 5:
                    report += f"... 还有 {unrelated_packets - 5} 个无关包\n"
            
            # 显示验证结果
            dialog = QDialog(self)
            dialog.setWindowTitle("PCAP文件验证")
            dialog.setGeometry(200, 200, 600, 500)
            
            layout = QVBoxLayout(dialog)
            
            text_edit = QTextEdit()
            text_edit.setPlainText(report)
            text_edit.setReadOnly(True)
            layout.addWidget(text_edit)
            
            close_btn = QPushButton("关闭")
            close_btn.clicked.connect(dialog.close)
            layout.addWidget(close_btn)
            
            dialog.exec_()
            
        except Exception as e:
            print(f"验证PCAP文件失败: {e}")
            QMessageBox.critical(self, "错误", f"验证PCAP文件失败: {e}")
    
    def closeEvent(self, event):
        """关闭事件"""
        try:
            # 如果抓包未停止，提示用户
            if not getattr(self, 'capture_stopped', True):
                try:
                    reply = QMessageBox.question(
                        self, "确认关闭", 
                        "关闭窗口将停止该进程的抓包。\n\n确定要关闭吗？",
                        QMessageBox.Yes | QMessageBox.No, 
                        QMessageBox.No
                    )
                    
                    if reply == QMessageBox.No:
                        event.ignore()
                        return
                except Exception as e:
                    print(f"显示关闭确认对话框失败: {e}")
                    # 即使对话框失败，也继续关闭流程
            
            # 停止更新线程
            try:
                if hasattr(self, 'update_thread') and self.update_thread and self.update_thread.isRunning():
                    self.update_thread.stop()
                    # 给线程更多时间来停止，但不无限等待
                    if not self.update_thread.wait(3000):  # 等待3秒
                        print("更新线程停止超时，强制继续关闭")
            except Exception as e:
                print(f"停止更新线程失败: {e}")
            
            # 如果抓包未停止，先停止抓包然后再关闭
            try:
                if not getattr(self, 'capture_stopped', True):
                    if hasattr(self, 'stop_capture'):
                        self.stop_capture()
            except Exception as e:
                print(f"停止抓包失败: {e}")
            
            # 清理窗口引用
            try:
                parent = self.parent()
                if parent and hasattr(parent, 'capture_windows'):
                    if hasattr(self, 'process_id') and self.process_id in parent.capture_windows:
                        del parent.capture_windows[self.process_id]
                        print(f"已清理进程 {self.process_id} 的窗口引用")
            except Exception as e:
                print(f"清理窗口引用失败: {e}")
            
            print(f"连接信息窗口 (PID: {getattr(self, 'process_id', 'Unknown')}) 已关闭")
            event.accept()
            
        except Exception as e:
            if self.logger:
                self.logger.error(f"关闭抓包窗口时发生错误: {e}", exc_info=True)
            else:
                print(f"关闭抓包窗口时发生错误: {e}")
                import traceback
                traceback.print_exc()
            # 即使有异常，也要接受关闭事件，避免窗口无法关闭
            event.accept()
